//! Stateful verifier: per-channel high-water mark and charge accounting.
//!
//! [`Verifier::accept`] runs [`verify_payment`] and then, atomically per channel:
//!
//! 0. **Admission** (Go resource server, `server/hooks.go:296-333`):
//!    * a live pending acceptance makes the channel busy (`channel_busy`): one
//!      request at a time per channel, until [`Verifier::commit_charge`],
//!      [`Verifier::release`] or the reservation lapses
//!      ([`constants::pending_ttl_ms`](crate::constants::pending_ttl_ms));
//!    * the channel must have an onchain observation ([`Verifier::observe_onchain`]):
//!      without `balance` and `totalClaimed` the verifier fails closed
//!      (`channel_state_unknown`, reason `verification_state_unavailable`), as the
//!      spec requires when the facilitator read lacks `totalClaimed`
//!      (`scheme_batch_settlement_evm.md`, "Server state loss").
//! 1. **Onchain bounds** (Go facilitator, `facilitator/voucher.go:149-171` and
//!    `facilitator/deposit.go:339-353`), using the last [`OnchainSnapshot`] passed to
//!    [`Verifier::observe_onchain`]:
//!    * voucher payloads on a channel with a zero balance are `channel_not_found`;
//!    * `maxClaimableAmount >= totalClaimed + price` and `> totalClaimed`;
//!    * `maxClaimableAmount <= balance` (`<= balance + deposit` for deposit
//!      payloads).
//! 2. **Watermark** (Go resource server, `server/hooks.go:333-353`):
//!    * the ceiling never decreases: `maxClaimableAmount < highWater` is stale;
//!    * `maxClaimableAmount == chargedCumulativeAmount + price`
//!      ([`CumulativeCheck::Exact`]) or `>=` ([`CumulativeCheck::AtLeast`]);
//!    * repeating the high-water ceiling is accepted only when it still pays for this
//!      request under that rule (the previous request was committed with a zero
//!      charge, or released); otherwise it is a replay.
//! 3. **Accounting**: the accepted increment is `maxClaimableAmount − highWater`, so
//!    a replayed or re-presented voucher adds nothing. The acceptance reserves a
//!    charge of at most `price`, which [`Verifier::commit_charge`] commits once
//!    (`storage/voucher_store.go:209-290`, `CommitVoucherCharge`) or
//!    [`Verifier::release`] drops.
//!
//! Every served request is therefore either committed, released, or the single
//! live reservation of its channel: one voucher cannot pay for two requests.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, U256};

use crate::constants::pending_ttl_ms;
use crate::error::{PayloadKind, VerifyError};
use crate::store::{ChannelRecord, ChannelStore, LatestVoucher, PendingCharge};
use crate::types::{PaymentPayload, PaymentRequirements};
use crate::verify::{CumulativeCheck, VerifiedVoucher, VerifierConfig, verify_payment};

/// How many times an update is retried when a concurrent writer wins the
/// compare-and-swap.
pub const MAX_CAS_ATTEMPTS: usize = 16;

/// A voucher accepted for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    /// Channel id.
    pub channel_id: B256,
    /// Channel payer.
    pub payer: Address,
    /// Voucher signer (the payer authorizer).
    pub signer: Address,
    /// `deposit` or `voucher`.
    pub kind: PayloadKind,
    /// High-water mark before this voucher.
    pub previous_ceiling: u128,
    /// High-water mark after this voucher (the voucher's `maxClaimableAmount`).
    pub ceiling: u128,
    /// `ceiling − previous_ceiling`: newly claimable value authorized by this voucher.
    pub increment: u128,
    /// `chargedCumulativeAmount` when the voucher was accepted.
    pub charged: u128,
    /// Request price (`requirements.amount`), the most [`Verifier::commit_charge`] may charge.
    pub price: u128,
    /// Deposit amount, for deposit payloads.
    pub deposit_amount: Option<u128>,
    /// Acceptance sequence number within the channel.
    pub sequence: u64,
    /// Unix milliseconds until which this acceptance keeps the channel busy.
    pub expires_at_ms: u64,
}

/// Result of [`Verifier::commit_charge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeReceipt {
    /// Channel id.
    pub channel_id: B256,
    /// Charge for this request (`extra.chargedAmount` of the payment response).
    pub charged_amount: u128,
    /// New `chargedCumulativeAmount`.
    pub charged_cumulative: u128,
    /// Current signed ceiling.
    pub ceiling: u128,
}

/// Onchain channel fields, as read from `channels(channelId)` or a facilitator
/// `/verify` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnchainSnapshot {
    /// Escrowed balance.
    pub balance: u128,
    /// Cumulative amount claimed by the receiver.
    pub total_claimed: u128,
}

/// Current Unix time in milliseconds (0 if the clock is before 1970).
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Verifier for one chain and one batch-settlement contract.
#[derive(Debug)]
pub struct Verifier<S> {
    config: VerifierConfig,
    store: S,
}

impl<S: ChannelStore> Verifier<S> {
    /// Creates a verifier over `store`.
    pub const fn new(config: VerifierConfig, store: S) -> Self {
        Self { config, store }
    }

    /// Verifier configuration.
    pub const fn config(&self) -> &VerifierConfig {
        &self.config
    }

    /// Underlying store.
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Stored state of a channel.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Store`].
    pub fn channel(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, VerifyError> {
        Ok(self.store.load(channel_id)?)
    }

    /// Stateless checks only; see [`verify_payment`].
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn verify(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<VerifiedVoucher, VerifyError> {
        verify_payment(&self.config, payment, requirements)
    }

    /// Runs every check against the current channel state without changing it,
    /// at the current time.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn check(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<Acceptance, VerifyError> {
        self.check_at(payment, requirements, unix_now_ms())
    }

    /// [`Verifier::check`] at `now_ms` (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn check_at(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
        now_ms: u64,
    ) -> Result<Acceptance, VerifyError> {
        let verified = self.verify(payment, requirements)?;
        let current = self.store.load(&verified.channel_id)?;
        let ttl = pending_ttl_ms(requirements.max_timeout_seconds);
        evaluate(self.config.cumulative_check, &verified, current.as_ref(), now_ms, ttl)
            .map(|(_, acceptance)| acceptance)
    }

    /// Verifies a payment at the current time, records the voucher as the channel
    /// high-water mark and reserves the channel for this request.
    ///
    /// The reservation lasts until [`Verifier::commit_charge`] or
    /// [`Verifier::release`], or at most
    /// [`pending_ttl_ms`]`(requirements.maxTimeoutSeconds)`;
    /// meanwhile other requests on the channel get `channel_busy`.
    ///
    /// # Errors
    ///
    /// The first failed check; the channel state is unchanged on error.
    pub fn accept(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<Acceptance, VerifyError> {
        self.accept_at(payment, requirements, unix_now_ms())
    }

    /// [`Verifier::accept`] at `now_ms` (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// The first failed check; the channel state is unchanged on error.
    pub fn accept_at(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
        now_ms: u64,
    ) -> Result<Acceptance, VerifyError> {
        let verified = self.verify(payment, requirements)?;
        let ttl = pending_ttl_ms(requirements.max_timeout_seconds);
        self.update(&verified.channel_id, |current| {
            evaluate(self.config.cumulative_check, &verified, current, now_ms, ttl)
        })
    }

    /// Drops the reservation of an accepted request that was not served (the
    /// handler failed or the request was cancelled), so the channel can take the
    /// next request. Nothing is charged; the high-water mark stays, and the client
    /// may present the same voucher again. Go: `ClearPendingRequest`
    /// (`server/scheme.go:395-399`).
    ///
    /// # Errors
    ///
    /// [`VerifyError::MissingChannel`] or [`VerifyError::StaleAcceptance`] when the
    /// acceptance is no longer the pending one.
    pub fn release(&self, acceptance: &Acceptance) -> Result<(), VerifyError> {
        let channel_id = acceptance.channel_id;
        self.update(&channel_id, |current| {
            let record = current.ok_or(VerifyError::MissingChannel(channel_id))?;
            record
                .pending
                .filter(|pending| pending.sequence == acceptance.sequence)
                .ok_or(VerifyError::StaleAcceptance)?;
            Ok((ChannelRecord { pending: None, ..record.clone() }, ()))
        })
    }

    /// Commits the actual charge of an accepted request:
    /// `chargedCumulativeAmount += charge`.
    ///
    /// Each acceptance can be committed once, and only while it is the pending
    /// acceptance of its channel. A request that failed is released with
    /// [`Verifier::release`] instead; the client may then present the same voucher
    /// again. A commit after the reservation lapsed still succeeds as long as no
    /// other request was accepted in between.
    ///
    /// # Errors
    ///
    /// [`VerifyError::MissingChannel`], [`VerifyError::StaleAcceptance`],
    /// [`VerifyError::ChargeExceedsPrice`] or [`VerifyError::ChargeExceedsCeiling`].
    pub fn commit_charge(&self, acceptance: &Acceptance, charge: u128) -> Result<ChargeReceipt, VerifyError> {
        let channel_id = acceptance.channel_id;
        self.update(&channel_id, |current| {
            let record = current.ok_or(VerifyError::MissingChannel(channel_id))?;
            let pending = record
                .pending
                .filter(|pending| pending.sequence == acceptance.sequence)
                .ok_or(VerifyError::StaleAcceptance)?;
            if charge > pending.max_charge {
                return Err(VerifyError::ChargeExceedsPrice { charge, price: pending.max_charge });
            }
            let charged = record.charged.checked_add(charge).filter(|charged| *charged <= record.ceiling).ok_or(
                VerifyError::ChargeExceedsCeiling {
                    charged: U256::from(record.charged) + U256::from(charge),
                    ceiling: record.ceiling,
                },
            )?;
            let next = ChannelRecord { charged, pending: None, ..record.clone() };
            let receipt = ChargeReceipt {
                channel_id,
                charged_amount: charge,
                charged_cumulative: charged,
                ceiling: record.ceiling,
            };
            Ok((next, receipt))
        })
    }

    /// Records onchain channel state.
    ///
    /// The balance replaces the stored one. `totalClaimed` only moves forward; if it
    /// passes the high-water mark (a voucher this verifier never saw was claimed),
    /// the ceiling and the charged amount are raised to it.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Store`] or [`VerifyError::Conflict`].
    pub fn observe_onchain(&self, channel_id: &B256, snapshot: OnchainSnapshot) -> Result<ChannelRecord, VerifyError> {
        self.update(channel_id, |current| {
            let mut next = current.cloned().unwrap_or_default();
            next.balance = Some(snapshot.balance);
            next.total_claimed = next.total_claimed.max(snapshot.total_claimed);
            if next.total_claimed > next.ceiling {
                next.ceiling = next.total_claimed;
                next.voucher = None;
            }
            if next.total_claimed > next.charged {
                next.charged = next.total_claimed;
                next.pending = None;
            }
            Ok((next.clone(), next))
        })
    }

    fn update<T>(
        &self,
        channel_id: &B256,
        mut apply: impl FnMut(Option<&ChannelRecord>) -> Result<(ChannelRecord, T), VerifyError>,
    ) -> Result<T, VerifyError> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let current = self.store.load(channel_id)?;
            let (next, output) = apply(current.as_ref())?;
            if self.store.compare_and_swap(channel_id, current.as_ref(), next)? {
                return Ok(output);
            }
        }
        Err(VerifyError::Conflict(*channel_id))
    }
}

/// Applies the stateful rules to a statelessly verified voucher.
fn evaluate(
    check: CumulativeCheck,
    verified: &VerifiedVoucher,
    current: Option<&ChannelRecord>,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<(ChannelRecord, Acceptance), VerifyError> {
    let record = current.cloned().unwrap_or_default();
    let ceiling = verified.max_claimable;
    let ceiling_wide = U256::from(ceiling);
    let price = verified.price;

    // 0. Admission: one live request per channel, and known onchain state.
    if let Some(pending) = record.pending.filter(|pending| pending.is_live(now_ms)) {
        return Err(VerifyError::ChannelBusy {
            channel_id: verified.channel_id,
            sequence: pending.sequence,
            expires_at_ms: pending.expires_at_ms,
        });
    }
    let Some(balance) = record.balance else {
        return Err(VerifyError::ChannelStateUnknown(verified.channel_id));
    };

    // 1. Onchain bounds. `price` may be any uint256, so sums saturate instead of
    // wrapping (Go uses big.Int); a saturated bound rejects.
    let below_claimed = || {
        let minimum = U256::from(record.total_claimed).saturating_add(price);
        (ceiling_wide < minimum || ceiling <= record.total_claimed).then_some(VerifyError::CeilingBelowClaimed {
            ceiling,
            minimum,
            total_claimed: record.total_claimed,
        })
    };
    if let Some(deposit) = verified.deposit_amount {
        // Deposit payload: the deposit is not onchain yet, so the bound is
        // `balance + deposit` and a zero balance is expected.
        let effective = U256::from(balance) + U256::from(deposit);
        if ceiling_wide > effective {
            return Err(VerifyError::CeilingExceedsBalance { ceiling, balance: effective });
        }
        if let Some(err) = below_claimed() {
            return Err(err);
        }
    } else {
        if balance == 0 {
            return Err(VerifyError::ChannelNotFound(verified.channel_id));
        }
        if let Some(err) = below_claimed() {
            return Err(err);
        }
        if ceiling > balance {
            return Err(VerifyError::CeilingExceedsBalance { ceiling, balance: U256::from(balance) });
        }
    }

    // 2. Watermark.
    if ceiling < record.ceiling {
        return Err(VerifyError::CeilingDecreased { ceiling, high_water: record.ceiling });
    }
    let expected = U256::from(record.charged).saturating_add(price);
    let pays = match check {
        CumulativeCheck::Exact => ceiling_wide == expected,
        CumulativeCheck::AtLeast => ceiling_wide >= expected,
    };
    if !pays {
        return Err(if ceiling == record.ceiling {
            VerifyError::Replay { ceiling, expected }
        } else {
            VerifyError::CumulativeAmountMismatch { ceiling, expected }
        });
    }
    // `price <= ceiling - charged` holds here, so it fits in u128.
    let price = u128::try_from(price).map_err(|_| VerifyError::CumulativeAmountMismatch { ceiling, expected })?;

    // 3. Accounting.
    let sequence = record.sequence + 1;
    let mut next = record.clone();
    next.config = Some(verified.channel.clone());
    if ceiling > record.ceiling || record.voucher.is_none() {
        next.ceiling = ceiling;
        next.voucher =
            Some(LatestVoucher { max_claimable: ceiling, signature: verified.signature, signer: verified.signer });
    }
    next.sequence = sequence;
    let expires_at_ms = now_ms.saturating_add(ttl_ms);
    next.pending = Some(PendingCharge { sequence, max_charge: price, expires_at_ms });

    let acceptance = Acceptance {
        channel_id: verified.channel_id,
        payer: verified.payer(),
        signer: verified.signer,
        kind: verified.kind,
        previous_ceiling: record.ceiling,
        ceiling,
        increment: ceiling - record.ceiling,
        charged: record.charged,
        price,
        deposit_amount: verified.deposit_amount,
        sequence,
        expires_at_ms,
    };
    Ok((next, acceptance))
}
