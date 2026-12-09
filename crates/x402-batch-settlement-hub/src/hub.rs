//! The hub: seller-side voucher acceptance over the durable store.
//!
//! Request processing (R2 contract §4.3):
//!
//! 1. [`Hub::accept`] — stateless R1 checks, refresh the onchain mirror if stale,
//!    then **tx A**: lock the channel row, R1 `accept`, append `hub_vouchers`, commit.
//! 2. for deposit payloads, [`Hub::execute_deposit`] (write-ahead transaction).
//! 3. the resource handler runs.
//! 4. [`Hub::commit`] — **tx B**: lock, R1 `commit_charge`, record the charge,
//!    commit. Only then does the seller answer 200.
//!
//! A crash between 1 and 4 leaves a pending reservation in the row that lapses after
//! `pending_ttl_ms(maxTimeoutSeconds)`; nothing is charged, and the client may send
//! the same voucher again.

use std::sync::Arc;

use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::{Address, B256};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, Notify};
use x402_batch_settlement::constants::SCHEME;
use x402_batch_settlement::{
    Acceptance, ChannelRecord, OnchainSnapshot, PaymentPayload, PaymentRequirements, VerifierConfig, VerifyError,
    verify_payment,
};

use crate::chain::{ChainClient, read_channel};
use crate::clock::Clock;
use crate::config::HubParams;
use crate::error::{HubError, Rejection, reason};
use crate::store::{ChannelRow, HubStore, VoucherOutcome, VoucherRow};
use crate::verifier_adapter;

/// A rejected payment, with the channel row when one exists (for the corrective 402).
#[derive(Debug, Clone)]
pub struct PaymentRejection {
    /// Wire reason and detail.
    pub rejection: Rejection,
    /// The channel row after the attempt.
    pub channel: Option<Box<ChannelRow>>,
}

impl PaymentRejection {
    fn new(rejection: Rejection, channel: Option<ChannelRow>) -> Self {
        Self { rejection, channel: channel.map(Box::new) }
    }
}

impl From<HubError> for PaymentRejection {
    fn from(err: HubError) -> Self {
        let rejection = match err {
            HubError::Rejected(rejection) => rejection,
            HubError::Verify(err) => Rejection::from(&err),
            other => Rejection::new(reason::VERIFICATION_STATE_UNAVAILABLE, other.to_string()),
        };
        Self::new(rejection, None)
    }
}

/// The hub. Cheap to share behind an [`Arc`].
pub struct Hub {
    pub(crate) params: HubParams,
    pub(crate) store: Arc<dyn HubStore>,
    pub(crate) chain: Arc<dyn ChainClient>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) sender: PrivateKeySigner,
    pub(crate) authorizer: PrivateKeySigner,
    pub(crate) verifier: VerifierConfig,
    pub(crate) claim_wake: Notify,
    pub(crate) claim_lock: Mutex<()>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("params", &self.params)
            .field("sender", &self.sender.address())
            .field("authorizer", &self.authorizer.address())
            .finish_non_exhaustive()
    }
}

impl Hub {
    /// Builds a hub.
    pub fn new(
        params: HubParams,
        store: Arc<dyn HubStore>,
        chain: Arc<dyn ChainClient>,
        clock: Arc<dyn Clock>,
        tx_sender: PrivateKeySigner,
        receiver_authorizer: PrivateKeySigner,
    ) -> Self {
        let verifier = VerifierConfig::new(params.chain_id);
        Self {
            params,
            store,
            chain,
            clock,
            sender: tx_sender,
            authorizer: receiver_authorizer,
            verifier,
            claim_wake: Notify::new(),
            claim_lock: Mutex::new(()),
        }
    }

    /// Business parameters.
    pub const fn params(&self) -> &HubParams {
        &self.params
    }

    /// The store.
    pub fn store(&self) -> &Arc<dyn HubStore> {
        &self.store
    }

    /// The chain client.
    pub fn chain(&self) -> &Arc<dyn ChainClient> {
        &self.chain
    }

    /// Transaction sender address.
    pub fn sender_address(&self) -> Address {
        self.sender.address()
    }

    /// `receiverAuthorizer` address.
    pub fn authorizer_address(&self) -> Address {
        self.authorizer.address()
    }

    /// Current time (Unix ms).
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// The payment requirements of every paid resource.
    pub fn requirements(&self) -> PaymentRequirements {
        let p = &self.params;
        let mut extra = Map::new();
        extra.insert("receiverAuthorizer".into(), json!(self.authorizer.address().to_checksum(None)));
        extra.insert("withdrawDelay".into(), json!(p.withdraw_delay));
        extra.insert("name".into(), json!(p.token_name));
        extra.insert("version".into(), json!(p.token_version));
        extra.insert("minDeposit".into(), json!(p.min_deposit.to_string()));
        PaymentRequirements {
            scheme: SCHEME.to_owned(),
            network: p.network(),
            asset: p.token.to_checksum(None),
            amount: p.price.to_string(),
            pay_to: p.receiver.to_checksum(None),
            max_timeout_seconds: p.max_timeout_seconds,
            extra: Some(extra),
        }
    }

    /// Reads `channels(id)` and friends and applies them to the row (R1
    /// `observe_onchain`), inside the caller's transaction on a locked row.
    pub(crate) fn apply_snapshot(
        &self,
        row: &mut ChannelRow,
        state: crate::chain::ChannelState,
    ) -> Result<(), VerifyError> {
        let snapshot = OnchainSnapshot { balance: state.balance, total_claimed: state.total_claimed };
        let (result, record) = verifier_adapter::run(&self.verifier, row.channel_id, row.record.clone(), |v| {
            v.observe_onchain(&row.channel_id, snapshot)
        });
        result?;
        row.record = record;
        row.withdraw_requested_at = state.withdraw_requested_at;
        row.withdraw_amount = state.withdraw_amount;
        row.refund_nonce = state.refund_nonce;
        row.onchain_synced_at_ms = Some(self.clock.now_ms());
        Ok(())
    }

    /// Applies an onchain `(balance, totalClaimed)` from an event to a locked row.
    pub(crate) fn apply_observation(
        &self,
        row: &mut ChannelRow,
        balance: u128,
        total_claimed: u128,
    ) -> Result<(), VerifyError> {
        let snapshot = OnchainSnapshot { balance, total_claimed };
        let (result, record) = verifier_adapter::run(&self.verifier, row.channel_id, row.record.clone(), |v| {
            v.observe_onchain(&row.channel_id, snapshot)
        });
        result?;
        row.record = record;
        Ok(())
    }

    /// A mirror is never fresh while a timed withdrawal is pending: every request
    /// re-reads `channels(id)` and `pendingWithdrawals(id)` (the Go SDK does the
    /// same), so a finalized withdrawal is seen on the next request.
    fn mirror_is_fresh(&self, row: Option<&ChannelRow>) -> bool {
        let stale_ms = u64::try_from(self.params.onchain_stale.as_millis()).unwrap_or(u64::MAX);
        row.filter(|row| row.withdraw_requested_at == 0)
            .and_then(|row| row.onchain_synced_at_ms)
            .is_some_and(|synced| self.clock.now_ms().saturating_sub(synced) < stale_ms)
    }

    /// What the channel holds once a pending withdrawal finalizes:
    /// `finalizeWithdraw` pays `min(amount, balance − totalClaimed)`, so at least
    /// `max(balance − amount, totalClaimed)` stays. Vouchers are accepted only up
    /// to that, so every charge stays claimable after the payer withdraws.
    fn spendable_balance(row: &ChannelRow) -> Option<u128> {
        let balance = row.record.balance?;
        if row.withdraw_requested_at == 0 || row.withdraw_amount == 0 {
            return Some(balance);
        }
        Some(balance.saturating_sub(row.withdraw_amount).max(row.record.total_claimed))
    }

    /// Steps 1–3 of request processing: verify and reserve the channel (tx A).
    ///
    /// # Errors
    ///
    /// A [`PaymentRejection`] with the wire reason; the channel row is included
    /// when it exists, for the corrective 402.
    pub async fn accept(&self, payment: &PaymentPayload) -> Result<Acceptance, PaymentRejection> {
        let requirements = self.requirements();
        let verified = verify_payment(&self.verifier, payment, &requirements)
            .map_err(|err| PaymentRejection::new(Rejection::from(&err), None))?;
        let channel_id = verified.channel_id;

        let existing = self.store.channel(&channel_id).await.map_err(HubError::from)?;
        let fresh_state = if self.mirror_is_fresh(existing.as_ref()) {
            None
        } else {
            Some(read_channel(self.chain.as_ref(), channel_id).await.map_err(|err| {
                PaymentRejection::new(
                    Rejection::new(reason::CHANNEL_STATE_READ_FAILED, err.to_string()),
                    existing.clone(),
                )
            })?)
        };

        let mut tx = self.store.begin().await.map_err(HubError::from)?;
        let template = ChannelRow::new(channel_id, requirements.network.clone(), verified.channel.clone());
        let mut row = tx.upsert_channel(&template).await.map_err(HubError::from)?;
        if let Some(state) = fresh_state {
            self.apply_snapshot(&mut row, state).map_err(|err| PaymentRejection::new(Rejection::from(&err), None))?;
        }
        let now = self.clock.now_ms();
        // R1 checks the ceiling against `record.balance`; evaluate it against the
        // balance left after a pending withdrawal, then store the real balance.
        let onchain_balance = row.record.balance;
        let mut evaluated = row.record.clone();
        evaluated.balance = Self::spendable_balance(&row);
        let (result, record) =
            verifier_adapter::run(&self.verifier, channel_id, evaluated, |v| v.accept_at(payment, &requirements, now));
        match result {
            Ok(acceptance) => {
                row.record = record;
                row.record.balance = onchain_balance;
                row.last_request_at_ms = Some(now);
                tx.update_channel(&row).await.map_err(HubError::from)?;
                tx.insert_voucher(&VoucherRow {
                    channel_id,
                    sequence: acceptance.sequence,
                    kind: acceptance.kind,
                    max_claimable: acceptance.ceiling,
                    signature: verified.signature.to_vec().into(),
                    price: acceptance.price,
                    charge: None,
                    accepted_at_ms: now,
                    committed_at_ms: None,
                    released_at_ms: None,
                })
                .await
                .map_err(HubError::from)?;
                tx.commit().await.map_err(HubError::from)?;
                Ok(acceptance)
            }
            Err(err) => {
                // Keep a refreshed onchain mirror even though the voucher was refused.
                tx.update_channel(&row).await.map_err(HubError::from)?;
                tx.commit().await.map_err(HubError::from)?;
                Err(PaymentRejection::new(Rejection::from(&err), Some(row)))
            }
        }
    }

    /// Step 4: commits the charge of an accepted request (tx B).
    ///
    /// # Errors
    ///
    /// [`HubError::Verify`] when the acceptance is stale (it lapsed and another
    /// request was accepted) or the charge is out of bounds; store failures.
    pub async fn commit(&self, acceptance: &Acceptance, charge: u128) -> Result<ChannelRow, HubError> {
        let mut tx = self.store.begin().await?;
        let mut row =
            tx.lock_channel(&acceptance.channel_id).await?.ok_or(VerifyError::MissingChannel(acceptance.channel_id))?;
        let (result, record) = verifier_adapter::run(&self.verifier, row.channel_id, row.record.clone(), |v| {
            v.commit_charge(acceptance, charge)
        });
        result?;
        row.record = record;
        tx.update_channel(&row).await?;
        tx.finish_voucher(
            &row.channel_id,
            acceptance.sequence,
            VoucherOutcome::Committed { charge, at_ms: self.clock.now_ms() },
        )
        .await?;
        tx.commit().await?;
        if self.params.claim_threshold > 0
            && row.record.charged.saturating_sub(row.claim_target) >= self.params.claim_threshold
        {
            self.claim_wake.notify_one();
        }
        Ok(row)
    }

    /// Drops the reservation of a request that was not served. A stale acceptance
    /// (it lapsed and another request was accepted) only gets its audit row closed.
    ///
    /// # Errors
    ///
    /// Store failures.
    pub async fn release(&self, acceptance: &Acceptance) -> Result<(), HubError> {
        let mut tx = self.store.begin().await?;
        let Some(mut row) = tx.lock_channel(&acceptance.channel_id).await? else {
            return Ok(());
        };
        let (result, record) =
            verifier_adapter::run(&self.verifier, row.channel_id, row.record.clone(), |v| v.release(acceptance));
        match result {
            Ok(()) | Err(VerifyError::StaleAcceptance) => {}
            Err(err) => return Err(err.into()),
        }
        row.record = record;
        tx.update_channel(&row).await?;
        tx.finish_voucher(
            &row.channel_id,
            acceptance.sequence,
            VoucherOutcome::Released { at_ms: self.clock.now_ms() },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Public `channelState` of a row, as the Go server reports it.
    pub fn channel_state_json(row: &ChannelRow) -> Value {
        json!({
            "channelId": format!("{:#x}", row.channel_id),
            "balance": row.record.balance.unwrap_or_default().to_string(),
            "totalClaimed": row.record.total_claimed.to_string(),
            "withdrawRequestedAt": row.withdraw_requested_at,
            "refundNonce": row.refund_nonce.to_string(),
            "chargedCumulativeAmount": row.record.charged.to_string(),
        })
    }

    /// Accepts entry of a 402, with the corrective `channelState` / `voucherState`
    /// when `channel` is given and has a voucher.
    pub fn accepts_entry(&self, channel: Option<&ChannelRow>) -> Value {
        let mut entry = serde_json::to_value(self.requirements()).unwrap_or_default();
        if let Some(row) = channel
            && let Some(extra) = entry.get_mut("extra").and_then(Value::as_object_mut)
        {
            extra.insert("channelState".into(), Self::channel_state_json(row));
            if let Some(voucher) = &row.record.voucher {
                extra.insert(
                    "voucherState".into(),
                    json!({
                        "signedMaxClaimable": voucher.max_claimable.to_string(),
                        "signature": format!("0x{}", alloy_primitives::hex::encode(voucher.signature)),
                    }),
                );
            }
        }
        entry
    }

    /// Unlocked read of a channel row.
    ///
    /// # Errors
    ///
    /// Store failure.
    pub async fn channel(&self, channel_id: &B256) -> Result<Option<ChannelRow>, HubError> {
        Ok(self.store.channel(channel_id).await?)
    }

    /// R1 record of a channel, if any (tests).
    ///
    /// # Errors
    ///
    /// Store failure.
    pub async fn record(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, HubError> {
        Ok(self.channel(channel_id).await?.map(|row| row.record))
    }
}
