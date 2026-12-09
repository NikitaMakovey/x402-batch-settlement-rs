//! Stateless verification of a client payment payload.
//!
//! The checks and their order follow the Go facilitator for self-managed channels
//! (`facilitator/scheme.go:208-265`, `facilitator/voucher.go:88-135`,
//! `facilitator/deposit.go:195-305`, `facilitator/utils.go:345-484`) plus the
//! resource-server pre-checks for server-authored fields (`server/hooks.go:104-125`):
//!
//! 1. `x402Version == 2`, scheme, network, chain id, voucher-management mode,
//!    payload type;
//! 2. no client-supplied `pendingId` / `cancel` (key presence, any value);
//! 3. channel config against the requirements: receiver, token, withdraw-delay
//!    range, channel id, receiver authorizer, withdraw delay;
//! 4. `requirements.amount` (the price);
//! 5. deposit amount and transfer authorization (deposit payloads): exactly one
//!    authorization, the one `extra.assetTransferMethod` selects;
//! 6. voucher signature: non-zero payer authorizer, canonical `maxClaimableAmount`,
//!    strict signature form, recovered signer equals `payerAuthorizer`.
//!
//! Onchain state and the per-channel watermark are checked by
//! [`crate::Verifier`], which calls [`verify_payment`] first.

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::Eip712Domain;
use serde_json::Value;

use crate::constants::{
    BATCH_SETTLEMENT_ADDRESS, MAX_WITHDRAW_DELAY, MIN_WITHDRAW_DELAY, SCHEME, VOUCHER_MANAGER_FACILITATOR, X402_VERSION,
};
use crate::eip712::{self, ChannelConfig as SolChannelConfig};
use crate::error::{AssetTransferMethod, PayloadKind, VerifyError};
use crate::parse;
use crate::signature::{SIGNATURE_LEN, StrictSignature};
use crate::types::{self, BatchSettlementPayload, DepositData, PaymentPayload, PaymentRequirements, VoucherFields};

/// How the signed ceiling must relate to the server's `chargedCumulativeAmount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CumulativeCheck {
    /// `maxClaimableAmount == chargedCumulativeAmount + price`: the Go resource
    /// server rule (`server/hooks.go:336-353`, spec "Request Processing" step 1).
    /// Any other value is `invalid_batch_settlement_evm_cumulative_amount_mismatch`,
    /// which makes a Go client resynchronise through a corrective 402.
    #[default]
    Exact,
    /// `maxClaimableAmount >= chargedCumulativeAmount + price`: accept a client that
    /// over-authorizes. Useful when the client is not the Go SDK.
    AtLeast,
}

/// Verifier configuration: the chain and contract the verifier serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// EVM chain id; `requirements.network` must be `eip155:<chain_id>`.
    pub chain_id: u64,
    /// EIP-712 `verifyingContract`.
    pub verifying_contract: Address,
    /// Watermark rule.
    pub cumulative_check: CumulativeCheck,
}

impl VerifierConfig {
    /// Configuration for `chain_id`, the canonical CREATE2 contract and
    /// [`CumulativeCheck::Exact`].
    pub const fn new(chain_id: u64) -> Self {
        Self { chain_id, verifying_contract: BATCH_SETTLEMENT_ADDRESS, cumulative_check: CumulativeCheck::Exact }
    }

    /// Configuration for the chain named by a CAIP-2 network such as `eip155:80002`.
    ///
    /// # Errors
    ///
    /// [`VerifyError::NetworkMismatch`] when the network is not `eip155:<chainId>`.
    pub fn for_network(network: &str) -> Result<Self, VerifyError> {
        parse::eip155_chain_id(network)
            .map(Self::new)
            .ok_or_else(|| VerifyError::NetworkMismatch(format!("unsupported network `{network}`")))
    }

    /// Overrides the watermark rule.
    #[must_use]
    pub const fn with_cumulative_check(mut self, check: CumulativeCheck) -> Self {
        self.cumulative_check = check;
        self
    }

    /// The EIP-712 domain for this chain and contract.
    pub fn domain(&self) -> Eip712Domain {
        eip712::domain(self.chain_id, self.verifying_contract)
    }
}

/// A payload whose channel binding and voucher signature are valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVoucher {
    /// `deposit` or `voucher`.
    pub kind: PayloadKind,
    /// Channel id (EIP-712 hash of the channel config).
    pub channel_id: B256,
    /// Typed channel config.
    pub channel: SolChannelConfig,
    /// Signed cumulative ceiling.
    pub max_claimable: u128,
    /// Raw signature.
    pub signature: [u8; SIGNATURE_LEN],
    /// Recovered signer (equals `channel.payerAuthorizer`).
    pub signer: Address,
    /// EIP-712 voucher digest that was signed.
    pub digest: B256,
    /// Per-request maximum price, `requirements.amount`.
    pub price: U256,
    /// Deposit amount, for deposit payloads.
    pub deposit_amount: Option<u128>,
}

impl VerifiedVoucher {
    /// The channel payer.
    pub const fn payer(&self) -> Address {
        self.channel.payer
    }
}

/// Runs every stateless check on a client payment payload.
///
/// # Errors
///
/// The first failed check, as a [`VerifyError`].
pub fn verify_payment(
    config: &VerifierConfig,
    payment: &PaymentPayload,
    requirements: &PaymentRequirements,
) -> Result<VerifiedVoucher, VerifyError> {
    // The Go facilitator dispatches on the version before anything else
    // (`facilitator.go:162-285`).
    if payment.x402_version != X402_VERSION {
        return Err(VerifyError::UnsupportedVersion(payment.x402_version));
    }
    if payment.accepted.scheme != SCHEME || requirements.scheme != SCHEME {
        return Err(VerifyError::InvalidScheme(format!(
            "accepted `{}`, required `{}`",
            payment.accepted.scheme, requirements.scheme
        )));
    }
    if payment.accepted.network != requirements.network {
        return Err(VerifyError::NetworkMismatch(format!(
            "payload network `{}` differs from requirements network `{}`",
            payment.accepted.network, requirements.network
        )));
    }
    let chain_id = parse::eip155_chain_id(&requirements.network)
        .ok_or_else(|| VerifyError::NetworkMismatch(format!("unsupported network `{}`", requirements.network)))?;
    if chain_id != config.chain_id {
        return Err(VerifyError::NetworkMismatch(format!(
            "requirements chain {chain_id} differs from verifier chain {}",
            config.chain_id
        )));
    }
    if let Some(Value::String(manager)) = requirements.extra_field("voucherManager")
        && manager == VOUCHER_MANAGER_FACILITATOR
    {
        return Err(VerifyError::UnsupportedVoucherManager(manager.clone()));
    }

    let (kind, channel_config, voucher, deposit, pending_id, cancel) = match &payment.payload {
        BatchSettlementPayload::Deposit(p) => {
            (PayloadKind::Deposit, &p.channel_config, &p.voucher, Some(&p.deposit), &p.pending_id, &p.cancel)
        }
        BatchSettlementPayload::Voucher(p) => {
            (PayloadKind::Voucher, &p.channel_config, &p.voucher, None, &p.pending_id, &p.cancel)
        }
        BatchSettlementPayload::Refund(_) => {
            return Err(VerifyError::UnsupportedPayloadType(PayloadKind::Refund.as_str().to_owned()));
        }
        BatchSettlementPayload::Unknown => {
            return Err(VerifyError::UnsupportedPayloadType("unknown".to_owned()));
        }
    };
    if pending_id.is_some() {
        return Err(VerifyError::UnexpectedPendingId);
    }
    if cancel.is_some() {
        return Err(VerifyError::UnexpectedCancel);
    }

    let domain = config.domain();
    let (channel, channel_id) = validate_channel_config(channel_config, &voucher.channel_id, requirements, &domain)?;

    let price = parse::decimal_u256(&requirements.amount)
        .ok_or_else(|| VerifyError::InvalidRequirementsAmount { kind, value: requirements.amount.clone() })?;

    let deposit_amount = deposit.map(|d| validate_deposit(d, requirements)).transpose()?;

    let (max_claimable, signature, signer, digest) = verify_voucher_signature(&channel, channel_id, voucher, &domain)?;

    Ok(VerifiedVoucher {
        kind,
        channel_id,
        channel,
        max_claimable,
        signature: *signature.as_bytes(),
        signer,
        digest,
        price,
        deposit_amount,
    })
}

/// Validates a wire channel config against the claimed channel id and the
/// requirements, in the order of Go `facilitator.ValidateChannelConfig`
/// (`facilitator/utils.go:345-415`).
///
/// # Errors
///
/// [`VerifyError::ReceiverMismatch`], [`VerifyError::TokenMismatch`],
/// [`VerifyError::WithdrawDelayOutOfRange`], [`VerifyError::InvalidChannelId`],
/// [`VerifyError::ChannelIdMismatch`], [`VerifyError::ReceiverAuthorizerMismatch`]
/// or [`VerifyError::WithdrawDelayMismatch`].
pub fn validate_channel_config(
    config: &types::ChannelConfig,
    claimed_channel_id: &str,
    requirements: &PaymentRequirements,
    domain: &Eip712Domain,
) -> Result<(SolChannelConfig, B256), VerifyError> {
    let receiver = match (parse::address(&config.receiver), parse::address(&requirements.pay_to)) {
        (Some(receiver), Some(pay_to)) if receiver == pay_to => receiver,
        _ => {
            return Err(VerifyError::ReceiverMismatch {
                receiver: config.receiver.clone(),
                pay_to: requirements.pay_to.clone(),
            });
        }
    };
    let token = match (parse::address(&config.token), parse::address(&requirements.asset)) {
        (Some(token), Some(asset)) if token == asset => token,
        _ => {
            return Err(VerifyError::TokenMismatch { token: config.token.clone(), asset: requirements.asset.clone() });
        }
    };
    let delay_in_range = u64::try_from(config.withdraw_delay)
        .is_ok_and(|delay| (MIN_WITHDRAW_DELAY..=MAX_WITHDRAW_DELAY).contains(&delay));
    let withdraw_delay = eip712::withdraw_delay(config.withdraw_delay)
        .filter(|_| delay_in_range)
        .ok_or(VerifyError::WithdrawDelayOutOfRange(config.withdraw_delay))?;

    let claimed = parse::bytes32(claimed_channel_id).ok_or(VerifyError::InvalidChannelId)?;
    let field = |name: &str, value: &str| {
        parse::address(value)
            .ok_or_else(|| VerifyError::ChannelIdMismatch(format!("channelConfig.{name} is not a 20-byte hex address")))
    };
    let channel = SolChannelConfig {
        payer: field("payer", &config.payer)?,
        payerAuthorizer: field("payerAuthorizer", &config.payer_authorizer)?,
        receiver,
        receiverAuthorizer: field("receiverAuthorizer", &config.receiver_authorizer)?,
        token,
        withdrawDelay: withdraw_delay,
        salt: parse::bytes32(&config.salt).ok_or_else(|| {
            VerifyError::ChannelIdMismatch("channelConfig.salt is not canonical bytes32 hex".to_owned())
        })?,
    };
    let computed = eip712::channel_id(&channel, domain);
    if computed != claimed {
        return Err(VerifyError::ChannelIdMismatch(format!("computed {computed}, claimed {claimed}")));
    }

    let required = requirements.extra_field("receiverAuthorizer");
    let required_authorizer = required.and_then(Value::as_str).and_then(parse::address);
    if !matches!(required_authorizer, Some(addr) if !addr.is_zero() && addr == channel.receiverAuthorizer) {
        return Err(VerifyError::ReceiverAuthorizerMismatch {
            actual: config.receiver_authorizer.clone(),
            required: required.map_or_else(String::new, ToString::to_string),
        });
    }

    // Go checks the delay only when `extra.withdrawDelay` is a non-zero JSON number
    // (`facilitator/utils.go:397-411`). `encoding/json` decodes every number as
    // float64 and Go converts with `int(v)`, so `900.0`, `9e2` and `900.7` all
    // mean 900.
    if let Some(Value::Number(required)) = requirements.extra_field("withdrawDelay") {
        let matches = match required.as_i64().or_else(|| required.as_f64().map(go_float_to_int)) {
            Some(0) => true,
            Some(value) => value == config.withdraw_delay,
            None => false,
        };
        if !matches {
            return Err(VerifyError::WithdrawDelayMismatch {
                actual: config.withdraw_delay,
                required: required.to_string(),
            });
        }
    }

    Ok((channel, computed))
}

/// Go `int(f)` for a float64 that came from JSON: truncation toward zero. Values
/// outside the `i64` range saturate, which never equals a valid withdraw delay
/// (Go yields an implementation-defined value there, also never a valid delay).
#[allow(clippy::cast_possible_truncation)] // truncation is the point
fn go_float_to_int(value: f64) -> i64 {
    value.trunc() as i64
}

fn validate_deposit(deposit: &DepositData, requirements: &PaymentRequirements) -> Result<u128, VerifyError> {
    let amount = parse::canonical_u128(&deposit.amount)
        .filter(|amount| *amount > 0)
        .ok_or_else(|| VerifyError::InvalidDepositAmount(deposit.amount.clone()))?;

    // Transfer method: `extra.assetTransferMethod` when set, else inferred from the
    // payload (`facilitator/deposit.go:146-159`).
    let auth = &deposit.authorization;
    let method = match requirements.extra_field("assetTransferMethod").and_then(Value::as_str) {
        Some(method) if !method.is_empty() => AssetTransferMethod::from_extra(Some(method)),
        _ if auth.permit2_authorization.is_some() => AssetTransferMethod::Permit2,
        _ => AssetTransferMethod::Eip3009,
    };
    // The selected authorization must be present (`facilitator/deposit.go:241-262`).
    let selected_present = match method {
        AssetTransferMethod::Eip3009 => auth.erc3009_authorization.is_some(),
        AssetTransferMethod::Permit2 => auth.permit2_authorization.is_some(),
        AssetTransferMethod::Unsupported => false,
    };
    if !selected_present {
        return Err(VerifyError::InvalidDepositAuthorization(method));
    }
    // Stricter than Go, which ignores the unselected one: the spec allows exactly
    // one authorization (`scheme_batch_settlement_evm.md:154`).
    if auth.erc3009_authorization.is_some() && auth.permit2_authorization.is_some() {
        return Err(VerifyError::AmbiguousDepositAuthorization);
    }
    Ok(amount)
}

/// Checks the voucher signature against `channel.payerAuthorizer`
/// (`facilitator/utils.go:420-467`, `VerifyBatchedVoucherTypedData`).
fn verify_voucher_signature(
    channel: &SolChannelConfig,
    channel_id: B256,
    voucher: &VoucherFields,
    domain: &Eip712Domain,
) -> Result<(u128, StrictSignature, Address, B256), VerifyError> {
    if channel.payerAuthorizer.is_zero() {
        return Err(VerifyError::PayerAuthorizerZero);
    }
    let max_claimable = parse::canonical_u128(&voucher.max_claimable_amount)
        .ok_or_else(|| VerifyError::MalformedMaxClaimable(voucher.max_claimable_amount.clone()))?;
    let signature = StrictSignature::parse_hex(&voucher.signature)?;
    let digest = eip712::voucher_digest(channel_id, max_claimable, domain);
    let recovered = signature.recover(&digest)?;
    if recovered != channel.payerAuthorizer {
        return Err(VerifyError::SignerMismatch { expected: channel.payerAuthorizer, recovered });
    }
    Ok((max_claimable, signature, recovered, digest))
}
