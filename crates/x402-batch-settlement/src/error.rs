//! Typed verification errors.
//!
//! Every error has two stable identifiers:
//!
//! * [`VerifyError::kind`] — a fine-grained [`ErrorKind`] used by this crate and by
//!   the test vectors (`testdata/vectors.json`, field `kind`).
//! * [`VerifyError::reason`] — the x402 wire reason (`invalid_batch_settlement_evm_*`)
//!   that a Go resource server or facilitator emits for the same failure. A client
//!   built on the Go SDK reacts to these strings (for example it recovers from
//!   `…_cumulative_amount_mismatch` through a corrective 402), so they are part of
//!   the interoperability contract. The mapping table is in `docs/design.md`.

use std::fmt;

use alloy_primitives::{Address, B256, U256};

use crate::store::StoreError;

/// Deposit transfer method selected by `extra.assetTransferMethod` (`types.go:42-53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssetTransferMethod {
    /// `eip3009` (the default when the field is absent or empty).
    Eip3009,
    /// `permit2`.
    Permit2,
    /// Any other value.
    Unsupported,
}

impl AssetTransferMethod {
    /// Parses `extra.assetTransferMethod`; `None` and `""` select the default.
    pub fn from_extra(value: Option<&str>) -> Self {
        match value {
            None | Some("" | "eip3009") => Self::Eip3009,
            Some("permit2") => Self::Permit2,
            Some(_) => Self::Unsupported,
        }
    }
}

/// Kind of client payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadKind {
    /// `type: "deposit"`.
    Deposit,
    /// `type: "voucher"`.
    Voucher,
    /// `type: "refund"`.
    Refund,
}

impl PayloadKind {
    /// Parses the JSON `type` discriminator.
    pub fn from_type_tag(tag: &str) -> Option<Self> {
        match tag {
            "deposit" => Some(Self::Deposit),
            "voucher" => Some(Self::Voucher),
            "refund" => Some(Self::Refund),
            _ => None,
        }
    }

    /// The JSON `type` discriminator.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Voucher => "voucher",
            Self::Refund => "refund",
        }
    }

    /// Go reason for a malformed payload of this kind
    /// (`facilitator/errors.go:18-22`).
    const fn malformed_reason(self) -> &'static str {
        match self {
            Self::Deposit => reason::INVALID_DEPOSIT_PAYLOAD,
            Self::Voucher => reason::INVALID_VOUCHER_PAYLOAD,
            Self::Refund => reason::INVALID_REFUND_PAYLOAD,
        }
    }
}

impl fmt::Display for PayloadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// x402 wire reasons, copied verbatim from the Go SDK v2.33.0.
///
/// `errors.go` is the root `batch-settlement` package, `facilitator/errors.go`
/// the facilitator package.
pub mod reason {
    /// Root `errors.go:35` of the SDK (`x402.ErrInvalidVersion`), returned by the
    /// facilitator for an unsupported `x402Version` (`facilitator.go:284`).
    pub const INVALID_VERSION: &str = "invalid_version";
    /// SDK root `server.go:1550`: the x402 resource server rejects a settlement
    /// amount override above `requirements.amount` (`server.go:70`,
    /// `ResolveSettlementOverrideAmount`). The literal is not exported in Go.
    pub const INVALID_SETTLEMENT_OVERRIDE: &str = "invalid_settlement_override";
    /// `facilitator/errors.go:17`.
    pub const INVALID_PAYLOAD_TYPE: &str = "invalid_batch_settlement_evm_payload_type";
    /// `facilitator/errors.go:18`.
    pub const INVALID_DEPOSIT_PAYLOAD: &str = "invalid_batch_settlement_evm_deposit_payload";
    /// `facilitator/errors.go:19`.
    pub const INVALID_VOUCHER_PAYLOAD: &str = "invalid_batch_settlement_evm_voucher_payload";
    /// `facilitator/errors.go:22`.
    pub const INVALID_REFUND_PAYLOAD: &str = "invalid_batch_settlement_evm_refund_payload";
    /// `facilitator/errors.go:23`.
    pub const INVALID_SCHEME: &str = "invalid_batch_settlement_evm_scheme";
    /// `facilitator/errors.go:24`.
    pub const NETWORK_MISMATCH: &str = "invalid_batch_settlement_evm_network_mismatch";
    /// `errors.go:93`.
    pub const RECEIVER_MISMATCH: &str = "invalid_batch_settlement_evm_receiver_mismatch";
    /// `errors.go:94`.
    pub const RECEIVER_AUTHORIZER_MISMATCH: &str = "invalid_batch_settlement_evm_receiver_authorizer_mismatch";
    /// `errors.go:95`.
    pub const TOKEN_MISMATCH: &str = "invalid_batch_settlement_evm_token_mismatch";
    /// `errors.go:96`.
    pub const WITHDRAW_DELAY_OUT_OF_RANGE: &str = "invalid_batch_settlement_evm_withdraw_delay_out_of_range";
    /// `errors.go:97`.
    pub const WITHDRAW_DELAY_MISMATCH: &str = "invalid_batch_settlement_evm_withdraw_delay_mismatch";
    /// `errors.go:45`.
    pub const CHANNEL_ID_INVALID: &str = "invalid_batch_settlement_evm_channel_id_invalid";
    /// `errors.go:51`, `facilitator/errors.go:32`.
    pub const CHANNEL_ID_MISMATCH: &str = "invalid_batch_settlement_evm_channel_id_mismatch";
    /// `facilitator/errors.go:48`.
    pub const VOUCHER_SIGNATURE: &str = "invalid_batch_settlement_evm_voucher_signature";
    /// `errors.go:21` (`ErrCumulativeBelowClaimed`, alias `facilitator.ErrMaxClaimableTooLow`).
    pub const CUMULATIVE_BELOW_CLAIMED: &str = "invalid_batch_settlement_evm_cumulative_below_claimed";
    /// `errors.go:98` (`ErrCumulativeExceedsBalance`, alias `facilitator.ErrMaxClaimableExceedsBal`).
    pub const CUMULATIVE_EXCEEDS_BALANCE: &str = "invalid_batch_settlement_evm_cumulative_exceeds_balance";
    /// `errors.go:34`.
    pub const CUMULATIVE_AMOUNT_MISMATCH: &str = "invalid_batch_settlement_evm_cumulative_amount_mismatch";
    /// `errors.go:40`.
    pub const CHANNEL_BUSY: &str = "invalid_batch_settlement_evm_channel_busy";
    /// `errors.go:56`.
    pub const VERIFICATION_STATE_UNAVAILABLE: &str = "invalid_batch_settlement_evm_verification_state_unavailable";
    /// `errors.go:62`.
    pub const MISSING_CHANNEL: &str = "invalid_batch_settlement_evm_missing_channel";
    /// `errors.go:68`.
    pub const CHARGE_EXCEEDS_SIGNED_CUMULATIVE: &str = "invalid_batch_settlement_evm_charge_exceeds_signed_cumulative";
    /// `errors.go:105`.
    pub const VOUCHER_STORE_MODE_MISMATCH: &str = "invalid_batch_settlement_evm_voucher_store_mode_mismatch";
    /// `errors.go:106`.
    pub const UNEXPECTED_PENDING_ID: &str = "invalid_batch_settlement_evm_unexpected_pending_id";
    /// `errors.go:107`.
    pub const UNEXPECTED_CANCEL: &str = "invalid_batch_settlement_evm_unexpected_cancel";
    /// `facilitator/errors.go:38`.
    pub const ERC3009_AUTHORIZATION_REQUIRED: &str = "invalid_batch_settlement_evm_erc3009_authorization_required";
    /// `facilitator/errors.go:57`.
    pub const PERMIT2_AUTHORIZATION_REQUIRED: &str = "invalid_batch_settlement_evm_permit2_authorization_required";
    /// `facilitator/errors.go:85`.
    pub const CHANNEL_NOT_FOUND: &str = "invalid_batch_settlement_evm_channel_not_found";
}

/// Fine-grained, stable error identifier (snake case via [`ErrorKind::as_str`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)] // each variant is documented on the matching `VerifyError` variant
pub enum ErrorKind {
    UnsupportedVersion,
    InvalidScheme,
    NetworkMismatch,
    MalformedPayload,
    MalformedRequirements,
    UnsupportedPayloadType,
    UnsupportedVoucherManager,
    UnexpectedPendingId,
    UnexpectedCancel,
    ReceiverMismatch,
    TokenMismatch,
    WithdrawDelayOutOfRange,
    InvalidChannelId,
    ChannelIdMismatch,
    ReceiverAuthorizerMismatch,
    WithdrawDelayMismatch,
    InvalidRequirementsAmount,
    InvalidDepositAmount,
    InvalidDepositAuthorization,
    AmbiguousDepositAuthorization,
    PayerAuthorizerZero,
    MalformedMaxClaimable,
    MalformedSignature,
    InvalidRecoveryId,
    NonCanonicalSignature,
    SignatureRecoveryFailed,
    SignerMismatch,
    ChannelStateUnknown,
    ChannelBusy,
    ChannelNotFound,
    CeilingExceedsBalance,
    CeilingBelowClaimed,
    CeilingDecreased,
    Replay,
    CumulativeAmountMismatch,
    MissingChannel,
    StaleAcceptance,
    ChargeExceedsPrice,
    ChargeExceedsCeiling,
    Store,
    Conflict,
}

impl ErrorKind {
    /// Snake-case identifier used in the test vectors.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidScheme => "invalid_scheme",
            Self::NetworkMismatch => "network_mismatch",
            Self::MalformedPayload => "malformed_payload",
            Self::MalformedRequirements => "malformed_requirements",
            Self::UnsupportedPayloadType => "unsupported_payload_type",
            Self::UnsupportedVoucherManager => "unsupported_voucher_manager",
            Self::UnexpectedPendingId => "unexpected_pending_id",
            Self::UnexpectedCancel => "unexpected_cancel",
            Self::ReceiverMismatch => "receiver_mismatch",
            Self::TokenMismatch => "token_mismatch",
            Self::WithdrawDelayOutOfRange => "withdraw_delay_out_of_range",
            Self::InvalidChannelId => "invalid_channel_id",
            Self::ChannelIdMismatch => "channel_id_mismatch",
            Self::ReceiverAuthorizerMismatch => "receiver_authorizer_mismatch",
            Self::WithdrawDelayMismatch => "withdraw_delay_mismatch",
            Self::InvalidRequirementsAmount => "invalid_requirements_amount",
            Self::InvalidDepositAmount => "invalid_deposit_amount",
            Self::InvalidDepositAuthorization => "invalid_deposit_authorization",
            Self::AmbiguousDepositAuthorization => "ambiguous_deposit_authorization",
            Self::PayerAuthorizerZero => "payer_authorizer_zero",
            Self::MalformedMaxClaimable => "malformed_max_claimable",
            Self::MalformedSignature => "malformed_signature",
            Self::InvalidRecoveryId => "invalid_recovery_id",
            Self::NonCanonicalSignature => "non_canonical_signature",
            Self::SignatureRecoveryFailed => "signature_recovery_failed",
            Self::SignerMismatch => "signer_mismatch",
            Self::ChannelStateUnknown => "channel_state_unknown",
            Self::ChannelBusy => "channel_busy",
            Self::ChannelNotFound => "channel_not_found",
            Self::CeilingExceedsBalance => "ceiling_exceeds_balance",
            Self::CeilingBelowClaimed => "ceiling_below_claimed",
            Self::CeilingDecreased => "ceiling_decreased",
            Self::Replay => "replay",
            Self::CumulativeAmountMismatch => "cumulative_amount_mismatch",
            Self::MissingChannel => "missing_channel",
            Self::StaleAcceptance => "stale_acceptance",
            Self::ChargeExceedsPrice => "charge_exceeds_price",
            Self::ChargeExceedsCeiling => "charge_exceeds_ceiling",
            Self::Store => "store",
            Self::Conflict => "conflict",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a payload, voucher or charge was rejected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// `x402Version` is not `2`.
    #[error("unsupported x402Version {0}; only 2 is supported")]
    UnsupportedVersion(u32),
    /// `accepted.scheme` or `requirements.scheme` is not `batch-settlement`.
    #[error("scheme is not batch-settlement: {0}")]
    InvalidScheme(String),
    /// The payload network, the requirements network and the verifier chain disagree,
    /// or the network is not `eip155:<chainId>`.
    #[error("network mismatch: {0}")]
    NetworkMismatch(String),
    /// The payload JSON does not have the expected shape.
    #[error("malformed {} payload: {detail}", kind.map_or("batch-settlement", PayloadKind::as_str))]
    MalformedPayload {
        /// Payload kind, when the `type` discriminator could be read.
        kind: Option<PayloadKind>,
        /// Decoder message.
        detail: String,
    },
    /// The requirements JSON does not have the expected shape.
    #[error("malformed payment requirements: {0}")]
    MalformedRequirements(String),
    /// `type` is unknown, or is a type this verifier does not accept (`refund`).
    #[error("unsupported payload type `{0}`")]
    UnsupportedPayloadType(String),
    /// `extra.voucherManager` selects facilitator-managed vouchers, which R1 does not handle.
    #[error("unsupported voucher manager `{0}`")]
    UnsupportedVoucherManager(String),
    /// The client sent the server-authored `pendingId` field.
    #[error("client supplied server-authored field `pendingId`")]
    UnexpectedPendingId,
    /// The client sent the server-authored `cancel` field.
    #[error("client supplied server-authored field `cancel`")]
    UnexpectedCancel,
    /// `channelConfig.receiver` is not `requirements.payTo`.
    #[error("channel receiver {receiver} does not match payTo {pay_to}")]
    ReceiverMismatch {
        /// Value in the channel config.
        receiver: String,
        /// Value in the requirements.
        pay_to: String,
    },
    /// `channelConfig.token` is not `requirements.asset`.
    #[error("channel token {token} does not match asset {asset}")]
    TokenMismatch {
        /// Value in the channel config.
        token: String,
        /// Value in the requirements.
        asset: String,
    },
    /// `channelConfig.withdrawDelay` is outside `[900, 2592000]`.
    #[error("withdrawDelay {0} is outside [900, 2592000]")]
    WithdrawDelayOutOfRange(i64),
    /// `voucher.channelId` is not `0x` followed by 64 hex digits.
    #[error("channel id is not canonical bytes32 hex")]
    InvalidChannelId,
    /// `voucher.channelId` is not the EIP-712 hash of `channelConfig` on this chain.
    #[error("channel id does not match channel config: {0}")]
    ChannelIdMismatch(String),
    /// `channelConfig.receiverAuthorizer` is not the required non-zero `extra.receiverAuthorizer`.
    #[error("channel receiverAuthorizer {actual} does not match required {required}")]
    ReceiverAuthorizerMismatch {
        /// Value in the channel config.
        actual: String,
        /// Value in `extra.receiverAuthorizer` (empty when absent).
        required: String,
    },
    /// `channelConfig.withdrawDelay` is not `extra.withdrawDelay`.
    #[error("channel withdrawDelay {actual} does not match required {required}")]
    WithdrawDelayMismatch {
        /// Value in the channel config.
        actual: i64,
        /// Value in `extra.withdrawDelay`.
        required: String,
    },
    /// `requirements.amount` is not a non-negative base-10 integer.
    #[error("invalid requirements amount `{value}`")]
    InvalidRequirementsAmount {
        /// Payload kind, which selects the Go reason.
        kind: PayloadKind,
        /// Offending value.
        value: String,
    },
    /// `deposit.amount` is not a positive canonical `uint128`.
    #[error("invalid deposit amount `{0}`")]
    InvalidDepositAmount(String),
    /// The deposit authorization does not carry exactly the transfer method selected by
    /// `extra.assetTransferMethod` (default `eip3009`).
    #[error("deposit authorization does not match asset transfer method {0:?}")]
    InvalidDepositAuthorization(AssetTransferMethod),
    /// The deposit carries both `erc3009Authorization` and `permit2Authorization`;
    /// the spec requires exactly one (`scheme_batch_settlement_evm.md:154`).
    #[error("deposit authorization carries both erc3009Authorization and permit2Authorization")]
    AmbiguousDepositAuthorization,
    /// `channelConfig.payerAuthorizer` is zero: the voucher must be checked through
    /// EIP-1271 against `payer`, which needs an RPC call and is out of scope for R1.
    #[error("payerAuthorizer is zero; EIP-1271 voucher verification is not supported")]
    PayerAuthorizerZero,
    /// `voucher.maxClaimableAmount` is not a canonical base-10 `uint128`.
    #[error("maxClaimableAmount `{0}` is not a canonical uint128")]
    MalformedMaxClaimable(String),
    /// `voucher.signature` is not `0x`-prefixed hex of exactly 65 bytes.
    #[error("malformed signature: {0}")]
    MalformedSignature(String),
    /// The `v` byte is not 27 or 28.
    #[error("signature v byte {0} is not 27 or 28")]
    InvalidRecoveryId(u8),
    /// `s` is in the upper half of the curve order (malleable form, rejected by the contract).
    #[error("signature s value is not canonical (s > n/2)")]
    NonCanonicalSignature,
    /// ECDSA public key recovery failed (for example `r` or `s` is zero or not below n).
    #[error("signature recovery failed: {0}")]
    SignatureRecoveryFailed(String),
    /// The recovered signer is not `channelConfig.payerAuthorizer`.
    #[error("voucher signed by {recovered}, expected payerAuthorizer {expected}")]
    SignerMismatch {
        /// `channelConfig.payerAuthorizer`.
        expected: Address,
        /// Address recovered from the signature.
        recovered: Address,
    },
    /// No onchain state was observed for the channel
    /// ([`crate::Verifier::observe_onchain`]), so `balance` and `totalClaimed` are
    /// unknown. The verifier fails closed instead of accepting against defaults.
    #[error("no onchain state observed for channel {0}")]
    ChannelStateUnknown(B256),
    /// Another accepted request on the channel has not been committed or released
    /// yet (Go per-channel admission lock, `server/hooks.go:308-324`).
    #[error(
        "channel {channel_id} is processing another request (acceptance {sequence} pending until {expires_at_ms} ms)"
    )]
    ChannelBusy {
        /// Channel id.
        channel_id: B256,
        /// Sequence number of the pending acceptance.
        sequence: u64,
        /// When the pending acceptance expires, in Unix milliseconds.
        expires_at_ms: u64,
    },
    /// The known onchain balance of the channel is zero (non-existent or drained channel).
    #[error("channel {0} not found or fully drained (balance = 0)")]
    ChannelNotFound(B256),
    /// The signed ceiling exceeds the known channel balance (plus the deposit, for deposits).
    #[error("maxClaimableAmount {ceiling} exceeds balance {balance}")]
    CeilingExceedsBalance {
        /// Signed ceiling.
        ceiling: u128,
        /// Known balance, including the deposit amount for deposit payloads.
        balance: U256,
    },
    /// The signed ceiling does not advance past the known onchain `totalClaimed` by at
    /// least the request price.
    #[error("maxClaimableAmount {ceiling} is below the required minimum {minimum} (totalClaimed {total_claimed})")]
    CeilingBelowClaimed {
        /// Signed ceiling.
        ceiling: u128,
        /// `totalClaimed + price`.
        minimum: U256,
        /// Known onchain `totalClaimed`.
        total_claimed: u128,
    },
    /// The signed ceiling is below the channel high-water mark (stale voucher).
    #[error("maxClaimableAmount {ceiling} is below the channel high-water mark {high_water}")]
    CeilingDecreased {
        /// Signed ceiling.
        ceiling: u128,
        /// Highest ceiling accepted so far.
        high_water: u128,
    },
    /// The voucher repeats the high-water ceiling but does not pay for this request.
    #[error("voucher repeats the high-water ceiling {ceiling} without paying for this request (expected {expected})")]
    Replay {
        /// Signed ceiling (equal to the high-water mark).
        ceiling: u128,
        /// Ceiling the request needs.
        expected: U256,
    },
    /// The signed ceiling is not `chargedCumulativeAmount + price`.
    #[error("maxClaimableAmount {ceiling} does not match expected {expected}")]
    CumulativeAmountMismatch {
        /// Signed ceiling.
        ceiling: u128,
        /// `chargedCumulativeAmount + price`.
        expected: U256,
    },
    /// No record exists for the channel.
    #[error("no record for channel {0}")]
    MissingChannel(B256),
    /// The acceptance was superseded or already committed.
    #[error("acceptance is stale: it was superseded by a newer voucher or already committed")]
    StaleAcceptance,
    /// The charge is larger than the price the voucher was accepted for.
    #[error("charge {charge} exceeds the accepted price {price}")]
    ChargeExceedsPrice {
        /// Requested charge.
        charge: u128,
        /// Price of the accepted request.
        price: u128,
    },
    /// The charge would push `chargedCumulativeAmount` above the signed ceiling.
    #[error("charged {charged} would exceed signed ceiling {ceiling}")]
    ChargeExceedsCeiling {
        /// `chargedCumulativeAmount + charge`.
        charged: U256,
        /// Signed ceiling.
        ceiling: u128,
    },
    /// The channel store failed.
    #[error("channel store error: {0}")]
    Store(#[from] StoreError),
    /// The compare-and-swap retry budget was exhausted by concurrent updates.
    #[error("channel {0} is busy: too many concurrent updates")]
    Conflict(B256),
}

impl VerifyError {
    /// Fine-grained error kind.
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::UnsupportedVersion(_) => ErrorKind::UnsupportedVersion,
            Self::InvalidScheme(_) => ErrorKind::InvalidScheme,
            Self::NetworkMismatch(_) => ErrorKind::NetworkMismatch,
            Self::MalformedPayload { .. } => ErrorKind::MalformedPayload,
            Self::MalformedRequirements(_) => ErrorKind::MalformedRequirements,
            Self::UnsupportedPayloadType(_) => ErrorKind::UnsupportedPayloadType,
            Self::UnsupportedVoucherManager(_) => ErrorKind::UnsupportedVoucherManager,
            Self::UnexpectedPendingId => ErrorKind::UnexpectedPendingId,
            Self::UnexpectedCancel => ErrorKind::UnexpectedCancel,
            Self::ReceiverMismatch { .. } => ErrorKind::ReceiverMismatch,
            Self::TokenMismatch { .. } => ErrorKind::TokenMismatch,
            Self::WithdrawDelayOutOfRange(_) => ErrorKind::WithdrawDelayOutOfRange,
            Self::InvalidChannelId => ErrorKind::InvalidChannelId,
            Self::ChannelIdMismatch(_) => ErrorKind::ChannelIdMismatch,
            Self::ReceiverAuthorizerMismatch { .. } => ErrorKind::ReceiverAuthorizerMismatch,
            Self::WithdrawDelayMismatch { .. } => ErrorKind::WithdrawDelayMismatch,
            Self::InvalidRequirementsAmount { .. } => ErrorKind::InvalidRequirementsAmount,
            Self::InvalidDepositAmount(_) => ErrorKind::InvalidDepositAmount,
            Self::InvalidDepositAuthorization(_) => ErrorKind::InvalidDepositAuthorization,
            Self::AmbiguousDepositAuthorization => ErrorKind::AmbiguousDepositAuthorization,
            Self::PayerAuthorizerZero => ErrorKind::PayerAuthorizerZero,
            Self::MalformedMaxClaimable(_) => ErrorKind::MalformedMaxClaimable,
            Self::MalformedSignature(_) => ErrorKind::MalformedSignature,
            Self::InvalidRecoveryId(_) => ErrorKind::InvalidRecoveryId,
            Self::NonCanonicalSignature => ErrorKind::NonCanonicalSignature,
            Self::SignatureRecoveryFailed(_) => ErrorKind::SignatureRecoveryFailed,
            Self::SignerMismatch { .. } => ErrorKind::SignerMismatch,
            Self::ChannelStateUnknown(_) => ErrorKind::ChannelStateUnknown,
            Self::ChannelBusy { .. } => ErrorKind::ChannelBusy,
            Self::ChannelNotFound(_) => ErrorKind::ChannelNotFound,
            Self::CeilingExceedsBalance { .. } => ErrorKind::CeilingExceedsBalance,
            Self::CeilingBelowClaimed { .. } => ErrorKind::CeilingBelowClaimed,
            Self::CeilingDecreased { .. } => ErrorKind::CeilingDecreased,
            Self::Replay { .. } => ErrorKind::Replay,
            Self::CumulativeAmountMismatch { .. } => ErrorKind::CumulativeAmountMismatch,
            Self::MissingChannel(_) => ErrorKind::MissingChannel,
            Self::StaleAcceptance => ErrorKind::StaleAcceptance,
            Self::ChargeExceedsPrice { .. } => ErrorKind::ChargeExceedsPrice,
            Self::ChargeExceedsCeiling { .. } => ErrorKind::ChargeExceedsCeiling,
            Self::Store(_) => ErrorKind::Store,
            Self::Conflict(_) => ErrorKind::Conflict,
        }
    }

    /// x402 wire reason, as the Go SDK v2.33.0 spells it for the same failure.
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion(_) => reason::INVALID_VERSION,
            Self::InvalidScheme(_) => reason::INVALID_SCHEME,
            Self::NetworkMismatch(_) => reason::NETWORK_MISMATCH,
            Self::MalformedPayload { kind: Some(kind), .. } | Self::InvalidRequirementsAmount { kind, .. } => {
                kind.malformed_reason()
            }
            Self::MalformedPayload { kind: None, .. } | Self::UnsupportedPayloadType(_) => reason::INVALID_PAYLOAD_TYPE,
            Self::MalformedRequirements(_) | Self::Store(_) | Self::ChannelStateUnknown(_) => {
                reason::VERIFICATION_STATE_UNAVAILABLE
            }
            Self::UnsupportedVoucherManager(_) => reason::VOUCHER_STORE_MODE_MISMATCH,
            Self::UnexpectedPendingId => reason::UNEXPECTED_PENDING_ID,
            Self::UnexpectedCancel => reason::UNEXPECTED_CANCEL,
            Self::ReceiverMismatch { .. } => reason::RECEIVER_MISMATCH,
            Self::TokenMismatch { .. } => reason::TOKEN_MISMATCH,
            Self::WithdrawDelayOutOfRange(_) => reason::WITHDRAW_DELAY_OUT_OF_RANGE,
            Self::InvalidChannelId => reason::CHANNEL_ID_INVALID,
            Self::ChannelIdMismatch(_) => reason::CHANNEL_ID_MISMATCH,
            Self::ReceiverAuthorizerMismatch { .. } => reason::RECEIVER_AUTHORIZER_MISMATCH,
            Self::WithdrawDelayMismatch { .. } => reason::WITHDRAW_DELAY_MISMATCH,
            Self::InvalidDepositAmount(_)
            | Self::InvalidDepositAuthorization(AssetTransferMethod::Unsupported)
            | Self::AmbiguousDepositAuthorization => reason::INVALID_DEPOSIT_PAYLOAD,
            Self::InvalidDepositAuthorization(AssetTransferMethod::Eip3009) => reason::ERC3009_AUTHORIZATION_REQUIRED,
            Self::InvalidDepositAuthorization(AssetTransferMethod::Permit2) => reason::PERMIT2_AUTHORIZATION_REQUIRED,
            Self::PayerAuthorizerZero
            | Self::MalformedMaxClaimable(_)
            | Self::MalformedSignature(_)
            | Self::InvalidRecoveryId(_)
            | Self::NonCanonicalSignature
            | Self::SignatureRecoveryFailed(_)
            | Self::SignerMismatch { .. } => reason::VOUCHER_SIGNATURE,
            Self::ChannelNotFound(_) => reason::CHANNEL_NOT_FOUND,
            Self::CeilingExceedsBalance { .. } => reason::CUMULATIVE_EXCEEDS_BALANCE,
            Self::CeilingBelowClaimed { .. } => reason::CUMULATIVE_BELOW_CLAIMED,
            Self::CeilingDecreased { .. }
            | Self::Replay { .. }
            | Self::CumulativeAmountMismatch { .. }
            | Self::StaleAcceptance => reason::CUMULATIVE_AMOUNT_MISMATCH,
            Self::MissingChannel(_) => reason::MISSING_CHANNEL,
            Self::ChargeExceedsPrice { .. } => reason::INVALID_SETTLEMENT_OVERRIDE,
            Self::ChargeExceedsCeiling { .. } => reason::CHARGE_EXCEEDS_SIGNED_CUMULATIVE,
            Self::ChannelBusy { .. } | Self::Conflict(_) => reason::CHANNEL_BUSY,
        }
    }
}
