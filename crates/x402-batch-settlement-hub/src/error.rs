//! Hub errors.

use x402_batch_settlement::VerifyError;

use crate::chain::ChainError;
use crate::store::StoreError;

/// Wire reasons the hub emits that are not produced by the R1 verifier. Values are
/// the Go SDK v2.33.0 strings (`facilitator/errors.go`).
pub mod reason {
    pub use x402_batch_settlement::error::reason::*;

    /// `facilitator/errors.go:89`.
    pub const DEPOSIT_TRANSACTION_FAILED: &str = "invalid_batch_settlement_evm_deposit_transaction_failed";
    /// `facilitator/errors.go:99`.
    pub const DEPOSIT_SIMULATION_FAILED: &str = "invalid_batch_settlement_evm_deposit_simulation_failed";
    /// `facilitator/errors.go:35`.
    pub const VALID_BEFORE_EXPIRED: &str = "invalid_batch_settlement_evm_payload_authorization_valid_before";
    /// `facilitator/errors.go:36`.
    pub const VALID_AFTER_IN_FUTURE: &str = "invalid_batch_settlement_evm_payload_authorization_valid_after";
    /// `facilitator/errors.go:54`.
    pub const INSUFFICIENT_BALANCE: &str = "invalid_batch_settlement_evm_insufficient_balance";
    /// `facilitator/errors.go`, `ErrInvalidClaimPayload`.
    pub const INVALID_CLAIM_PAYLOAD: &str = "invalid_batch_settlement_evm_claim_payload";
    /// `facilitator/errors.go`, `ErrInvalidSettlePayload`.
    pub const INVALID_SETTLE_PAYLOAD: &str = "invalid_batch_settlement_evm_settle_payload";
    /// `facilitator/errors.go`, `ErrClaimSimulationFailed`.
    pub const CLAIM_SIMULATION_FAILED: &str = "invalid_batch_settlement_evm_claim_simulation_failed";
    /// `facilitator/errors.go`, `ErrSettleSimulationFailed`.
    pub const SETTLE_SIMULATION_FAILED: &str = "invalid_batch_settlement_evm_settle_simulation_failed";
    /// `facilitator/errors.go`, `ErrTransactionReverted`.
    pub const TRANSACTION_REVERTED: &str = "invalid_batch_settlement_evm_transaction_reverted";
    /// `facilitator/errors.go`, `ErrUnknownSettleAction`.
    pub const UNKNOWN_SETTLE_ACTION: &str = "invalid_batch_settlement_evm_unknown_settle_action";
    /// `facilitator/errors.go`, `ErrChannelStateReadFailed`.
    pub const CHANNEL_STATE_READ_FAILED: &str = "invalid_batch_settlement_evm_channel_state_read_failed";
    /// `facilitator/errors.go`, `ErrAuthorizerNotConfigured` (the hub never auto-signs relayed claims).
    pub const AUTHORIZER_NOT_CONFIGURED: &str = "invalid_batch_settlement_evm_authorizer_not_configured";
    /// `facilitator/errors.go:86`, `ErrRpcReadFailed`.
    pub const RPC_READ_FAILED: &str = "invalid_batch_settlement_evm_rpc_read_failed";
    /// `facilitator/errors.go:120`, `ErrNothingToSettle`: `settle` would move nothing.
    pub const NOTHING_TO_SETTLE: &str = "invalid_batch_settlement_evm_nothing_to_settle";
    /// `evm.ErrSettlementPending`: broadcast, receipt not seen yet.
    pub const SETTLEMENT_PENDING: &str = "settlement_pending";
    /// Undecodable facilitator request body.
    pub const INVALID_PAYLOAD: &str = "invalid_payload";
}

/// A payment the hub refuses, with its x402 wire reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}: {message}")]
pub struct Rejection {
    /// x402 wire reason (`invalid_batch_settlement_evm_*`).
    pub reason: String,
    /// Human-readable detail.
    pub message: String,
}

impl Rejection {
    /// A rejection with `reason`.
    pub fn new(reason: &str, message: impl Into<String>) -> Self {
        Self { reason: reason.to_owned(), message: message.into() }
    }
}

impl From<&VerifyError> for Rejection {
    fn from(err: &VerifyError) -> Self {
        Self::new(err.reason(), err.to_string())
    }
}

/// Infrastructure or configuration failure.
#[derive(Debug, thiserror::Error)]
pub enum HubError {
    /// Bad configuration.
    #[error("configuration: {0}")]
    Config(String),
    /// Database failure.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// RPC failure.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// Verifier invariant violation (not a client error).
    #[error("verifier: {0}")]
    Verify(#[from] VerifyError),
    /// A payment-level refusal.
    #[error(transparent)]
    Rejected(#[from] Rejection),
    /// Anything else.
    #[error("{0}")]
    Internal(String),
}
