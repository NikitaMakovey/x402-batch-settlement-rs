//! Protocol constants of the `batch-settlement` EVM scheme.
//!
//! Every value here is copied from the official Go SDK
//! (`github.com/x402-foundation/x402/go/v2@v2.33.0/mechanisms/evm/batch-settlement`).
//! The file and line of each source is given next to the constant.

use alloy_primitives::{Address, address};

/// Scheme identifier (`constants.go:11`, `SchemeBatched`).
pub const SCHEME: &str = "batch-settlement";

/// x402 protocol version of the payment payload envelope this crate understands.
pub const X402_VERSION: u32 = 2;

/// CREATE2 address of `x402BatchSettlement`, identical on every chain
/// (`constants.go:14`, `BatchSettlementAddress`). It is the EIP-712 `verifyingContract`.
pub const BATCH_SETTLEMENT_ADDRESS: Address = address!("0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003");

/// EIP-712 domain `name` (`constants.go:52`, `BatchSettlementDomain.Name`).
pub const EIP712_DOMAIN_NAME: &str = "x402 Batch Settlement";

/// EIP-712 domain `version` (`constants.go:53`, `BatchSettlementDomain.Version`).
pub const EIP712_DOMAIN_VERSION: &str = "1";

/// Minimum `withdrawDelay` in seconds, 15 minutes (`constants.go:23`).
pub const MIN_WITHDRAW_DELAY: u64 = 900;

/// Maximum `withdrawDelay` in seconds, 30 days (`constants.go:26`).
pub const MAX_WITHDRAW_DELAY: u64 = 2_592_000;

/// `ChannelConfig` EIP-712 type string (`constants.go:44`, `ChannelConfigTypeString`).
pub const CHANNEL_CONFIG_TYPE_STRING: &str = "ChannelConfig(address payer,address payerAuthorizer,address receiver,address receiverAuthorizer,address token,uint40 withdrawDelay,bytes32 salt)";

/// `Voucher` EIP-712 type string (`constants.go:70-77`, `VoucherTypes`).
pub const VOUCHER_TYPE_STRING: &str = "Voucher(bytes32 channelId,uint128 maxClaimableAmount)";

/// `extra.voucherManager` value for self-managed (resource-server-owned) vouchers
/// (`constants.go:34`). An omitted field means the same.
pub const VOUCHER_MANAGER_SERVER: &str = "server";

/// `extra.voucherManager` value for facilitator-managed vouchers (`constants.go:39`).
pub const VOUCHER_MANAGER_FACILITATOR: &str = "facilitator";

/// Shortest lifetime of a pending acceptance (the Go admission lock), 5 s
/// (`storage/voucher_store.go:18`, `minPendingTtlMs`).
pub const MIN_PENDING_TTL_MS: u64 = 5_000;

/// Longest lifetime of a pending acceptance, 10 min
/// (`storage/voucher_store.go:22`, `MaxPendingTtlMs`).
pub const MAX_PENDING_TTL_MS: u64 = 600_000;

/// Lifetime of a pending acceptance for a request with `maxTimeoutSeconds`:
/// the timeout clamped to `[5 s, 600 s]`, as Go `storage.PendingTtlMs`
/// (`storage/voucher_store.go:125-140`). Negative timeouts count as zero.
pub fn pending_ttl_ms(max_timeout_seconds: i64) -> u64 {
    let requested = u64::try_from(max_timeout_seconds).unwrap_or(0).saturating_mul(1000);
    requested.clamp(MIN_PENDING_TTL_MS, MAX_PENDING_TTL_MS)
}
