//! Verifier for x402 `batch-settlement` vouchers on EVM chains.
//!
//! The `batch-settlement` scheme lets a client deposit into an onchain escrow
//! (`x402BatchSettlement`, CREATE2 address
//! [`BATCH_SETTLEMENT_ADDRESS`](constants::BATCH_SETTLEMENT_ADDRESS)) and then pay
//! per request with off-chain EIP-712 **cumulative vouchers**
//! `Voucher(bytes32 channelId, uint128 maxClaimableAmount)`. The receiver later
//! claims the latest voucher onchain.
//!
//! This crate is a seller-side verifier, written against the official Go SDK
//! `github.com/x402-foundation/x402/go/v2` v2.33.0 and checked with test vectors
//! signed by that SDK (`testdata/vectors.json`):
//!
//! * [`types`] — wire types with the Go JSON field names;
//! * [`eip712`] — `sol!` types, domain, channel id and voucher digest;
//! * [`verify_payment`] — stateless checks (channel binding, requirements, strict
//!   signature recovery);
//! * [`Verifier`] — per-channel high-water mark, one in-flight request per channel
//!   (`channel_busy`), fail-closed onchain bounds and two-phase charge accounting
//!   over a [`ChannelStore`].
//!
//! ```
//! use x402_batch_settlement::{InMemoryChannelStore, Verifier, VerifierConfig};
//!
//! let verifier = Verifier::new(VerifierConfig::new(80_002), InMemoryChannelStore::new());
//! assert_eq!(verifier.config().chain_id, 80_002);
//! ```
//!
//! Out of scope for this release: deposit authorization checks (ERC-3009 and
//! Permit2), EIP-1271 vouchers, refunds, claims and any RPC or HTTP. See
//! `docs/design.md`.

#![forbid(unsafe_code)]

pub mod constants;
pub mod eip712;
pub mod error;
pub mod parse;
pub mod signature;
pub mod store;
pub mod types;
pub mod verifier;
pub mod verify;

pub use error::{AssetTransferMethod, ErrorKind, PayloadKind, VerifyError};
pub use store::{ChannelRecord, ChannelStore, InMemoryChannelStore, LatestVoucher, PendingCharge, StoreError};
pub use types::{BatchSettlementPayload, PaymentPayload, PaymentRequirements};
pub use verifier::{Acceptance, ChargeReceipt, OnchainSnapshot, Verifier, unix_now_ms};
pub use verify::{CumulativeCheck, VerifiedVoucher, VerifierConfig, verify_payment};
