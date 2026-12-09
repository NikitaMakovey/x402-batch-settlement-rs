//! x402 `batch-settlement` hub: a seller and facilitator for the EVM
//! `batch-settlement` scheme, built on the `x402-batch-settlement` verifier (R1).
//!
//! * **Seller** (`GET /paid/{*path}`): x402 v2 resource server that accepts only
//!   `batch-settlement`. Each request runs the R1 [`Verifier`](x402_batch_settlement::Verifier)
//!   on a Postgres row locked with `SELECT … FOR UPDATE`, so the per-channel
//!   high-water mark is atomic across processes ([`hub`]).
//! * **Facilitator** (`/supported`, `/verify`, `/settle`) in the shape the Go SDK
//!   `HTTPFacilitatorClient` expects ([`http::facilitator`]).
//! * **Claims**: batched `claimWithSignature` of `totalClaimed = charged` per channel
//!   ([`claim`]).
//! * **Restart safety**: every onchain write is signed and stored before broadcast
//!   and re-broadcast at boot ([`txs`]); a crash between voucher acceptance and charge
//!   commit leaves a reservation that lapses.
//!
//! The binary is `x402-hub`; configuration is `HUB_*` environment variables
//! ([`config`]). See `docs/design.md` for the design and the R2 contract.

#![forbid(unsafe_code)]

pub mod chain;
pub mod claim;
pub mod clock;
pub mod config;
pub mod contracts;
pub mod deposit;
pub mod error;
pub mod http;
pub mod hub;
pub mod startup;
pub mod store;
pub mod testkit;
pub mod txs;
pub mod verifier_adapter;
pub mod watch;

pub use config::{HubConfig, HubParams};
pub use error::{HubError, Rejection};
pub use hub::Hub;
