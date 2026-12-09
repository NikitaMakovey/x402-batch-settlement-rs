# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [0.0.1] - 2026-12-09

### Added
- Crate `x402-batch-settlement` (R1, minimal verifier), targeting the Go SDK `github.com/x402-foundation/x402/go/v2` v2.33.0:
  - **Wire types.** serde types for `deposit` and `voucher` payloads, `PaymentPayload` and `PaymentRequirements`, matching the Go JSON field names.
  - **EIP-712.** alloy `sol!` types `ChannelConfig` and `Voucher`, the `x402 Batch Settlement` v1 domain, channel id computation and the voucher digest.
  - **Signature checks.** Strict recovery: 65 bytes, `v` in {27, 28}, low-s, and the recovered signer must equal `payerAuthorizer`.
  - **`verify_payment`.** Stateless checks: scheme and network, chain id, voucher-manager mode, payload type, the server-only fields `pendingId` and `cancel`, channel binding, price and deposit shape.
  - **`Verifier`.** A per-channel high-water mark over a `ChannelStore` trait, with an in-memory implementation and compare-and-swap updates. It provides:
    - a monotonic ceiling, and one request per channel at a time (`channel_busy`) so a voucher never pays for two requests;
    - an `Exact` or `AtLeast` cumulative rule;
    - onchain balance and `totalClaimed` bounds;
    - two-phase charge accounting (`accept` then `commit_charge`).
  - **Errors.** `VerifyError` (thiserror) with a stable `kind()` and the Go wire `reason()`.
- `tools/vectorgen`: a Go generator that uses the official client to write deterministic test vectors to `testdata/vectors.json`. It covers 65 payload vectors and 4 sessions, checks each vector against Go's stateless verdict, and replays each session step through the official Go resource server and batch-settlement server scheme (facilitator stubbed).
- Tests:
  - integration tests that replay all vectors;
  - property tests of the verifier state machine (`PROPTEST_CASES` sets the number of cases).
- CI: fmt, clippy (pedantic, `-D warnings`), tests, rustdoc, and a check that the vectors are reproducible. A manual job runs the full proptest.
- README, design notes (`docs/design.md`) and the Apache-2.0 license.

### Security
Hardening applied during pre-release review:
- `Verifier::accept` no longer accepts a request while another accepted request on the same channel is uncommitted. Before, re-presenting the top voucher replaced the pending charge, so N concurrent requests were served for one charge. It now returns `ChannelBusy` (`invalid_batch_settlement_evm_channel_busy`), like the Go server's admission lock. The reservation ends with `commit_charge`, the new `Verifier::release`, or after `constants::pending_ttl_ms(maxTimeoutSeconds)` (5 s to 600 s, Go `PendingTtlMs`).
- `Verifier::accept` fails closed with `ChannelStateUnknown` (`invalid_batch_settlement_evm_verification_state_unavailable`) when no onchain state was observed for the channel, instead of skipping the balance and `totalClaimed` bounds.
- A client-supplied `pendingId` or `cancel` is rejected on key presence, including `null` and non-string values, as in Go. `types::present` keeps the raw value.
- `extra.withdrawDelay` written as a JSON float (`900.0`, `9e2`, `900.7`) is truncated to an integer before comparison, as Go's `int(v)` does, instead of being a mismatch.
- `x402Version` other than 2 is rejected (`UnsupportedVersion`, reason `invalid_version`).
- A deposit with both `erc3009Authorization` and `permit2Authorization` is rejected as `AmbiguousDepositAuthorization` (`invalid_batch_settlement_evm_deposit_payload`) instead of a misleading `…_permit2_authorization_required`; a deposit whose selected authorization is present passes the presence check as in Go.
- Price arithmetic saturates instead of wrapping for `requirements.amount` above `u128::MAX`.
- Missing `PaymentRequirements` fields and a missing `x402Version` or `accepted` decode to zero values, as Go `encoding/json` does.
- CI: pushes to `main` are no longer cancelled by later pushes; the vectors job runs `make vectors-check`, which also catches untracked files.

### Notes
- `Verifier::accept_at`, `check_at` and `release` added; `Acceptance` and `PendingCharge` carry `expires_at_ms`.
- `ChargeExceedsPrice` now reports the x402 core reason `invalid_settlement_override`, which the Go resource server returns for a settlement amount above the accepted price.
- `DepositPayload`, `VoucherPayload` and `RefundPayload` hold `pending_id` and `cancel` as `Option<serde_json::Value>`.
- Test vectors (schema version 2): new vectors for Permit2 deposits, `withdrawDelay` above the maximum and as a float, `s = 0`, `r = n`, `maxClaimableAmount = 2^128 − 1`, non-canonical deposit amounts, both deposit authorizations, `pendingId`/`cancel` as `null` or a number, a short channel id and `x402Version = 3`. Four new documented divergences. Sessions observe the channel first, cover `channel_busy` and `release`, and record the Go server verdict per step.
- Property tests now cover two channels, deposits, unobserved channels, releases and clock advances, and check that a channel has at most one live acceptance and that it can be paid in full.

[Unreleased]: https://github.com/NikitaMakovey/x402-batch-settlement-rs/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/NikitaMakovey/x402-batch-settlement-rs/releases/tag/v0.0.1
