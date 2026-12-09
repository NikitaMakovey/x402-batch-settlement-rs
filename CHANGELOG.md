# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [0.0.2] - 2026-12-09

R2: batch-settlement hub.

### Added
- Crate `x402-batch-settlement-hub` (binary `x402-hub`, not published): a `batch-settlement` seller and facilitator on the R1 verifier.
  - **Seller** `GET /paid/{*path}`: x402 v2 402 / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`; tx A (R1 `accept` on a Postgres row locked `FOR UPDATE`), deposit execution, tx B (`commit_charge`) before the 200; corrective 402 with `channelState` / `voucherState`.
  - **Facilitator** `GET /supported`, `POST /verify`, `POST /settle` (deposit, claim relay with a required `claimAuthorizerSignature`, settle) in the Go `HTTPFacilitatorClient` shape. `/verify` and `/settle` require `HUB_FACILITATOR_TOKEN` (off, 401, without it); `settle` with nothing claimed past the last settle returns `…_nothing_to_settle` without a transaction; a re-sent deposit whose transaction is stored returns that transaction's result.
  - **Admin** API on its own listener: `POST /admin/claim`, `GET /admin/channels`, `GET /admin/txs`.
  - **Postgres** schema (`migrations/0001_hub.sql`, sqlx, no compile-time queries): channels, append-only voucher audit (trigger-guarded), write-ahead transactions, claim rows, sender nonces; `CHECK` constraints for `charged ≤ ceiling`, `claim_target ≤ charged`.
  - **Claims**: batched `claimWithSignature` of `totalClaimed = charged`, `FOR UPDATE SKIP LOCKED`, at most one in-flight claim per channel; interval, threshold, admin and `WithdrawInitiated` triggers. A batch that reverts in simulation is split: each row is simulated alone, failing rows are skipped (with a fresh onchain read), the rest are claimed.
  - **Timed withdrawals**: the watcher records `pendingWithdrawals(id).amount`, claims the channel at once and again on every pass while the withdrawal is pending; vouchers are accepted only up to `max(balance − amount, totalClaimed)` (what stays after `finalizeWithdraw`), and the mirror is re-read on every request during the window. The first pass re-reads every channel with unclaimed charges.
  - **Finality**: mined transactions become `finalized` once their block is at or below the `finalized` block; a mined transaction whose receipt disappeared (reorg) goes back to `broadcast`, is re-sent from its stored `raw_tx`, and the mirrors of its channels are re-read.
  - **Restart safety**: transactions signed and stored before broadcast, boot recovery and a re-broadcasting monitor, deposit dedupe by ERC-3009 nonce, a per-sender advisory lock, and a startup check of the contract runtime code and chain id. The check compares the full runtime with the immutables filled in (the settlement contract's EIP-712 domain for `HUB_CHAIN_ID`, the collector's settlement address); nothing is masked.
  - **Operations**: `x402-hub healthcheck` (probes `/readyz` on loopback; the image's `HEALTHCHECK`), first database connection retried for about a minute, `HUB_MIN_DEPOSIT` below `HUB_PRICE` (or 0) and `HUB_SETTLE_AFTER_CLAIM=true` (not implemented) refused at startup.
  - `FakeChain` (in-process contract semantics) and `MemStore` for tests; a `testkit` payer that builds payloads like the Go client.
- Contract artifacts: the self-contained solc input for upstream `x402BatchSettlement` and `ERC3009DepositCollector`, `build.sh` (docker solc 0.8.28 by digest), generated artifacts that reproduce the canonical CREATE2 addresses, and `MockUSDC3009` (test token, same as the main repository).
- `deploy/deploy.sh` (idempotent deployment on anvil at the canonical addresses) and `deploy/compose.yaml` (anvil and Postgres pinned by digest, deployer, the hub with a healthcheck); `Dockerfile` for the hub (base images pinned by digest).
- Tests: facilitator API and seller flow (FakeChain), claim isolation / withdrawal window / reorg (`tests/claim_isolation.rs`, MemStore and PgStore), a timed withdrawal on the real contract (`tests/anvil.rs`), a restart state-machine proptest (MemStore, and PgStore with `HUB_TEST_DATABASE_URL`), Postgres locking and schema tests, and an anvil end-to-end test (deposit → 100 vouchers → restart → one claim, onchain `totalClaimed` checked).
- Make targets `contracts`, `contracts-check`, `it-up`, `it-down`, `it-pg`, `it-anvil`, `it`, `docker-build`; CI jobs for Postgres, anvil, contract reproducibility and the image build.

### Changed
- Workspace version 0.1.0 → 0.0.2 (intentional: the versions follow the milestones, R1 = 0.0.1, R2 = 0.0.2). The 0.1.0 in the manifest was never published or tagged; nothing depends on it. The R1 crate API is unchanged.
- `make proptest-full` and the CI proptest job select the R1 package explicitly.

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

[Unreleased]: https://github.com/NikitaMakovey/x402-batch-settlement-rs/compare/v0.0.2...HEAD
[0.0.2]: https://github.com/NikitaMakovey/x402-batch-settlement-rs/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/NikitaMakovey/x402-batch-settlement-rs/releases/tag/v0.0.1
