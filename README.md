# x402-batch-settlement-rs

[![ci](https://github.com/NikitaMakovey/x402-batch-settlement-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/NikitaMakovey/x402-batch-settlement-rs/actions/workflows/ci.yml)

A Rust verifier for vouchers in the [x402](https://github.com/x402-foundation/x402) `batch-settlement` payment scheme on EVM chains. The verifier runs on the seller side.

In `batch-settlement`, a client deposits once into an onchain escrow (`x402BatchSettlement`, CREATE2 at `0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003`). After that it pays for each request with an off-chain EIP-712 voucher, `Voucher(bytes32 channelId, uint128 maxClaimableAmount)`. Vouchers are cumulative: the receiver later claims the latest one.

The workspace has two crates:

- [`x402-batch-settlement`](crates/x402-batch-settlement) (R1): the verifier, described below.
- [`x402-batch-settlement-hub`](crates/x402-batch-settlement-hub) (R2): a seller and facilitator service built on it, with a Postgres high-water mark and batched onchain claims. See [The hub](#the-hub-r2).

The crate `x402-batch-settlement` covers:

- **Wire types.** serde types with the Go SDK's JSON shape: `deposit`, `voucher` and `PaymentRequirements`.
- **Typed data.** alloy `sol!` types, the EIP-712 domain, the channel id and the voucher digest.
- **Signature recovery.** Only the form the contract accepts is allowed: 65 bytes, `v ∈ {27, 28}`, low-s. The signer must equal `payerAuthorizer`.
- **Stateless checks.** Protocol version, scheme and network, channel binding (receiver, token, withdraw delay, receiver authorizer), price and deposit shape.
- **`Verifier`.** A per-channel high-water mark held in a `ChannelStore` (an in-memory implementation is included). It provides:
  - one request per voucher: a channel takes one request at a time until its charge is committed or released (`channel_busy`, like the Go server's admission lock), and the ceiling never decreases;
  - the Go server's cumulative rule, `maxClaimable == charged + price`;
  - balance and `totalClaimed` bounds, failing closed until the channel's onchain state has been observed;
  - two-phase charge accounting, where a charge is at most the accepted price and the charged amount never exceeds the signed ceiling.

```rust
use x402_batch_settlement::{InMemoryChannelStore, PaymentPayload, Verifier, VerifierConfig};

let verifier = Verifier::new(VerifierConfig::for_network("eip155:80002")?, InMemoryChannelStore::new());
let payment = PaymentPayload::from_json_value(header_json)?;
// Onchain state from channels(channelId) (zeros for a new channel); without it `accept` fails closed.
verifier.observe_onchain(&channel_id, OnchainSnapshot { balance, total_claimed })?;
let acceptance = verifier.accept(&payment, &requirements)?; // reserves the channel; ceiling raised by `increment`
match serve() {
    Ok(actual_cost) => { verifier.commit_charge(&acceptance, actual_cost)?; } // actual_cost <= price
    Err(_) => verifier.release(&acceptance)?, // nothing charged; the client may resend the voucher
}
```

Errors carry a crate `kind()`. They also carry the `reason()` string the Go facilitator or server returns for the same input, for example `invalid_batch_settlement_evm_cumulative_amount_mismatch`.

## Interoperability with the Go SDK

The interoperability claim is that, for the official Go SDK [`github.com/x402-foundation/x402/go/v2`](https://pkg.go.dev/github.com/x402-foundation/x402/go/v2) **v2.33.0**:

- every payload its `batch-settlement/client` produces verifies here, except for smart-wallet payers (`payerAuthorizer = 0`, verified through ERC-1271 in Go), which R1 rejects;
- every rejection carries the same reason Go gives, except for the documented divergences;
- multi-request sessions end with the same ceiling and charged amounts as the Go client and server.

The test vectors back this up:

- [`tools/vectorgen`](tools/vectorgen/main.go) is a Go program that imports the official SDK. It signs with fixed public anvil keys and deterministic RFC 6979 nonces, and writes [`testdata/vectors.json`](testdata/vectors.json):
  - 65 payload vectors (valid ERC-3009 and Permit2 deposits and vouchers, plus mutations);
  - 4 multi-step sessions.
- The generator also runs Go's own stateless checks. It refuses to write a vector whose expected reason disagrees with Go, unless the vector declares a `divergence`. The 11 divergences, which are all stricter or out of scope, are listed in [docs/design.md](docs/design.md#documented-divergences-stricter-than-go).
- The session steps are replayed through the official Go x402 resource server with the official batch-settlement server scheme (admission lock, channel storage, cumulative check, charge commit), with only the facilitator stubbed. The generator refuses a step whose expectation differs from the Go server's verdict.
- [`tests/vectors.rs`](crates/x402-batch-settlement/tests/vectors.rs) replays every vector and session. It also checks that alloy's signer reproduces the go-ethereum signatures byte for byte.
- `make vectors` regenerates the file deterministically. CI regenerates it and fails on any diff.

Property tests ([`tests/proptest_state.rs`](crates/x402-batch-settlement/tests/proptest_state.rs)) drive random accept, charge, onchain-observation and replay sequences against an executable model. After every step they check:

- `charged ≤ ceiling` and `claimed ≤ ceiling`;
- the ceiling never decreases;
- accepted increments sum to the ceiling;
- rejected operations change nothing;
- at most one live acceptance per channel, so one voucher never pays for two requests.

## The hub (R2)

`x402-hub` (crate `x402-batch-settlement-hub`, not published) is an axum service for one EVM chain and one token:

- **Seller.** `GET /paid/{*path}` is an x402 v2 resource that accepts only `batch-settlement`. A paid request runs the R1 verifier on a Postgres row locked with `SELECT … FOR UPDATE` (tx A), executes a deposit if the payload carries one, and commits the charge (tx B) before answering `200` with `PAYMENT-RESPONSE`. The per-channel high-water mark is therefore atomic across hub processes. Rejections are `402` with the Go reason; a cumulative mismatch carries the channel and voucher state the Go client uses to resync.
- **Facilitator.** `GET /supported`, `POST /verify`, `POST /settle` (deposit, claim with `claimAuthorizerSignature`, settle) in the shape the Go SDK `HTTPFacilitatorClient` expects. `/verify` and `/settle` need `HUB_FACILITATOR_TOKEN`: `/settle` signs and pays gas, so it is never open.
- **Claims.** One `claimWithSignature` transaction for many vouchers and channels, claiming exactly what was charged (`totalClaimed = charged ≤ signed ceiling`). Triggered by `POST /admin/claim`, an interval, a per-channel threshold, or a `WithdrawInitiated` event. A channel that cannot be claimed (its withdrawal finalized first) is skipped; it does not block the batch.
- **Timed withdrawals.** While a payer's withdrawal is pending the hub claims the channel on every watcher pass and accepts vouchers only up to what stays after `finalizeWithdraw`.
- **Restart safety.** Every transaction is signed and stored before broadcast and re-sent at boot; mined transactions are tracked to the `finalized` block and re-sent after a reorg; a single-writer advisory lock per sender key; a startup check that the code at `0x4020…0003` / `0x4020…0004` is the committed contract runtime with the immutables expected on this chain.

Configuration is `HUB_*` environment variables:

| Variable | Default | |
|---|---|---|
| `HUB_DATABASE_URL`, `HUB_RPC_URL`, `HUB_CHAIN_ID` | required | Postgres, JSON-RPC, expected `eth_chainId` |
| `HUB_TOKEN_ADDRESS`, `HUB_TOKEN_NAME`, `HUB_TOKEN_VERSION` | required, `USDC`, `2` | asset and its EIP-712 domain |
| `HUB_RECEIVER_ADDRESS` | required | `payTo` |
| `HUB_RECEIVER_AUTHORIZER_KEY` | required | signs `ClaimBatch`; its address is `extra.receiverAuthorizer` |
| `HUB_TX_SENDER_KEY` | required | sends deposit / claim / settle transactions |
| `HUB_ADMIN_TOKEN` | required | Bearer token of the admin API |
| `HUB_FACILITATOR_TOKEN` | empty (`/verify`, `/settle` off) | Bearer token for `/verify` and `/settle` |
| `HUB_LISTEN_ADDR`, `HUB_ADMIN_ADDR` | `0.0.0.0:8402`, `0.0.0.0:8403` | public and admin listeners |
| `HUB_PUBLIC_URL` | from `Host` | origin used in `resource.url` |
| `HUB_PRICE`, `HUB_MIN_DEPOSIT`, `HUB_CHARGE_BPS` | `10000`, `10 × price`, `10000` | price (> 0), deposit hint (≥ price), charged share of the price |
| `HUB_WITHDRAW_DELAY`, `HUB_MAX_TIMEOUT_SECONDS` | `900`, `300` | requirement fields |
| `HUB_CLAIM_INTERVAL_SECS`, `HUB_CLAIM_THRESHOLD`, `HUB_MAX_CLAIMS_PER_TX` | `0` (off), `0` (off), `100` | claim policy |
| `HUB_ONCHAIN_STALE_SECS`, `HUB_WATCH_INTERVAL_SECS` | `30`, `5` | onchain mirror refresh, `WithdrawInitiated` polling |
| `HUB_SETTLE_AFTER_CLAIM` | `false` | reserved; `true` is refused at startup (use `POST /settle`) |
| `RUST_LOG` | `info` | |

`x402-hub healthcheck` exits 0 when `/readyz` on the local listener answers 200 (the image's `HEALTHCHECK`).

Local stack (anvil with the real contracts at their canonical CREATE2 addresses, Postgres, the hub image):

```sh
make it-up                       # anvil + deploy/deploy.sh + postgres (deploy/compose.yaml)
make it-pg                       # Postgres tests: locking, SKIP LOCKED claims, restart proptest on PgStore
make it-anvil                    # deposit -> 100 vouchers -> restart -> 1 claim on the real contract
make it-down
make docker-build                # x402-batch-settlement-hub:local
docker compose -f deploy/compose.yaml --profile hub up   # the hub on top of the stack
make contracts-check             # recompile the contracts (docker solc) and fail on a diff
```

`FOUNDRY_IMAGE` overrides the digest-pinned foundry image, for example when the image was loaded locally by tag. The keys in `deploy/compose.yaml` and the tests are the public anvil development keys.

The full path with the gateway lives in the main repo: `make e2e-batch` in [x402-spend-gateway](https://github.com/NikitaMakovey/x402-spend-gateway) builds this hub from a checkout (`HUB_REPO_DIR`). It pays 1000 vouchers through the gateway, with a hub restart midway, then makes one claim. It checks that the gateway's books, the hub and the chain agree. It also tests the corrective 402 and the hub acting as facilitator for a Go SDK resource server.

Without docker, `cargo test` runs the hub tests against `MemStore` and `FakeChain`, an in-process chain with the contract's deposit, claim and settle semantics. The Postgres and anvil tests skip unless `HUB_TEST_DATABASE_URL` / `HUB_IT_RPC_URL` + `HUB_IT_DATABASE_URL` are set.

## Development

The Rust version is pinned in `rust-toolchain.toml` (1.100.1). `mise.toml` pins the same Rust and Go 1.26.10 for local use, and `make toolchain-check` keeps the two Rust pins equal.

```sh
make test            # cargo test (proptest: 256 cases per property)
make lint            # clippy -D warnings (pedantic)
make fmt-check
make vectors         # regenerate testdata/vectors.json from the Go SDK
make vectors-check   # regenerate and fail on git diff
make proptest-full   # PROPTEST_CASES=10000, release build
make it              # hub integration tests on docker (see above)
```

The number of proptest cases is controlled by the standard `PROPTEST_CASES` environment variable:

```sh
PROPTEST_CASES=10000 cargo test --release -p x402-batch-settlement --test proptest_state
```

CI keeps the default of 256. The 10,000-case run is a manual `workflow_dispatch` job.

## Relation to x402-spend-gateway

[x402-spend-gateway](https://github.com/NikitaMakovey/x402-spend-gateway) is a Go project: a spending-policy gateway for AI agents that pay over x402 (`exact`, ERC-3009) with a double-entry ledger.

This repository is its Rust companion, milestone R1: the verifier core for `batch-settlement` channels. The accounting model follows the gateway's ADR on channel accounting:

- the hold is the increase in the signed ceiling;
- the seller-reported charge is bounded: at most the price the request was accepted for, and never above the signed ceiling;
- `claimed ≤ signed_ceiling`.

R2 adds the hub on top of this crate: a Postgres high-water mark, batched claims against the real contract on anvil, and the facilitator API the gateway's end-to-end test talks to.

## Status

R1 (verifier) and R2 (hub) are in place, at version 0.0.2 (unreleased). The API may change, and the crates are not published to crates.io.

Out of scope for now (see [docs/design.md](docs/design.md#out-of-scope-r3-and-later)):

- cooperative refunds (the hub claims around payer withdrawals, but has no refund flow);
- facilitator-managed vouchers;
- Permit2 deposits, ERC-1271 and EIP-6492 payers;
- multi-chain or multi-token hubs.

Do not use it to protect real funds yet.

## Disclaimer

This is an independent project. It is not affiliated with, endorsed by or maintained by the x402 Foundation, Coinbase or Polygon. "x402" refers to the open protocol. The test keys in `tools/vectorgen`, the hub tests and `deploy/` are the well-known public anvil keys: never fund them.

## License

[Apache-2.0](LICENSE)
