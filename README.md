# x402-batch-settlement-rs

[![ci](https://github.com/NikitaMakovey/x402-batch-settlement-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/NikitaMakovey/x402-batch-settlement-rs/actions/workflows/ci.yml)

A Rust verifier for vouchers in the [x402](https://github.com/x402-foundation/x402) `batch-settlement` payment scheme on EVM chains. The verifier runs on the seller side.

In `batch-settlement`, a client deposits once into an onchain escrow (`x402BatchSettlement`, CREATE2 at `0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003`). After that it pays for each request with an off-chain EIP-712 voucher, `Voucher(bytes32 channelId, uint128 maxClaimableAmount)`. Vouchers are cumulative: the receiver later claims the latest one.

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

## Development

The Rust version is pinned in `rust-toolchain.toml` (1.100.1). `mise.toml` pins the same Rust and Go 1.26.10 for local use, and `make toolchain-check` keeps the two Rust pins equal.

```sh
make test            # cargo test (proptest: 256 cases per property)
make lint            # clippy -D warnings (pedantic)
make fmt-check
make vectors         # regenerate testdata/vectors.json from the Go SDK
make vectors-check   # regenerate and fail on git diff
make proptest-full   # PROPTEST_CASES=10000, release build
```

The number of proptest cases is controlled by the standard `PROPTEST_CASES` environment variable:

```sh
PROPTEST_CASES=10000 cargo test --release --test proptest_state
```

CI keeps the default of 256. The 10,000-case run is a manual `workflow_dispatch` job.

## Relation to x402-spend-gateway

[x402-spend-gateway](https://github.com/NikitaMakovey/x402-spend-gateway) is a Go project: a spending-policy gateway for AI agents that pay over x402 (`exact`, ERC-3009) with a double-entry ledger.

This repository is its Rust companion, milestone R1: the verifier core for `batch-settlement` channels. The accounting model follows the gateway's ADR on channel accounting:

- the hold is the increase in the signed ceiling;
- the seller-reported charge is bounded: at most the price the request was accepted for, and never above the signed ceiling;
- `claimed ≤ signed_ceiling`.

R2 will build a small hub on top of this crate: a Postgres high-water mark, a claim against the contract on anvil, and an end-to-end test with the gateway.

## Status

R1 (minimal verifier) is in place, at version 0.1.0 (unreleased). The API may change, and the crate is not published to crates.io.

Out of scope for now (see [docs/design.md](docs/design.md#out-of-scope-r2-and-later)):

- RPC, onchain claims and settlement;
- refunds;
- facilitator-managed vouchers;
- ERC-3009, Permit2, ERC-1271 and EIP-6492 signature checks;
- HTTP.

Do not use it to protect real funds yet.

## Disclaimer

This is an independent project. It is not affiliated with, endorsed by or maintained by the x402 Foundation, Coinbase or Polygon. "x402" refers to the open protocol. The test keys in `tools/vectorgen` are the well-known public anvil keys: never fund them.

## License

[Apache-2.0](LICENSE)
