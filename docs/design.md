# Design

This crate is the R1 milestone: a seller-side verifier for x402 `batch-settlement`
vouchers on EVM. It is written against the official Go SDK
`github.com/x402-foundation/x402/go/v2` **v2.33.0**, package
`mechanisms/evm/batch-settlement`. Go references below are relative to that
package (`$GOMODCACHE/github.com/x402-foundation/x402/go/v2@v2.33.0/mechanisms/evm/batch-settlement`).

## Voucher model

A payer opens a **channel** by depositing tokens into the `x402BatchSettlement`
escrow at the CREATE2 address `0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003`
(`constants.go:14`). The channel is identified by its configuration:

```
ChannelConfig(address payer,address payerAuthorizer,address receiver,
              address receiverAuthorizer,address token,uint40 withdrawDelay,bytes32 salt)
channelId = EIP-712 hashTypedData(domain, ChannelConfig)        (utils.go:46-77)
```

The domain is `{name: "x402 Batch Settlement", version: "1", chainId, verifyingContract: 0x4020…0003}`
(`constants.go:51-54`, `utils.go:135`). The channel id is therefore bound to the
chain and the contract.

Each paid request carries a **cumulative voucher**
`Voucher(bytes32 channelId,uint128 maxClaimableAmount)` (`constants.go:72-77`),
signed by `payerAuthorizer`. There is no nonce. A voucher means "the receiver may
claim up to `maxClaimableAmount` in total from this channel", so only the
highest voucher matters. The honest Go client signs `previous charged cumulative + price`
(`client/scheme.go:206`).

A monotonic ceiling alone is not replay protection: until the charge for a
request is committed, `charged + price` still equals the same ceiling, so the
same voucher would pay for every request that arrives in that window. Like the
Go server's per-channel admission lock (`server/hooks.go:308-324`), the verifier
therefore admits one request per channel at a time (see Accounting).

### Signatures

`payerAuthorizer` must be non-zero. When it is zero the Go facilitator falls back
to `eth_getCode(payer)` and ERC-1271 or ECDSA (`facilitator/utils.go:420-483`).
R1 has no RPC, so it rejects zero (`payer_authorizer_zero`, documented divergence).

The signature must be the form the contract's OpenZeppelin `ECDSA.recover`
accepts (`utils.go:301-304`): 65 bytes, `v ∈ {27, 28}`, `s ≤ n/2`. alloy's
recovery quietly normalises high-s and accepts `v ∈ {0, 1}`, so
`signature::StrictSignature` checks these before recovery. The recovered
address must equal `payerAuthorizer`.

## Verification pipeline

`verify_payment` is stateless. It follows the order of the facilitator `Verify`
(`facilitator/scheme.go:208-265`) and `verifyVoucherFields`
(`facilitator/voucher.go:88-178`):

1. `x402Version == 2` (`invalid_version` otherwise, SDK root `facilitator.go:284`).
2. `accepted.scheme` and `requirements.scheme` are `batch-settlement`; the networks are equal; the chain id matches the verifier config.
3. `extra.voucherManager == "facilitator"` is rejected: R1 is self-managed only.
4. Payload type: `deposit` or `voucher`. `refund` and unknown types are rejected.
5. A client-supplied `pendingId` or `cancel` is rejected. Like Go (`server/hooks.go:105-127`), the key's presence is enough: `null` or a non-string value is rejected too.
6. Channel config, in the order of `ValidateChannelConfig` (`facilitator/utils.go:345-415`): receiver == `payTo`, token == `asset`, withdraw delay in `[900, 2592000]`, channel id, `receiverAuthorizer` present and equal to `extra.receiverAuthorizer`, and `withdrawDelay` equal to `extra.withdrawDelay` when that is a non-zero JSON number. A float such as `900.0`, `9e2` or `900.7` is truncated to an integer first, as Go's `int(v)` does.
7. Price: `requirements.amount` is digits only (`facilitator/utils.go:332`). It may be any `uint256`; the stateful bounds saturate instead of wrapping, so a price no `uint128` ceiling can cover is `ceiling_below_claimed`.
8. Deposit payloads: the amount is a positive canonical integer, the authorization selected by `extra.assetTransferMethod` (or inferred from the payload) is present, and it is the only one. Its signature is **not** checked (see out of scope).
9. Voucher signature, as above.

Missing envelope fields (`maxTimeoutSeconds`, `x402Version`, `accepted`, …) decode to zero values, as Go `encoding/json` does, and then fail the check that needs them.

`Verifier` adds per-channel state through a `ChannelStore`.

## Accounting

Each channel record holds:

| field | meaning |
|---|---|
| `ceiling` | high-water mark: the highest `maxClaimableAmount` accepted (the signed ceiling) |
| `voucher` | the signature for `ceiling`, which is what R2 will claim |
| `charged` | what the seller has actually charged, which is at most `ceiling` |
| `balance`, `total_claimed` | the last onchain observation (`observe_onchain`) |
| `sequence`, `pending` | the two-phase accept and commit of a charge; `pending` also holds the reservation expiry |

`accept(payment, requirements)` (or `accept_at(…, now_ms)`) for a voucher `C` at price `p`:

0. **Admission.**
   - If the channel has a live pending acceptance, the request is rejected with `channel_busy` (`invalid_batch_settlement_evm_channel_busy`), whatever voucher it carries. The reservation ends with `commit_charge`, `release`, or when it lapses after `pending_ttl_ms(maxTimeoutSeconds)`: the timeout clamped to `[5 s, 600 s]`, as Go `storage.PendingTtlMs` (`storage/voucher_store.go:125-140`).
   - If `observe_onchain` was never called for the channel, `balance` and `totalClaimed` are unknown and the request is rejected with `channel_state_unknown` (`invalid_batch_settlement_evm_verification_state_unavailable`). The Go server always has an onchain read from the facilitator, and the spec requires rejecting the request when that read lacks `totalClaimed` ("Server state loss"). This crate has no RPC, so the caller must observe the channel first; for a brand-new channel that is `balance = 0, totalClaimed = 0`.
1. **Onchain bounds**, in Go order, using the last observation:
   - Voucher payloads (`facilitator/voucher.go:149-171`):
     - `balance == 0` gives `channel_not_found`;
     - `C < totalClaimed + p` or `C ≤ totalClaimed` gives `ceiling_below_claimed`;
     - `C > balance` gives `ceiling_exceeds_balance`.
   - Deposit payloads: the bound is `balance + deposit`, checked before `below_claimed`.
2. **Monotonic ceiling.** `C < ceiling` gives `ceiling_decreased`.
3. **Cumulative rule.** `CumulativeCheck::Exact` (the default) requires `C == charged + p`, which is the Go server's self-managed check (`server/hooks.go:338-352` and `:606-628`). `CumulativeCheck::AtLeast` requires `C ≥ charged + p`, for clients that pre-sign headroom.
   - A failure with `C == ceiling` is reported as `replay`.
   - Any other failure is `cumulative_amount_mismatch`.
4. **Re-presenting** the current ceiling is accepted with `increment = 0` when it still satisfies the cumulative rule. This happens after a zero charge or a released request, when the Go client signs the same voucher again.
5. The record moves to `ceiling = C`. `pending` is set to `{sequence, max_charge: p, expires_at_ms}`. The returned `Acceptance` carries `increment = C − previous ceiling`.

`commit_charge(acceptance, x)` mirrors `CommitVoucherCharge` (`storage/voucher_store.go:209-262`, cap check at `:254`):

- the acceptance must still be the pending one (otherwise `stale_acceptance`);
- `x ≤ p` (otherwise `charge_exceeds_price`);
- `charged + x ≤ ceiling` (otherwise `charge_exceeds_ceiling`).

On success it sets `charged += x` and clears `pending`. A commit after the reservation lapsed still succeeds if no other request was accepted in between; otherwise it is `stale_acceptance`.

`release(acceptance)` drops the reservation of a request that was not served (the handler failed), without charging; Go does the same on the `handler_failed` cancellation (`ClearPendingRequest`). The client can then present the same voucher again.

So every served request is committed, released, still the single live reservation, or expired (served but neither committed nor released within the TTL).

`observe_onchain(balance, totalClaimed)` keeps `total_claimed` monotonic. If a claim the verifier never saw lifts `totalClaimed` above the stored ceiling, the ceiling and `charged` are raised to it, so the invariants still hold.

All updates are compare-and-swap on the whole record (`ChannelStore::compare_and_swap`) with bounded retries (`conflict` after 16). A rejected operation never changes the record.

### Invariants (proptest)

These are checked after every random operation in `tests/proptest_state.rs`:

- `charged ≤ ceiling` and `total_claimed ≤ ceiling` (claimed never exceeds the signed ceiling);
- the ceiling never decreases;
- the sum of accepted increments plus observed raises equals the ceiling;
- the sum of committed charges plus observed raises equals `charged`;
- a rejected operation leaves the record unchanged and no operation touches another channel;
- at most one live acceptance per channel; an accept while one is live is `channel_busy`, and an uncommitted acceptance is only replaced after it expired;
- the live acceptance can be paid in full: `charged + price ≤ ceiling`;
- the verifier returns the error kind an executable model predicts;
- every voucher below the final ceiling is rejected when replayed, and the top voucher is `channel_busy` while a charge is live.

The generated operations cover two channels, voucher and deposit payloads, unobserved channels, releases and clock advances past the reservation TTL. A concurrent test checks that every request accepted by racing threads commits exactly once.

These map to I13 in the companion project: the channel ceiling never decreases, and the hold equals `ceiling − claimed`.

## Error reasons

Every error has a stable crate `kind` (`ErrorKind::as_str`) and a wire `reason()`. The reason is the Go constant the official facilitator or server returns for the same input, so a Rust seller can answer with the same `invalidReason`.

| kind(s) | reason |
|---|---|
| all signature-stage errors | `invalid_batch_settlement_evm_voucher_signature` |
| `ceiling_decreased`, `replay`, `cumulative_amount_mismatch`, `stale_acceptance` | `invalid_batch_settlement_evm_cumulative_amount_mismatch` |
| `channel_busy`, `conflict` | `invalid_batch_settlement_evm_channel_busy` |
| `channel_state_unknown` | `invalid_batch_settlement_evm_verification_state_unavailable` |
| `charge_exceeds_price` | `invalid_settlement_override` (x402 core, a settle override above `requirements.amount`) |
| `charge_exceeds_ceiling` | `invalid_batch_settlement_evm_charge_exceeds_signed_cumulative` |
| `unsupported_version` | `invalid_version` |

The full list is in `src/error.rs`, with a Go `file:line` for every reason constant.

## Interoperability evidence

`tools/vectorgen` is a Go program that imports the official SDK v2.33.0. Signing is deterministic (RFC 6979), the keys are the public anvil test keys, and the ERC-3009 salt and expiry are pinned, so `make vectors` reproduces `testdata/vectors.json` byte for byte.

It contains:

- **Payload vectors.**
  - Valid vouchers and deposits are produced by `client.CreatePaymentPayload`; mutations of them are rejected.
  - Each vector also records the verdict of Go's stateless checks (`ValidateChannelConfig`, `VerifyBatchedVoucherTypedData`, the pendingId and cancel guards).
  - The generator refuses to write a vector whose expected reason differs from Go's verdict, unless the vector declares a `divergence`.
- **Scenarios.** Step-by-step sessions in which the Go client signs each next voucher from the server's `chargedCumulativeAmount`. Each step records the expected accepts, charges, releases, onchain observations and final ceiling and charged amount.
  - Every step is also replayed through the official x402 resource server (`x402.Newx402ResourceServer`) with the official self-managed scheme (`server.NewBatchSettlementEvmScheme`: admission lock, channel storage, cumulative check, `CommitVoucherCharge`). `accept` is `VerifyPayment`, `charge` is `SettlePayment` with an amount override, `release` is the `handler_failed` cancellation.
  - Only the facilitator is a stub: it answers `/verify` and `/settle` from the observed onchain state with the facilitator's rules (`facilitator/voucher.go:149-171`, `facilitator/deposit.go:339-353`). An unobserved channel is a `/verify` response without `totalClaimed`.
  - Go's verdict is recorded as `step.go`. The generator refuses a step whose expectation differs from it, unless the step declares a `divergence`. Steps that exercise a Rust-only API (committing a superseded acceptance twice) carry `goSkip`, and the `AtLeast` scenario has no Go counterpart (`goServerSkip`).

`tests/vectors.rs` replays all of it and also checks that alloy's signer produces the same bytes as go-ethereum for every valid vector.

### Documented divergences (stricter than Go)

| vector | Go v2.33.0 | this crate |
|---|---|---|
| signature without `0x` | accepted (`HexToBytes` strips an optional prefix) | `malformed_signature` |
| `maxClaimableAmount` with leading zeros | accepted (`big.Int.SetString`) | `malformed_max_claimable` |
| deposit amount `+5000` or `05000` | accepted (`big.Int.SetString`) | `invalid_deposit_amount` |
| channel id with an `0X` prefix | facilitator: `EqualFold` passes, then the signature check fails; resource server: `channel_id_invalid` | `invalid_channel_id` (`channel_id_invalid`) |
| channel id of the wrong length | facilitator: `channel_id_mismatch`; resource server: `channel_id_invalid` | `invalid_channel_id` (`channel_id_invalid`) |
| short salt | left-padded (`hexToBytes32`) | `channel_id_mismatch` |
| deposit with both `erc3009Authorization` and `permit2Authorization` | only the selected one is checked | `ambiguous_deposit_authorization` (`deposit_payload`); the spec allows exactly one (`scheme_batch_settlement_evm.md:154`) |
| `payerAuthorizer == 0` | ERC-1271 or ECDSA via RPC | `payer_authorizer_zero` |
| `refund` payload | verified | `unsupported_payload_type` |
| `voucherManager: "facilitator"` | facilitator voucher store | `unsupported_voucher_manager` |

The Go client never emits the first seven forms. The payload oracle follows the facilitator; for the two channel-id rows the crate returns what the Go resource server's `BeforeVerify` hook (`AbortIfChannelUnbound`, which runs before the facilitator) returns.

Stateful behaviour without a Go counterpart: the verifier fails closed without an onchain observation (Go always has one from the facilitator), `CumulativeCheck::AtLeast`, and per-acceptance `stale_acceptance` on commits.

## R2: the hub (`crates/x402-batch-settlement-hub`)

The hub is a seller and a facilitator for `batch-settlement` on one EVM chain. It
reuses the R1 `Verifier` unchanged: every state transition of a channel runs the R1
code on a Postgres row locked with `SELECT … FOR UPDATE`. The cross-repo contract it
implements is the R2 contract (`r2-contract.md`, kept with the main repository's
design notes); section numbers below refer to it.

### Components

| Module | Role |
|---|---|
| `http::seller` | `GET /paid/{*path}`: x402 v2 resource server, `batch-settlement` only (§4.3) |
| `http::facilitator` | `GET /supported`, `POST /verify`, `POST /settle` in the shape of the Go `HTTPFacilitatorClient` (§4.4) |
| `http::admin` | `POST /admin/claim`, `GET /admin/channels`, `GET /admin/txs` on a separate listener, Bearer token (§4.5) |
| `hub` | request processing: tx A (`accept`), tx B (`commit`), `release`, the corrective 402 state |
| `verifier_adapter` | `RowStore`: a single-record R1 `ChannelStore`; the R1 verifier runs on the locked row and the result is written back in the same database transaction |
| `store::{pg,mem}` | `HubStore` / `HubTx` traits; Postgres (sqlx, no compile-time queries) and an in-memory twin with the same constraints, used by the property tests |
| `txs` | write-ahead transactions: prepare (sign + store) → broadcast → receipt → boot recovery (§4.7) |
| `deposit`, `claim`, `watch` | ERC-3009 deposits with dedupe, `claimWithSignature` batching, `WithdrawInitiated` watcher and background workers |
| `chain::{alloy,fake}` | `ChainClient` over raw JSON-RPC (alloy `RpcClient`), and `FakeChain`, an in-process chain with the contract's deposit / claim / settle semantics |
| `contracts` | `sol!` bindings, `ClaimBatch` digest, committed artifacts, CREATE2 address and runtime-code checks |

### Request processing (seller)

1. Decode `PAYMENT-SIGNATURE`; R1 `verify_payment` against the route requirements.
2. If the row's onchain mirror is older than `HUB_ONCHAIN_STALE_SECS`, or a timed
   withdrawal is pending, read `channels(id)`, `pendingWithdrawals(id)` and
   `refundNonce(id)` and apply them with R1 `observe_onchain` (it fails closed
   without an observation). While a withdrawal of `amount` is pending, R1 evaluates
   the ceiling against `max(balance − amount, totalClaimed)`, the balance left after
   `finalizeWithdraw` (which pays `min(amount, balance − totalClaimed)`), so every
   charge stays claimable.
3. **tx A**: upsert and lock the channel row, R1 `accept_at`, append a
   `hub_vouchers` row, commit. A rejection still commits the refreshed mirror and
   returns 402 with the R1 reason; `cumulative_amount_mismatch` and
   `cumulative_below_claimed` carry `extra.channelState` (with
   `chargedCumulativeAmount`) and `extra.voucherState`, which the Go client uses to
   resync.
4. Deposit payloads: execute the deposit (write-ahead, wait for the receipt); a
   failure releases the reservation and returns 402
   `…_deposit_transaction_failed`.
5. **tx B**: R1 `commit_charge(acceptance, price × HUB_CHARGE_BPS / 10000)`, mark the
   `hub_vouchers` row committed, commit. Only then 200 with `PAYMENT-RESPONSE`
   (`extra.chargedAmount`, `extra.channelState`).

A crash between tx A and tx B leaves a reservation that lapses after
`pending_ttl_ms(maxTimeoutSeconds)`; the client may present the same voucher again,
and the lapsed acceptance can no longer commit (`stale_acceptance`).

Two hub processes on one database serialize on the row lock, so the high-water mark
is atomic across processes (`tests/pg_store.rs` races 16 requests from two hubs on
one voucher: exactly one is accepted).

### Claims

* The hub claims what it **charged**, not the signed ceiling: a claim row is
  `{voucher: {config, maxClaimable = stored ceiling}, signature, totalClaimed = charged}`.
  Hence onchain `totalClaimed ≤ charged ≤ ceiling` always.
* `prepare_claim` selects claimable rows with `FOR UPDATE SKIP LOCKED` (rows with a
  voucher, `charged > claim_target`, `charged > totalClaimed`, no claim in flight),
  up to `HUB_MAX_CLAIMS_PER_TX`, signs the `ClaimBatch` digest with
  `HUB_RECEIVER_AUTHORIZER_KEY`, signs the transaction with `HUB_TX_SENDER_KEY`, and
  stores the raw transaction, the claim rows, `claim_target = charged` and
  `claim_tx_id` in one database transaction. A channel is in at most one open claim
  transaction; concurrent claimers on two processes split the channels.
* A mined receipt applies `Claimed.newTotalClaimed` (R1 `observe_onchain`) and
  clears `claim_tx_id`; a revert or a consumed nonce resets `claim_target` to the
  onchain `totalClaimed`, so the next claim retries.
* Triggers: `POST /admin/claim`, `HUB_CLAIM_INTERVAL_SECS`, `HUB_CLAIM_THRESHOLD`, and
  a `WithdrawInitiated` event on an own channel (the receiver must claim before the
  withdraw delay elapses). The watcher records the withdrawal amount and claims
  every channel with a pending withdrawal on each pass, so charges accepted during
  the window are claimed too. Its first pass re-reads every channel with unclaimed
  charges (withdrawals older than its log lookback, or initiated while it was down).
* `claimWithSignature` reverts as a whole when one row fails (`ClaimExceedsBalance`
  after a withdrawal finalized). Rows with `charged` above the mirrored balance are
  skipped; a batch that still reverts in `eth_estimateGas` is split: each row is
  simulated alone, failing rows are skipped with a fresh onchain read (later runs
  skip them without simulating), and the other rows are claimed. Skipped rows are
  reported in the claim report and never stop the run.

### Write-ahead transactions and restart safety

Every onchain write (deposit, claim, settle) is signed locally and stored as
`hub_txs(status = 'signed', raw_tx, tx_hash, nonce)` before it is broadcast; the
sender nonce is a locked `hub_nonces` row. At boot, `recover()` raises the stored
nonce to the node's pending nonce and drives every open transaction: a receipt is
applied; a nonce already used on chain without a receipt for this hash marks the
transaction `failed` (and frees its channels); anything else is re-broadcast from
`raw_tx`. The monitor repeats this every second (re-broadcasting every 30 s), so a
transaction lost by the node is sent again.

Every 5 s the monitor also checks `mined` transactions against the `finalized`
block (`eth_getBlockByNumber("finalized")`): a receipt at or below it makes the
transaction `finalized`. A receipt that disappeared means the block was reorged out:
the transaction goes back to `broadcast` and is re-sent from `raw_tx` (same nonce),
the mirrors of its channels are re-read and set (not merged: `totalClaimed` may go
down), and a claim is marked in flight again on its channels. Residual risk:
requests served against a reorged-out deposit are paid only if the re-sent deposit
is mined again (its ERC-3009 authorization must still be valid); a reverted
transaction is not tracked after its receipt.

Only one process may send with a key: the hub holds
`pg_try_advisory_lock(hashtext('x402-hub-sender:' || lower(sender)))` on a dedicated
connection and exits when it is taken.

Deposits are deduplicated by `deposit:{payer}:{erc3009 nonce}`: a re-sent deposit
payload returns the stored transaction instead of a second broadcast.

`tests/proptest_restart.rs` checks this as a state machine over `MemStore` (and
`PgStore` with `HUB_TEST_DATABASE_URL`) and `FakeChain`. Actions: deposit (with a
crash between deposit and commit), accept, commit, release, crash (optionally the
node forgets its pool), boot, claim-prepare, broadcast, mine, monitor, time lapse.
After every step: `charged ≤ ceiling`, `claim_target ≤ charged`, onchain
`totalClaimed ≤ charged`, at most one open claim per channel, and Σ committed charges
in `hub_vouchers` = `charged` (no lost voucher). After a final boot and drain, onchain
`totalClaimed` and Σ `Claimed.claimAmount` equal `charged` for every channel (no
double claim, nothing unclaimed). Mutating the claim amount to the ceiling, or
dropping the in-flight marker, makes it fail within a few cases.

### Contracts and the local chain

`crates/x402-batch-settlement-hub/contracts` holds the self-contained solc standard
JSON input (upstream x402 `contracts/evm/src` + OpenZeppelin, sha256 `530558b6…`),
`build.sh` (docker `ethereum/solc:0.8.28` by digest), and the generated artifacts:
init code, ABI, and runtime code with immutable references. The compiled init code
reproduces the canonical CREATE2 addresses `0x4020…0003` / `0x4020…0004` (unit test),
so on anvil the real bytecode lands at the real addresses through the preinstalled
deterministic deployer (`deploy/deploy.sh`, idempotent).

At startup the hub compares the code at both addresses with the committed runtime
code with every immutable filled in, and refuses to run on a mismatch: for
`x402BatchSettlement` the OpenZeppelin `EIP712` immutables (domain separator for
`HUB_CHAIN_ID` and the canonical address, chain id, address, hashed and short-string
name `x402 Batch Settlement` and version `1`), for `ERC3009DepositCollector` the
settlement address it forwards to. Nothing is masked, so a collector deployed with
another settlement address does not pass. It also checks `eth_chainId` against
`HUB_CHAIN_ID`.

### Facilitator semantics

* `/verify` is stateless with respect to the high-water mark (that is the seller's):
  R1 stateless checks plus bounds from a fresh `channels(id)` read; deposits also
  check the payer's token balance, the ERC-3009 window, and simulate
  `deposit(…)` with `eth_call` from the transaction sender.
* `/settle`: `deposit` executes the deposit; `claim` relays `claimWithSignature` and
  **requires** `claimAuthorizerSignature` (the hub never signs claims for other
  sellers); `settle` calls `settle(receiver, token)` and reports the `Settled`
  amount; `refund` and unknown actions return `…_unknown_settle_action`. A broadcast
  without a receipt within the timeout returns `settlement_pending` with the hash.
* `/verify` and `/settle` require `HUB_FACILITATOR_TOKEN` (Bearer); without it they
  answer 401. `settle` first reads `receivers(receiver, token)` and returns
  `…_nothing_to_settle` without a transaction when `totalClaimed ≤ totalSettled`
  (as the Go facilitator). A re-sent `deposit` whose transaction is already stored
  (same ERC-3009 nonce) returns that transaction's result instead of failing the
  nonce check.
* `/supported` advertises no `extra.receiverAuthorizer`: the hub never signs claims
  for callers, and the spec forbids advertising one then.

## Out of scope (R3 and later)

- **Refunds.** The cooperative refund flow (`refundWithSignature`) and
  `withdrawal_pending`. Payer-side timed withdrawals are handled as described in
  *Claims*.
- **Facilitator-managed vouchers** (`voucherManager: "facilitator"`).
- **Signature schemes.** Permit2 deposits, ERC-1271 and EIP-6492 payers.
- **Multi-chain / multi-token hubs**, and `HUB_SETTLE_AFTER_CLAIM` (`true` is
  refused at startup).
- **Post-v2.33.0 upstream changes.** For example, the `withdrawal_pending` reason on
  upstream `main` is not implemented.
