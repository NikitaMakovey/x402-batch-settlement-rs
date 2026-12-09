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

## Out of scope (R2 and later)

- **Hub.** Persistent stores (Postgres high-water mark and channel locking), claim batching, settle, and refund (`Refund` typed data, nonces).
- **HTTP.** The 402 and `PAYMENT-SIGNATURE` plumbing, the `PAYMENT-RESPONSE` extra, and the facilitator `/verify` and `/settle` endpoints.
- **Onchain.** RPC reads of `channels(id)`, `claim` and `claimWithSignature` transactions, deposit execution, ERC-3009 and Permit2 signature checks, EIP-6492 and ERC-1271.
- **Post-v2.33.0 upstream changes.** For example, the `withdrawal_pending` reason on upstream `main` is not implemented.
