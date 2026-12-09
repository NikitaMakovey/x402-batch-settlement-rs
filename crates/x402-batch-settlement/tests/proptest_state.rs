//! Property tests of the verifier state machine.
//!
//! Random sequences of accepts (fresh, exact, skewed, replayed, stale and
//! deposit payloads), charge commits, releases, onchain observations and clock
//! advances run against a [`Verifier`] with two channels. The channels start with
//! no onchain observation. After every operation:
//!
//! * `charged <= ceiling` (claimed never exceeds the signed ceiling) and
//!   `total_claimed <= ceiling`;
//! * the ceiling never decreases;
//! * a rejected operation leaves the channel record unchanged, and no operation
//!   touches the other channel;
//! * accepted increments plus observed `totalClaimed` raises sum to the ceiling;
//!   committed charges plus raises sum to `charged`;
//! * **one request per voucher**: a channel has at most one live acceptance, an
//!   accept while one is live is `channel_busy`, and a new acceptance only takes
//!   the place of an uncommitted one after that one expired. Every acceptance is
//!   therefore committed, released, live, expired or cleared by an onchain claim;
//! * the live acceptance can be paid in full: `charged + price <= ceiling`;
//! * the verifier returns exactly the error kind the model predicts.
//!
//! At the end, every earlier voucher is replayed: below the ceiling it is always
//! rejected, and the top voucher is `channel_busy` while a charge is live.
//!
//! The default is proptest's 256 cases. For the full run:
//!
//! ```text
//! PROPTEST_CASES=10000 cargo test --release --test proptest_state
//! ```

use std::collections::HashMap;
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256, aliases::U40};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use proptest::prelude::*;
use x402_batch_settlement::constants::pending_ttl_ms;
use x402_batch_settlement::eip712::{self, ChannelConfig as SolChannelConfig};
use x402_batch_settlement::types::{
    ChannelConfig, DepositAuthorization, DepositData, DepositPayload, Erc3009Authorization, VoucherFields,
    VoucherPayload,
};
use x402_batch_settlement::{
    Acceptance, BatchSettlementPayload, ChannelRecord, CumulativeCheck, ErrorKind, InMemoryChannelStore,
    OnchainSnapshot, PaymentPayload, PaymentRequirements, Verifier, VerifierConfig,
};

const CHAIN_ID: u64 = 80_002;
const NETWORK: &str = "eip155:80002";
const MAX_TIMEOUT_SECONDS: i64 = 300;
const CHANNELS: usize = 2;
// Anvil test key 0 (public, TEST ONLY).
const PAYER_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

struct Fixture {
    signer: PrivateKeySigner,
    wire_config: ChannelConfig,
    channel_id: B256,
    domain: alloy_sol_types::Eip712Domain,
    signatures: HashMap<u128, String>,
}

impl Fixture {
    fn new(salt: u8) -> Self {
        let signer: PrivateKeySigner = PAYER_KEY.parse().expect("key");
        let payer = signer.address();
        let receiver = Address::repeat_byte(0x22);
        let receiver_authorizer = Address::repeat_byte(0x33);
        let token = Address::repeat_byte(0x44);
        let salt = B256::with_last_byte(salt);
        let typed = SolChannelConfig {
            payer,
            payerAuthorizer: payer,
            receiver,
            receiverAuthorizer: receiver_authorizer,
            token,
            withdrawDelay: U40::from(900u64),
            salt,
        };
        let config = VerifierConfig::new(CHAIN_ID);
        let domain = config.domain();
        let channel_id = eip712::channel_id(&typed, &domain);
        let wire_config = ChannelConfig {
            payer: payer.to_string(),
            payer_authorizer: payer.to_string(),
            receiver: receiver.to_string(),
            receiver_authorizer: receiver_authorizer.to_string(),
            token: token.to_string(),
            withdraw_delay: 900,
            salt: salt.to_string(),
        };
        Self { signer, wire_config, channel_id, domain, signatures: HashMap::new() }
    }

    fn requirements(&self, price: u128) -> PaymentRequirements {
        let mut extra = serde_json::Map::new();
        extra.insert("receiverAuthorizer".into(), self.wire_config.receiver_authorizer.clone().into());
        extra.insert("withdrawDelay".into(), 900.into());
        PaymentRequirements {
            scheme: "batch-settlement".into(),
            network: NETWORK.into(),
            asset: self.wire_config.token.clone(),
            amount: price.to_string(),
            pay_to: self.wire_config.receiver.clone(),
            max_timeout_seconds: MAX_TIMEOUT_SECONDS,
            extra: Some(extra),
        }
    }

    fn voucher_fields(&mut self, ceiling: u128) -> VoucherFields {
        let (signer, channel_id, domain) = (&self.signer, self.channel_id, &self.domain);
        let signature = self
            .signatures
            .entry(ceiling)
            .or_insert_with(|| {
                let digest = eip712::voucher_digest(channel_id, ceiling, domain);
                let sig = signer.sign_hash_sync(&digest).expect("sign");
                format!("0x{}", alloy_primitives::hex::encode(sig.as_bytes()))
            })
            .clone();
        VoucherFields { channel_id: self.channel_id.to_string(), max_claimable_amount: ceiling.to_string(), signature }
    }

    /// A voucher payload, or a deposit payload when `deposit` is set. The deposit
    /// authorization is not verified by this crate, so its fields are placeholders.
    fn payment(&mut self, ceiling: u128, price: u128, deposit: Option<u128>) -> PaymentPayload {
        let voucher = self.voucher_fields(ceiling);
        let channel_config = self.wire_config.clone();
        let payload = match deposit {
            None => BatchSettlementPayload::Voucher(VoucherPayload {
                channel_config,
                voucher,
                pending_id: None,
                cancel: None,
            }),
            Some(amount) => BatchSettlementPayload::Deposit(DepositPayload {
                channel_config,
                voucher,
                deposit: DepositData {
                    amount: amount.to_string(),
                    authorization: DepositAuthorization {
                        erc3009_authorization: Some(Erc3009Authorization {
                            valid_after: "0".into(),
                            valid_before: "1893456000".into(),
                            salt: B256::ZERO.to_string(),
                            signature: "0x".into(),
                        }),
                        permit2_authorization: None,
                    },
                },
                pending_id: None,
                cancel: None,
            }),
        };
        PaymentPayload {
            x402_version: 2,
            payload,
            accepted: self.requirements(price),
            resource: None,
            extensions: None,
        }
    }
}

/// How an accept op picks its ceiling from the current state.
#[derive(Debug, Clone)]
enum Pick {
    /// `charged + price`: what an honest Go client signs.
    Exact,
    /// `charged + price + delta`, clamped at zero.
    Skewed(i32),
    /// A ceiling accepted earlier on the channel (replay), by index.
    Replay(usize),
    /// The current high-water ceiling (the top voucher).
    Top,
    /// Any small value.
    Absolute(u32),
    /// Near the top of `u128`.
    Huge(u16),
}

#[derive(Debug, Clone)]
enum Op {
    Accept {
        ch: usize,
        pick: Pick,
        price: u128,
        deposit: Option<u32>,
    },
    /// Charge `charge_permille` / 1000 of the price (above 1000 overcharges).
    Commit {
        ch: usize,
        latest: bool,
        back: usize,
        charge_permille: u16,
    },
    Release {
        ch: usize,
        latest: bool,
        back: usize,
    },
    Observe {
        ch: usize,
        balance: Balance,
        claimed_delta: u16,
    },
    /// Move the clock forward (pending acceptances expire after 300 s).
    Advance(u32),
}

#[derive(Debug, Clone, Copy)]
enum Balance {
    Unbounded,
    Amount(u32),
}

fn price() -> impl Strategy<Value = u128> {
    prop_oneof![Just(0u128), Just(1), Just(7), Just(250), Just(1000), 1u128..5000]
}

fn balance() -> impl Strategy<Value = Balance> {
    prop_oneof![
        1 => Just(Balance::Unbounded),
        1 => Just(Balance::Amount(0)),
        4 => any::<u32>().prop_map(|b| Balance::Amount(b % 60_000)),
    ]
}

fn channel() -> impl Strategy<Value = usize> {
    prop_oneof![3 => Just(0usize), 1 => Just(1usize)]
}

fn op() -> impl Strategy<Value = Op> {
    let pick = prop_oneof![
        6 => Just(Pick::Exact),
        2 => (-3i32..=3).prop_map(Pick::Skewed),
        2 => any::<usize>().prop_map(Pick::Replay),
        2 => Just(Pick::Top),
        1 => any::<u32>().prop_map(|v| Pick::Absolute(v % 30_000)),
        1 => any::<u16>().prop_map(Pick::Huge),
    ];
    let deposit = prop_oneof![4 => Just(None), 1 => (1u32..20_000).prop_map(Some)];
    prop_oneof![
        8 => (channel(), pick, price(), deposit)
            .prop_map(|(ch, pick, price, deposit)| Op::Accept { ch, pick, price, deposit }),
        5 => (channel(), prop::bool::weighted(0.8), any::<usize>(), 0u16..1200)
            .prop_map(|(ch, latest, back, charge_permille)| Op::Commit { ch, latest, back, charge_permille }),
        1 => (channel(), prop::bool::weighted(0.8), any::<usize>())
            .prop_map(|(ch, latest, back)| Op::Release { ch, latest, back }),
        2 => (channel(), balance(), 0u16..1500).prop_map(|(ch, balance, claimed_delta)| Op::Observe {
            ch,
            balance,
            claimed_delta: claimed_delta.saturating_sub(1000),
        }),
        1 => prop_oneof![Just(1_000u32), Just(299_999), Just(300_000), 0u32..400_000].prop_map(Op::Advance),
    ]
}

/// Executable model of the acceptance rules: the error kind the verifier must
/// return, or `None` to accept.
fn model_accepts(
    check: CumulativeCheck,
    rec: &ChannelRecord,
    ceiling: u128,
    price: u128,
    deposit: Option<u128>,
    now: u64,
) -> Option<ErrorKind> {
    if rec.pending.is_some_and(|p| p.is_live(now)) {
        return Some(ErrorKind::ChannelBusy);
    }
    let Some(balance) = rec.balance else {
        return Some(ErrorKind::ChannelStateUnknown);
    };
    let c = U256::from(ceiling);
    let p = U256::from(price);
    let below_claimed = c < U256::from(rec.total_claimed) + p || ceiling <= rec.total_claimed;
    if let Some(deposit) = deposit {
        if c > U256::from(balance) + U256::from(deposit) {
            return Some(ErrorKind::CeilingExceedsBalance);
        }
        if below_claimed {
            return Some(ErrorKind::CeilingBelowClaimed);
        }
    } else {
        if balance == 0 {
            return Some(ErrorKind::ChannelNotFound);
        }
        if below_claimed {
            return Some(ErrorKind::CeilingBelowClaimed);
        }
        if ceiling > balance {
            return Some(ErrorKind::CeilingExceedsBalance);
        }
    }
    if ceiling < rec.ceiling {
        return Some(ErrorKind::CeilingDecreased);
    }
    let required = U256::from(rec.charged) + p;
    let pays = match check {
        CumulativeCheck::Exact => c == required,
        CumulativeCheck::AtLeast => c >= required,
    };
    match (pays, ceiling == rec.ceiling) {
        (true, _) => None,
        (false, true) => Some(ErrorKind::Replay),
        (false, false) => Some(ErrorKind::CumulativeAmountMismatch),
    }
}

/// What became of an acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Live,
    Committed,
    Released,
    /// Superseded by a later acceptance after its reservation expired.
    Expired,
    /// Dropped because an onchain claim raised `charged` past it.
    ClearedByClaim,
}

#[derive(Default)]
struct ChannelTrack {
    accepted: Vec<Acceptance>,
    fates: Vec<Fate>,
    increments: u128,
    observe_raises: u128,
    committed: u128,
    charged_raises: u128,
}

impl ChannelTrack {
    fn live(&self) -> impl Iterator<Item = usize> + '_ {
        self.fates.iter().enumerate().filter(|(_, fate)| **fate == Fate::Live).map(|(i, _)| i)
    }

    fn pick(&self, latest: bool, back: usize) -> Option<usize> {
        if self.accepted.is_empty() {
            return None;
        }
        Some(if latest { self.accepted.len() - 1 } else { self.accepted.len() - 1 - back % self.accepted.len() })
    }

    /// Marks the uncommitted acceptance (if any) as gone for `fate`.
    fn retire_live(&mut self, fate: Fate) {
        for i in self.live().collect::<Vec<_>>() {
            self.fates[i] = fate;
        }
    }
}

/// Verifier under test plus the running totals the invariants are checked against.
struct Harness {
    fixtures: Vec<Fixture>,
    tracks: Vec<ChannelTrack>,
    check: CumulativeCheck,
    verifier: Verifier<InMemoryChannelStore>,
    now: u64,
}

impl Harness {
    fn new(check: CumulativeCheck) -> Self {
        let fixtures: Vec<Fixture> = (0..CHANNELS).map(|i| Fixture::new(u8::try_from(i).expect("small"))).collect();
        assert_ne!(fixtures[0].channel_id, fixtures[1].channel_id);
        Self {
            fixtures,
            tracks: (0..CHANNELS).map(|_| ChannelTrack::default()).collect(),
            check,
            verifier: Verifier::new(
                VerifierConfig::new(CHAIN_ID).with_cumulative_check(check),
                InMemoryChannelStore::new(),
            ),
            now: 1_700_000_000_000,
        }
    }

    fn record(&self, ch: usize) -> ChannelRecord {
        self.verifier.channel(&self.fixtures[ch].channel_id).expect("load").unwrap_or_default()
    }

    fn records(&self) -> Vec<ChannelRecord> {
        (0..CHANNELS).map(|ch| self.record(ch)).collect()
    }

    fn ceiling_for(&self, ch: usize, pick: &Pick, before: &ChannelRecord, price: u128) -> u128 {
        let exact = before.charged.saturating_add(price);
        let accepted = &self.tracks[ch].accepted;
        match pick {
            Pick::Replay(index) if !accepted.is_empty() => accepted[index % accepted.len()].ceiling,
            Pick::Top if before.ceiling > 0 => before.ceiling,
            Pick::Exact | Pick::Replay(_) | Pick::Top => exact,
            Pick::Skewed(delta) => {
                let magnitude = u128::from(delta.unsigned_abs());
                if *delta < 0 { exact.saturating_sub(magnitude) } else { exact.saturating_add(magnitude) }
            }
            Pick::Absolute(value) => u128::from(*value),
            Pick::Huge(offset) => u128::MAX - u128::from(*offset),
        }
    }

    fn accept(
        &mut self,
        ch: usize,
        pick: &Pick,
        price: u128,
        deposit: Option<u32>,
        before: &ChannelRecord,
    ) -> Result<(), TestCaseError> {
        let ceiling = self.ceiling_for(ch, pick, before, price);
        let deposit = deposit.map(u128::from);
        let expected = model_accepts(self.check, before, ceiling, price, deposit, self.now);
        let payment = self.fixtures[ch].payment(ceiling, price, deposit);
        let result = self.verifier.accept_at(&payment, &payment.accepted, self.now);
        let after = self.record(ch);
        let live_before = before.pending.filter(|p| p.is_live(self.now));
        match result {
            Ok(acceptance) => {
                prop_assert_eq!(expected, None, "verifier accepted, model rejected: {:?} on {:?}", acceptance, before);
                // One request per voucher: nothing live was overwritten.
                prop_assert!(live_before.is_none(), "accepted while {live_before:?} was live");
                prop_assert_eq!(acceptance.previous_ceiling, before.ceiling);
                prop_assert_eq!(acceptance.ceiling, ceiling);
                prop_assert_eq!(acceptance.increment, ceiling - before.ceiling);
                prop_assert_eq!(acceptance.charged, before.charged);
                prop_assert_eq!(acceptance.expires_at_ms, self.now + pending_ttl_ms(MAX_TIMEOUT_SECONDS));
                prop_assert_eq!(after.ceiling, ceiling);
                prop_assert_eq!(after.charged, before.charged);
                let track = &mut self.tracks[ch];
                track.retire_live(Fate::Expired);
                track.increments += acceptance.increment;
                track.accepted.push(acceptance);
                track.fates.push(Fate::Live);
            }
            Err(err) => {
                prop_assert_eq!(expected, Some(err.kind()), "model and verifier disagree ({}) on {:?}", err, before);
                prop_assert_eq!(&after, before, "rejected accept changed state");
                if live_before.is_some() {
                    prop_assert_eq!(err.kind(), ErrorKind::ChannelBusy);
                }
            }
        }
        Ok(())
    }

    fn commit(
        &mut self,
        ch: usize,
        latest: bool,
        back: usize,
        charge_permille: u16,
        before: &ChannelRecord,
    ) -> Result<(), TestCaseError> {
        let Some(index) = self.tracks[ch].pick(latest, back) else {
            return Ok(());
        };
        let target = self.tracks[ch].accepted[index].clone();
        let charge = target.price.saturating_mul(u128::from(charge_permille)) / 1000;
        let live = before.pending.is_some_and(|p| p.sequence == target.sequence);
        prop_assert_eq!(live, self.tracks[ch].fates[index] == Fate::Live, "pending record and tracked fate disagree");
        let expected_ok =
            live && charge <= target.price && before.charged.checked_add(charge).is_some_and(|c| c <= before.ceiling);
        let result = self.verifier.commit_charge(&target, charge);
        let after = self.record(ch);
        match result {
            Ok(receipt) => {
                prop_assert!(expected_ok, "commit accepted unexpectedly: {receipt:?}");
                prop_assert_eq!(receipt.charged_cumulative, before.charged + charge);
                prop_assert_eq!(after.charged, before.charged + charge);
                prop_assert!(after.pending.is_none());
                let track = &mut self.tracks[ch];
                track.committed += charge;
                track.fates[index] = Fate::Committed;
            }
            Err(err) => {
                prop_assert!(!expected_ok, "commit rejected unexpectedly: {err}");
                prop_assert_eq!(&after, before, "rejected commit changed state");
            }
        }
        Ok(())
    }

    fn release(&mut self, ch: usize, latest: bool, back: usize, before: &ChannelRecord) -> Result<(), TestCaseError> {
        let Some(index) = self.tracks[ch].pick(latest, back) else {
            return Ok(());
        };
        let target = self.tracks[ch].accepted[index].clone();
        let live = before.pending.is_some_and(|p| p.sequence == target.sequence);
        let result = self.verifier.release(&target);
        let after = self.record(ch);
        match result {
            Ok(()) => {
                prop_assert!(live, "released an acceptance that was not pending");
                prop_assert_eq!(&after, &ChannelRecord { pending: None, ..before.clone() });
                self.tracks[ch].fates[index] = Fate::Released;
            }
            Err(err) => {
                prop_assert!(!live, "release of the pending acceptance failed: {err}");
                prop_assert_eq!(err.kind(), ErrorKind::StaleAcceptance);
                prop_assert_eq!(&after, before, "rejected release changed state");
            }
        }
        Ok(())
    }

    fn observe(
        &mut self,
        ch: usize,
        balance: Balance,
        claimed_delta: u16,
        before: &ChannelRecord,
    ) -> Result<(), TestCaseError> {
        // totalClaimed is drawn around `charged`; values above the ceiling model a
        // claim of a voucher this verifier never saw.
        let snapshot = OnchainSnapshot {
            balance: match balance {
                Balance::Unbounded => u128::MAX,
                Balance::Amount(amount) => u128::from(amount),
            },
            total_claimed: before.charged.saturating_add(u128::from(claimed_delta)),
        };
        let after = self.verifier.observe_onchain(&self.fixtures[ch].channel_id, snapshot).expect("observe");
        prop_assert!(after.total_claimed >= before.total_claimed);
        let track = &mut self.tracks[ch];
        track.observe_raises += after.ceiling - before.ceiling;
        track.charged_raises += after.charged - before.charged;
        if before.pending.is_some() && after.pending.is_none() {
            track.retire_live(Fate::ClearedByClaim);
        }
        Ok(())
    }

    fn check_invariants(&self, before: &[ChannelRecord], touched: Option<usize>) -> Result<(), TestCaseError> {
        for ch in 0..CHANNELS {
            let now = self.record(ch);
            let track = &self.tracks[ch];
            if touched != Some(ch) {
                prop_assert_eq!(&now, &before[ch], "operation changed another channel");
            }
            prop_assert!(now.charged <= now.ceiling, "charged {} > ceiling {}", now.charged, now.ceiling);
            prop_assert!(now.total_claimed <= now.ceiling);
            prop_assert!(now.ceiling >= before[ch].ceiling, "ceiling decreased");
            prop_assert_eq!(
                track.increments + track.observe_raises,
                now.ceiling,
                "increments do not sum to the ceiling"
            );
            prop_assert_eq!(track.committed + track.charged_raises, now.charged, "charges do not sum to charged");
            if let Some(voucher) = &now.voucher {
                prop_assert_eq!(voucher.max_claimable, now.ceiling);
            }
            // At most one uncommitted acceptance, and it is the stored one.
            let live: Vec<usize> = track.live().collect();
            prop_assert!(live.len() <= 1, "several live acceptances: {live:?}");
            prop_assert_eq!(
                live.first().map(|&i| track.accepted[i].sequence),
                now.pending.map(|p| p.sequence),
                "tracked live acceptance differs from the stored one"
            );
            // The live request can still be paid in full.
            if let Some(pending) = now.pending {
                prop_assert!(
                    now.charged.checked_add(pending.max_charge).is_some_and(|c| c <= now.ceiling),
                    "pending charge {} does not fit under the ceiling {} (charged {})",
                    pending.max_charge,
                    now.ceiling,
                    now.charged
                );
            }
        }
        Ok(())
    }

    /// Replays every accepted voucher once more. Below the ceiling they are always
    /// rejected; the top one is `channel_busy` while a charge is live, and
    /// otherwise follows the model.
    fn check_replays(&mut self) -> Result<(), TestCaseError> {
        for ch in 0..CHANNELS {
            for acceptance in self.tracks[ch].accepted.clone() {
                let before = self.record(ch);
                let payment = self.fixtures[ch].payment(acceptance.ceiling, acceptance.price, None);
                let result = self.verifier.check_at(&payment, &payment.accepted, self.now);
                if before.pending.is_some_and(|p| p.is_live(self.now)) {
                    prop_assert_eq!(result.map_err(|e| e.kind()).err(), Some(ErrorKind::ChannelBusy));
                } else if acceptance.ceiling < before.ceiling {
                    prop_assert!(result.is_err(), "stale voucher {} accepted", acceptance.ceiling);
                } else {
                    let expected =
                        model_accepts(self.check, &before, acceptance.ceiling, acceptance.price, None, self.now);
                    prop_assert_eq!(result.map_err(|e| e.kind()).err(), expected);
                }
            }
        }
        Ok(())
    }
}

fn run(check: CumulativeCheck, observe_first: Option<Balance>, ops: &[Op]) -> Result<(), TestCaseError> {
    let mut harness = Harness::new(check);
    if let Some(balance) = observe_first {
        for ch in 0..CHANNELS {
            harness.observe(ch, balance, 0, &ChannelRecord::default())?;
        }
    }
    for op in ops {
        let before = harness.records();
        let touched = match op {
            Op::Accept { ch, pick, price, deposit } => {
                harness.accept(*ch, pick, *price, *deposit, &before[*ch])?;
                Some(*ch)
            }
            Op::Commit { ch, latest, back, charge_permille } => {
                harness.commit(*ch, *latest, *back, *charge_permille, &before[*ch])?;
                Some(*ch)
            }
            Op::Release { ch, latest, back } => {
                harness.release(*ch, *latest, *back, &before[*ch])?;
                Some(*ch)
            }
            Op::Observe { ch, balance, claimed_delta } => {
                harness.observe(*ch, *balance, *claimed_delta, &before[*ch])?;
                Some(*ch)
            }
            Op::Advance(ms) => {
                harness.now += u64::from(*ms);
                None
            }
        };
        harness.check_invariants(&before, touched)?;
    }
    harness.check_replays()
}

fn initial_observation() -> impl Strategy<Value = Option<Balance>> {
    prop_oneof![1 => Just(None), 3 => balance().prop_map(Some)]
}

proptest! {
    #![proptest_config(ProptestConfig { max_shrink_iters: 2048, ..ProptestConfig::default() })]

    #[test]
    fn exact_policy_state_machine(first in initial_observation(), ops in prop::collection::vec(op(), 1..48)) {
        run(CumulativeCheck::Exact, first, &ops)?;
    }

    #[test]
    fn at_least_policy_state_machine(first in initial_observation(), ops in prop::collection::vec(op(), 1..48)) {
        run(CumulativeCheck::AtLeast, first, &ops)?;
    }
}

/// The defect the busy rule closes: the same top voucher presented again while
/// its charge is pending must not be accepted a second time.
#[test]
fn top_voucher_is_not_accepted_twice_while_pending() {
    for check in [CumulativeCheck::Exact, CumulativeCheck::AtLeast] {
        let mut fx = Fixture::new(0);
        let verifier =
            Verifier::new(VerifierConfig::new(CHAIN_ID).with_cumulative_check(check), InMemoryChannelStore::new());
        verifier
            .observe_onchain(&fx.channel_id, OnchainSnapshot { balance: 10_000, total_claimed: 0 })
            .expect("observe");
        let payment = fx.payment(100, 100, None);
        let now = 1_000;
        let first = verifier.accept_at(&payment, &payment.accepted, now).expect("first accept");
        for _ in 0..4 {
            let err = verifier.accept_at(&payment, &payment.accepted, now + 1).expect_err("second accept");
            assert_eq!(err.kind(), ErrorKind::ChannelBusy, "{check:?}");
            assert_eq!(err.reason(), "invalid_batch_settlement_evm_channel_busy");
        }
        verifier.commit_charge(&first, 100).expect("commit");
        let err = verifier.accept_at(&payment, &payment.accepted, now + 2).expect_err("replay after commit");
        assert_eq!(err.kind(), ErrorKind::Replay, "{check:?}");
        let record = verifier.channel(&fx.channel_id).expect("load").expect("record");
        assert_eq!((record.charged, record.ceiling), (100, 100));
    }
}

/// A reservation that was never committed or released lapses after the TTL; the
/// next request then takes its place and the old acceptance can no longer commit.
#[test]
fn abandoned_reservation_expires() {
    let mut fx = Fixture::new(0);
    let verifier = Verifier::new(VerifierConfig::new(CHAIN_ID), InMemoryChannelStore::new());
    verifier.observe_onchain(&fx.channel_id, OnchainSnapshot { balance: 10_000, total_claimed: 0 }).expect("observe");
    let payment = fx.payment(100, 100, None);
    let ttl = pending_ttl_ms(MAX_TIMEOUT_SECONDS);
    let first = verifier.accept_at(&payment, &payment.accepted, 0).expect("accept");
    assert_eq!(first.expires_at_ms, ttl);
    let busy = verifier.accept_at(&payment, &payment.accepted, ttl - 1).expect_err("still busy");
    assert_eq!(busy.kind(), ErrorKind::ChannelBusy);
    let second = verifier.accept_at(&payment, &payment.accepted, ttl).expect("lapsed");
    assert_eq!(second.increment, 0);
    assert_eq!(verifier.commit_charge(&first, 100).unwrap_err().kind(), ErrorKind::StaleAcceptance);
    verifier.commit_charge(&second, 100).expect("commit");
}

/// Concurrent accept/commit loops on two channels: every accepted request is
/// committed (no acceptance is overwritten while live), and `charged` equals the
/// number of served requests times the price.
#[test]
fn concurrent_writers_keep_invariants() {
    const PRICE: u128 = 10;
    let store = Arc::new(InMemoryChannelStore::new());
    let verifier = Arc::new(Verifier::new(
        VerifierConfig::new(CHAIN_ID).with_cumulative_check(CumulativeCheck::AtLeast),
        Arc::clone(&store),
    ));
    let mut fixtures = [Fixture::new(0), Fixture::new(1)];
    let mut vouchers = Vec::new();
    for (ch, fx) in fixtures.iter_mut().enumerate() {
        verifier
            .observe_onchain(&fx.channel_id, OnchainSnapshot { balance: u128::MAX, total_claimed: 0 })
            .expect("observe");
        vouchers.extend((1..=64u128).map(|i| (ch, fx.payment(i * 100, PRICE, None))));
    }
    let served: Vec<std::sync::atomic::AtomicU64> = (0..2).map(|_| std::sync::atomic::AtomicU64::new(0)).collect();

    std::thread::scope(|scope| {
        for worker in 0..4 {
            let verifier = Arc::clone(&verifier);
            let (vouchers, served) = (&vouchers, &served);
            scope.spawn(move || {
                for (i, (ch, payment)) in vouchers.iter().enumerate() {
                    if i % 4 != worker {
                        continue;
                    }
                    match verifier.accept(payment, &payment.accepted) {
                        Ok(acceptance) => {
                            verifier.commit_charge(&acceptance, PRICE).expect("a live acceptance always commits");
                            served[*ch].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        Err(err) => assert!(
                            matches!(
                                err.kind(),
                                ErrorKind::ChannelBusy
                                    | ErrorKind::CeilingDecreased
                                    | ErrorKind::Replay
                                    | ErrorKind::CumulativeAmountMismatch
                                    | ErrorKind::Conflict
                            ),
                            "unexpected rejection: {err}"
                        ),
                    }
                }
            });
        }
    });

    for (ch, fx) in fixtures.iter().enumerate() {
        let record = verifier.channel(&fx.channel_id).expect("load").expect("record");
        let served = u128::from(served[ch].load(std::sync::atomic::Ordering::SeqCst));
        assert!(served >= 1);
        assert_eq!(record.charged, served * PRICE, "channel {ch}: every served request is charged once");
        assert!(record.charged <= record.ceiling);
        assert!(record.ceiling <= 6400);
        assert!(record.pending.is_none());
        assert_eq!(u128::from(record.sequence), served);
    }
}

/// `requirements.amount` may be any uint256; bounds saturate instead of wrapping,
/// so a price no uint128 ceiling can cover is `ceiling_below_claimed`, as in Go.
#[test]
fn huge_price_saturates() {
    let mut fx = Fixture::new(0);
    let verifier = Verifier::new(VerifierConfig::new(CHAIN_ID), InMemoryChannelStore::new());
    verifier
        .observe_onchain(&fx.channel_id, OnchainSnapshot { balance: u128::MAX, total_claimed: 5 })
        .expect("observe");
    let mut payment = fx.payment(10, 0, None);
    payment.accepted.amount = U256::MAX.to_string();
    let err = verifier.accept_at(&payment, &payment.accepted, 0).expect_err("unpayable price");
    assert_eq!(err.kind(), ErrorKind::CeilingBelowClaimed);
    assert_eq!(verifier.channel(&fx.channel_id).expect("load").expect("record").sequence, 0);
}

/// Without an onchain observation the verifier fails closed, for vouchers and deposits.
#[test]
fn unobserved_channel_fails_closed() {
    let mut fx = Fixture::new(0);
    let verifier = Verifier::new(VerifierConfig::new(CHAIN_ID), InMemoryChannelStore::new());
    for deposit in [None, Some(1_000)] {
        let payment = fx.payment(100, 100, deposit);
        let err = verifier.accept(&payment, &payment.accepted).expect_err("no observation");
        assert_eq!(err.kind(), ErrorKind::ChannelStateUnknown);
        assert_eq!(err.reason(), "invalid_batch_settlement_evm_verification_state_unavailable");
    }
    assert!(verifier.channel(&fx.channel_id).expect("load").is_none());
}
