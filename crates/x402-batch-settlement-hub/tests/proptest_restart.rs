//! Restart-safety state machine (R2 contract §4.9).
//!
//! Random sequences of payments, commits, releases, claim prepare / broadcast /
//! mine steps, node transaction loss, hub crashes and boots run against a hub on
//! `FakeChain` and a store (`MemStore` always; `PgStore` when
//! `HUB_TEST_DATABASE_URL` is set). After every step:
//!
//! * `charged ≤ ceiling`, `claim_target ≤ charged` for every channel;
//! * chain `totalClaimed ≤ charged ≤ ceiling` (nothing is claimed past what was
//!   served, nor past the signed ceiling);
//! * at most one open claim transaction per channel;
//! * Σ committed charges in `hub_vouchers` == `charged` (no lost voucher).
//!
//! After a final boot and drain: chain `totalClaimed == charged` and
//! Σ `Claimed.claimAmount` == `charged` for every channel (no double claim,
//! nothing left unclaimed).
#![allow(missing_docs, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use alloy_primitives::{B256, U256};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use x402_batch_settlement::Acceptance;
use x402_batch_settlement_hub::claim::Prepared;
use x402_batch_settlement_hub::store::mem::MemStore;
use x402_batch_settlement_hub::store::pg::PgStore;
use x402_batch_settlement_hub::store::{HubStore, TxKind, TxRow};
use x402_batch_settlement_hub::testkit::{Payer, TestEnv, anvil_key, local_params};

const CHAIN: u64 = 31_337;
const PRICE: u128 = 10_000;
const CHANNELS: usize = 2;

#[derive(Debug, Clone)]
enum Action {
    /// Deposit + voucher through the hub; `crash` drops the acceptance after the
    /// deposit landed and before the charge commit.
    Deposit { ch: usize, amount: u128, crash: bool },
    /// Accept the next voucher (`charged + price`) for a channel.
    Accept { ch: usize },
    /// Commit a held acceptance with `charge ≤ price`.
    Commit { idx: usize, charge: u128 },
    /// Release a held acceptance.
    Release { idx: usize },
    /// Drop the hub process (acceptances and unsent claims in memory are lost);
    /// optionally the node also forgets its pool.
    Crash { drop_pool: bool },
    /// Boot recovery.
    Boot,
    /// Prepare one claim transaction (signed, stored, not sent).
    ClaimPrepare,
    /// Broadcast the claims prepared by this process.
    Broadcast,
    /// Mine the pool.
    Mine,
    /// One monitor pass (apply receipts).
    Monitor,
    /// Advance time past the reservation TTL and the mirror staleness.
    LapseTime,
}

fn action() -> impl Strategy<Value = Action> {
    let ch = 0..CHANNELS;
    prop_oneof![
        2 => (ch.clone(), 1u128..=5, any::<bool>()).prop_map(|(ch, k, crash)| Action::Deposit { ch, amount: k * 2 * PRICE, crash }),
        6 => ch.prop_map(|ch| Action::Accept { ch }),
        6 => (0usize..4, 0u128..=PRICE).prop_map(|(idx, charge)| Action::Commit { idx, charge }),
        1 => (0usize..4).prop_map(|idx| Action::Release { idx }),
        2 => any::<bool>().prop_map(|drop_pool| Action::Crash { drop_pool }),
        2 => Just(Action::Boot),
        3 => Just(Action::ClaimPrepare),
        3 => Just(Action::Broadcast),
        3 => Just(Action::Mine),
        2 => Just(Action::Monitor),
        1 => Just(Action::LapseTime),
    ]
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap())
}

struct Model {
    env: TestEnv,
    payers: Vec<Payer>,
    held: Vec<Acceptance>,
    prepared: Vec<TxRow>,
    salt: u64,
}

fn params() -> x402_batch_settlement_hub::HubParams {
    let mut params = local_params(CHAIN);
    params.receipt_timeout = Duration::from_millis(30);
    params.receipt_poll = Duration::from_millis(5);
    params.max_claims_per_tx = 1; // several claim txs in flight at once
    params
}

impl Model {
    fn new(store: Arc<dyn HubStore>) -> Self {
        let env = TestEnv::with_store(params(), store);
        let payers: Vec<Payer> = (0..CHANNELS)
            .map(|i| Payer::new(anvil_key(4 + i), B256::with_last_byte(u8::try_from(i).unwrap() + 1)))
            .collect();
        for payer in &payers {
            env.chain.mint(payer.address(), 10_000_000);
        }
        Self { env, payers, held: Vec::new(), prepared: Vec::new(), salt: 0 }
    }

    fn channel_id(&self, ch: usize) -> B256 {
        self.payers[ch].channel_id(&self.env.hub.requirements(), CHAIN)
    }

    async fn next_ceiling(&self, ch: usize) -> u128 {
        let record = self.env.hub.record(&self.channel_id(ch)).await.unwrap();
        record.map_or(0, |r| r.charged) + PRICE
    }

    async fn step(&mut self, action: &Action) {
        let hub = Arc::clone(&self.env.hub);
        let req = hub.requirements();
        match *action {
            Action::Deposit { ch, amount, crash } => {
                self.salt += 1;
                let ceiling = self.next_ceiling(ch).await;
                let valid_before = hub.now_ms() / 1000 + 30 * 86_400;
                let payload =
                    self.payers[ch].deposit_json(&req, CHAIN, ceiling, amount, U256::from(self.salt), valid_before);
                let payment = Payer::parse(payload);
                let Ok(acceptance) = hub.accept(&payment).await else { return };
                let x402_batch_settlement::types::BatchSettlementPayload::Deposit(deposit) = &payment.payload else {
                    unreachable!()
                };
                let config = hub.channel(&acceptance.channel_id).await.unwrap().unwrap().config;
                self.env.chain.set_auto_mine(true);
                let outcome = hub.execute_deposit(acceptance.channel_id, &config, &deposit.deposit).await;
                self.env.chain.set_auto_mine(false);
                match outcome {
                    Ok(_) if crash => self.crash(false),
                    Ok(_) => {
                        let _ = hub.commit(&acceptance, PRICE).await;
                    }
                    Err(_) => {
                        let _ = hub.release(&acceptance).await;
                    }
                }
            }
            Action::Accept { ch } => {
                let ceiling = self.next_ceiling(ch).await;
                let payment = Payer::parse(self.payers[ch].voucher_json(&req, CHAIN, ceiling));
                // `channel_busy` while another acceptance is held is expected.
                if let Ok(acceptance) = hub.accept(&payment).await {
                    self.held.push(acceptance);
                }
            }
            Action::Commit { idx, charge } => {
                if !self.held.is_empty() {
                    let acceptance = self.held.remove(idx % self.held.len());
                    let _ = hub.commit(&acceptance, charge).await;
                }
            }
            Action::Release { idx } => {
                if !self.held.is_empty() {
                    let acceptance = self.held.remove(idx % self.held.len());
                    hub.release(&acceptance).await.unwrap();
                }
            }
            Action::Crash { drop_pool } => self.crash(drop_pool),
            Action::Boot => {
                hub.recover().await.unwrap();
            }
            Action::ClaimPrepare => {
                let mut skipped = Vec::new();
                if let Ok(Prepared::Claim(tx, _)) = hub.prepare_claim(None, &mut Vec::new(), &mut skipped).await {
                    self.prepared.push(*tx);
                }
            }
            Action::Broadcast => {
                for tx in std::mem::take(&mut self.prepared) {
                    let _ = hub.broadcast(&tx).await;
                }
            }
            Action::Mine => {
                self.env.chain.mine();
            }
            Action::Monitor => {
                hub.monitor_once(false).await.unwrap();
            }
            Action::LapseTime => {
                self.env.clock.advance_ms(601_000);
                self.env.chain.advance_time(601);
            }
        }
    }

    fn crash(&mut self, drop_pool: bool) {
        self.held.clear();
        self.prepared.clear();
        if drop_pool {
            self.env.chain.drop_pool();
        }
        self.env = self.env.restart();
    }

    async fn check(&self) -> Result<(), TestCaseError> {
        let store = &self.env.store;
        let rows = store.channels().await.unwrap();
        for row in &rows {
            let record = &row.record;
            prop_assert!(record.charged <= record.ceiling, "charged {} > ceiling {}", record.charged, record.ceiling);
            prop_assert!(row.claim_target <= record.charged);
            let (_, onchain_claimed) = self.env.chain.channel(row.channel_id);
            prop_assert!(onchain_claimed <= record.charged, "onchain {onchain_claimed} > charged {}", record.charged);
            prop_assert!(onchain_claimed <= record.ceiling);
            let committed: u128 = store.vouchers(&row.channel_id).await.unwrap().iter().filter_map(|v| v.charge).sum();
            prop_assert_eq!(committed, record.charged, "lost or phantom voucher on {}", row.channel_id);
        }
        let mut in_flight: BTreeMap<B256, usize> = BTreeMap::new();
        for tx in store.txs(Some(TxKind::Claim)).await.unwrap().iter().filter(|tx| tx.status.is_open()) {
            for claim in store.claim_rows(tx.id).await.unwrap() {
                *in_flight.entry(claim.channel_id).or_default() += 1;
            }
        }
        prop_assert!(in_flight.values().all(|n| *n <= 1), "two open claims for a channel: {in_flight:?}");
        Ok(())
    }

    async fn drain(&mut self) -> Result<(), TestCaseError> {
        self.crash(false);
        self.env.hub.recover().await.unwrap();
        for _ in 0..50 {
            self.env.hub.claim(None, false).await.unwrap();
            self.env.chain.mine();
            self.env.hub.monitor_once(true).await.unwrap();
            self.env.chain.mine();
            self.env.hub.monitor_once(false).await.unwrap();
            let open = self.env.store.txs(None).await.unwrap().iter().any(|tx| tx.status.is_open());
            let rows = self.env.store.channels().await.unwrap();
            let pending = rows.iter().any(|row| self.env.chain.channel(row.channel_id).1 < row.record.charged);
            if !open && !pending {
                break;
            }
        }
        let events = self.env.chain.claimed_events();
        for row in self.env.store.channels().await.unwrap() {
            let (_, onchain_claimed) = self.env.chain.channel(row.channel_id);
            prop_assert_eq!(onchain_claimed, row.record.charged, "unclaimed or over-claimed {}", row.channel_id);
            let summed: u128 = events.iter().filter(|e| e.0 == row.channel_id).map(|e| e.1).sum();
            prop_assert_eq!(summed, row.record.charged, "Σ claimAmount != charged on {}", row.channel_id);
            prop_assert_eq!(row.record.total_claimed, row.record.charged, "mirror not updated");
        }
        Ok(())
    }
}

async fn run_case(store: Arc<dyn HubStore>, actions: &[Action]) -> Result<(), TestCaseError> {
    let mut model = Model::new(store);
    // Start with funded channels so most sequences do real work.
    for ch in 0..CHANNELS {
        model.step(&Action::Deposit { ch, amount: 10 * PRICE, crash: false }).await;
    }
    model.check().await?;
    for action in actions {
        model.step(action).await;
        model.check().await?;
    }
    model.drain().await
}

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn run(default_cases: u32, make_store: &dyn Fn() -> Arc<dyn HubStore>) {
    let mut runner =
        TestRunner::new(Config { cases: cases(default_cases), failure_persistence: None, ..Config::default() });
    runner
        .run(&proptest::collection::vec(action(), 1..60), |actions| {
            runtime().block_on(run_case(make_store(), &actions))
        })
        .unwrap();
}

#[test]
fn restart_state_machine_mem_store() {
    run(128, &|| Arc::new(MemStore::new()));
}

#[test]
fn restart_state_machine_pg_store() {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        eprintln!("HUB_TEST_DATABASE_URL not set; skipping the PgStore variant");
        return;
    };
    let store = runtime().block_on(PgStore::connect(&url)).expect("connect");
    run(16, &|| {
        runtime().block_on(store.truncate_all()).expect("truncate");
        Arc::new(store.clone())
    });
}
