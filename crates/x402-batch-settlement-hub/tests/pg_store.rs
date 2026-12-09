//! Postgres integration: row locking across hub processes, `SKIP LOCKED` claim
//! batching, schema guards and the sender advisory lock.
//!
//! Runs when `HUB_TEST_DATABASE_URL` points at a Postgres the test may create
//! databases on (each test gets its own database); skipped otherwise.
#![allow(missing_docs, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_primitives::{B256, U256};
use sqlx::Connection;
use x402_batch_settlement_hub::store::HubStore;
use x402_batch_settlement_hub::store::pg::PgStore;
use x402_batch_settlement_hub::testkit::{Payer, TestEnv, anvil_key, local_params};

const CHAIN: u64 = 31_337;
const PRICE: u128 = 10_000;

/// A fresh database on the server of `HUB_TEST_DATABASE_URL`.
async fn fresh_db(tag: &str) -> Option<String> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        eprintln!("HUB_TEST_DATABASE_URL not set; skipping");
        return None;
    };
    let name = format!("hub_it_{tag}_{}", std::process::id());
    let mut conn = sqlx::PgConnection::connect(&url).await.expect("connect");
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
    let (base, _) = url.rsplit_once('/').expect("url with a database");
    Some(format!("{base}/{name}"))
}

async fn env(url: &str) -> (TestEnv, PgStore) {
    let store = PgStore::connect(url).await.expect("connect + migrate");
    let mut params = local_params(CHAIN);
    params.max_claims_per_tx = 2;
    let env = TestEnv::with_store(params, Arc::new(store.clone()));
    env.chain.set_auto_mine(true);
    (env, store)
}

async fn fund(env: &TestEnv, payer: &Payer, amount: u128, salt: u64) {
    let hub = &env.hub;
    let req = hub.requirements();
    env.chain.mint(payer.address(), amount);
    let ceiling = hub.record(&payer.channel_id(&req, CHAIN)).await.unwrap().map_or(0, |r| r.charged) + PRICE;
    let payload = payer.deposit_json(&req, CHAIN, ceiling, amount, U256::from(salt), hub.now_ms() / 1000 + 3_600);
    let payment = Payer::parse(payload);
    let acceptance = hub.accept(&payment).await.expect("accept deposit");
    let x402_batch_settlement::types::BatchSettlementPayload::Deposit(deposit) = &payment.payload else {
        unreachable!()
    };
    let config = hub.channel(&acceptance.channel_id).await.unwrap().unwrap().config;
    hub.execute_deposit(acceptance.channel_id, &config, &deposit.deposit).await.expect("deposit");
    hub.commit(&acceptance, PRICE).await.expect("commit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_on_one_channel_across_processes() {
    let Some(url) = fresh_db("conc").await else { return };
    let (env_a, _) = env(&url).await;
    let env_b = env_a.restart(); // second hub process: same database and chain
    let payer = Payer::new(anvil_key(4), B256::with_last_byte(1));
    fund(&env_a, &payer, 1_000_000, 1).await;
    let req = env_a.hub.requirements();
    let channel_id = payer.channel_id(&req, CHAIN);

    for round in 2..=11u128 {
        let payment = Payer::parse(payer.voucher_json(&req, CHAIN, PRICE * round));
        let mut tasks = Vec::new();
        for i in 0..16 {
            let hub = if i % 2 == 0 { Arc::clone(&env_a.hub) } else { Arc::clone(&env_b.hub) };
            let payment = payment.clone();
            tasks.push(tokio::spawn(async move { hub.accept(&payment).await.map(|a| (a, hub)) }));
        }
        let mut winners = Vec::new();
        for task in tasks {
            if let Ok(won) = task.await.unwrap() {
                winners.push(won);
            }
        }
        assert_eq!(winners.len(), 1, "exactly one acceptance per voucher (round {round})");
        let (acceptance, hub) = winners.pop().unwrap();
        hub.commit(&acceptance, PRICE).await.unwrap();
    }
    let record = env_a.hub.record(&channel_id).await.unwrap().unwrap();
    assert_eq!(record.charged, PRICE * 11);
    assert_eq!(record.ceiling, PRICE * 11);
    let vouchers = env_a.store.vouchers(&channel_id).await.unwrap();
    let committed: u128 = vouchers.iter().filter_map(|v| v.charge).sum();
    assert_eq!(committed, PRICE * 11);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_never_claim_a_channel_twice() {
    let Some(url) = fresh_db("claims").await else { return };
    let (env_a, store) = env(&url).await;
    let env_b = env_a.restart();
    let payers: Vec<Payer> = (0..7u8).map(|i| Payer::new(anvil_key(4), B256::with_last_byte(10 + i))).collect();
    for (i, payer) in payers.iter().enumerate() {
        fund(&env_a, payer, 100_000, 100 + i as u64).await;
    }
    env_a.chain.set_auto_mine(false);
    let (a, b) = tokio::join!(env_a.hub.claim(None, false), env_b.hub.claim(None, false));
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut seen: BTreeMap<B256, usize> = BTreeMap::new();
    for claim in a.claims.iter().chain(&b.claims) {
        assert!(claim.rows.len() <= 2, "max_claims_per_tx respected");
        for row in &claim.rows {
            *seen.entry(row.channel_id).or_default() += 1;
        }
    }
    assert_eq!(seen.len(), payers.len(), "every channel claimed: {seen:?}");
    assert!(seen.values().all(|n| *n == 1), "a channel in two claims: {seen:?}");

    env_a.chain.mine();
    env_a.hub.monitor_once(true).await.unwrap();
    env_a.chain.mine();
    env_a.hub.monitor_once(false).await.unwrap();
    for row in store.channels().await.unwrap() {
        assert_eq!(env_a.chain.channel(row.channel_id).1, row.record.charged);
        assert_eq!(row.record.total_claimed, row.record.charged);
        assert_eq!(row.claim_tx_id, None);
    }
}

#[tokio::test]
async fn schema_guards_and_sender_lock() {
    let Some(url) = fresh_db("guards").await else { return };
    let (env, store) = env(&url).await;
    // Migrations are idempotent.
    PgStore::connect(&url).await.expect("second migrate");
    let payer = Payer::new(anvil_key(5), B256::with_last_byte(3));
    fund(&env, &payer, 100_000, 7).await;
    let channel_id = payer.channel_id(&env.hub.requirements(), CHAIN);
    let pool = store.pool();

    let err = sqlx::query("UPDATE hub_channels SET charged = ceiling + 1 WHERE channel_id = $1")
        .bind(channel_id.as_slice())
        .execute(pool)
        .await
        .expect_err("charged > ceiling must be refused");
    assert!(err.to_string().contains("check"), "{err}");
    let err = sqlx::query("UPDATE hub_vouchers SET charge = 1 WHERE channel_id = $1")
        .bind(channel_id.as_slice())
        .execute(pool)
        .await
        .expect_err("committed charge is set once");
    assert!(err.to_string().contains("set once"), "{err}");
    let err = sqlx::query("DELETE FROM hub_vouchers").execute(pool).await.expect_err("append-only");
    assert!(err.to_string().contains("append-only"), "{err}");

    let sender = env.hub.sender_address();
    let lock = PgStore::try_sender_lock(&url, &sender).await.unwrap();
    assert!(lock.is_some());
    assert!(PgStore::try_sender_lock(&url, &sender).await.unwrap().is_none(), "second process refused");
    drop(lock);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(PgStore::try_sender_lock(&url, &sender).await.unwrap().is_some(), "released on disconnect");
}

#[tokio::test]
async fn rows_round_trip_like_mem_store() {
    let Some(url) = fresh_db("roundtrip").await else { return };
    let (pg_env, _) = env(&url).await;
    let mem_env = TestEnv::new(pg_env.hub.params().clone());
    mem_env.chain.set_auto_mine(true);
    let payer = Payer::new(anvil_key(4), B256::with_last_byte(9));
    for env in [&pg_env, &mem_env] {
        fund(env, &payer, 250_000, 1).await;
        let req = env.hub.requirements();
        let id = payer.channel_id(&req, CHAIN);
        for i in 2..=5u128 {
            let charged = env.hub.record(&id).await.unwrap().unwrap().charged;
            let payment = Payer::parse(payer.voucher_json(&req, CHAIN, charged + PRICE));
            let acceptance = env.hub.accept(&payment).await.unwrap();
            env.hub.commit(&acceptance, PRICE - i).await.unwrap();
        }
        env.hub.claim(None, true).await.unwrap();
    }
    let id = payer.channel_id(&pg_env.hub.requirements(), CHAIN);
    let mut pg = pg_env.store.channel(&id).await.unwrap().unwrap();
    let mut mem = mem_env.store.channel(&id).await.unwrap().unwrap();
    // Timestamps differ between the two runs; everything else must match.
    pg.onchain_synced_at_ms = None;
    mem.onchain_synced_at_ms = None;
    pg.last_request_at_ms = None;
    mem.last_request_at_ms = None;
    pg.record.pending = None;
    mem.record.pending = None;
    assert_eq!(format!("{pg:?}"), format!("{mem:?}"));
    let pg_v: Vec<_> = pg_env
        .store
        .vouchers(&id)
        .await
        .unwrap()
        .into_iter()
        .map(|v| (v.sequence, v.max_claimable, v.charge))
        .collect();
    let mem_v: Vec<_> = mem_env
        .store
        .vouchers(&id)
        .await
        .unwrap()
        .into_iter()
        .map(|v| (v.sequence, v.max_claimable, v.charge))
        .collect();
    assert_eq!(pg_v, mem_v);
}
