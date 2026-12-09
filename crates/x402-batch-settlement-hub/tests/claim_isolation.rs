//! R2 review regressions over `MemStore` + `FakeChain`: one reverting channel does
//! not block a claim batch, charges during a timed withdrawal stay claimable, and a
//! reorged claim is re-sent.
#![allow(missing_docs, clippy::too_many_lines)]

mod common;

use std::sync::Arc;

use alloy_primitives::{B256, U256};
use axum::http::StatusCode;
use sqlx::Connection;
use x402_batch_settlement_hub::store::pg::PgStore;
use x402_batch_settlement_hub::store::{TxKind, TxStatus};
use x402_batch_settlement_hub::testkit::{Payer, TestEnv, anvil_key, local_params};

use common::{Routers, pay, routers};

const CHAIN: u64 = 31_337;
const PRICE: u128 = 10_000;
const DEPOSIT: u128 = 100_000;

/// The hub on `MemStore`, and on a fresh Postgres database when
/// `HUB_TEST_DATABASE_URL` is set (`make it-pg`).
async fn envs(tag: &str) -> Vec<TestEnv> {
    let mut envs = vec![TestEnv::new(local_params(CHAIN))];
    if let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") {
        let name = format!("hub_iso_{tag}_{}", std::process::id());
        let mut conn = sqlx::PgConnection::connect(&url).await.expect("connect");
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
        let (base, _) = url.rsplit_once('/').expect("url with a database");
        let store = PgStore::connect(&format!("{base}/{name}")).await.expect("connect + migrate");
        envs.push(TestEnv::with_store(local_params(CHAIN), Arc::new(store)));
    }
    envs
}

/// Deposit `DEPOSIT` and pay three requests (charged 30 000).
async fn open(env: &TestEnv, r: &Routers, payer: &Payer, nonce: u64) {
    let req = env.hub.requirements();
    env.chain.mint(payer.address(), 1_000_000);
    let valid_before = env.hub.now_ms() / 1000 + 3_600;
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, DEPOSIT, U256::from(nonce), valid_before);
    assert_eq!(pay(&r.public, "x", Some(&deposit)).await.status, StatusCode::OK);
    for i in 2..=3u128 {
        let voucher = payer.voucher_json(&req, CHAIN, PRICE * i);
        assert_eq!(pay(&r.public, "x", Some(&voucher)).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_withdrawn_channel_does_not_block_the_batch() {
    for env in envs("poison").await {
        a_withdrawn_channel_does_not_block_the_batch_on(env).await;
    }
}

async fn a_withdrawn_channel_does_not_block_the_batch_on(env: TestEnv) {
    env.chain.set_auto_mine(true);
    let req = env.hub.requirements();
    let r = routers(&env.hub, None);
    let mut payers = [
        Payer::new(anvil_key(4), B256::with_last_byte(7)),
        Payer::new(anvil_key(5), B256::with_last_byte(9)),
        Payer::new(anvil_key(4), B256::with_last_byte(11)),
    ];
    // The withdrawing payer has the lowest channel id: first row of the batch.
    payers.sort_by_key(|p| p.channel_id(&req, CHAIN));
    for (i, payer) in payers.iter().enumerate() {
        open(&env, &r, payer, 1 + i as u64).await;
    }
    let withdrawn = payers[0].channel_id(&req, CHAIN);
    // Its timed withdrawal finalizes before the hub claims (the hub missed it).
    env.chain.initiate_withdraw(withdrawn, DEPOSIT, 900);
    assert_eq!(env.chain.finalize_withdraw(withdrawn, payers[0].address()), DEPOSIT);

    let report = env.hub.claim(None, true).await.expect("claim");
    assert_eq!(report.claims.len(), 1, "{report:?}");
    assert_eq!(report.claims[0].status, TxStatus::Mined);
    assert_eq!(report.claims[0].rows.len(), 2);
    assert_eq!(report.skipped.len(), 1, "{report:?}");
    assert_eq!(report.skipped[0].channel_id, withdrawn);
    assert!(report.skipped[0].reason.starts_with("claim_simulation_reverted"), "{report:?}");
    for payer in &payers[1..] {
        assert_eq!(env.chain.channel(payer.channel_id(&req, CHAIN)), (DEPOSIT, 3 * PRICE));
    }
    // The refused row's mirror was re-read: later runs skip it without simulating.
    let row = env.store.channel(&withdrawn).await.unwrap().unwrap();
    assert_eq!(row.record.balance, Some(0));
    let again = env.hub.claim(None, true).await.expect("claim again");
    assert_eq!(again.claims.len(), 0, "{again:?}");
    assert_eq!(again.skipped[0].reason, "charged_exceeds_balance");
}

#[tokio::test]
async fn charges_during_a_withdrawal_stay_claimable() {
    for env in envs("withdraw").await {
        charges_during_a_withdrawal_stay_claimable_on(env).await;
    }
}

async fn charges_during_a_withdrawal_stay_claimable_on(env: TestEnv) {
    env.chain.set_auto_mine(true);
    let req = env.hub.requirements();
    let r = routers(&env.hub, None);
    let payer = Payer::new(anvil_key(4), B256::with_last_byte(7));
    open(&env, &r, &payer, 1).await;
    let id = payer.channel_id(&req, CHAIN);

    // The payer starts withdrawing 60 000 of the 100 000 escrow.
    env.chain.initiate_withdraw(id, 60_000, 900);
    let (cursor, hits) = env.hub.watch_withdrawals(None).await.unwrap();
    assert_eq!(hits, vec![id]);
    env.hub.monitor_once(false).await.unwrap();
    assert_eq!(env.chain.channel(id), (DEPOSIT, 3 * PRICE), "claimed at once");
    let row = env.store.channel(&id).await.unwrap().unwrap();
    assert_eq!(row.withdraw_amount, 60_000);

    // Only what stays after finalizeWithdraw is spendable: max(100k − 60k, claimed).
    let fourth = payer.voucher_json(&req, CHAIN, 4 * PRICE);
    assert_eq!(pay(&r.public, "x", Some(&fourth)).await.status, StatusCode::OK);
    let fifth = payer.voucher_json(&req, CHAIN, 5 * PRICE);
    assert_eq!(pay(&r.public, "x", Some(&fifth)).await.status, StatusCode::PAYMENT_REQUIRED);

    // The next pass claims the charge made during the window.
    let (_, hits) = env.hub.watch_withdrawals(Some(cursor)).await.unwrap();
    assert_eq!(hits, vec![id]);
    env.hub.monitor_once(false).await.unwrap();
    assert_eq!(env.chain.channel(id), (DEPOSIT, 4 * PRICE));

    assert_eq!(env.chain.finalize_withdraw(id, payer.address()), 60_000);
    assert_eq!(env.chain.channel(id), (4 * PRICE, 4 * PRICE), "every charge was claimed");
    let record = env.hub.record(&id).await.unwrap().unwrap();
    assert_eq!(record.charged, 4 * PRICE);
}

#[tokio::test]
async fn a_reorged_claim_is_sent_again_and_finalized() {
    for env in envs("reorg").await {
        a_reorged_claim_is_sent_again_and_finalized_on(env).await;
    }
}

async fn a_reorged_claim_is_sent_again_and_finalized_on(env: TestEnv) {
    env.chain.set_auto_mine(true);
    env.chain.set_finality_depth(1_000);
    let req = env.hub.requirements();
    let r = routers(&env.hub, None);
    let payer = Payer::new(anvil_key(4), B256::with_last_byte(7));
    open(&env, &r, &payer, 1).await;
    let id = payer.channel_id(&req, CHAIN);
    let before_claim = env.chain.snapshot();

    let report = env.hub.claim(None, true).await.unwrap();
    assert_eq!(report.claims[0].status, TxStatus::Mined);
    assert_eq!(env.chain.channel(id), (DEPOSIT, 3 * PRICE));
    assert_eq!(env.hub.finality_once().await.unwrap(), (0, 0), "not final yet");

    // Reorg: the claim's block is gone.
    env.chain.revert(before_claim);
    assert_eq!(env.chain.channel(id), (DEPOSIT, 0));
    let (_, reorged) = env.hub.finality_once().await.unwrap();
    assert_eq!(reorged, 1);
    assert_eq!(env.chain.channel(id), (DEPOSIT, 3 * PRICE), "re-sent and mined again");
    let claim = env.store.txs(Some(TxKind::Claim)).await.unwrap().remove(0);
    assert_eq!(claim.status, TxStatus::Mined);
    let row = env.store.channel(&id).await.unwrap().unwrap();
    assert_eq!(row.record.total_claimed, 3 * PRICE);
    assert_eq!(row.claim_tx_id, None);

    env.chain.set_finality_depth(0);
    let (finalized, _) = env.hub.finality_once().await.unwrap();
    assert!(finalized >= 1);
    let claim = env.store.txs(Some(TxKind::Claim)).await.unwrap().remove(0);
    assert_eq!(claim.status, TxStatus::Finalized);
}
