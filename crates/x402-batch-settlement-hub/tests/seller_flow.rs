//! Seller flow over `MemStore` + `FakeChain`: 402 → deposit → vouchers → corrective
//! 402 → batched claim → restart.
#![allow(missing_docs, clippy::too_many_lines)]

mod common;

use alloy_primitives::{B256, U256};
use axum::http::StatusCode;
use serde_json::json;
use x402_batch_settlement::PaymentRequirements;
use x402_batch_settlement_hub::testkit::{Payer, TestEnv, anvil_key, local_params};

use common::{ADMIN_TOKEN, get, pay, post_json, routers};

const CHAIN: u64 = 31_337;
const PRICE: u128 = 10_000;

fn setup() -> (TestEnv, Payer, PaymentRequirements) {
    let env = TestEnv::new(local_params(CHAIN));
    env.chain.set_auto_mine(true);
    let payer = Payer::new(anvil_key(4), B256::with_last_byte(7));
    env.chain.mint(payer.address(), 1_000_000);
    let requirements = env.hub.requirements();
    (env, payer, requirements)
}

fn valid_before(env: &TestEnv) -> u64 {
    env.hub.now_ms() / 1000 + 3_600
}

#[tokio::test]
async fn no_payment_returns_402_with_batch_settlement_requirements() {
    let (env, _, _) = setup();
    let r = routers(&env.hub, None);
    let reply = pay(&r.public, "weather", None).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(reply.payment_required.as_ref(), Some(&reply.body), "header and body carry the same document");
    let accepts = &reply.body["accepts"][0];
    assert_eq!(accepts["scheme"], "batch-settlement");
    assert_eq!(accepts["network"], "eip155:31337");
    assert_eq!(accepts["amount"], "10000");
    assert_eq!(accepts["extra"]["receiverAuthorizer"], anvil_key(2).address().to_checksum(None));
    assert_eq!(accepts["extra"]["withdrawDelay"], 900);
    assert_eq!(reply.body["resource"]["url"], "http://127.0.0.1:8402/paid/weather");
    assert!(accepts["extra"].get("channelState").is_none());

    let garbage = get(&r.public, "/healthz", None).await;
    assert_eq!(garbage.status, StatusCode::OK);
    assert_eq!(get(&r.public, "/readyz", None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn deposit_vouchers_corrective_claim_and_restart() {
    let (env, payer, req) = setup();
    let r = routers(&env.hub, None);
    let channel_id = payer.channel_id(&req, CHAIN);

    // Deposit + first voucher.
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 100_000, U256::from(1), valid_before(&env));
    let reply = pay(&r.public, "item", Some(&deposit)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let settle = reply.payment_response.expect("PAYMENT-RESPONSE");
    assert_eq!(settle["success"], true);
    assert_eq!(settle["amount"], "100000");
    assert!(settle["transaction"].as_str().unwrap().starts_with("0x"));
    assert_eq!(settle["extra"]["chargedAmount"], "10000");
    assert_eq!(settle["extra"]["channelState"]["chargedCumulativeAmount"], "10000");
    assert_eq!(settle["extra"]["channelState"]["balance"], "100000");
    assert_eq!(env.chain.channel(channel_id), (100_000, 0));

    // Nine vouchers.
    for i in 2..=10u128 {
        let voucher = payer.voucher_json(&req, CHAIN, PRICE * i);
        let reply = pay(&r.public, "item", Some(&voucher)).await;
        assert_eq!(reply.status, StatusCode::OK, "voucher {i}: {:?}", reply.body);
        let settle = reply.payment_response.unwrap();
        assert_eq!(settle["extra"]["channelState"]["chargedCumulativeAmount"], (PRICE * i).to_string());
    }

    // Replay of the last voucher: corrective 402 with the channel and voucher state.
    let resent = payer.voucher_json(&req, CHAIN, PRICE * 10);
    let reply = pay(&r.public, "item", Some(&resent)).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(reply.body["error"], "invalid_batch_settlement_evm_cumulative_amount_mismatch");
    let extra = &reply.body["accepts"][0]["extra"];
    assert_eq!(extra["channelState"]["chargedCumulativeAmount"], "100000");
    assert_eq!(extra["voucherState"]["signedMaxClaimable"], "100000");

    // Over the balance.
    let over = payer.voucher_json(&req, CHAIN, PRICE * 11);
    let reply = pay(&r.public, "item", Some(&over)).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(reply.body["error"], "invalid_batch_settlement_evm_cumulative_exceeds_balance");

    // Admin claim: one transaction, totalClaimed = charged.
    let unauthorized = post_json(&r.admin, "/admin/claim", &json!({}), None).await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    let reply = post_json(&r.admin, "/admin/claim", &json!({"wait": true}), Some(ADMIN_TOKEN)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let claims = reply.body["claims"].as_array().unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0]["status"], "mined");
    assert_eq!(env.chain.channel(channel_id), (100_000, 100_000));
    assert_eq!(env.chain.claimed_events(), vec![(channel_id, 100_000, 100_000)]);

    // Nothing left: a second claim is a no-op.
    let reply = post_json(&r.admin, "/admin/claim", &json!({"wait": true}), Some(ADMIN_TOKEN)).await;
    assert_eq!(reply.body["claims"].as_array().unwrap().len(), 0);

    // Admin reads.
    let channels = get(&r.admin, "/admin/channels", Some(ADMIN_TOKEN)).await;
    assert_eq!(channels.body[0]["charged"], "100000");
    assert_eq!(channels.body[0]["onchainTotalClaimed"], "100000");
    let txs = get(&r.admin, "/admin/txs?kind=claim", Some(ADMIN_TOKEN)).await;
    assert_eq!(txs.body.as_array().unwrap().len(), 1);
    assert_eq!(txs.body[0]["rows"][0]["totalClaimed"], "100000");
    let bad = get(&r.admin, "/admin/txs?kind=nope", Some(ADMIN_TOKEN)).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // Restart: state survives; a top-up deposit continues the channel.
    let env2 = env.restart();
    env2.hub.recover().await.unwrap();
    let r2 = routers(&env2.hub, None);
    let topup = payer.deposit_json(&req, CHAIN, PRICE * 11, 50_000, U256::from(2), valid_before(&env2));
    let reply = pay(&r2.public, "item", Some(&topup)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(env2.chain.channel(channel_id), (150_000, 100_000));
    let reply = post_json(&r2.admin, "/admin/claim", &json!({"wait": true}), Some(ADMIN_TOKEN)).await;
    assert_eq!(reply.body["claims"][0]["status"], "mined");
    assert_eq!(env2.chain.channel(channel_id), (150_000, 110_000));
    let total: u128 = env2.chain.claimed_events().iter().map(|e| e.1).sum();
    assert_eq!(total, 110_000);
}

#[tokio::test]
async fn reused_deposit_authorization_is_not_sent_twice() {
    let (env, payer, req) = setup();
    let r = routers(&env.hub, None);
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 100_000, U256::from(9), valid_before(&env));
    assert_eq!(pay(&r.public, "a", Some(&deposit)).await.status, StatusCode::OK);
    let sends = env.chain.sends();
    // Same payload again: same voucher ceiling → mismatch, and no second deposit tx.
    let reply = pay(&r.public, "a", Some(&deposit)).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(env.chain.sends(), sends);
    assert_eq!(env.chain.channel(payer.channel_id(&req, CHAIN)).0, 100_000);
}

#[tokio::test]
async fn malformed_and_foreign_payments_are_rejected() {
    let (env, payer, req) = setup();
    let r = routers(&env.hub, None);
    let reply = common::send(
        &r.public,
        axum::http::Request::get("/paid/x").header("payment-signature", "!!!").body(axum::body::Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);

    // A voucher for a channel with no deposit.
    let voucher = payer.voucher_json(&req, CHAIN, PRICE);
    let reply = pay(&r.public, "x", Some(&voucher)).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_ne!(reply.body["error"], "");

    // Wrong network in `accepted`.
    let mut wrong = payer.voucher_json(&req, CHAIN, PRICE);
    wrong["accepted"]["network"] = json!("eip155:1");
    let reply = pay(&r.public, "x", Some(&wrong)).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
}

#[tokio::test]
async fn busy_channel_and_lapsed_reservation() {
    let (env, payer, req) = setup();
    let r = routers(&env.hub, None);
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 100_000, U256::from(5), valid_before(&env));
    assert_eq!(pay(&r.public, "a", Some(&deposit)).await.status, StatusCode::OK);

    // A request in flight holds the channel (tx A done, tx B not yet).
    let held = env.hub.accept(&Payer::parse(payer.voucher_json(&req, CHAIN, 2 * PRICE))).await.unwrap();
    let reply = pay(&r.public, "a", Some(&payer.voucher_json(&req, CHAIN, 2 * PRICE))).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(reply.body["error"], "invalid_batch_settlement_evm_channel_busy");

    // The process dies before tx B; after the reservation lapses the same voucher
    // is accepted again, and the lapsed acceptance can no longer commit.
    let env2 = env.restart();
    env2.clock.advance_ms(601_000);
    let r2 = routers(&env2.hub, None);
    let reply = pay(&r2.public, "a", Some(&payer.voucher_json(&req, CHAIN, 2 * PRICE))).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert!(env.hub.commit(&held, PRICE).await.is_err(), "stale acceptance must not commit");
    let record = env2.hub.record(&payer.channel_id(&req, CHAIN)).await.unwrap().unwrap();
    assert_eq!(record.charged, 2 * PRICE);
}

#[tokio::test]
async fn withdraw_initiated_triggers_an_immediate_claim() {
    use alloy_sol_types::SolEvent;
    use x402_batch_settlement_hub::chain::fake::batch_log;
    use x402_batch_settlement_hub::contracts::IBatchSettlement;

    let (env, payer, req) = setup();
    let r = routers(&env.hub, None);
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 100_000, U256::from(6), valid_before(&env));
    assert_eq!(pay(&r.public, "w", Some(&deposit)).await.status, StatusCode::OK);
    assert_eq!(pay(&r.public, "w", Some(&payer.voucher_json(&req, CHAIN, 2 * PRICE))).await.status, StatusCode::OK);
    let channel_id = payer.channel_id(&req, CHAIN);

    let (cursor, hits) = env.hub.watch_withdrawals(None).await.unwrap();
    assert_eq!(hits, Vec::<B256>::new());
    let finalize_after = 1_900_000_000u64;
    let event = IBatchSettlement::WithdrawInitiated {
        channelId: channel_id,
        amount: 100_000,
        finalizeAfter: alloy_primitives::aliases::U40::from(finalize_after),
    };
    env.chain.push_log(batch_log(event.encode_log_data()));
    let (_, hits) = env.hub.watch_withdrawals(Some(cursor)).await.unwrap();
    assert_eq!(hits, vec![channel_id]);
    let row = env.hub.channel(&channel_id).await.unwrap().unwrap();
    assert_eq!(row.withdraw_requested_at, finalize_after - 900);
    // The claim went out at once (auto-mined here).
    env.hub.monitor_once(false).await.unwrap();
    assert_eq!(env.chain.channel(channel_id).1, 2 * PRICE);
}
