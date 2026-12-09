//! Facilitator API in the shape of the Go SDK `HTTPFacilitatorClient`, over
//! `MemStore` + `FakeChain`.
#![allow(missing_docs, clippy::too_many_lines)]

mod common;

use alloy::signers::SignerSync;
use alloy_primitives::{B256, U256};
use axum::http::StatusCode;
use serde_json::{Value, json};
use x402_batch_settlement::PaymentRequirements;
use x402_batch_settlement_hub::contracts::{IBatchSettlement, claim_batch_digest};
use x402_batch_settlement_hub::testkit::{Payer, TestEnv, anvil_key, local_params};

use common::{Routers, post_json, routers};

const CHAIN: u64 = 31_337;
const PRICE: u128 = 10_000;
const TOKEN: &str = "fac-token";

fn setup(token: Option<&str>) -> (TestEnv, Routers, Payer, PaymentRequirements) {
    let env = TestEnv::new(local_params(CHAIN));
    env.chain.set_auto_mine(true);
    let payer = Payer::new(anvil_key(5), B256::with_last_byte(1));
    env.chain.mint(payer.address(), 1_000_000);
    let requirements = env.hub.requirements();
    let r = routers(&env.hub, token);
    (env, r, payer, requirements)
}

fn request(payload: &Value, requirements: &PaymentRequirements) -> Value {
    json!({"x402Version": 2, "paymentPayload": payload, "paymentRequirements": requirements})
}

/// A `claim` settle payload for a voucher payload, signed by `authorizer` (or not).
fn claim_payload(voucher: &Value, total_claimed: u128, sign: bool) -> Value {
    let inner = &voucher["payload"];
    let config = inner["channelConfig"].clone();
    let max: u128 = inner["voucher"]["maxClaimableAmount"].as_str().unwrap().parse().unwrap();
    let signature = inner["voucher"]["signature"].as_str().unwrap().to_owned();
    let wire = |key: &str| config[key].as_str().unwrap().parse().unwrap();
    let claims = vec![IBatchSettlement::VoucherClaim {
        voucher: IBatchSettlement::Voucher {
            channel: IBatchSettlement::ChannelConfig {
                payer: wire("payer"),
                payerAuthorizer: wire("payerAuthorizer"),
                receiver: wire("receiver"),
                receiverAuthorizer: wire("receiverAuthorizer"),
                token: wire("token"),
                withdrawDelay: alloy_primitives::aliases::U40::from(config["withdrawDelay"].as_u64().unwrap()),
                salt: config["salt"].as_str().unwrap().parse().unwrap(),
            },
            maxClaimableAmount: max,
        },
        signature: alloy_primitives::hex::decode(&signature).unwrap().into(),
        totalClaimed: total_claimed,
    }];
    let digest = claim_batch_digest(&claims, CHAIN);
    let mut payload = json!({
        "type": "claim",
        "claims": [{
            "voucher": {"channel": config, "maxClaimableAmount": max.to_string()},
            "signature": signature,
            "totalClaimed": total_claimed.to_string(),
        }],
    });
    if sign {
        let sig = anvil_key(2).sign_hash_sync(&digest).unwrap();
        payload["claimAuthorizerSignature"] = json!(format!("0x{}", alloy_primitives::hex::encode(sig.as_bytes())));
    }
    json!({"x402Version": 2, "payload": payload, "accepted": voucher["accepted"]})
}

#[tokio::test]
async fn supported_lists_the_scheme_and_signer() {
    let (env, r, _, _) = setup(None);
    let reply = common::get(&r.public, "/supported", None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["kinds"][0]["scheme"], "batch-settlement");
    assert_eq!(reply.body["kinds"][0]["network"], "eip155:31337");
    assert_eq!(reply.body["kinds"][0]["x402Version"], 2);
    assert_eq!(reply.body["signers"]["eip155:*"][0], env.hub.sender_address().to_checksum(None));
}

#[tokio::test]
async fn verify_and_settle_deposit_voucher_claim_settle() {
    let (env, r, payer, req) = setup(Some(TOKEN));
    let channel_id = payer.channel_id(&req, CHAIN);
    let valid_before = env.hub.now_ms() / 1000 + 600;

    // Voucher before any deposit.
    let early = payer.voucher_json(&req, CHAIN, PRICE);
    let reply = post_json(&r.public, "/verify", &request(&early, &req), Some(TOKEN)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["isValid"], false);
    assert_eq!(reply.body["payer"], format!("{:#x}", payer.address()));

    // Deposit: verify, then settle.
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 50_000, U256::from(3), valid_before);
    let reply = post_json(&r.public, "/verify", &request(&deposit, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["isValid"], true, "{:?}", reply.body);
    assert_eq!(reply.body["extra"]["channelId"], format!("{channel_id:#x}"));
    assert_eq!(reply.body["extra"]["balance"], "0");
    let reply = post_json(&r.public, "/settle", &request(&deposit, &req), Some(TOKEN)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["success"], true, "{:?}", reply.body);
    assert_eq!(reply.body["amount"], "50000");
    assert_eq!(reply.body["network"], "eip155:31337");
    assert_eq!(reply.body["extra"]["channelState"]["balance"], "50000");
    assert_eq!(env.chain.channel(channel_id), (50_000, 0));

    // The same authorization again fails cleanly (nonce used / dedupe).
    let reply = post_json(&r.public, "/verify", &request(&deposit, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["isValid"], false);

    // Voucher within the balance.
    let voucher = payer.voucher_json(&req, CHAIN, 30_000);
    let reply = post_json(&r.public, "/verify", &request(&voucher, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["isValid"], true, "{:?}", reply.body);
    let over = payer.voucher_json(&req, CHAIN, 60_000);
    let reply = post_json(&r.public, "/verify", &request(&over, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["invalidReason"], "invalid_batch_settlement_evm_cumulative_exceeds_balance");

    // Claim without the authorizer signature: refused (the hub never signs relays).
    let unsigned = claim_payload(&voucher, 30_000, false);
    let reply = post_json(&r.public, "/settle", &request(&unsigned, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["success"], false);
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_authorizer_not_configured");

    // Signed claim: relayed.
    let signed = claim_payload(&voucher, 30_000, true);
    let reply = post_json(&r.public, "/settle", &request(&signed, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["success"], true, "{:?}", reply.body);
    assert!(reply.body["transaction"].as_str().unwrap().starts_with("0x"));
    assert_eq!(env.chain.channel(channel_id), (50_000, 30_000));

    // A claim over the ceiling reverts in simulation.
    let greedy = claim_payload(&voucher, 40_000, true);
    let reply = post_json(&r.public, "/settle", &request(&greedy, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["success"], false);
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_claim_simulation_failed");

    // Settle to the receiver.
    let receiver = req.pay_to.clone();
    let settle = json!({"x402Version": 2, "payload": {"type": "settle", "receiver": receiver, "token": req.asset}, "accepted": req});
    let before = env.chain.balance_of(env.hub.params().receiver);
    let reply = post_json(&r.public, "/settle", &request(&settle, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["success"], true, "{:?}", reply.body);
    assert_eq!(reply.body["amount"], "30000");
    assert_eq!(env.chain.balance_of(env.hub.params().receiver) - before, U256::from(30_000));

    // Nothing left to settle: refused without a transaction (as the Go facilitator).
    let sends = env.chain.sends();
    let reply = post_json(&r.public, "/settle", &request(&settle, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["success"], false);
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_nothing_to_settle");
    let stranger = json!({"x402Version": 2, "payload": {"type": "settle",
        "receiver": "0x00000000000000000000000000000000deadbeef", "token": req.asset}, "accepted": req});
    let reply = post_json(&r.public, "/settle", &request(&stranger, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_nothing_to_settle");
    assert_eq!(env.chain.sends(), sends, "no transaction for an empty settle");

    // Refund (and anything else) is not offered.
    let refund = json!({"x402Version": 2, "payload": {"type": "refund"}, "accepted": req});
    let reply = post_json(&r.public, "/settle", &request(&refund, &req), Some(TOKEN)).await;
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_unknown_settle_action");
}

#[tokio::test]
async fn bad_bodies_and_tokens() {
    let (_, r, payer, req) = setup(Some("fac-token"));
    let voucher = payer.voucher_json(&req, CHAIN, PRICE);
    let reply = post_json(&r.public, "/verify", &request(&voucher, &req), None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = post_json(&r.public, "/verify", &json!({"nope": 1}), Some("fac-token")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = post_json(&r.public, "/settle", &json!("x"), Some("fac-token")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = post_json(&r.public, "/verify", &request(&voucher, &req), Some("fac-token")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["isValid"], false);

    let mut other = req.clone();
    other.network = "eip155:1".into();
    let reply = post_json(&r.public, "/settle", &request(&voucher, &other), Some("fac-token")).await;
    assert_eq!(reply.body["success"], false);
}

#[tokio::test]
async fn verify_and_settle_are_off_without_a_token() {
    // HUB_FACILITATOR_TOKEN unset: /settle would sign and pay gas for anyone.
    let (env, r, payer, req) = setup(None);
    let settle = json!({"x402Version": 2, "payload": {"type": "settle", "receiver": req.pay_to, "token": req.asset}, "accepted": req});
    for token in [None, Some("anything")] {
        let reply = post_json(&r.public, "/settle", &request(&settle, &req), token).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        let voucher = payer.voucher_json(&req, CHAIN, PRICE);
        let reply = post_json(&r.public, "/verify", &request(&voucher, &req), token).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(env.chain.sends(), 0);
    assert_eq!(common::get(&r.public, "/supported", None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn claim_with_out_of_range_withdraw_delay_is_refused() {
    // uint40 overflow in an unauthenticated body used to panic the handler.
    let (env, r, payer, req) = setup(Some(TOKEN));
    let voucher = payer.voucher_json(&req, CHAIN, PRICE);
    let mut payload = claim_payload(&voucher, PRICE, true);
    payload["payload"]["claims"][0]["voucher"]["channel"]["withdrawDelay"] = json!(1u64 << 41);
    let reply = post_json(&r.public, "/settle", &request(&payload, &req), Some(TOKEN)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["success"], false);
    assert_eq!(reply.body["errorReason"], "invalid_batch_settlement_evm_claim_payload");
    assert_eq!(env.chain.sends(), 0);
}

#[tokio::test]
async fn deposit_settle_retry_returns_the_stored_transaction() {
    let mut params = local_params(CHAIN);
    params.receipt_timeout = std::time::Duration::from_millis(200);
    let env = TestEnv::new(params);
    env.chain.set_auto_mine(false);
    let r = routers(&env.hub, Some(TOKEN));
    let req = env.hub.requirements();
    let payer = Payer::new(anvil_key(5), B256::with_last_byte(7));
    env.chain.mint(payer.address(), 1_000_000);
    let deposit = payer.deposit_json(&req, CHAIN, PRICE, 50_000, U256::from(9), env.hub.now_ms() / 1000 + 600);
    let first = post_json(&r.public, "/settle", &request(&deposit, &req), Some(TOKEN)).await;
    assert_eq!(first.body["success"], false);
    assert_eq!(first.body["errorReason"], "settlement_pending");
    env.chain.mine();
    let id = payer.channel_id(&req, CHAIN);
    assert_eq!(env.chain.channel(id), (50_000, 0));
    // The retry carries the same authorization, whose nonce is used now.
    let retry = post_json(&r.public, "/settle", &request(&deposit, &req), Some(TOKEN)).await;
    assert_eq!(retry.body["success"], true, "{:?}", retry.body);
    assert_eq!(retry.body["transaction"], first.body["transaction"]);
    assert_eq!(retry.body["extra"]["channelState"]["balance"], "50000");
    let deposits = env.store.txs(Some(x402_batch_settlement_hub::store::TxKind::Deposit)).await.unwrap();
    assert_eq!(deposits.len(), 1, "one deposit transaction");
}
