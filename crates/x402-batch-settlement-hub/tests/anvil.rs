//! End to end on anvil with the real `x402BatchSettlement` and
//! `ERC3009DepositCollector` at their canonical CREATE2 addresses (deployed by
//! `deploy/deploy.sh`, see `make it-anvil`) and a real Postgres.
//!
//! deposit → 100 vouchers through the HTTP seller (hub restart in the middle) →
//! one claim prepared, hub crash before broadcast, boot recovery sends it →
//! onchain `totalClaimed` == Σ charges; then a top-up, more vouchers, an admin
//! claim and a facilitator `settle`.
//!
//! Runs when `HUB_IT_RPC_URL` and `HUB_IT_DATABASE_URL` are set; skipped otherwise.
#![allow(missing_docs, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolEvent};
use axum::http::StatusCode;
use serde_json::json;
use sqlx::Connection;
use x402_batch_settlement_hub::chain::alloy::AlloyChain;
use x402_batch_settlement_hub::chain::{ChainClient, read_channel, token_balance};
use x402_batch_settlement_hub::claim::Prepared;
use x402_batch_settlement_hub::clock::SystemClock;
use x402_batch_settlement_hub::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement, IToken};
use x402_batch_settlement_hub::hub::Hub;
use x402_batch_settlement_hub::startup::check_contract_code;
use x402_batch_settlement_hub::store::pg::PgStore;
use x402_batch_settlement_hub::store::{HubStore, TxKind, TxStatus};
use x402_batch_settlement_hub::testkit::{LOCAL_TOKEN, Payer, anvil_key, local_params};
use x402_batch_settlement_hub::txs::sign_call;

use common::{ADMIN_TOKEN, pay, post_json, routers};

const PRICE: u128 = 10_000;
const FACILITATOR_TOKEN: &str = "it-facilitator-token";

alloy_sol_types::sol! {
    struct WithdrawConfig {
        address payer; address payerAuthorizer; address receiver; address receiverAuthorizer;
        address token; uint40 withdrawDelay; bytes32 salt;
    }
    function initiateWithdraw(WithdrawConfig config, uint128 amount) external;
    function finalizeWithdraw(WithdrawConfig config) external;
}

struct Setup {
    rpc: String,
    store: PgStore,
    chain_id: u64,
    _serial: tokio::sync::MutexGuard<'static, ()>,
}

/// The tests share anvil accounts (mint owner, payers, hub sender, whose nonce
/// each test's database tracks on its own): one test at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn setup(tag: &str) -> Option<Setup> {
    let (Ok(rpc), Ok(db)) = (std::env::var("HUB_IT_RPC_URL"), std::env::var("HUB_IT_DATABASE_URL")) else {
        eprintln!("HUB_IT_RPC_URL / HUB_IT_DATABASE_URL not set; skipping the anvil test");
        return None;
    };
    let serial = SERIAL.lock().await;
    // Own database per run, so reruns against a long-lived Postgres are clean.
    let name = format!("hub_anvil_{tag}_{}", std::process::id());
    let mut conn = sqlx::PgConnection::connect(&db).await.expect("postgres");
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
    let (base, _) = db.rsplit_once('/').unwrap();
    let store = PgStore::connect(&format!("{base}/{name}")).await.expect("migrate");
    let chain = AlloyChain::new(&rpc).unwrap();
    let chain_id = chain.chain_id().await.expect("eth_chainId");
    Some(Setup { rpc, store, chain_id, _serial: serial })
}

fn hub(setup: &Setup) -> Arc<Hub> {
    let mut params = local_params(setup.chain_id);
    params.receipt_timeout = Duration::from_secs(30);
    params.receipt_poll = Duration::from_millis(50);
    Arc::new(Hub::new(
        params,
        Arc::new(setup.store.clone()),
        Arc::new(AlloyChain::new(&setup.rpc).unwrap()),
        Arc::new(SystemClock),
        anvil_key(1),
        anvil_key(2),
    ))
}

/// anvil account #0 (the `MockUSDC3009` owner) mints test tokens to the payer.
async fn mint(chain: &AlloyChain, payer: &Payer, amount: u128) {
    let key = anvil_key(0);
    let data: Bytes = IToken::mintCall { to: payer.address(), value: U256::from(amount) }.abi_encode().into();
    let nonce = chain.nonce(key.address(), true).await.unwrap();
    let fees = chain.fees().await.unwrap();
    let (raw, hash) =
        sign_call(&key, chain.chain_id().await.unwrap(), nonce, 200_000, fees, LOCAL_TOKEN, data).unwrap();
    chain.send_raw(raw).await.unwrap();
    for _ in 0..200 {
        if let Some(receipt) = chain.receipt(hash).await.unwrap() {
            assert!(receipt.success, "mint reverted");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("mint not mined");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposit_vouchers_restart_one_claim_on_anvil() {
    let Some(setup) = setup("restart").await else { return };
    let chain = AlloyChain::new(&setup.rpc).unwrap();
    check_contract_code(&chain, setup.chain_id).await.expect("canonical contract code at the canonical addresses");
    // The same code is not this deployment on another chain id (its EIP-712 domain).
    assert!(check_contract_code(&chain, setup.chain_id + 1).await.is_err());

    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let payer = Payer::new(anvil_key(4), B256::from(U256::from(unique)));
    mint(&chain, &payer, 3_000_000).await;

    let mut hub_a = hub(&setup);
    let req = hub_a.requirements();
    let channel_id = payer.channel_id(&req, setup.chain_id);
    let valid_before = SystemClock.now_secs() + 3_600;

    // Deposit 1 000 000 with the first voucher.
    let r = routers(&hub_a, None);
    let deposit = payer.deposit_json(&req, setup.chain_id, PRICE, 1_000_000, U256::from(unique), valid_before);
    let reply = pay(&r.public, "item", Some(&deposit)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let state = read_channel(&chain, channel_id).await.unwrap();
    assert_eq!((state.balance, state.total_claimed), (1_000_000, 0));

    // 99 more vouchers; the hub restarts after the 50th request.
    let mut r = r;
    for i in 2..=100u128 {
        if i == 51 {
            drop(r);
            hub_a = hub(&setup);
            hub_a.recover().await.unwrap();
            r = routers(&hub_a, None);
        }
        let voucher = payer.voucher_json(&req, setup.chain_id, PRICE * i);
        let reply = pay(&r.public, "item", Some(&voucher)).await;
        assert_eq!(reply.status, StatusCode::OK, "voucher {i}: {:?}", reply.body);
    }
    let charged = hub_a.record(&channel_id).await.unwrap().unwrap().charged;
    assert_eq!(charged, 100 * PRICE);

    // Prepare the claim, crash before broadcast; boot recovery sends it.
    let mut skipped = Vec::new();
    let Prepared::Claim(tx, rows) =
        hub_a.prepare_claim(Some(&[channel_id]), &mut Vec::new(), &mut skipped).await.unwrap()
    else {
        panic!("claimable");
    };
    assert_eq!(rows.len(), 1);
    drop(hub_a);
    let hub_b = hub(&setup);
    let report = hub_b.recover().await.unwrap();
    assert_eq!((report.rebroadcast, report.settled, report.failed), (1, 1, 0), "sent at boot and mined: {report:?}");
    let settled = hub_b.wait_tx(tx.id, Duration::from_secs(30)).await.unwrap().unwrap();
    assert_eq!(settled.status, TxStatus::Mined);
    let state = read_channel(&chain, channel_id).await.unwrap();
    assert_eq!(state.total_claimed, 100 * PRICE, "onchain totalClaimed == Σ charges");
    let receipt = chain.receipt(settled.tx_hash).await.unwrap().unwrap();
    let claimed: Vec<_> =
        receipt.logs.iter().filter_map(|log| IBatchSettlement::Claimed::decode_log(log).ok()).collect();
    assert_eq!(claimed.len(), 1);
    assert_eq!(
        (claimed[0].channelId, claimed[0].claimAmount, claimed[0].newTotalClaimed),
        (channel_id, 1_000_000, 1_000_000)
    );
    // One claim transaction for 100 vouchers.
    let claims = setup.store.txs(Some(TxKind::Claim)).await.unwrap();
    assert_eq!(claims.len(), 1);
    let row = hub_b.channel(&channel_id).await.unwrap().unwrap();
    assert_eq!((row.record.total_claimed, row.claim_target, row.claim_tx_id), (1_000_000, 1_000_000, None));

    // Top-up deposit, five more vouchers, admin claim.
    let r = routers(&hub_b, Some(FACILITATOR_TOKEN));
    let topup = payer.deposit_json(&req, setup.chain_id, 101 * PRICE, 500_000, U256::from(unique + 1), valid_before);
    let reply = pay(&r.public, "item", Some(&topup)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    for i in 102..=105u128 {
        let reply = pay(&r.public, "item", Some(&payer.voucher_json(&req, setup.chain_id, PRICE * i))).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    }
    let reply =
        post_json(&r.admin, "/admin/claim", &json!({"channelIds": [channel_id], "wait": true}), Some(ADMIN_TOKEN))
            .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["claims"][0]["status"], "mined", "{:?}", reply.body);
    let state = read_channel(&chain, channel_id).await.unwrap();
    assert_eq!((state.balance, state.total_claimed), (1_500_000, 1_050_000));

    // Facilitator settle: claimed funds move to the receiver.
    let receiver = hub_b.params().receiver;
    let before = token_balance(&chain, LOCAL_TOKEN, receiver).await.unwrap();
    let settle = json!({"x402Version": 2, "payload": {"type": "settle", "receiver": req.pay_to, "token": req.asset}, "accepted": req});
    let reply = post_json(
        &r.public,
        "/settle",
        &json!({"x402Version": 2, "paymentPayload": settle, "paymentRequirements": req}),
        Some(FACILITATOR_TOKEN),
    )
    .await;
    assert_eq!(reply.body["success"], true, "{:?}", reply.body);
    let after = token_balance(&chain, LOCAL_TOKEN, receiver).await.unwrap();
    let moved: u128 = reply.body["amount"].as_str().unwrap().parse().unwrap();
    assert!(moved >= 1_050_000, "settled {moved}");
    assert_eq!(after - before, U256::from(moved));
    assert!(
        receipt_has::<IBatchSettlement::Settled>(&chain, reply.body["transaction"].as_str().unwrap()).await,
        "Settled event"
    );
    let _ = BATCH_SETTLEMENT_ADDRESS;
}

async fn receipt_has<E: SolEvent>(chain: &AlloyChain, hash: &str) -> bool {
    let receipt = chain.receipt(hash.parse().unwrap()).await.unwrap().unwrap();
    receipt.logs.iter().any(|log| E::decode_log(log).is_ok())
}

trait NowSecs {
    fn now_secs(&self) -> u64;
}

impl NowSecs for SystemClock {
    fn now_secs(&self) -> u64 {
        x402_batch_settlement::unix_now_ms() / 1000
    }
}

/// Sends a call from `key` and waits for its receipt; returns success.
async fn send_from(
    chain: &AlloyChain,
    key: &alloy::signers::local::PrivateKeySigner,
    to: alloy_primitives::Address,
    data: Bytes,
) -> bool {
    let nonce = chain.nonce(key.address(), true).await.unwrap();
    let fees = chain.fees().await.unwrap();
    let (raw, hash) = sign_call(key, chain.chain_id().await.unwrap(), nonce, 500_000, fees, to, data).unwrap();
    chain.send_raw(raw).await.unwrap();
    for _ in 0..200 {
        if let Some(receipt) = chain.receipt(hash).await.unwrap() {
            return receipt.success;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not mined");
}

fn withdraw_config(payer: &Payer, req: &x402_batch_settlement::PaymentRequirements) -> WithdrawConfig {
    let c = x402_batch_settlement_hub::contracts::to_contract_config(&payer.config(req));
    WithdrawConfig {
        payer: c.payer,
        payerAuthorizer: c.payerAuthorizer,
        receiver: c.receiver,
        receiverAuthorizer: c.receiverAuthorizer,
        token: c.token,
        withdrawDelay: c.withdrawDelay,
        salt: c.salt,
    }
}

/// A timed withdrawal on the real contract: the hub claims at once, accepts
/// vouchers only up to what stays after `finalizeWithdraw`, claims those too, and
/// a channel whose withdrawal finalized does not block the other channels' claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_withdrawal_on_anvil() {
    let Some(setup) = setup("withdraw").await else { return };
    let chain = AlloyChain::new(&setup.rpc).unwrap();
    // The withdraw delay is skipped with evm_increaseTime; the snapshot is reverted
    // at the end so a long-lived anvil's clock does not drift ahead of real time
    // (deposit authorizations are valid for an hour of real time).
    let rpc = alloy::rpc::client::RpcClient::new_http(setup.rpc.parse().unwrap());
    let snapshot: serde_json::Value = rpc.request("evm_snapshot", ()).await.unwrap();
    let hub = hub(&setup);
    let req = hub.requirements();
    let r = routers(&hub, None);
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let a = Payer::new(anvil_key(4), B256::from(U256::from(unique + 100)));
    let b = Payer::new(anvil_key(5), B256::from(U256::from(unique + 101)));
    let valid_before = SystemClock.now_secs() + 3_600;
    for (i, payer) in [&a, &b].into_iter().enumerate() {
        mint(&chain, payer, 1_000_000).await;
        let nonce = U256::from(unique + 200 + i as u128);
        let deposit = payer.deposit_json(&req, setup.chain_id, PRICE, 100_000, nonce, valid_before);
        let reply = pay(&r.public, "item", Some(&deposit)).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        for k in 2..=3u128 {
            let reply = pay(&r.public, "item", Some(&payer.voucher_json(&req, setup.chain_id, PRICE * k))).await;
            assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        }
    }
    let (ida, idb) = (a.channel_id(&req, setup.chain_id), b.channel_id(&req, setup.chain_id));

    // A withdraws 60 000 of 100 000; the watcher claims A's 30 000 at once.
    let data: Bytes = initiateWithdrawCall { config: withdraw_config(&a, &req), amount: 60_000 }.abi_encode().into();
    assert!(send_from(&chain, &anvil_key(4), BATCH_SETTLEMENT_ADDRESS, data).await, "initiateWithdraw");
    let from = chain.block_number().await.unwrap().saturating_sub(5);
    let (cursor, hits) = hub.watch_withdrawals(Some(from)).await.unwrap();
    assert!(hits.contains(&ida), "{hits:?}");
    let claim = setup.store.txs(Some(TxKind::Claim)).await.unwrap().into_iter().last().expect("claim");
    hub.wait_tx(claim.id, Duration::from_secs(30)).await.unwrap();
    assert_eq!(read_channel(&chain, ida).await.unwrap().total_claimed, 3 * PRICE);

    // During the window: up to max(100k − 60k, claimed) = 40 000.
    let reply = pay(&r.public, "item", Some(&a.voucher_json(&req, setup.chain_id, 4 * PRICE))).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let reply = pay(&r.public, "item", Some(&a.voucher_json(&req, setup.chain_id, 5 * PRICE))).await;
    assert_eq!(reply.status, StatusCode::PAYMENT_REQUIRED, "{:?}", reply.body);
    let (_, hits) = hub.watch_withdrawals(Some(cursor)).await.unwrap();
    assert!(hits.contains(&ida));
    let claim = setup.store.txs(Some(TxKind::Claim)).await.unwrap().into_iter().last().expect("claim");
    hub.wait_tx(claim.id, Duration::from_secs(30)).await.unwrap();
    assert_eq!(read_channel(&chain, ida).await.unwrap().total_claimed, 4 * PRICE);

    // B pays more; then A's withdrawal finalizes before the next claim.
    let reply = pay(&r.public, "item", Some(&b.voucher_json(&req, setup.chain_id, 4 * PRICE))).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let _: serde_json::Value = rpc.request("evm_increaseTime", (1_000u64,)).await.unwrap();
    let _: serde_json::Value = rpc.request("evm_mine", ()).await.unwrap();
    let data: Bytes = finalizeWithdrawCall { config: withdraw_config(&a, &req) }.abi_encode().into();
    assert!(send_from(&chain, &anvil_key(4), BATCH_SETTLEMENT_ADDRESS, data).await, "finalizeWithdraw");
    let state = read_channel(&chain, ida).await.unwrap();
    assert_eq!((state.balance, state.total_claimed), (4 * PRICE, 4 * PRICE), "every A charge was claimed");

    let report = hub.claim(None, true).await.unwrap();
    assert_eq!(report.claims.len(), 1, "{report:?}");
    assert_eq!(report.claims[0].status, TxStatus::Mined);
    assert_eq!(read_channel(&chain, idb).await.unwrap().total_claimed, 4 * PRICE);
    let reverted: bool = rpc.request("evm_revert", (snapshot,)).await.unwrap();
    assert!(reverted, "evm_revert");
}
