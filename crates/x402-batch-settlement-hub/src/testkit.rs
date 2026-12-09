//! Test helpers: a payer that builds payloads like the Go SDK client, the anvil
//! development keys, and a hub over [`MemStore`] + [`FakeChain`].
//!
//! Public so integration tests and downstream harnesses can share it; it holds only
//! well-known test keys.

use std::sync::Arc;
use std::time::Duration;

use alloy::signers::SignerSync;
use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::{Address, B256, U256, aliases::U40};
use alloy_sol_types::SolStruct;
use serde_json::{Value, json};
use x402_batch_settlement::eip712::{self, ChannelConfig as SolChannelConfig};
use x402_batch_settlement::{PaymentPayload, PaymentRequirements};

use crate::chain::fake::{FakeChain, FakeChainConfig};
use crate::clock::ManualClock;
use crate::config::HubParams;
use crate::contracts::{
    BATCH_SETTLEMENT_ADDRESS, ERC3009_COLLECTOR_ADDRESS, ReceiveWithAuthorization, erc3009_deposit_nonce, token_domain,
};
use crate::hub::Hub;
use crate::store::HubStore;
use crate::store::mem::MemStore;

/// anvil's default development keys (mnemonic "test test … junk"), accounts #0–#5.
pub const ANVIL_KEYS: [&str; 6] = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
];

/// anvil account `index` as a signer.
///
/// # Panics
///
/// `index > 5`.
pub fn anvil_key(index: usize) -> PrivateKeySigner {
    ANVIL_KEYS[index].parse().expect("anvil key")
}

/// The local test token address (first CREATE of anvil account #0).
pub const LOCAL_TOKEN: Address = alloy_primitives::address!("0x5FbDB2315678afecb367f032d93F642f64180aa3");

/// Hub parameters for the local chain (anvil roles of the R2 contract §3.2).
pub fn local_params(chain_id: u64) -> HubParams {
    HubParams {
        chain_id,
        token: LOCAL_TOKEN,
        token_name: "USDC".to_owned(),
        token_version: "2".to_owned(),
        receiver: anvil_key(3).address(),
        price: 10_000,
        min_deposit: 100_000,
        withdraw_delay: 900,
        max_timeout_seconds: 300,
        charge_bps: 10_000,
        claim_threshold: 0,
        max_claims_per_tx: 100,
        onchain_stale: Duration::from_secs(30),
        public_url: Some("http://127.0.0.1:8402".to_owned()),
        receipt_timeout: Duration::from_secs(20),
        receipt_poll: Duration::from_millis(20),
    }
}

/// A payer that builds `deposit` and `voucher` payloads like the Go SDK client.
#[derive(Debug, Clone)]
pub struct Payer {
    /// Wallet (also the payer authorizer).
    pub key: PrivateKeySigner,
    /// Channel salt.
    pub salt: B256,
}

impl Payer {
    /// A payer with `key` and channel salt `salt`.
    pub const fn new(key: PrivateKeySigner, salt: B256) -> Self {
        Self { key, salt }
    }

    /// Payer address.
    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// Channel config for `requirements` (Go `BuildChannelConfig`).
    ///
    /// # Panics
    ///
    /// Malformed requirements.
    pub fn config(&self, requirements: &PaymentRequirements) -> SolChannelConfig {
        let extra = requirements.extra.as_ref().expect("extra");
        SolChannelConfig {
            payer: self.address(),
            payerAuthorizer: self.address(),
            receiver: requirements.pay_to.parse().expect("payTo"),
            receiverAuthorizer: extra["receiverAuthorizer"]
                .as_str()
                .expect("receiverAuthorizer")
                .parse()
                .expect("addr"),
            token: requirements.asset.parse().expect("asset"),
            withdrawDelay: U40::from(extra["withdrawDelay"].as_u64().expect("withdrawDelay")),
            salt: self.salt,
        }
    }

    /// Channel id under `chain_id`.
    pub fn channel_id(&self, requirements: &PaymentRequirements, chain_id: u64) -> B256 {
        eip712::channel_id(&self.config(requirements), &eip712::domain(chain_id, BATCH_SETTLEMENT_ADDRESS))
    }

    fn wire_config(config: &SolChannelConfig) -> Value {
        json!({
            "payer": config.payer.to_checksum(None),
            "payerAuthorizer": config.payerAuthorizer.to_checksum(None),
            "receiver": config.receiver.to_checksum(None),
            "receiverAuthorizer": config.receiverAuthorizer.to_checksum(None),
            "token": config.token.to_checksum(None),
            "withdrawDelay": config.withdrawDelay.to::<u64>(),
            "salt": format!("{:#x}", config.salt),
        })
    }

    fn voucher(&self, channel_id: B256, max_claimable: u128, chain_id: u64) -> Value {
        let digest =
            eip712::voucher_digest(channel_id, max_claimable, &eip712::domain(chain_id, BATCH_SETTLEMENT_ADDRESS));
        let signature = self.key.sign_hash_sync(&digest).expect("sign voucher");
        json!({
            "channelId": format!("{channel_id:#x}"),
            "maxClaimableAmount": max_claimable.to_string(),
            "signature": format!("0x{}", alloy_primitives::hex::encode(signature.as_bytes())),
        })
    }

    fn envelope(requirements: &PaymentRequirements, payload: &Value) -> Value {
        json!({
            "x402Version": 2,
            "payload": payload,
            "accepted": requirements,
            "resource": {"url": "http://127.0.0.1:8402/paid/item", "mimeType": "application/json"},
        })
    }

    /// `voucher` payload JSON for cumulative ceiling `max_claimable`.
    pub fn voucher_json(&self, requirements: &PaymentRequirements, chain_id: u64, max_claimable: u128) -> Value {
        let config = self.config(requirements);
        let channel_id = self.channel_id(requirements, chain_id);
        Self::envelope(
            requirements,
            &json!({
                "type": "voucher",
                "channelConfig": Self::wire_config(&config),
                "voucher": self.voucher(channel_id, max_claimable, chain_id),
            }),
        )
    }

    /// `deposit` payload JSON: ERC-3009 `ReceiveWithAuthorization` to the collector
    /// (`validAfter = 0`, nonce from `deposit_salt`) plus a voucher.
    ///
    /// # Panics
    ///
    /// Requirements without `extra.name` / `extra.version`.
    #[allow(clippy::too_many_arguments)]
    pub fn deposit_json(
        &self,
        requirements: &PaymentRequirements,
        chain_id: u64,
        max_claimable: u128,
        amount: u128,
        deposit_salt: U256,
        valid_before: u64,
    ) -> Value {
        let config = self.config(requirements);
        let channel_id = self.channel_id(requirements, chain_id);
        let extra = requirements.extra.as_ref().expect("extra");
        let domain = token_domain(
            extra["name"].as_str().expect("name"),
            extra["version"].as_str().expect("version"),
            chain_id,
            config.token,
        );
        let digest = ReceiveWithAuthorization {
            from: self.address(),
            to: ERC3009_COLLECTOR_ADDRESS,
            value: U256::from(amount),
            validAfter: U256::ZERO,
            validBefore: U256::from(valid_before),
            nonce: erc3009_deposit_nonce(channel_id, deposit_salt),
        }
        .eip712_signing_hash(&domain);
        let signature = self.key.sign_hash_sync(&digest).expect("sign authorization");
        Self::envelope(
            requirements,
            &json!({
                "type": "deposit",
                "channelConfig": Self::wire_config(&config),
                "voucher": self.voucher(channel_id, max_claimable, chain_id),
                "deposit": {
                    "amount": amount.to_string(),
                    "authorization": {"erc3009Authorization": {
                        "validAfter": "0",
                        "validBefore": valid_before.to_string(),
                        "salt": format!("{deposit_salt:#066x}"),
                        "signature": format!("0x{}", alloy_primitives::hex::encode(signature.as_bytes())),
                    }},
                },
            }),
        )
    }

    /// Parses a payload built by this payer.
    ///
    /// # Panics
    ///
    /// Never for payloads built here.
    pub fn parse(value: Value) -> PaymentPayload {
        PaymentPayload::from_json_value(value).expect("payload decodes")
    }
}

/// A hub over in-memory state with a manual clock.
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct TestEnv {
    /// The hub.
    pub hub: Arc<Hub>,
    /// The chain.
    pub chain: Arc<FakeChain>,
    /// The store.
    pub store: Arc<dyn HubStore>,
    /// The clock (Unix ms).
    pub clock: Arc<ManualClock>,
}

impl TestEnv {
    /// Hub on a [`FakeChain`] (chain id 31337) and a fresh [`MemStore`].
    pub fn new(params: HubParams) -> Self {
        Self::with_store(params, Arc::new(MemStore::new()))
    }

    /// Hub on a [`FakeChain`] and `store`.
    pub fn with_store(params: HubParams, store: Arc<dyn HubStore>) -> Self {
        let now_s = x402_batch_settlement::unix_now_ms() / 1000;
        let chain = Arc::new(FakeChain::new(FakeChainConfig {
            chain_id: params.chain_id,
            token: params.token,
            token_name: params.token_name.clone(),
            token_version: params.token_version.clone(),
            timestamp: now_s,
        }));
        let clock = Arc::new(ManualClock::new(now_s * 1000));
        let hub =
            Arc::new(Hub::new(params, Arc::clone(&store), chain.clone(), clock.clone(), anvil_key(1), anvil_key(2)));
        Self { hub, chain, store, clock }
    }

    /// A new hub process over the same store, chain and clock (a restart).
    #[must_use]
    pub fn restart(&self) -> Self {
        let hub = Arc::new(Hub::new(
            self.hub.params().clone(),
            Arc::clone(&self.store),
            self.chain.clone(),
            self.clock.clone(),
            anvil_key(1),
            anvil_key(2),
        ));
        Self { hub, chain: self.chain.clone(), store: Arc::clone(&self.store), clock: self.clock.clone() }
    }
}
