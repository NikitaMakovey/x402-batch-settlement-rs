//! Environment configuration (`HUB_*`, see the README and the R2 contract §4.2).

use std::net::SocketAddr;
use std::time::Duration;

use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::Address;

use crate::error::HubError;

/// Business parameters of a hub, independent of how it is deployed.
#[derive(Debug, Clone)]
pub struct HubParams {
    /// EVM chain id (`HUB_CHAIN_ID`).
    pub chain_id: u64,
    /// ERC-20 asset (`HUB_TOKEN_ADDRESS`).
    pub token: Address,
    /// Token EIP-712 `name` (`HUB_TOKEN_NAME`).
    pub token_name: String,
    /// Token EIP-712 `version` (`HUB_TOKEN_VERSION`).
    pub token_version: String,
    /// `payTo` and `ChannelConfig.receiver` (`HUB_RECEIVER_ADDRESS`).
    pub receiver: Address,
    /// `requirements.amount` of every paid resource (`HUB_PRICE`).
    pub price: u128,
    /// `extra.minDeposit` hint (`HUB_MIN_DEPOSIT`).
    pub min_deposit: u128,
    /// `extra.withdrawDelay` (`HUB_WITHDRAW_DELAY`).
    pub withdraw_delay: u64,
    /// `maxTimeoutSeconds` (`HUB_MAX_TIMEOUT_SECONDS`).
    pub max_timeout_seconds: i64,
    /// Actual charge = price × bps / 10000 (`HUB_CHARGE_BPS`).
    pub charge_bps: u128,
    /// Claim a channel once `charged − claim_target ≥` this; 0 = off (`HUB_CLAIM_THRESHOLD`).
    pub claim_threshold: u128,
    /// Rows per `claimWithSignature` (`HUB_MAX_CLAIMS_PER_TX`).
    pub max_claims_per_tx: usize,
    /// Re-read `channels(id)` before accepting when the mirror is older (`HUB_ONCHAIN_STALE_SECS`).
    pub onchain_stale: Duration,
    /// Origin used in `resource.url` (`HUB_PUBLIC_URL`); `None` = from the `Host` header.
    pub public_url: Option<String>,
    /// How long a request waits for a deposit receipt.
    pub receipt_timeout: Duration,
    /// Receipt polling interval.
    pub receipt_poll: Duration,
}

impl HubParams {
    /// CAIP-2 network, `eip155:<chainId>`.
    pub fn network(&self) -> String {
        format!("eip155:{}", self.chain_id)
    }

    /// Charge for one request at the configured price and `HUB_CHARGE_BPS`.
    pub fn charge(&self) -> u128 {
        self.price.saturating_mul(self.charge_bps) / 10_000
    }
}

/// Full process configuration read from the environment.
#[derive(Debug, Clone)]
pub struct HubConfig {
    /// Business parameters.
    pub params: HubParams,
    /// Seller + facilitator listener (`HUB_LISTEN_ADDR`).
    pub listen_addr: SocketAddr,
    /// Admin listener (`HUB_ADMIN_ADDR`).
    pub admin_addr: SocketAddr,
    /// Admin bearer token (`HUB_ADMIN_TOKEN`).
    pub admin_token: String,
    /// Facilitator bearer token (`HUB_FACILITATOR_TOKEN`); `None` = `/verify` and
    /// `/settle` answer 401 (they would sign and pay gas for anyone).
    pub facilitator_token: Option<String>,
    /// Postgres URL (`HUB_DATABASE_URL`).
    pub database_url: String,
    /// JSON-RPC URL (`HUB_RPC_URL`).
    pub rpc_url: String,
    /// Signs `ClaimBatch` (`HUB_RECEIVER_AUTHORIZER_KEY`).
    pub receiver_authorizer: PrivateKeySigner,
    /// Sends transactions (`HUB_TX_SENDER_KEY`).
    pub tx_sender: PrivateKeySigner,
    /// Periodic claim interval; `None` = off (`HUB_CLAIM_INTERVAL_SECS`).
    pub claim_interval: Option<Duration>,
    /// `WithdrawInitiated` poll interval; `None` = off (`HUB_WATCH_INTERVAL_SECS`).
    pub watch_interval: Option<Duration>,
    /// Reserved (`HUB_SETTLE_AFTER_CLAIM`): `true` is refused at startup.
    pub settle_after_claim: bool,
}

fn parse<T: std::str::FromStr>(name: &str, raw: &str) -> Result<T, HubError>
where
    T::Err: std::fmt::Display,
{
    raw.trim().parse().map_err(|err| HubError::Config(format!("{name}: {err}")))
}

fn key(name: &str, raw: &str) -> Result<PrivateKeySigner, HubError> {
    raw.trim().parse().map_err(|_| HubError::Config(format!("{name}: not a hex private key")))
}

impl HubConfig {
    /// Reads the configuration from the process environment.
    ///
    /// # Errors
    ///
    /// [`HubError::Config`] for a missing or malformed variable.
    pub fn from_env() -> Result<Self, HubError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the configuration through `lookup` (tests pass a map).
    ///
    /// # Errors
    ///
    /// [`HubError::Config`] for a missing or malformed variable.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, HubError> {
        let get = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
        let required = |name: &str| get(name).ok_or_else(|| HubError::Config(format!("{name} is required")));
        let or = |name: &str, default: &str| get(name).unwrap_or_else(|| default.to_owned());

        let price: u128 = parse("HUB_PRICE", &or("HUB_PRICE", "10000"))?;
        let min_deposit = match get("HUB_MIN_DEPOSIT") {
            Some(raw) => parse("HUB_MIN_DEPOSIT", &raw)?,
            None => price.saturating_mul(10),
        };
        if price == 0 {
            return Err(HubError::Config("HUB_PRICE must be positive".into()));
        }
        // The Go client deposits `extra.minDeposit` when it is larger than the
        // request amount; 0 or less than the price would open channels that cannot
        // pay for one request.
        if min_deposit < price {
            return Err(HubError::Config("HUB_MIN_DEPOSIT must be at least HUB_PRICE".into()));
        }
        let withdraw_delay: u64 = parse("HUB_WITHDRAW_DELAY", &or("HUB_WITHDRAW_DELAY", "900"))?;
        if !(x402_batch_settlement::constants::MIN_WITHDRAW_DELAY
            ..=x402_batch_settlement::constants::MAX_WITHDRAW_DELAY)
            .contains(&withdraw_delay)
        {
            return Err(HubError::Config("HUB_WITHDRAW_DELAY must be in [900, 2592000]".into()));
        }
        let charge_bps: u128 = parse("HUB_CHARGE_BPS", &or("HUB_CHARGE_BPS", "10000"))?;
        if charge_bps > 10_000 {
            return Err(HubError::Config("HUB_CHARGE_BPS must be at most 10000".into()));
        }
        let max_claims_per_tx: usize = parse("HUB_MAX_CLAIMS_PER_TX", &or("HUB_MAX_CLAIMS_PER_TX", "100"))?;
        if max_claims_per_tx == 0 {
            return Err(HubError::Config("HUB_MAX_CLAIMS_PER_TX must be positive".into()));
        }
        let secs = |name: &str, default: &str| -> Result<Option<Duration>, HubError> {
            let value: u64 = parse(name, &or(name, default))?;
            Ok((value > 0).then(|| Duration::from_secs(value)))
        };
        let params = HubParams {
            chain_id: parse("HUB_CHAIN_ID", &required("HUB_CHAIN_ID")?)?,
            token: parse("HUB_TOKEN_ADDRESS", &required("HUB_TOKEN_ADDRESS")?)?,
            token_name: or("HUB_TOKEN_NAME", "USDC"),
            token_version: or("HUB_TOKEN_VERSION", "2"),
            receiver: parse("HUB_RECEIVER_ADDRESS", &required("HUB_RECEIVER_ADDRESS")?)?,
            price,
            min_deposit,
            withdraw_delay,
            max_timeout_seconds: parse("HUB_MAX_TIMEOUT_SECONDS", &or("HUB_MAX_TIMEOUT_SECONDS", "300"))?,
            charge_bps,
            claim_threshold: parse("HUB_CLAIM_THRESHOLD", &or("HUB_CLAIM_THRESHOLD", "0"))?,
            max_claims_per_tx,
            onchain_stale: Duration::from_secs(parse("HUB_ONCHAIN_STALE_SECS", &or("HUB_ONCHAIN_STALE_SECS", "30"))?),
            public_url: get("HUB_PUBLIC_URL").map(|url| url.trim_end_matches('/').to_owned()),
            receipt_timeout: Duration::from_secs(60),
            receipt_poll: Duration::from_millis(200),
        };
        let settle_after_claim: bool = parse("HUB_SETTLE_AFTER_CLAIM", &or("HUB_SETTLE_AFTER_CLAIM", "false"))?;
        if settle_after_claim {
            // Reserved: nothing calls `settle` after a claim yet. Refusing is better
            // than silently ignoring an operator's setting (POST /settle does it).
            return Err(HubError::Config(
                "HUB_SETTLE_AFTER_CLAIM=true is not implemented; settle with POST /settle".into(),
            ));
        }
        Ok(Self {
            params,
            listen_addr: parse("HUB_LISTEN_ADDR", &or("HUB_LISTEN_ADDR", "0.0.0.0:8402"))?,
            admin_addr: parse("HUB_ADMIN_ADDR", &or("HUB_ADMIN_ADDR", "0.0.0.0:8403"))?,
            admin_token: required("HUB_ADMIN_TOKEN")?,
            facilitator_token: get("HUB_FACILITATOR_TOKEN"),
            database_url: required("HUB_DATABASE_URL")?,
            rpc_url: required("HUB_RPC_URL")?,
            receiver_authorizer: key("HUB_RECEIVER_AUTHORIZER_KEY", &required("HUB_RECEIVER_AUTHORIZER_KEY")?)?,
            tx_sender: key("HUB_TX_SENDER_KEY", &required("HUB_TX_SENDER_KEY")?)?,
            claim_interval: secs("HUB_CLAIM_INTERVAL_SECS", "0")?,
            watch_interval: secs("HUB_WATCH_INTERVAL_SECS", "5")?,
            settle_after_claim,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn base() -> HashMap<&'static str, String> {
        HashMap::from([
            ("HUB_ADMIN_TOKEN", "t".to_owned()),
            ("HUB_DATABASE_URL", "postgres://localhost/hub".to_owned()),
            ("HUB_RPC_URL", "http://127.0.0.1:8545".to_owned()),
            ("HUB_CHAIN_ID", "31337".to_owned()),
            ("HUB_TOKEN_ADDRESS", "0x5FbDB2315678afecb367f032d93F642f64180aa3".to_owned()),
            ("HUB_RECEIVER_ADDRESS", "0x90F79bf6EB2c4f870365E785982E1f101E93b906".to_owned()),
            (
                "HUB_RECEIVER_AUTHORIZER_KEY",
                "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a".to_owned(),
            ),
            ("HUB_TX_SENDER_KEY", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d".to_owned()),
        ])
    }

    #[test]
    fn defaults() {
        let env = base();
        let cfg = HubConfig::from_lookup(|k| env.get(k).cloned()).expect("config");
        assert_eq!(cfg.params.price, 10_000);
        assert_eq!(cfg.params.min_deposit, 100_000);
        assert_eq!(cfg.params.withdraw_delay, 900);
        assert_eq!(cfg.params.max_timeout_seconds, 300);
        assert_eq!(cfg.params.charge(), 10_000);
        assert_eq!(cfg.params.network(), "eip155:31337");
        assert_eq!(cfg.listen_addr.port(), 8402);
        assert_eq!(cfg.admin_addr.port(), 8403);
        assert!(cfg.facilitator_token.is_none());
        assert!(cfg.claim_interval.is_none());
        assert_eq!(cfg.watch_interval, Some(Duration::from_secs(5)));
        assert_eq!(
            cfg.receiver_authorizer.address(),
            "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC".parse::<Address>().unwrap()
        );
        assert_eq!(cfg.tx_sender.address(), "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".parse::<Address>().unwrap());
    }

    #[test]
    fn rejects_missing_and_out_of_range() {
        let mut env = base();
        env.remove("HUB_ADMIN_TOKEN");
        assert!(HubConfig::from_lookup(|k| env.get(k).cloned()).is_err());
        let mut env = base();
        env.insert("HUB_WITHDRAW_DELAY", "10".into());
        assert!(HubConfig::from_lookup(|k| env.get(k).cloned()).is_err());
        let mut env = base();
        env.insert("HUB_CHARGE_BPS", "10001".into());
        assert!(HubConfig::from_lookup(|k| env.get(k).cloned()).is_err());
        for (name, value) in [
            ("HUB_MIN_DEPOSIT", "0"),
            ("HUB_MIN_DEPOSIT", "9999"),
            ("HUB_PRICE", "0"),
            ("HUB_SETTLE_AFTER_CLAIM", "true"),
            ("HUB_SETTLE_AFTER_CLAIM", "yes"),
        ] {
            let mut env = base();
            env.insert(name, value.into());
            assert!(HubConfig::from_lookup(|k| env.get(k).cloned()).is_err(), "{name}={value}");
        }
        let mut env = base();
        env.insert("HUB_MIN_DEPOSIT", "10000".into());
        env.insert("HUB_SETTLE_AFTER_CLAIM", "false".into());
        assert_eq!(HubConfig::from_lookup(|k| env.get(k).cloned()).unwrap().params.min_deposit, 10_000);
        let mut env = base();
        env.insert("HUB_CHARGE_BPS", "5000".into());
        let cfg = HubConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert_eq!(cfg.params.charge(), 5_000);
    }
}
