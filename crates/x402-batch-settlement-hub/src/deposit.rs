//! ERC-3009 deposits: `deposit(config, amount, ERC3009DepositCollector, collectorData)`.
//!
//! The same code serves the seller path (a `deposit` payload paying for a request)
//! and the facilitator `/settle`. A deposit is deduplicated by
//! `deposit:{payer}:{erc3009 nonce}`: a re-sent payload returns the stored
//! transaction instead of broadcasting a second one.

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolEvent};
use serde_json::json;
use x402_batch_settlement::eip712::ChannelConfig as SolChannelConfig;
use x402_batch_settlement::parse;
use x402_batch_settlement::types::DepositData;

use crate::chain::ChainError;
use crate::contracts::{
    BATCH_SETTLEMENT_ADDRESS, ERC3009_COLLECTOR_ADDRESS, IBatchSettlement, erc3009_collector_data,
    erc3009_deposit_nonce, to_contract_config,
};
use crate::error::{HubError, Rejection, reason};
use crate::hub::Hub;
use crate::store::{TxKind, TxStatus};
use crate::txs::TxPlan;

/// A decoded ERC-3009 deposit authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Erc3009Deposit {
    /// Amount.
    pub amount: u128,
    /// `validAfter`.
    pub valid_after: U256,
    /// `validBefore`.
    pub valid_before: U256,
    /// Salt (`uint256`).
    pub salt: U256,
    /// Payer signature.
    pub signature: Bytes,
    /// `keccak256(abi.encode(channelId, salt))`.
    pub nonce: B256,
}

/// A settled deposit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositOutcome {
    /// Transaction hash.
    pub tx_hash: B256,
    /// Deposited amount.
    pub amount: u128,
    /// `Deposited.newBalance`.
    pub new_balance: u128,
}

impl Erc3009Deposit {
    /// Decodes the ERC-3009 authorization of a deposit payload.
    ///
    /// # Errors
    ///
    /// A [`Rejection`] for a missing or malformed authorization.
    pub fn parse(channel_id: B256, deposit: &DepositData) -> Result<Self, Rejection> {
        let malformed = |what: &str| Rejection::new(reason::INVALID_DEPOSIT_PAYLOAD, format!("malformed {what}"));
        let auth = deposit.authorization.erc3009_authorization.as_ref().ok_or_else(|| {
            Rejection::new(reason::ERC3009_AUTHORIZATION_REQUIRED, "only ERC-3009 deposits are supported")
        })?;
        let amount = parse::canonical_u128(&deposit.amount).filter(|a| *a > 0).ok_or_else(|| malformed("amount"))?;
        let valid_after = parse::decimal_u256(&auth.valid_after).ok_or_else(|| malformed("validAfter"))?;
        let valid_before = parse::decimal_u256(&auth.valid_before).ok_or_else(|| malformed("validBefore"))?;
        let salt_hex = auth.salt.strip_prefix("0x").ok_or_else(|| malformed("salt"))?;
        let salt = U256::from_str_radix(salt_hex, 16).map_err(|_| malformed("salt"))?;
        let signature = parse::hex_bytes(&auth.signature).ok_or_else(|| malformed("signature"))?;
        Ok(Self {
            amount,
            valid_after,
            valid_before,
            salt,
            signature: signature.into(),
            nonce: erc3009_deposit_nonce(channel_id, salt),
        })
    }

    /// `deposit(...)` calldata.
    pub fn calldata(&self, config: &SolChannelConfig) -> Bytes {
        IBatchSettlement::depositCall {
            config: to_contract_config(config),
            amount: self.amount,
            collector: ERC3009_COLLECTOR_ADDRESS,
            collectorData: erc3009_collector_data(
                self.valid_after,
                self.valid_before,
                self.salt,
                self.signature.clone(),
            ),
        }
        .abi_encode()
        .into()
    }

    /// Idempotency key of the deposit transaction.
    pub fn dedupe_key(&self, payer: Address) -> String {
        format!("deposit:{payer:#x}:{:#x}", self.nonce).to_lowercase()
    }
}

impl Hub {
    /// Executes a deposit and waits for its receipt, then applies
    /// `Deposited.newBalance` to the channel mirror.
    ///
    /// # Errors
    ///
    /// A [`Rejection`]: `…_deposit_simulation_failed` when the call would revert
    /// (nothing is broadcast), `…_deposit_transaction_failed` when it reverted
    /// onchain, `settlement_pending` (with the hash) when no receipt arrived in time.
    pub async fn execute_deposit(
        &self,
        channel_id: B256,
        config: &SolChannelConfig,
        deposit: &DepositData,
    ) -> Result<DepositOutcome, Rejection> {
        let parsed = Erc3009Deposit::parse(channel_id, deposit)?;
        let infra = |err: HubError| Rejection::new(reason::DEPOSIT_TRANSACTION_FAILED, err.to_string());
        let key = parsed.dedupe_key(config.payer);

        let mut stx = self.store.begin().await.map_err(|e| infra(e.into()))?;
        let row = if let Some(existing) = stx.tx_by_dedupe(&key).await.map_err(|e| infra(e.into()))? {
            drop(stx);
            existing
        } else {
            let plan = TxPlan {
                kind: TxKind::Deposit,
                dedupe_key: Some(key),
                to: BATCH_SETTLEMENT_ADDRESS,
                data: parsed.calldata(config),
                payload: json!({
                    "channelId": format!("{channel_id:#x}"),
                    "payer": format!("{:#x}", config.payer),
                    "amount": parsed.amount.to_string(),
                }),
            };
            let row = match self.prepare_tx(stx.as_mut(), plan).await {
                Ok(row) => row,
                Err(HubError::Chain(ChainError::Revert(message))) => {
                    return Err(Rejection::new(reason::DEPOSIT_SIMULATION_FAILED, message));
                }
                Err(err) => return Err(infra(err)),
            };
            stx.commit().await.map_err(|e| infra(e.into()))?;
            row
        };

        if row.status.is_open() {
            self.broadcast(&row).await.map_err(infra)?;
        }
        let settled = self.wait_tx(row.id, self.params.receipt_timeout).await.map_err(infra)?;
        let settled = settled.ok_or_else(|| infra(HubError::Internal("deposit transaction vanished".into())))?;
        match settled.status {
            TxStatus::Mined | TxStatus::Finalized => {}
            TxStatus::Signed | TxStatus::Broadcast => {
                return Err(Rejection::new(reason::SETTLEMENT_PENDING, format!("{:#x}", settled.tx_hash)));
            }
            TxStatus::Reverted | TxStatus::Failed => {
                return Err(Rejection::new(
                    reason::DEPOSIT_TRANSACTION_FAILED,
                    format!("deposit {:#x} {}", settled.tx_hash, settled.status.as_str()),
                ));
            }
        }
        let receipt = self
            .chain
            .receipt(settled.tx_hash)
            .await
            .map_err(|e| infra(e.into()))?
            .ok_or_else(|| infra(HubError::Internal("mined deposit without receipt".into())))?;
        let event = receipt
            .logs
            .iter()
            .filter(|log| log.address == BATCH_SETTLEMENT_ADDRESS)
            .find_map(|log| IBatchSettlement::Deposited::decode_log(log).ok().filter(|e| e.channelId == channel_id))
            .ok_or_else(|| infra(HubError::Internal("deposit receipt without Deposited".into())))?;
        Ok(DepositOutcome { tx_hash: settled.tx_hash, amount: event.amount, new_balance: event.newBalance })
    }
}
