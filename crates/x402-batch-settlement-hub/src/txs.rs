//! Write-ahead onchain transactions (R2 contract §4.7).
//!
//! Every write (`deposit`, `claimWithSignature`, `settle`) is:
//!
//! 1. **prepared** inside the caller's store transaction: lock the sender nonce,
//!    `eth_estimateGas` (a revert aborts with nothing written), sign locally, insert
//!    `hub_txs(status = signed, raw_tx)`, advance the nonce, commit;
//! 2. **broadcast** from the stored `raw_tx` (`already known` and `nonce too low` are
//!    not errors); status `broadcast`;
//! 3. **settled** when a receipt appears: one store transaction applies the logs to
//!    the channel mirror (`Deposited.newBalance`, `Claimed.newTotalClaimed`) and
//!    clears in-flight claims; a revert resets the claim target.
//!
//! [`Hub::recover`] runs at boot: it re-broadcasts every `signed`/`broadcast`
//! transaction, applies receipts that appeared while the hub was down, and marks a
//! transaction `failed` when its nonce was consumed by something else.

use std::time::Duration;

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::Encodable2718;
use alloy::network::TxSignerSync;
use alloy_primitives::{Address, B256, Bytes, TxKind as EvmTxKind, U256};
use alloy_sol_types::SolEvent;
use serde::Serialize;

use crate::chain::{Receipt, SendOutcome};
use crate::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement};
use crate::error::HubError;
use crate::hub::Hub;
use crate::store::{HubTx, NewTx, TxKind, TxRow, TxStatus};

/// A transaction to prepare.
#[derive(Debug, Clone)]
pub struct TxPlan {
    /// Kind.
    pub kind: TxKind,
    /// Idempotency key.
    pub dedupe_key: Option<String>,
    /// Target contract.
    pub to: Address,
    /// Calldata.
    pub data: Bytes,
    /// Request detail stored with the transaction.
    pub payload: serde_json::Value,
}

/// Outcome of [`Hub::recover`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryReport {
    /// Re-broadcast transactions.
    pub rebroadcast: usize,
    /// Receipts applied.
    pub settled: usize,
    /// Transactions marked `failed`.
    pub failed: usize,
}

/// Signs an EIP-1559 call. Returns the EIP-2718 envelope and its hash.
///
/// # Errors
///
/// Signer failure.
#[allow(clippy::too_many_arguments)]
pub fn sign_call(
    signer: &alloy::signers::local::PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    fees: crate::chain::Fees,
    to: Address,
    data: Bytes,
) -> Result<(Bytes, B256), HubError> {
    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: EvmTxKind::Call(to),
        value: U256::ZERO,
        access_list: alloy::eips::eip2930::AccessList::default(),
        input: data,
    };
    let signature =
        signer.sign_transaction_sync(&mut tx).map_err(|err| HubError::Internal(format!("sign tx: {err}")))?;
    let sealed = tx.into_signed(signature);
    let hash = *sealed.hash();
    let envelope = TxEnvelope::from(sealed);
    Ok((envelope.encoded_2718().into(), hash))
}

impl Hub {
    /// Prepares a transaction inside `tx` (step 1). The caller commits.
    ///
    /// # Errors
    ///
    /// [`HubError::Chain`] with [`crate::chain::ChainError::Revert`] when the call
    /// would revert; store and signing failures.
    pub(crate) async fn prepare_tx(&self, tx: &mut dyn HubTx, plan: TxPlan) -> Result<TxRow, HubError> {
        let sender = self.sender.address();
        let stored = tx.lock_nonce(&sender).await?;
        let nonce = match stored {
            Some(nonce) => nonce,
            None => self.chain.nonce(sender, true).await?,
        };
        let gas = self.chain.estimate_gas(sender, plan.to, plan.data.clone()).await?;
        let gas_limit = gas.saturating_mul(13) / 10 + 10_000;
        let fees = self.chain.fees().await?;
        let (raw_tx, tx_hash) =
            sign_call(&self.sender, self.params.chain_id, nonce, gas_limit, fees, plan.to, plan.data)?;
        let row = tx
            .insert_tx(&NewTx {
                kind: plan.kind,
                sender,
                nonce,
                raw_tx,
                tx_hash,
                dedupe_key: plan.dedupe_key,
                payload: plan.payload,
            })
            .await?;
        tx.set_nonce(&sender, nonce + 1).await?;
        Ok(row)
    }

    /// Broadcasts a stored transaction (step 2).
    ///
    /// # Errors
    ///
    /// The node rejected it for a reason other than "already known" / "nonce too
    /// low", or a store failure.
    pub async fn broadcast(&self, tx: &TxRow) -> Result<SendOutcome, HubError> {
        let outcome = self.chain.send_raw(tx.raw_tx.clone()).await?;
        if tx.status == TxStatus::Signed {
            let mut stx = self.store.begin().await?;
            if let Some(current) = stx.lock_tx(tx.id).await?
                && current.status == TxStatus::Signed
            {
                stx.update_tx(tx.id, TxStatus::Broadcast, None, None).await?;
            }
            stx.commit().await?;
        }
        Ok(outcome)
    }

    /// Checks for a receipt and applies it (step 3). Returns the stored row.
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn poll_tx(&self, tx_id: i64) -> Result<Option<TxRow>, HubError> {
        let Some(tx) = self.load_tx(tx_id).await? else { return Ok(None) };
        if !tx.status.is_open() {
            return Ok(Some(tx));
        }
        if let Some(receipt) = self.chain.receipt(tx.tx_hash).await? {
            self.apply_receipt(tx_id, &receipt).await?;
        }
        self.load_tx(tx_id).await
    }

    /// Polls until the transaction leaves `signed`/`broadcast` or `timeout` passes.
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn wait_tx(&self, tx_id: i64, timeout: Duration) -> Result<Option<TxRow>, HubError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let row = self.poll_tx(tx_id).await?;
            match &row {
                Some(tx) if tx.status.is_open() && tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(self.params.receipt_poll).await;
                }
                _ => return Ok(row),
            }
        }
    }

    pub(crate) async fn load_tx(&self, tx_id: i64) -> Result<Option<TxRow>, HubError> {
        let mut tx = self.store.begin().await?;
        let row = tx.lock_tx(tx_id).await?;
        drop(tx);
        Ok(row)
    }

    /// Applies a receipt in one store transaction.
    ///
    /// # Errors
    ///
    /// Store failure or an R1 invariant violation.
    pub async fn apply_receipt(&self, tx_id: i64, receipt: &Receipt) -> Result<(), HubError> {
        let mut tx = self.store.begin().await?;
        let Some(row) = tx.lock_tx(tx_id).await? else { return Ok(()) };
        if !row.status.is_open() {
            return Ok(());
        }
        let claims = tx.claim_rows(tx_id).await?;
        if receipt.success {
            for log in receipt.logs.iter().filter(|log| log.address == BATCH_SETTLEMENT_ADDRESS) {
                if let Ok(event) = IBatchSettlement::Deposited::decode_log(log) {
                    if let Some(mut channel) = tx.lock_channel(&event.channelId).await? {
                        let claimed = channel.record.total_claimed;
                        self.apply_observation(&mut channel, event.newBalance, claimed)?;
                        channel.onchain_synced_at_ms = Some(self.clock.now_ms());
                        tx.update_channel(&channel).await?;
                    }
                } else if let Ok(event) = IBatchSettlement::Claimed::decode_log(log)
                    && let Some(mut channel) = tx.lock_channel(&event.channelId).await?
                {
                    let balance = channel.record.balance.unwrap_or_default();
                    let total = channel.record.total_claimed.max(event.newTotalClaimed);
                    self.apply_observation(&mut channel, balance, total)?;
                    tx.update_channel(&channel).await?;
                }
            }
        }
        for claim in &claims {
            if let Some(mut channel) = tx.lock_channel(&claim.channel_id).await?
                && channel.claim_tx_id == Some(tx_id)
            {
                channel.claim_tx_id = None;
                if !receipt.success {
                    channel.claim_target = channel.record.total_claimed.min(channel.record.charged);
                }
                tx.update_channel(&channel).await?;
            }
        }
        let (status, error) =
            if receipt.success { (TxStatus::Mined, None) } else { (TxStatus::Reverted, Some("reverted")) };
        tx.update_tx(tx_id, status, Some(receipt.block_number), error).await?;
        tx.commit().await?;
        if !receipt.success {
            tracing::warn!(tx_id, hash = %receipt.tx_hash, "transaction reverted");
        }
        Ok(())
    }

    /// Marks a transaction whose nonce was consumed elsewhere as `failed` and frees
    /// its claim rows for the next claim.
    async fn fail_tx(&self, tx_id: i64, error: &str) -> Result<(), HubError> {
        let mut tx = self.store.begin().await?;
        let Some(row) = tx.lock_tx(tx_id).await? else { return Ok(()) };
        if !row.status.is_open() {
            return Ok(());
        }
        for claim in tx.claim_rows(tx_id).await? {
            if let Some(mut channel) = tx.lock_channel(&claim.channel_id).await?
                && channel.claim_tx_id == Some(tx_id)
            {
                channel.claim_tx_id = None;
                channel.claim_target = channel.record.total_claimed.min(channel.record.charged);
                tx.update_channel(&channel).await?;
            }
        }
        tx.update_tx(tx_id, TxStatus::Failed, None, Some(error)).await?;
        tx.commit().await?;
        tracing::warn!(tx_id, error, "transaction failed");
        Ok(())
    }

    /// Re-broadcasts and settles one open transaction. Returns `(rebroadcast,
    /// settled, failed)` flags.
    ///
    /// The `latest` nonce is read **before** the receipt: if the nonce was already
    /// past this transaction and there is still no receipt for its hash, another
    /// transaction consumed the nonce.
    async fn drive_open_tx(&self, row: &TxRow) -> Result<(bool, bool, bool), HubError> {
        let nonce_used = self.chain.nonce(row.sender, false).await? > row.nonce;
        if let Some(receipt) = self.chain.receipt(row.tx_hash).await? {
            self.apply_receipt(row.id, &receipt).await?;
            return Ok((false, true, false));
        }
        if nonce_used {
            self.fail_tx(row.id, "nonce consumed by another transaction").await?;
            return Ok((false, false, true));
        }
        let rebroadcast = match self.broadcast(row).await {
            Ok(_) => true,
            Err(err) => {
                tracing::warn!(tx_id = row.id, %err, "re-broadcast failed");
                false
            }
        };
        if let Some(receipt) = self.chain.receipt(row.tx_hash).await? {
            self.apply_receipt(row.id, &receipt).await?;
            return Ok((rebroadcast, true, false));
        }
        Ok((rebroadcast, false, false))
    }

    /// Boot recovery (step 4 of §4.7).
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn recover(&self) -> Result<RecoveryReport, HubError> {
        let sender = self.sender.address();
        let pending = self.chain.nonce(sender, true).await?;
        let mut tx = self.store.begin().await?;
        let stored = tx.lock_nonce(&sender).await?.unwrap_or(0);
        if pending > stored {
            tx.set_nonce(&sender, pending).await?;
        }
        let open = tx.open_txs().await?;
        tx.commit().await?;

        let mut report = RecoveryReport::default();
        for row in open.iter().filter(|row| row.sender == sender) {
            let (rebroadcast, settled, failed) = self.drive_open_tx(row).await?;
            report.rebroadcast += usize::from(rebroadcast);
            report.settled += usize::from(settled);
            report.failed += usize::from(failed);
        }
        if report != RecoveryReport::default() {
            tracing::info!(?report, "recovered open transactions");
        }
        Ok(report)
    }

    /// Finality pass over `mined` transactions: a receipt at or below the
    /// `finalized` block makes the transaction `finalized`; a receipt that is gone
    /// means the block was reorged out. Then the transaction goes back to
    /// `broadcast` and is re-sent from its stored `raw_tx` (same nonce, same
    /// calldata), the mirrors of the channels it touched are re-read from the
    /// chain (`totalClaimed` may go down), and a claim is marked in flight again
    /// on its channels. Returns `(finalized, reorged)`.
    ///
    /// Residual risk: requests served against a reorged deposit are paid only if
    /// the re-sent deposit is mined again (its ERC-3009 authorization must still
    /// be valid).
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn finality_once(&self) -> Result<(usize, usize), HubError> {
        let mut tx = self.store.begin().await?;
        let mined = tx.mined_txs().await?;
        drop(tx);
        if mined.is_empty() {
            return Ok((0, 0));
        }
        let finalized_block = self.chain.finalized_block_number().await?;
        let (mut finalized, mut reorged) = (0, 0);
        for row in mined.iter().filter(|row| row.sender == self.sender.address()) {
            match self.chain.receipt(row.tx_hash).await? {
                Some(receipt) if receipt.block_number <= finalized_block => {
                    let mut tx = self.store.begin().await?;
                    if tx.lock_tx(row.id).await?.is_some_and(|current| current.status == TxStatus::Mined) {
                        tx.update_tx(row.id, TxStatus::Finalized, Some(receipt.block_number), None).await?;
                        tx.commit().await?;
                        finalized += 1;
                    }
                }
                Some(_) => {}
                None => {
                    self.reopen_reorged(row).await?;
                    reorged += 1;
                    let (_, settled, _) =
                        self.drive_open_tx(&TxRow { status: TxStatus::Broadcast, ..row.clone() }).await?;
                    tracing::warn!(tx_id = row.id, hash = %row.tx_hash, settled, "mined transaction reorged out; re-sent");
                }
            }
        }
        Ok((finalized, reorged))
    }

    /// Store side of a reorged-out transaction (see [`Hub::finality_once`]).
    async fn reopen_reorged(&self, row: &TxRow) -> Result<(), HubError> {
        let mut touched: Vec<B256> = Vec::new();
        let mut tx = self.store.begin().await?;
        let claims = tx.claim_rows(row.id).await?;
        touched.extend(claims.iter().map(|claim| claim.channel_id));
        if let Some(id) =
            row.payload.get("channelId").and_then(serde_json::Value::as_str).and_then(|id| id.parse().ok())
        {
            touched.push(id);
        }
        drop(tx);
        let mut states = Vec::with_capacity(touched.len());
        for channel_id in &touched {
            states.push((*channel_id, crate::chain::read_channel(self.chain.as_ref(), *channel_id).await?));
        }
        let mut tx = self.store.begin().await?;
        if !tx.lock_tx(row.id).await?.is_some_and(|current| current.status == TxStatus::Mined) {
            return Ok(());
        }
        tx.reopen_tx(row.id).await?;
        for (channel_id, state) in states {
            let Some(mut channel) = tx.lock_channel(&channel_id).await? else { continue };
            // Set, not observe: the onchain totals went back.
            channel.record.balance = Some(state.balance);
            channel.record.total_claimed = state.total_claimed;
            channel.withdraw_requested_at = state.withdraw_requested_at;
            channel.withdraw_amount = state.withdraw_amount;
            channel.refund_nonce = state.refund_nonce;
            channel.onchain_synced_at_ms = Some(self.clock.now_ms());
            if let Some(claim) = claims.iter().find(|claim| claim.channel_id == channel_id)
                && channel.claim_tx_id.is_none()
            {
                channel.claim_tx_id = Some(row.id);
                channel.claim_target = channel.claim_target.max(claim.total_claimed);
            }
            tx.update_channel(&channel).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// One pass of the background monitor: applies receipts of open transactions.
    /// Transactions without a receipt are re-broadcast when `rebroadcast` is set.
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn monitor_once(&self, rebroadcast: bool) -> Result<usize, HubError> {
        let mut tx = self.store.begin().await?;
        let open = tx.open_txs().await?;
        drop(tx);
        let mut settled = 0;
        for row in open.iter().filter(|row| row.sender == self.sender.address()) {
            if rebroadcast {
                settled += usize::from(self.drive_open_tx(row).await?.1);
            } else if let Some(receipt) = self.chain.receipt(row.tx_hash).await? {
                self.apply_receipt(row.id, &receipt).await?;
                settled += 1;
            }
        }
        Ok(settled)
    }
}
