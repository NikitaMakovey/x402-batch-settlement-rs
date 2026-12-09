//! Claim batching (R2 contract §4.7–4.8).
//!
//! A claim locks claimable channel rows with `FOR UPDATE SKIP LOCKED` (it never waits
//! for a request in flight), builds one `claimWithSignature` row per channel with
//! `totalClaimed = charged` — **the hub claims what it charged, not the signed
//! ceiling** — signs the `ClaimBatch` digest with the `receiverAuthorizer` key and
//! prepares the transaction in the same store transaction that sets
//! `claim_target = charged` and `claim_tx_id`. A channel with `claim_tx_id` set is
//! never claimed again until that transaction settles, so there is at most one
//! claim in flight per channel.
//!
//! `claimWithSignature` reverts as a whole when one row fails
//! (`ClaimExceedsBalance` after a payer's withdrawal finalized). A batch that
//! reverts in simulation is split: each row is simulated alone, the failing ones
//! are set aside with a fresh onchain read, and the rest are claimed.

use std::time::Duration;

use alloy::signers::SignerSync;
use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolCall;
use serde::Serialize;
use serde_json::json;

use crate::chain::{ChainError, read_channel};
use crate::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement, claim_batch_digest, to_contract_config};
use crate::error::HubError;
use crate::hub::Hub;
use crate::store::{ChannelRow, ClaimFilter, ClaimRow, TxKind, TxRow, TxStatus};
use crate::txs::TxPlan;

/// One claim transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimTx {
    /// `hub_txs.id`.
    pub tx_id: i64,
    /// Hash.
    #[serde(serialize_with = "ser_hash")]
    pub tx_hash: B256,
    /// Status after the call.
    pub status: TxStatus,
    /// Claimed rows.
    pub rows: Vec<ClaimRow>,
}

fn ser_hash<S: serde::Serializer>(hash: &B256, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{hash:#x}"))
}

/// A channel that was asked for but not claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Skipped {
    /// Channel.
    #[serde(serialize_with = "ser_hash")]
    pub channel_id: B256,
    /// Why.
    pub reason: String,
}

/// Result of [`Hub::claim`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimReport {
    /// Claim transactions sent.
    pub claims: Vec<ClaimTx>,
    /// Channels not claimed.
    pub skipped: Vec<Skipped>,
}

/// Contract row for a channel: the stored voucher, `totalClaimed = charged`.
fn voucher_claim(row: &ChannelRow) -> Option<IBatchSettlement::VoucherClaim> {
    let voucher = row.record.voucher.as_ref()?;
    Some(IBatchSettlement::VoucherClaim {
        voucher: IBatchSettlement::Voucher {
            channel: to_contract_config(&row.config),
            maxClaimableAmount: voucher.max_claimable,
        },
        signature: Bytes::copy_from_slice(&voucher.signature),
        totalClaimed: row.record.charged,
    })
}

/// Outcome of one [`Hub::prepare_claim`] round.
#[derive(Debug)]
pub enum Prepared {
    /// A signed claim transaction and its rows.
    Claim(Box<TxRow>, Vec<ClaimRow>),
    /// Rows were set aside (added to `exclude` and `skipped`); try again.
    Skipped,
    /// Nothing claimable is left.
    Done,
}

impl Hub {
    /// `claimWithSignature` calldata for `claims`, signed by the receiver authorizer.
    fn claim_calldata(&self, claims: &[IBatchSettlement::VoucherClaim]) -> Result<Bytes, HubError> {
        let digest = claim_batch_digest(claims, self.params.chain_id);
        let signature = self
            .authorizer
            .sign_hash_sync(&digest)
            .map_err(|err| HubError::Internal(format!("sign ClaimBatch: {err}")))?;
        Ok(IBatchSettlement::claimWithSignatureCall {
            voucherClaims: claims.to_vec(),
            authorizerSignature: Bytes::copy_from_slice(&signature.as_bytes()),
        }
        .abi_encode()
        .into())
    }

    /// Simulates each row alone and sets aside the ones that revert, so one
    /// channel (a finalized withdrawal, a payer who refunded) cannot block a batch
    /// (`ClaimExceedsBalance` reverts the whole `claimWithSignature`). Each refused
    /// row gets a fresh onchain read written to its mirror. Returns the rows and
    /// claims that simulate.
    async fn isolate_reverting_rows(
        &self,
        tx: &mut dyn crate::store::HubTx,
        rows: Vec<ChannelRow>,
        claims: Vec<IBatchSettlement::VoucherClaim>,
        exclude: &mut Vec<B256>,
        skipped: &mut Vec<Skipped>,
    ) -> Result<(Vec<ChannelRow>, Vec<IBatchSettlement::VoucherClaim>), HubError> {
        let sender = self.sender.address();
        let mut good_rows = Vec::new();
        let mut good_claims = Vec::new();
        for (mut row, claim) in rows.into_iter().zip(claims) {
            let data = self.claim_calldata(std::slice::from_ref(&claim))?;
            match self.chain.estimate_gas(sender, BATCH_SETTLEMENT_ADDRESS, data).await {
                Ok(_) => {
                    good_rows.push(row);
                    good_claims.push(claim);
                }
                Err(ChainError::Revert(message)) => {
                    tracing::warn!(channel = %row.channel_id, %message, "claim row reverts; set aside");
                    if let Ok(state) = read_channel(self.chain.as_ref(), row.channel_id).await {
                        self.apply_snapshot(&mut row, state)?;
                        tx.update_channel(&row).await?;
                    }
                    exclude.push(row.channel_id);
                    skipped.push(Skipped {
                        channel_id: row.channel_id,
                        reason: format!("claim_simulation_reverted: {message}"),
                    });
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok((good_rows, good_claims))
    }

    /// Prepares one claim transaction (status `signed`, not broadcast).
    ///
    /// Rows the hub cannot claim — `charged` above the mirrored balance, or a row
    /// that reverts on its own in simulation — are added to `skipped` and
    /// `exclude` (later rounds of the same run do not lock them again) and never
    /// stop the other channels from being claimed.
    ///
    /// # Errors
    ///
    /// Store, RPC or signing failure.
    pub async fn prepare_claim(
        &self,
        channel_ids: Option<&[B256]>,
        exclude: &mut Vec<B256>,
        skipped: &mut Vec<Skipped>,
    ) -> Result<Prepared, HubError> {
        let mut tx = self.store.begin().await?;
        let locked = tx
            .lock_claimable(&ClaimFilter {
                channel_ids: channel_ids.map(<[B256]>::to_vec),
                receiver_authorizer: self.authorizer.address(),
                limit: self.params.max_claims_per_tx,
                exclude: exclude.clone(),
            })
            .await?;
        if locked.is_empty() {
            return Ok(Prepared::Done);
        }
        let mut rows = Vec::new();
        let mut claims = Vec::new();
        for row in locked {
            let balance = row.record.balance.unwrap_or_default();
            if row.record.charged > balance {
                exclude.push(row.channel_id);
                skipped.push(Skipped { channel_id: row.channel_id, reason: "charged_exceeds_balance".into() });
                continue;
            }
            if let Some(claim) = voucher_claim(&row) {
                claims.push(claim);
                rows.push(row);
            } else {
                exclude.push(row.channel_id);
            }
        }
        if claims.is_empty() {
            return Ok(Prepared::Skipped);
        }
        let mut data = self.claim_calldata(&claims)?;
        let sender = self.sender.address();
        if let Err(ChainError::Revert(message)) =
            self.chain.estimate_gas(sender, BATCH_SETTLEMENT_ADDRESS, data.clone()).await
        {
            tracing::warn!(%message, rows = rows.len(), "claim batch reverts in simulation; isolating rows");
            (rows, claims) = self.isolate_reverting_rows(tx.as_mut(), rows, claims, exclude, skipped).await?;
            if claims.is_empty() {
                tx.commit().await?;
                return Ok(Prepared::Skipped);
            }
            data = self.claim_calldata(&claims)?;
        }
        let payload = json!({
            "rows": rows.iter().map(|row| json!({
                "channelId": format!("{:#x}", row.channel_id),
                "totalClaimed": row.record.charged.to_string(),
            })).collect::<Vec<_>>(),
        });
        let plan = TxPlan { kind: TxKind::Claim, dedupe_key: None, to: BATCH_SETTLEMENT_ADDRESS, data, payload };
        let stored = match self.prepare_tx(tx.as_mut(), plan).await {
            Ok(stored) => stored,
            Err(HubError::Chain(ChainError::Revert(message))) => {
                // The chain moved between the row simulations and the batch: set the
                // batch aside for this run; mirror refreshes are kept.
                for row in &rows {
                    exclude.push(row.channel_id);
                    skipped.push(Skipped {
                        channel_id: row.channel_id,
                        reason: format!("claim_simulation_reverted: {message}"),
                    });
                }
                tx.commit().await?;
                return Ok(Prepared::Skipped);
            }
            Err(err) => return Err(err),
        };
        let mut claim_rows = Vec::with_capacity(rows.len());
        for (mut row, claim) in rows.into_iter().zip(&claims) {
            let claim_row = ClaimRow {
                tx_id: stored.id,
                channel_id: row.channel_id,
                max_claimable: claim.voucher.maxClaimableAmount,
                total_claimed: claim.totalClaimed,
                signature: claim.signature.clone(),
            };
            tx.insert_claim_row(&claim_row).await?;
            row.claim_target = row.record.charged;
            row.claim_tx_id = Some(stored.id);
            tx.update_channel(&row).await?;
            claim_rows.push(claim_row);
        }
        tx.commit().await?;
        tracing::info!(tx_id = stored.id, rows = claim_rows.len(), hash = %stored.tx_hash, "claim prepared");
        Ok(Prepared::Claim(Box::new(stored), claim_rows))
    }

    /// Claims every claimable channel (or the given ones): prepares, broadcasts and,
    /// with `wait`, waits for the receipts. Claims are serialized within the process.
    /// A channel that cannot be claimed is reported in `skipped`; the others are
    /// still claimed.
    ///
    /// # Errors
    ///
    /// Store or RPC failure.
    pub async fn claim(&self, channel_ids: Option<Vec<B256>>, wait: bool) -> Result<ClaimReport, HubError> {
        let _guard = self.claim_lock.lock().await;
        let mut report = ClaimReport::default();
        let mut prepared = Vec::new();
        let mut exclude = Vec::new();
        // Each round either marks rows in flight or excludes them, so the loop ends.
        for _ in 0..10_000 {
            match self.prepare_claim(channel_ids.as_deref(), &mut exclude, &mut report.skipped).await? {
                Prepared::Claim(tx, rows) => prepared.push((*tx, rows)),
                Prepared::Skipped => {}
                Prepared::Done => break,
            }
        }
        for (tx, _) in &prepared {
            if let Err(err) = self.broadcast(tx).await {
                tracing::warn!(tx_id = tx.id, %err, "claim broadcast failed; the monitor retries");
            }
        }
        for (tx, rows) in prepared {
            let status = if wait {
                self.wait_tx(tx.id, self.params.receipt_timeout).await?.map_or(tx.status, |row| row.status)
            } else {
                self.load_tx(tx.id).await?.map_or(tx.status, |row| row.status)
            };
            report.claims.push(ClaimTx { tx_id: tx.id, tx_hash: tx.tx_hash, status, rows });
        }
        report.skipped.sort_by(|a, b| (a.channel_id, &a.reason).cmp(&(b.channel_id, &b.reason)));
        report.skipped.dedup();
        if let Some(ids) = channel_ids {
            let claimed: Vec<B256> = report.claims.iter().flat_map(|c| c.rows.iter().map(|r| r.channel_id)).collect();
            for id in ids {
                if !claimed.contains(&id) && !report.skipped.iter().any(|s| s.channel_id == id) {
                    report.skipped.push(Skipped { channel_id: id, reason: "nothing_to_claim".into() });
                }
            }
        }
        Ok(report)
    }

    /// Waits for a claim trigger (threshold reached or `interval`), whichever first.
    pub async fn wait_claim_trigger(&self, interval: Option<Duration>) {
        match interval {
            Some(interval) => {
                let _ = tokio::time::timeout(interval, self.claim_wake.notified()).await;
            }
            None => self.claim_wake.notified().await,
        }
    }
}
