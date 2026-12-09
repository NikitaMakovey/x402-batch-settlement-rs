//! Background work: `WithdrawInitiated` watcher, transaction monitor, claim worker.
//!
//! The spec requires the receiver to claim before a payer's timed withdrawal can
//! finalize (`withdrawDelay`), so a `WithdrawInitiated` for one of the hub's channels
//! triggers an immediate claim of that channel, and the channel is claimed again
//! on every pass while the withdrawal is pending.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use alloy_sol_types::SolEvent;

use crate::chain::read_channel;
use crate::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement};
use crate::error::HubError;
use crate::hub::Hub;

/// How far back the watcher looks on its first pass (blocks).
pub const WATCH_LOOKBACK_BLOCKS: u64 = 10_000;

impl Hub {
    /// Re-reads `channels(id)` and `pendingWithdrawals(id)` of every channel with
    /// unclaimed charges (first watcher pass: a withdrawal initiated more than
    /// [`WATCH_LOOKBACK_BLOCKS`] ago, or while the hub was down, is found too).
    /// Returns the channels with a pending withdrawal.
    async fn sweep_unclaimed(&self) -> Result<Vec<B256>, HubError> {
        let mut pending = Vec::new();
        for channel_id in self.store.unclaimed_channels(false).await? {
            let state = read_channel(self.chain.as_ref(), channel_id).await?;
            let mut tx = self.store.begin().await?;
            if let Some(mut row) = tx.lock_channel(&channel_id).await? {
                self.apply_snapshot(&mut row, state)?;
                tx.update_channel(&row).await?;
                tx.commit().await?;
                if row.withdraw_requested_at != 0 {
                    pending.push(channel_id);
                }
            }
        }
        Ok(pending)
    }

    /// Scans `WithdrawInitiated` logs in `(from, latest]`, records the pending
    /// withdrawal (time and amount) on own channels and claims them. Every pass
    /// also claims what was charged since on channels whose withdrawal is still
    /// pending, so charges accepted during the window are claimed before
    /// `finalizeWithdraw` too. Returns the new cursor and the channels claimed.
    ///
    /// # Errors
    ///
    /// RPC or store failure.
    pub async fn watch_withdrawals(&self, from: Option<u64>) -> Result<(u64, Vec<B256>), HubError> {
        let latest = self.chain.block_number().await?;
        let mut hits = if from.is_none() { self.sweep_unclaimed().await? } else { Vec::new() };
        let start = from.map_or(latest.saturating_sub(WATCH_LOOKBACK_BLOCKS), |cursor| cursor + 1);
        if start <= latest {
            let logs = self
                .chain
                .logs(BATCH_SETTLEMENT_ADDRESS, IBatchSettlement::WithdrawInitiated::SIGNATURE_HASH, start, latest)
                .await?;
            let mut announced = 0usize;
            for entry in logs {
                let Ok(event) = IBatchSettlement::WithdrawInitiated::decode_log(&entry.log) else { continue };
                let mut tx = self.store.begin().await?;
                if let Some(mut row) = tx.lock_channel(&event.channelId).await? {
                    let delay = row.config.withdrawDelay.to::<u64>();
                    row.withdraw_requested_at = event.finalizeAfter.to::<u64>().saturating_sub(delay);
                    row.withdraw_amount = event.amount;
                    // The next request re-reads the channel (the mirror is stale
                    // while a withdrawal is pending).
                    tx.update_channel(&row).await?;
                    tx.commit().await?;
                    announced += 1;
                    if !hits.contains(&event.channelId) {
                        hits.push(event.channelId);
                    }
                }
            }
            if announced > 0 {
                tracing::warn!(channels = announced, "WithdrawInitiated on own channels; claiming now");
            }
        }
        for channel_id in self.store.unclaimed_channels(true).await? {
            if !hits.contains(&channel_id) {
                hits.push(channel_id);
            }
        }
        if !hits.is_empty() {
            self.claim(Some(hits.clone()), false).await?;
        }
        Ok((latest, hits))
    }
}

/// Runs the background loops until the process exits.
pub fn spawn_workers(
    hub: &Arc<Hub>,
    claim_interval: Option<Duration>,
    watch_interval: Option<Duration>,
    claim_enabled: bool,
) {
    let monitor = Arc::clone(hub);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut passes: u64 = 0;
        loop {
            tick.tick().await;
            passes += 1;
            // Re-broadcast transactions without a receipt every 30 passes.
            if let Err(err) = monitor.monitor_once(passes.is_multiple_of(30)).await {
                tracing::warn!(%err, "transaction monitor");
            }
            // Finality and reorg detection for mined transactions.
            if passes.is_multiple_of(5)
                && let Err(err) = monitor.finality_once().await
            {
                tracing::warn!(%err, "finality monitor");
            }
        }
    });

    if claim_enabled {
        let claimer = Arc::clone(hub);
        tokio::spawn(async move {
            loop {
                claimer.wait_claim_trigger(claim_interval).await;
                match claimer.claim(None, false).await {
                    Ok(report) if !report.claims.is_empty() => {
                        tracing::info!(txs = report.claims.len(), "periodic claim");
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "claim worker"),
                }
            }
        });
    }

    if let Some(interval) = watch_interval {
        let watcher = Arc::clone(hub);
        tokio::spawn(async move {
            let mut cursor = None;
            let mut tick = tokio::time::interval(interval);
            loop {
                tick.tick().await;
                match watcher.watch_withdrawals(cursor).await {
                    Ok((next, _)) => cursor = Some(next),
                    Err(err) => tracing::warn!(%err, "withdrawal watcher"),
                }
            }
        });
    }
}
