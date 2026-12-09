//! In-memory [`HubStore`] for tests.
//!
//! A transaction holds the whole store exclusively (one writer at a time) and works
//! on a copy that replaces the committed state on [`HubTx::commit`]; dropping it
//! discards the copy. That gives the same atomicity as Postgres, with coarser
//! locking. Commit enforces the `hub_channels` `CHECK` constraints and the
//! uniqueness constraints of `hub_txs`.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::{
    ChannelRow, ClaimFilter, ClaimRow, HubStore, HubTx, NewTx, StoreError, TxKind, TxRow, TxStatus, VoucherOutcome,
    VoucherRow,
};

/// Committed state of a [`MemStore`].
#[derive(Debug, Clone, Default)]
pub struct MemState {
    /// `hub_channels`.
    pub channels: BTreeMap<B256, ChannelRow>,
    /// `hub_vouchers`.
    pub vouchers: BTreeMap<(B256, u64), VoucherRow>,
    /// `hub_txs`.
    pub txs: BTreeMap<i64, TxRow>,
    /// `hub_claim_rows`.
    pub claim_rows: Vec<ClaimRow>,
    /// `hub_nonces`.
    pub nonces: BTreeMap<Address, u64>,
    next_tx_id: i64,
}

/// In-memory store; cloning shares the state.
#[derive(Debug, Clone, Default)]
pub struct MemStore {
    state: Arc<Mutex<MemState>>,
}

impl MemStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of the committed state.
    pub async fn snapshot(&self) -> MemState {
        self.state.lock().await.clone()
    }
}

struct MemTx {
    guard: OwnedMutexGuard<MemState>,
    work: MemState,
}

fn err(message: impl Into<String>) -> StoreError {
    StoreError(message.into())
}

#[async_trait]
impl HubStore for MemStore {
    async fn begin(&self) -> Result<Box<dyn HubTx>, StoreError> {
        let guard = Arc::clone(&self.state).lock_owned().await;
        let work = guard.clone();
        Ok(Box::new(MemTx { guard, work }))
    }

    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }

    async fn channel(&self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError> {
        Ok(self.state.lock().await.channels.get(channel_id).cloned())
    }

    async fn channels(&self) -> Result<Vec<ChannelRow>, StoreError> {
        Ok(self.state.lock().await.channels.values().cloned().collect())
    }

    async fn vouchers(&self, channel_id: &B256) -> Result<Vec<VoucherRow>, StoreError> {
        let state = self.state.lock().await;
        Ok(state.vouchers.range((*channel_id, 0)..=(*channel_id, u64::MAX)).map(|(_, v)| v.clone()).collect())
    }

    async fn txs(&self, kind: Option<TxKind>) -> Result<Vec<TxRow>, StoreError> {
        let state = self.state.lock().await;
        Ok(state.txs.values().filter(|tx| kind.is_none_or(|k| tx.kind == k)).cloned().collect())
    }

    async fn claim_rows(&self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError> {
        let state = self.state.lock().await;
        Ok(state.claim_rows.iter().filter(|row| row.tx_id == tx_id).cloned().collect())
    }

    async fn unclaimed_channels(&self, withdrawing_only: bool) -> Result<Vec<B256>, StoreError> {
        let state = self.state.lock().await;
        Ok(state
            .channels
            .values()
            .filter(|row| {
                row.record.charged > row.record.total_claimed && (!withdrawing_only || row.withdraw_requested_at != 0)
            })
            .map(|row| row.channel_id)
            .collect())
    }
}

#[async_trait]
impl HubTx for MemTx {
    async fn lock_channel(&mut self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError> {
        Ok(self.work.channels.get(channel_id).cloned())
    }

    async fn upsert_channel(&mut self, row: &ChannelRow) -> Result<ChannelRow, StoreError> {
        Ok(self.work.channels.entry(row.channel_id).or_insert_with(|| row.clone()).clone())
    }

    async fn update_channel(&mut self, row: &ChannelRow) -> Result<(), StoreError> {
        let stored = self.work.channels.get_mut(&row.channel_id).ok_or_else(|| err("update of a missing channel"))?;
        if stored.config != row.config || stored.network != row.network {
            return Err(err("channel identity columns are immutable"));
        }
        *stored = row.clone();
        Ok(())
    }

    async fn lock_claimable(&mut self, filter: &ClaimFilter) -> Result<Vec<ChannelRow>, StoreError> {
        Ok(self
            .work
            .channels
            .values()
            .filter(|row| {
                filter.channel_ids.as_ref().is_none_or(|ids| ids.contains(&row.channel_id))
                    && !filter.exclude.contains(&row.channel_id)
                    && row.config.receiverAuthorizer == filter.receiver_authorizer
                    && row.claim_tx_id.is_none()
                    && row.record.voucher.is_some()
                    && row.record.charged > row.claim_target
                    && row.record.charged > row.record.total_claimed
            })
            .take(filter.limit)
            .cloned()
            .collect())
    }

    async fn insert_voucher(&mut self, row: &VoucherRow) -> Result<(), StoreError> {
        if !self.work.channels.contains_key(&row.channel_id) {
            return Err(err("hub_vouchers.channel_id references a missing channel"));
        }
        let key = (row.channel_id, row.sequence);
        if self.work.vouchers.contains_key(&key) {
            return Err(err("duplicate hub_vouchers primary key"));
        }
        self.work.vouchers.insert(key, row.clone());
        Ok(())
    }

    async fn finish_voucher(
        &mut self,
        channel_id: &B256,
        sequence: u64,
        outcome: VoucherOutcome,
    ) -> Result<(), StoreError> {
        let row = self.work.vouchers.get_mut(&(*channel_id, sequence)).ok_or_else(|| err("missing voucher row"))?;
        match outcome {
            VoucherOutcome::Committed { charge, at_ms } => {
                if row.charge.is_some() || row.committed_at_ms.is_some() {
                    return Err(err("hub_vouchers.charge is set once"));
                }
                row.charge = Some(charge);
                row.committed_at_ms = Some(at_ms);
            }
            VoucherOutcome::Released { at_ms } => {
                if row.released_at_ms.is_some() {
                    return Err(err("hub_vouchers.released_at is set once"));
                }
                row.released_at_ms = Some(at_ms);
            }
        }
        Ok(())
    }

    async fn lock_nonce(&mut self, sender: &Address) -> Result<Option<u64>, StoreError> {
        Ok(self.work.nonces.get(sender).copied())
    }

    async fn set_nonce(&mut self, sender: &Address, next_nonce: u64) -> Result<(), StoreError> {
        self.work.nonces.insert(*sender, next_nonce);
        Ok(())
    }

    async fn insert_tx(&mut self, tx: &NewTx) -> Result<TxRow, StoreError> {
        if self.work.txs.values().any(|row| row.tx_hash == tx.tx_hash) {
            return Err(err("duplicate hub_txs.tx_hash"));
        }
        if self.work.txs.values().any(|row| row.sender == tx.sender && row.nonce == tx.nonce) {
            return Err(err("duplicate hub_txs (sender, nonce)"));
        }
        if let Some(key) = &tx.dedupe_key
            && self.work.txs.values().any(|row| row.dedupe_key.as_ref() == Some(key))
        {
            return Err(err("duplicate hub_txs.dedupe_key"));
        }
        self.work.next_tx_id += 1;
        let row = TxRow {
            id: self.work.next_tx_id,
            kind: tx.kind,
            status: TxStatus::Signed,
            sender: tx.sender,
            nonce: tx.nonce,
            raw_tx: tx.raw_tx.clone(),
            tx_hash: tx.tx_hash,
            dedupe_key: tx.dedupe_key.clone(),
            payload: tx.payload.clone(),
            block_number: None,
            error: None,
        };
        self.work.txs.insert(row.id, row.clone());
        Ok(row)
    }

    async fn tx_by_dedupe(&mut self, key: &str) -> Result<Option<TxRow>, StoreError> {
        Ok(self.work.txs.values().find(|row| row.dedupe_key.as_deref() == Some(key)).cloned())
    }

    async fn lock_tx(&mut self, id: i64) -> Result<Option<TxRow>, StoreError> {
        Ok(self.work.txs.get(&id).cloned())
    }

    async fn update_tx(
        &mut self,
        id: i64,
        status: TxStatus,
        block_number: Option<u64>,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        let row = self.work.txs.get_mut(&id).ok_or_else(|| err("missing tx"))?;
        row.status = status;
        row.block_number = block_number.or(row.block_number);
        if let Some(error) = error {
            row.error = Some(error.to_owned());
        }
        Ok(())
    }

    async fn insert_claim_row(&mut self, row: &ClaimRow) -> Result<(), StoreError> {
        if row.total_claimed > row.max_claimable {
            return Err(err("hub_claim_rows: total_claimed > max_claimable"));
        }
        if !self.work.channels.contains_key(&row.channel_id) || !self.work.txs.contains_key(&row.tx_id) {
            return Err(err("hub_claim_rows foreign key"));
        }
        if self.work.claim_rows.iter().any(|r| r.tx_id == row.tx_id && r.channel_id == row.channel_id) {
            return Err(err("duplicate hub_claim_rows primary key"));
        }
        self.work.claim_rows.push(row.clone());
        Ok(())
    }

    async fn claim_rows(&mut self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError> {
        Ok(self.work.claim_rows.iter().filter(|row| row.tx_id == tx_id).cloned().collect())
    }

    async fn open_txs(&mut self) -> Result<Vec<TxRow>, StoreError> {
        Ok(self.work.txs.values().filter(|row| row.status.is_open()).cloned().collect())
    }

    async fn mined_txs(&mut self) -> Result<Vec<TxRow>, StoreError> {
        Ok(self.work.txs.values().filter(|row| row.status == TxStatus::Mined).cloned().collect())
    }

    async fn reopen_tx(&mut self, id: i64) -> Result<(), StoreError> {
        let row = self.work.txs.get_mut(&id).ok_or_else(|| err("missing tx"))?;
        if row.status != TxStatus::Mined {
            return Err(err("only a mined transaction is reopened"));
        }
        row.status = TxStatus::Broadcast;
        row.block_number = None;
        Ok(())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let Self { mut guard, work } = *self;
        for row in work.channels.values() {
            row.check().map_err(|violation| err(format!("hub_channels check: {violation}")))?;
        }
        *guard = work;
        Ok(())
    }
}
