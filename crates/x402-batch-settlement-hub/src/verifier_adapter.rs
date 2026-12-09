//! Runs the R1 [`Verifier`] on one locked channel row.
//!
//! The hub locks the `hub_channels` row inside a database transaction, loads it into
//! a single-record [`ChannelStore`], runs the R1 operation, and writes the record
//! back in the same transaction. Compare-and-swap always succeeds because the row
//! lock excludes other writers; it still checks the expected value.

use std::sync::{Mutex, PoisonError};

use alloy_primitives::B256;
use x402_batch_settlement::{ChannelRecord, ChannelStore, StoreError, Verifier, VerifierConfig, VerifyError};

/// A [`ChannelStore`] holding one record.
#[derive(Debug)]
pub struct RowStore {
    channel_id: B256,
    record: Mutex<Option<ChannelRecord>>,
}

impl RowStore {
    /// A store holding `record` for `channel_id`.
    pub const fn new(channel_id: B256, record: Option<ChannelRecord>) -> Self {
        Self { channel_id, record: Mutex::new(record) }
    }

    /// The record after the operation.
    pub fn into_record(self) -> Option<ChannelRecord> {
        self.record.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ChannelStore for RowStore {
    fn load(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, StoreError> {
        if *channel_id != self.channel_id {
            return Err(StoreError::new(format!("row store holds {}, asked for {channel_id}", self.channel_id)));
        }
        Ok(self.record.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    fn compare_and_swap(
        &self,
        channel_id: &B256,
        expected: Option<&ChannelRecord>,
        next: ChannelRecord,
    ) -> Result<bool, StoreError> {
        if *channel_id != self.channel_id {
            return Err(StoreError::new("row store channel mismatch"));
        }
        let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
        if record.as_ref() != expected {
            return Ok(false);
        }
        *record = Some(next);
        Ok(true)
    }
}

/// Runs `op` on `record` and returns its result with the updated record (unchanged
/// on error, since every R1 operation is all-or-nothing).
pub fn run<T>(
    config: &VerifierConfig,
    channel_id: B256,
    record: ChannelRecord,
    op: impl FnOnce(&Verifier<RowStore>) -> Result<T, VerifyError>,
) -> (Result<T, VerifyError>, ChannelRecord) {
    let verifier = Verifier::new(config.clone(), RowStore::new(channel_id, Some(record.clone())));
    let result = op(&verifier);
    let updated = match &result {
        Ok(_) => verifier.store().record.lock().unwrap_or_else(PoisonError::into_inner).clone().unwrap_or(record),
        Err(_) => record,
    };
    (result, updated)
}
