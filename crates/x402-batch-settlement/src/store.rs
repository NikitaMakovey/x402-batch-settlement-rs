//! Per-channel state and the storage abstraction.
//!
//! The verifier keeps one [`ChannelRecord`] per channel id. Stores expose a
//! load / compare-and-swap interface, which maps onto a mutex-protected map, a
//! Redis `WATCH`/`MULTI`, or a Postgres `UPDATE … WHERE version = $n`, so the same
//! verifier logic is safe when several processes share one store.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use alloy_primitives::{Address, B256};

use crate::eip712::ChannelConfig;
use crate::signature::SIGNATURE_LEN;

/// The latest accepted voucher, which is what a claim submits onchain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestVoucher {
    /// Signed cumulative ceiling.
    pub max_claimable: u128,
    /// Payer-authorizer signature over the voucher digest.
    pub signature: [u8; SIGNATURE_LEN],
    /// Recovered signer.
    pub signer: Address,
}

/// An accepted request whose charge has not been committed or released yet.
///
/// While it is live (`now < expires_at_ms`) the channel is busy: every other
/// `accept` is rejected with `channel_busy`, like the Go per-channel admission
/// lock (`server/hooks.go:308-324`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCharge {
    /// Acceptance sequence number this charge belongs to.
    pub sequence: u64,
    /// Upper bound of the charge: the request price, `requirements.amount`.
    pub max_charge: u128,
    /// Unix milliseconds after which the reservation lapses and a new request may
    /// be accepted (see [`crate::constants::pending_ttl_ms`]).
    pub expires_at_ms: u64,
}

impl PendingCharge {
    /// Whether the reservation still blocks other requests at `now_ms`.
    pub const fn is_live(&self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }
}

/// Verifier state for one channel.
///
/// Invariants maintained by [`crate::Verifier`]:
///
/// * `charged <= ceiling` — the server never charges more than the payer signed;
/// * `ceiling` never decreases;
/// * `total_claimed <= ceiling`;
/// * `voucher.max_claimable == ceiling` whenever `voucher` is set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelRecord {
    /// Channel config, known once a voucher for the channel was accepted.
    pub config: Option<ChannelConfig>,
    /// High-water mark: the largest signed `maxClaimableAmount` accepted, or the
    /// observed onchain `totalClaimed` if that is larger.
    pub ceiling: u128,
    /// Voucher that carries `ceiling`.
    pub voucher: Option<LatestVoucher>,
    /// Server-side `chargedCumulativeAmount`: sum of committed charges.
    pub charged: u128,
    /// Last observed onchain balance (`deposits − withdrawals − refunds`); `None`
    /// until [`crate::Verifier::observe_onchain`] is called, and then every
    /// `accept` fails closed with `channel_state_unknown`.
    pub balance: Option<u128>,
    /// Last observed onchain `totalClaimed` (0 until observed).
    pub total_claimed: u128,
    /// Number of accepted vouchers.
    pub sequence: u64,
    /// Charge reserved by the latest acceptance, if not yet committed or released.
    pub pending: Option<PendingCharge>,
}

/// Error raised by a [`ChannelStore`] implementation.
#[derive(Debug)]
pub struct StoreError(Box<dyn StdError + Send + Sync + 'static>);

impl StoreError {
    /// Wraps a backend error.
    pub fn new(err: impl Into<Box<dyn StdError + Send + Sync + 'static>>) -> Self {
        Self(err.into())
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl StdError for StoreError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.0.as_ref())
    }
}

/// Channel state storage with compare-and-swap writes.
pub trait ChannelStore: Send + Sync {
    /// Loads the record for `channel_id`.
    ///
    /// # Errors
    ///
    /// Backend failure.
    fn load(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, StoreError>;

    /// Writes `next` only if the stored record still equals `expected`
    /// (`None` meaning "absent"). Returns whether the write happened.
    ///
    /// # Errors
    ///
    /// Backend failure.
    fn compare_and_swap(
        &self,
        channel_id: &B256,
        expected: Option<&ChannelRecord>,
        next: ChannelRecord,
    ) -> Result<bool, StoreError>;
}

/// Process-local [`ChannelStore`] backed by a mutex-protected map.
#[derive(Debug, Default)]
pub struct InMemoryChannelStore {
    records: Mutex<HashMap<B256, ChannelRecord>>,
}

impl InMemoryChannelStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

fn poisoned<T>(_: PoisonError<T>) -> StoreError {
    StoreError::new("in-memory channel store mutex poisoned")
}

impl ChannelStore for InMemoryChannelStore {
    fn load(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, StoreError> {
        Ok(self.records.lock().map_err(poisoned)?.get(channel_id).cloned())
    }

    fn compare_and_swap(
        &self,
        channel_id: &B256,
        expected: Option<&ChannelRecord>,
        next: ChannelRecord,
    ) -> Result<bool, StoreError> {
        let mut records = self.records.lock().map_err(poisoned)?;
        if records.get(channel_id) != expected {
            return Ok(false);
        }
        records.insert(*channel_id, next);
        Ok(true)
    }
}

impl<S: ChannelStore + ?Sized> ChannelStore for std::sync::Arc<S> {
    fn load(&self, channel_id: &B256) -> Result<Option<ChannelRecord>, StoreError> {
        (**self).load(channel_id)
    }

    fn compare_and_swap(
        &self,
        channel_id: &B256,
        expected: Option<&ChannelRecord>,
        next: ChannelRecord,
    ) -> Result<bool, StoreError> {
        (**self).compare_and_swap(channel_id, expected, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_requires_expected_state() {
        let store = InMemoryChannelStore::new();
        let id = B256::repeat_byte(1);
        let first = ChannelRecord { ceiling: 1, ..ChannelRecord::default() };
        assert!(store.compare_and_swap(&id, None, first.clone()).unwrap());
        assert!(!store.compare_and_swap(&id, None, first.clone()).unwrap());
        let second = ChannelRecord { ceiling: 2, ..first.clone() };
        assert!(store.compare_and_swap(&id, Some(&first), second.clone()).unwrap());
        assert!(!store.compare_and_swap(&id, Some(&first), second.clone()).unwrap());
        assert_eq!(store.load(&id).unwrap(), Some(second));
    }
}
