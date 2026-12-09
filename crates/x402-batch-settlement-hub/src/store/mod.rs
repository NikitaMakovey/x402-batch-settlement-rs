//! Durable hub state.
//!
//! [`HubStore`] hands out transactions ([`HubTx`]). Every mutating operation of the
//! hub runs in one transaction that starts by locking the channel row
//! ([`HubTx::lock_channel`], Postgres `SELECT … FOR UPDATE`), so per-channel updates
//! are serialized across processes. Dropping a transaction without
//! [`HubTx::commit`] rolls it back.
//!
//! Two backends: [`pg::PgStore`] (production) and [`mem::MemStore`] (tests and the
//! restart property test). Both enforce the same row invariants
//! ([`ChannelRow::check`] mirrors the SQL `CHECK` constraints).

pub mod mem;
pub mod pg;

use alloy_primitives::{Address, B256, Bytes, U256};
use async_trait::async_trait;
use serde::Serialize;
use x402_batch_settlement::eip712::ChannelConfig as SolChannelConfig;
use x402_batch_settlement::{ChannelRecord, PayloadKind};

/// Storage failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("store: {0}")]
pub struct StoreError(pub String);

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<sqlx::migrate::MigrateError> for StoreError {
    fn from(err: sqlx::migrate::MigrateError) -> Self {
        Self(err.to_string())
    }
}

/// One `hub_channels` row: identity, the R1 [`ChannelRecord`] and the claim state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRow {
    /// Channel id.
    pub channel_id: B256,
    /// CAIP-2 network.
    pub network: String,
    /// Immutable channel config.
    pub config: SolChannelConfig,
    /// R1 verifier state (high-water mark, voucher, charged, onchain mirror, pending).
    pub record: ChannelRecord,
    /// Onchain `pendingWithdrawals(id).initiatedAt` (0 = none).
    pub withdraw_requested_at: u64,
    /// Onchain `pendingWithdrawals(id).amount` (0 = none): the payer takes it at
    /// `finalizeWithdraw`, so the hub accepts vouchers only up to
    /// `balance − withdraw_amount` while it is pending.
    pub withdraw_amount: u128,
    /// Onchain `refundNonce(id)`.
    pub refund_nonce: U256,
    /// When the onchain mirror was last read (Unix ms).
    pub onchain_synced_at_ms: Option<u64>,
    /// `totalClaimed` of the latest signed claim transaction.
    pub claim_target: u128,
    /// In-flight claim transaction.
    pub claim_tx_id: Option<i64>,
    /// Last accepted request (Unix ms).
    pub last_request_at_ms: Option<u64>,
}

impl ChannelRow {
    /// A fresh row with no verifier state.
    pub fn new(channel_id: B256, network: String, config: SolChannelConfig) -> Self {
        let record = ChannelRecord { config: Some(config.clone()), ..ChannelRecord::default() };
        Self {
            channel_id,
            network,
            config,
            record,
            withdraw_requested_at: 0,
            withdraw_amount: 0,
            refund_nonce: U256::ZERO,
            onchain_synced_at_ms: None,
            claim_target: 0,
            claim_tx_id: None,
            last_request_at_ms: None,
        }
    }

    /// The SQL `CHECK` constraints of `hub_channels`.
    ///
    /// # Errors
    ///
    /// A description of the first violated constraint.
    pub fn check(&self) -> Result<(), String> {
        let r = &self.record;
        if r.charged > r.ceiling {
            return Err(format!("charged {} > ceiling {}", r.charged, r.ceiling));
        }
        if self.claim_target > r.charged {
            return Err(format!("claim_target {} > charged {}", self.claim_target, r.charged));
        }
        if r.total_claimed > r.ceiling {
            return Err(format!("onchain_total_claimed {} > ceiling {}", r.total_claimed, r.ceiling));
        }
        if let Some(voucher) = &r.voucher
            && voucher.max_claimable != r.ceiling
        {
            return Err(format!("voucher_max_claimable {} != ceiling {}", voucher.max_claimable, r.ceiling));
        }
        Ok(())
    }
}

/// `hub_vouchers` row: one accepted voucher (append-only audit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherRow {
    /// Channel id.
    pub channel_id: B256,
    /// Acceptance sequence within the channel.
    pub sequence: u64,
    /// `deposit` or `voucher`.
    #[serde(serialize_with = "ser_kind")]
    pub kind: PayloadKind,
    /// Signed ceiling.
    #[serde(with = "dec")]
    pub max_claimable: u128,
    /// Voucher signature.
    pub signature: Bytes,
    /// Request price.
    #[serde(with = "dec")]
    pub price: u128,
    /// Committed charge.
    #[serde(with = "dec_opt")]
    pub charge: Option<u128>,
    /// Acceptance time (Unix ms).
    pub accepted_at_ms: u64,
    /// Commit time (Unix ms).
    pub committed_at_ms: Option<u64>,
    /// Release time (Unix ms).
    pub released_at_ms: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes fields by reference
fn ser_kind<S: serde::Serializer>(kind: &PayloadKind, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(kind.as_str())
}

/// How an acceptance ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoucherOutcome {
    /// Charge committed.
    Committed {
        /// Charge.
        charge: u128,
        /// Unix ms.
        at_ms: u64,
    },
    /// Released without a charge.
    Released {
        /// Unix ms.
        at_ms: u64,
    },
}

/// `hub_txs.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    /// `deposit(...)`.
    Deposit,
    /// `claimWithSignature(...)`.
    Claim,
    /// `settle(receiver, token)`.
    Settle,
    /// `refundWithSignature(...)` (stretch).
    Refund,
}

impl TxKind {
    /// Column value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Claim => "claim",
            Self::Settle => "settle",
            Self::Refund => "refund",
        }
    }

    /// Parses a column value.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "deposit" => Self::Deposit,
            "claim" => Self::Claim,
            "settle" => Self::Settle,
            "refund" => Self::Refund,
            _ => return None,
        })
    }
}

/// `hub_txs.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TxStatus {
    /// Signed and stored, not broadcast yet.
    Signed,
    /// Sent to the node.
    Broadcast,
    /// Receipt with status 1.
    Mined,
    /// Receipt with status 0.
    Reverted,
    /// The nonce was consumed by another transaction.
    Failed,
    /// Mined and final (reserved).
    Finalized,
}

impl TxStatus {
    /// Column value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::Broadcast => "broadcast",
            Self::Mined => "mined",
            Self::Reverted => "reverted",
            Self::Failed => "failed",
            Self::Finalized => "finalized",
        }
    }

    /// Parses a column value.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "signed" => Self::Signed,
            "broadcast" => Self::Broadcast,
            "mined" => Self::Mined,
            "reverted" => Self::Reverted,
            "failed" => Self::Failed,
            "finalized" => Self::Finalized,
            _ => return None,
        })
    }

    /// Whether the transaction may still be mined.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Signed | Self::Broadcast)
    }
}

/// A transaction to insert (`hub_txs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTx {
    /// Kind.
    pub kind: TxKind,
    /// Sender.
    pub sender: Address,
    /// Sender nonce.
    pub nonce: u64,
    /// Signed EIP-2718 envelope.
    pub raw_tx: Bytes,
    /// Transaction hash.
    pub tx_hash: B256,
    /// Idempotency key (deposits).
    pub dedupe_key: Option<String>,
    /// Request detail.
    pub payload: serde_json::Value,
}

/// A stored transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxRow {
    /// Id.
    pub id: i64,
    /// Kind.
    pub kind: TxKind,
    /// Status.
    pub status: TxStatus,
    /// Sender.
    pub sender: Address,
    /// Sender nonce.
    pub nonce: u64,
    /// Signed envelope.
    #[serde(skip)]
    pub raw_tx: Bytes,
    /// Hash.
    #[serde(rename = "hash")]
    pub tx_hash: B256,
    /// Idempotency key.
    #[serde(skip)]
    pub dedupe_key: Option<String>,
    /// Request detail.
    #[serde(skip)]
    pub payload: serde_json::Value,
    /// Block of the receipt.
    pub block_number: Option<u64>,
    /// Failure detail.
    pub error: Option<String>,
}

/// `hub_claim_rows` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRow {
    /// Claim transaction.
    #[serde(skip)]
    pub tx_id: i64,
    /// Channel.
    pub channel_id: B256,
    /// Voucher ceiling.
    #[serde(rename = "maxClaimable", with = "dec")]
    pub max_claimable: u128,
    /// Cumulative amount claimed by this row.
    #[serde(with = "dec")]
    pub total_claimed: u128,
    /// Voucher signature.
    #[serde(skip)]
    pub signature: Bytes,
}

/// Durable store.
#[async_trait]
pub trait HubStore: Send + Sync + 'static {
    /// Starts a transaction.
    async fn begin(&self) -> Result<Box<dyn HubTx>, StoreError>;
    /// Liveness probe.
    async fn ping(&self) -> Result<(), StoreError>;
    /// Unlocked read of one channel.
    async fn channel(&self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError>;
    /// All channels, by id.
    async fn channels(&self) -> Result<Vec<ChannelRow>, StoreError>;
    /// Vouchers of a channel, by sequence.
    async fn vouchers(&self, channel_id: &B256) -> Result<Vec<VoucherRow>, StoreError>;
    /// Transactions (optionally of one kind), by id.
    async fn txs(&self, kind: Option<TxKind>) -> Result<Vec<TxRow>, StoreError>;
    /// Claim rows of a transaction.
    async fn claim_rows(&self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError>;
    /// Channels with charges above the observed onchain `totalClaimed` (only those
    /// with a pending timed withdrawal when `withdrawing_only`), by id.
    async fn unclaimed_channels(&self, withdrawing_only: bool) -> Result<Vec<B256>, StoreError>;
}

/// Claimable-row filter for [`HubTx::lock_claimable`].
#[derive(Debug, Clone)]
pub struct ClaimFilter {
    /// Only these channels (`None` = all).
    pub channel_ids: Option<Vec<B256>>,
    /// Only channels with this `receiverAuthorizer`.
    pub receiver_authorizer: Address,
    /// At most this many rows.
    pub limit: usize,
    /// Never these channels (skipped earlier in the same claim run).
    pub exclude: Vec<B256>,
}

/// One store transaction. Dropping it without [`HubTx::commit`] rolls back.
#[async_trait]
pub trait HubTx: Send {
    /// Locks and returns a channel row (`FOR UPDATE`).
    async fn lock_channel(&mut self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError>;
    /// Inserts a channel row if absent, then locks and returns the stored row.
    async fn upsert_channel(&mut self, row: &ChannelRow) -> Result<ChannelRow, StoreError>;
    /// Writes the mutable columns of a locked row.
    async fn update_channel(&mut self, row: &ChannelRow) -> Result<(), StoreError>;
    /// Locks claimable rows (`FOR UPDATE SKIP LOCKED`): no in-flight claim, a
    /// voucher, `charged > claim_target` and `charged > onchain_total_claimed`, not
    /// in `filter.exclude`, ordered by channel id.
    async fn lock_claimable(&mut self, filter: &ClaimFilter) -> Result<Vec<ChannelRow>, StoreError>;
    /// Appends a voucher acceptance.
    async fn insert_voucher(&mut self, row: &VoucherRow) -> Result<(), StoreError>;
    /// Records how an acceptance ended (each field is set once).
    async fn finish_voucher(
        &mut self,
        channel_id: &B256,
        sequence: u64,
        outcome: VoucherOutcome,
    ) -> Result<(), StoreError>;
    /// Locks the sender nonce row; `None` if absent.
    async fn lock_nonce(&mut self, sender: &Address) -> Result<Option<u64>, StoreError>;
    /// Writes the next nonce.
    async fn set_nonce(&mut self, sender: &Address, next_nonce: u64) -> Result<(), StoreError>;
    /// Inserts a transaction with status `signed`.
    async fn insert_tx(&mut self, tx: &NewTx) -> Result<TxRow, StoreError>;
    /// Finds a transaction by idempotency key.
    async fn tx_by_dedupe(&mut self, key: &str) -> Result<Option<TxRow>, StoreError>;
    /// Locks a transaction row.
    async fn lock_tx(&mut self, id: i64) -> Result<Option<TxRow>, StoreError>;
    /// Updates status, block and error of a transaction.
    async fn update_tx(
        &mut self,
        id: i64,
        status: TxStatus,
        block_number: Option<u64>,
        error: Option<&str>,
    ) -> Result<(), StoreError>;
    /// Inserts a claim row.
    async fn insert_claim_row(&mut self, row: &ClaimRow) -> Result<(), StoreError>;
    /// Claim rows of a transaction.
    async fn claim_rows(&mut self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError>;
    /// Transactions that may still be mined (`signed`, `broadcast`), by id.
    async fn open_txs(&mut self) -> Result<Vec<TxRow>, StoreError>;
    /// Mined transactions not yet final (`mined`), by id.
    async fn mined_txs(&mut self) -> Result<Vec<TxRow>, StoreError>;
    /// Puts a `mined` transaction whose block was reorged out back to
    /// `broadcast` (block number cleared), so the monitor drives it again.
    async fn reopen_tx(&mut self, id: i64) -> Result<(), StoreError>;
    /// Commits.
    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// serde helpers: `u128` as a decimal string.
pub mod dec {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes as a decimal string.
    ///
    /// # Errors
    ///
    /// Serializer failure.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn serialize<S: Serializer>(value: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_string())
    }

    /// Parses a decimal string.
    ///
    /// # Errors
    ///
    /// Not a decimal `u128`.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// serde helpers: `Option<u128>` as a decimal string or `null`.
pub mod dec_opt {
    use serde::Serializer;

    /// Serializes as a decimal string or `null`.
    ///
    /// # Errors
    ///
    /// Serializer failure.
    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(value: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => s.serialize_str(&v.to_string()),
            None => s.serialize_none(),
        }
    }
}
