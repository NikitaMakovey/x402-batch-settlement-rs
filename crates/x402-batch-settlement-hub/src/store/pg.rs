//! Postgres [`HubStore`] (sqlx, no compile-time query macros).
//!
//! Amounts are `numeric`: written from decimal strings (`$n::numeric`), read as
//! `col::text`. Times are `timestamptz`, exchanged as Unix milliseconds.

use alloy_primitives::{Address, B256, Bytes, U256, aliases::U40};
use async_trait::async_trait;
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::{Connection, PgConnection, Postgres, Row, Transaction};
use x402_batch_settlement::eip712::ChannelConfig as SolChannelConfig;
use x402_batch_settlement::{ChannelRecord, LatestVoucher, PayloadKind, PendingCharge};

use super::{
    ChannelRow, ClaimFilter, ClaimRow, HubStore, HubTx, NewTx, StoreError, TxKind, TxRow, TxStatus, VoucherOutcome,
    VoucherRow,
};

/// Embedded migrations (`migrations/`).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Postgres store.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

/// Holds the single-writer advisory lock for a sender key while alive.
#[derive(Debug)]
pub struct SenderLock {
    _conn: PgConnection,
}

impl PgStore {
    /// Connects and runs the migrations.
    ///
    /// # Errors
    ///
    /// Connection or migration failure.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new().max_connections(16).connect(url).await?;
        MIGRATOR.run(&pool).await?;
        Ok(Self { pool })
    }

    /// Wraps an existing pool (migrations are not run).
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The pool.
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Takes `pg_try_advisory_lock(hashtext('x402-hub-sender:' || lower(sender)))` on
    /// a dedicated connection. `Ok(None)` when another process holds it.
    ///
    /// # Errors
    ///
    /// Connection failure.
    pub async fn try_sender_lock(url: &str, sender: &Address) -> Result<Option<SenderLock>, StoreError> {
        let mut conn = PgConnection::connect(url).await?;
        let key = format!("x402-hub-sender:{}", format!("{sender:#x}").to_lowercase());
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext($1))").bind(key).fetch_one(&mut conn).await?;
        Ok(locked.then_some(SenderLock { _conn: conn }))
    }

    /// Empties every table (tests only).
    ///
    /// # Errors
    ///
    /// Database failure.
    pub async fn truncate_all(&self) -> Result<(), StoreError> {
        sqlx::query(
            "TRUNCATE hub_claim_rows, hub_vouchers, hub_channels, hub_txs, hub_nonces RESTART IDENTITY CASCADE",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

const CHANNEL_COLUMNS: &str = "channel_id, network, payer, payer_authorizer, receiver, receiver_authorizer, token, \
    withdraw_delay, salt, ceiling::text, voucher_max_claimable::text, voucher_signature, voucher_signer, \
    charged::text, sequence, pending_sequence, pending_max_charge::text, pending_expires_at_ms, \
    onchain_balance::text, onchain_total_claimed::text, withdraw_requested_at, refund_nonce::text, \
    (extract(epoch FROM onchain_synced_at) * 1000)::bigint, claim_target::text, claim_tx_id, \
    (extract(epoch FROM last_request_at) * 1000)::bigint, withdraw_amount::text";

const TX_COLUMNS: &str = "id, kind, status, sender, nonce, raw_tx, tx_hash, dedupe_key, payload, block_number, error";

fn bad(what: &str) -> StoreError {
    StoreError(format!("malformed column {what}"))
}

fn u128_col(row: &PgRow, idx: usize, what: &str) -> Result<u128, StoreError> {
    let raw: String = row.try_get(idx)?;
    raw.parse().map_err(|_| bad(what))
}

fn u128_opt(row: &PgRow, idx: usize, what: &str) -> Result<Option<u128>, StoreError> {
    let raw: Option<String> = row.try_get(idx)?;
    raw.map(|raw| raw.parse().map_err(|_| bad(what))).transpose()
}

fn address_col(row: &PgRow, idx: usize, what: &str) -> Result<Address, StoreError> {
    let raw: Vec<u8> = row.try_get(idx)?;
    (raw.len() == 20).then(|| Address::from_slice(&raw)).ok_or_else(|| bad(what))
}

fn b256_col(row: &PgRow, idx: usize, what: &str) -> Result<B256, StoreError> {
    let raw: Vec<u8> = row.try_get(idx)?;
    (raw.len() == 32).then(|| B256::from_slice(&raw)).ok_or_else(|| bad(what))
}

fn u64_col(value: i64, what: &str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| bad(what))
}

fn i64_of(value: u64, what: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError(format!("{what} {value} exceeds bigint")))
}

fn channel_from_row(row: &PgRow) -> Result<ChannelRow, StoreError> {
    let withdraw_delay: i32 = row.try_get(7)?;
    let config = SolChannelConfig {
        payer: address_col(row, 2, "payer")?,
        payerAuthorizer: address_col(row, 3, "payer_authorizer")?,
        receiver: address_col(row, 4, "receiver")?,
        receiverAuthorizer: address_col(row, 5, "receiver_authorizer")?,
        token: address_col(row, 6, "token")?,
        withdrawDelay: U40::from(u64::try_from(withdraw_delay).map_err(|_| bad("withdraw_delay"))?),
        salt: b256_col(row, 8, "salt")?,
    };
    let voucher_max = u128_opt(row, 10, "voucher_max_claimable")?;
    let voucher_sig: Option<Vec<u8>> = row.try_get(11)?;
    let voucher_signer: Option<Vec<u8>> = row.try_get(12)?;
    let voucher = match (voucher_max, voucher_sig, voucher_signer) {
        (Some(max_claimable), Some(sig), Some(signer)) => Some(LatestVoucher {
            max_claimable,
            signature: sig.try_into().map_err(|_| bad("voucher_signature"))?,
            signer: (signer.len() == 20).then(|| Address::from_slice(&signer)).ok_or_else(|| bad("voucher_signer"))?,
        }),
        (None, None, None) => None,
        _ => return Err(bad("voucher_*")),
    };
    let pending_seq: Option<i64> = row.try_get(15)?;
    let pending_max = u128_opt(row, 16, "pending_max_charge")?;
    let pending_exp: Option<i64> = row.try_get(17)?;
    let pending = match (pending_seq, pending_max, pending_exp) {
        (Some(sequence), Some(max_charge), Some(expires)) => Some(PendingCharge {
            sequence: u64_col(sequence, "pending_sequence")?,
            max_charge,
            expires_at_ms: u64_col(expires, "pending_expires_at_ms")?,
        }),
        (None, None, None) => None,
        _ => return Err(bad("pending_*")),
    };
    let sequence: i64 = row.try_get(14)?;
    let record = ChannelRecord {
        config: Some(config.clone()),
        ceiling: u128_col(row, 9, "ceiling")?,
        voucher,
        charged: u128_col(row, 13, "charged")?,
        balance: u128_opt(row, 18, "onchain_balance")?,
        total_claimed: u128_col(row, 19, "onchain_total_claimed")?,
        sequence: u64_col(sequence, "sequence")?,
        pending,
    };
    let withdraw_requested_at: i64 = row.try_get(20)?;
    let refund_nonce: String = row.try_get(21)?;
    let synced: Option<i64> = row.try_get(22)?;
    let claim_tx_id: Option<i64> = row.try_get(24)?;
    let last_request: Option<i64> = row.try_get(25)?;
    Ok(ChannelRow {
        channel_id: b256_col(row, 0, "channel_id")?,
        network: row.try_get(1)?,
        config,
        record,
        withdraw_requested_at: u64_col(withdraw_requested_at, "withdraw_requested_at")?,
        withdraw_amount: u128_col(row, 26, "withdraw_amount")?,
        refund_nonce: U256::from_str_radix(&refund_nonce, 10).map_err(|_| bad("refund_nonce"))?,
        onchain_synced_at_ms: synced.map(|v| u64_col(v, "onchain_synced_at")).transpose()?,
        claim_target: u128_col(row, 23, "claim_target")?,
        claim_tx_id,
        last_request_at_ms: last_request.map(|v| u64_col(v, "last_request_at")).transpose()?,
    })
}

fn tx_from_row(row: &PgRow) -> Result<TxRow, StoreError> {
    let kind: String = row.try_get(1)?;
    let status: String = row.try_get(2)?;
    let nonce: i64 = row.try_get(4)?;
    let raw: Vec<u8> = row.try_get(5)?;
    let block: Option<i64> = row.try_get(9)?;
    Ok(TxRow {
        id: row.try_get(0)?,
        kind: TxKind::parse(&kind).ok_or_else(|| bad("kind"))?,
        status: TxStatus::parse(&status).ok_or_else(|| bad("status"))?,
        sender: address_col(row, 3, "sender")?,
        nonce: u64_col(nonce, "nonce")?,
        raw_tx: Bytes::from(raw),
        tx_hash: b256_col(row, 6, "tx_hash")?,
        dedupe_key: row.try_get(7)?,
        payload: row.try_get::<sqlx::types::Json<serde_json::Value>, _>(8)?.0,
        block_number: block.map(|b| u64_col(b, "block_number")).transpose()?,
        error: row.try_get(10)?,
    })
}

fn voucher_from_row(row: &PgRow) -> Result<VoucherRow, StoreError> {
    let sequence: i64 = row.try_get(1)?;
    let kind: String = row.try_get(2)?;
    let signature: Vec<u8> = row.try_get(4)?;
    let accepted: i64 = row.try_get(7)?;
    let committed: Option<i64> = row.try_get(8)?;
    let released: Option<i64> = row.try_get(9)?;
    Ok(VoucherRow {
        channel_id: b256_col(row, 0, "channel_id")?,
        sequence: u64_col(sequence, "sequence")?,
        kind: PayloadKind::from_type_tag(&kind).ok_or_else(|| bad("kind"))?,
        max_claimable: u128_col(row, 3, "max_claimable")?,
        signature: Bytes::from(signature),
        price: u128_col(row, 5, "price")?,
        charge: u128_opt(row, 6, "charge")?,
        accepted_at_ms: u64_col(accepted, "accepted_at")?,
        committed_at_ms: committed.map(|v| u64_col(v, "committed_at")).transpose()?,
        released_at_ms: released.map(|v| u64_col(v, "released_at")).transpose()?,
    })
}

fn claim_from_row(row: &PgRow) -> Result<ClaimRow, StoreError> {
    let signature: Vec<u8> = row.try_get(4)?;
    Ok(ClaimRow {
        tx_id: row.try_get(0)?,
        channel_id: b256_col(row, 1, "channel_id")?,
        max_claimable: u128_col(row, 2, "max_claimable")?,
        total_claimed: u128_col(row, 3, "total_claimed")?,
        signature: Bytes::from(signature),
    })
}

const VOUCHER_SELECT: &str = "SELECT channel_id, sequence, kind, max_claimable::text, signature, price::text, \
    charge::text, (extract(epoch FROM accepted_at) * 1000)::bigint, \
    (extract(epoch FROM committed_at) * 1000)::bigint, (extract(epoch FROM released_at) * 1000)::bigint \
    FROM hub_vouchers";

const CLAIM_SELECT: &str =
    "SELECT tx_id, channel_id, max_claimable::text, total_claimed::text, signature FROM hub_claim_rows";

#[async_trait]
impl HubStore for PgStore {
    async fn begin(&self) -> Result<Box<dyn HubTx>, StoreError> {
        Ok(Box::new(PgTx { tx: self.pool.begin().await? }))
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    async fn channel(&self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError> {
        let sql = format!("SELECT {CHANNEL_COLUMNS} FROM hub_channels WHERE channel_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(channel_id.as_slice())
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(channel_from_row)
            .transpose()
    }

    async fn channels(&self) -> Result<Vec<ChannelRow>, StoreError> {
        let sql = format!("SELECT {CHANNEL_COLUMNS} FROM hub_channels ORDER BY channel_id");
        sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(&self.pool).await?.iter().map(channel_from_row).collect()
    }

    async fn vouchers(&self, channel_id: &B256) -> Result<Vec<VoucherRow>, StoreError> {
        let sql = format!("{VOUCHER_SELECT} WHERE channel_id = $1 ORDER BY sequence");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(channel_id.as_slice())
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(voucher_from_row)
            .collect()
    }

    async fn txs(&self, kind: Option<TxKind>) -> Result<Vec<TxRow>, StoreError> {
        let sql = format!("SELECT {TX_COLUMNS} FROM hub_txs WHERE $1::text IS NULL OR kind = $1 ORDER BY id");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(kind.map(TxKind::as_str))
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(tx_from_row)
            .collect()
    }

    async fn claim_rows(&self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError> {
        let sql = format!("{CLAIM_SELECT} WHERE tx_id = $1 ORDER BY channel_id");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tx_id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(claim_from_row)
            .collect()
    }

    async fn unclaimed_channels(&self, withdrawing_only: bool) -> Result<Vec<B256>, StoreError> {
        let ids: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT channel_id FROM hub_channels WHERE charged > onchain_total_claimed \
             AND ($1 = false OR withdraw_requested_at <> 0) ORDER BY channel_id",
        )
        .bind(withdrawing_only)
        .fetch_all(&self.pool)
        .await?;
        ids.iter().map(|id| (id.len() == 32).then(|| B256::from_slice(id)).ok_or_else(|| bad("channel_id"))).collect()
    }
}

struct PgTx {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl HubTx for PgTx {
    async fn lock_channel(&mut self, channel_id: &B256) -> Result<Option<ChannelRow>, StoreError> {
        let sql = format!("SELECT {CHANNEL_COLUMNS} FROM hub_channels WHERE channel_id = $1 FOR UPDATE");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(channel_id.as_slice())
            .fetch_optional(&mut *self.tx)
            .await?
            .as_ref()
            .map(channel_from_row)
            .transpose()
    }

    async fn upsert_channel(&mut self, row: &ChannelRow) -> Result<ChannelRow, StoreError> {
        let c = &row.config;
        let delay = i32::try_from(c.withdrawDelay.to::<u64>()).map_err(|_| StoreError("withdraw_delay".into()))?;
        sqlx::query(
            "INSERT INTO hub_channels (channel_id, network, payer, payer_authorizer, receiver, receiver_authorizer, \
             token, withdraw_delay, salt) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (channel_id) DO NOTHING",
        )
        .bind(row.channel_id.as_slice())
        .bind(&row.network)
        .bind(c.payer.as_slice())
        .bind(c.payerAuthorizer.as_slice())
        .bind(c.receiver.as_slice())
        .bind(c.receiverAuthorizer.as_slice())
        .bind(c.token.as_slice())
        .bind(delay)
        .bind(c.salt.as_slice())
        .execute(&mut *self.tx)
        .await?;
        self.lock_channel(&row.channel_id).await?.ok_or_else(|| StoreError("channel vanished after insert".into()))
    }

    async fn update_channel(&mut self, row: &ChannelRow) -> Result<(), StoreError> {
        let r = &row.record;
        let pending = r.pending.as_ref();
        let voucher = r.voucher.as_ref();
        let result = sqlx::query(
            "UPDATE hub_channels SET ceiling = $2::numeric, voucher_max_claimable = $3::numeric, \
             voucher_signature = $4, voucher_signer = $5, charged = $6::numeric, sequence = $7, \
             pending_sequence = $8, pending_max_charge = $9::numeric, pending_expires_at_ms = $10, \
             onchain_balance = $11::numeric, onchain_total_claimed = $12::numeric, withdraw_requested_at = $13, \
             refund_nonce = $14::numeric, onchain_synced_at = to_timestamp($15::bigint / 1000.0), \
             claim_target = $16::numeric, claim_tx_id = $17, last_request_at = to_timestamp($18::bigint / 1000.0), \
             withdraw_amount = $19::numeric, updated_at = now() WHERE channel_id = $1",
        )
        .bind(row.channel_id.as_slice())
        .bind(r.ceiling.to_string())
        .bind(voucher.map(|v| v.max_claimable.to_string()))
        .bind(voucher.map(|v| v.signature.to_vec()))
        .bind(voucher.map(|v| v.signer.to_vec()))
        .bind(r.charged.to_string())
        .bind(i64_of(r.sequence, "sequence")?)
        .bind(pending.map(|p| i64_of(p.sequence, "pending_sequence")).transpose()?)
        .bind(pending.map(|p| p.max_charge.to_string()))
        .bind(pending.map(|p| i64_of(p.expires_at_ms, "pending_expires_at_ms")).transpose()?)
        .bind(r.balance.map(|b| b.to_string()))
        .bind(r.total_claimed.to_string())
        .bind(i64_of(row.withdraw_requested_at, "withdraw_requested_at")?)
        .bind(row.refund_nonce.to_string())
        .bind(row.onchain_synced_at_ms.map(|v| i64_of(v, "onchain_synced_at")).transpose()?)
        .bind(row.claim_target.to_string())
        .bind(row.claim_tx_id)
        .bind(row.last_request_at_ms.map(|v| i64_of(v, "last_request_at")).transpose()?)
        .bind(row.withdraw_amount.to_string())
        .execute(&mut *self.tx)
        .await?;
        if result.rows_affected() == 1 { Ok(()) } else { Err(StoreError("update of a missing channel".into())) }
    }

    async fn lock_claimable(&mut self, filter: &ClaimFilter) -> Result<Vec<ChannelRow>, StoreError> {
        let ids: Option<Vec<Vec<u8>>> =
            filter.channel_ids.as_ref().map(|ids| ids.iter().map(|id| id.to_vec()).collect());
        let sql = format!(
            "SELECT {CHANNEL_COLUMNS} FROM hub_channels WHERE claim_tx_id IS NULL AND voucher_signature IS NOT NULL \
             AND charged > claim_target AND charged > onchain_total_claimed AND receiver_authorizer = $1 \
             AND ($2::bytea[] IS NULL OR channel_id = ANY($2)) AND NOT (channel_id = ANY($4)) \
             ORDER BY channel_id LIMIT $3 FOR UPDATE SKIP LOCKED"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(filter.receiver_authorizer.as_slice())
            .bind(ids)
            .bind(i64::try_from(filter.limit).unwrap_or(i64::MAX))
            .bind(filter.exclude.iter().map(|id| id.to_vec()).collect::<Vec<_>>())
            .fetch_all(&mut *self.tx)
            .await?
            .iter()
            .map(channel_from_row)
            .collect()
    }

    async fn insert_voucher(&mut self, row: &VoucherRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO hub_vouchers (channel_id, sequence, kind, max_claimable, signature, price, accepted_at) \
             VALUES ($1, $2, $3, $4::numeric, $5, $6::numeric, to_timestamp($7::bigint / 1000.0))",
        )
        .bind(row.channel_id.as_slice())
        .bind(i64_of(row.sequence, "sequence")?)
        .bind(row.kind.as_str())
        .bind(row.max_claimable.to_string())
        .bind(row.signature.to_vec())
        .bind(row.price.to_string())
        .bind(i64_of(row.accepted_at_ms, "accepted_at")?)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    async fn finish_voucher(
        &mut self,
        channel_id: &B256,
        sequence: u64,
        outcome: VoucherOutcome,
    ) -> Result<(), StoreError> {
        let query = match outcome {
            VoucherOutcome::Committed { charge, at_ms } => sqlx::query(
                "UPDATE hub_vouchers SET charge = $3::numeric, committed_at = to_timestamp($4::bigint / 1000.0) \
                 WHERE channel_id = $1 AND sequence = $2",
            )
            .bind(channel_id.as_slice())
            .bind(i64_of(sequence, "sequence")?)
            .bind(charge.to_string())
            .bind(i64_of(at_ms, "committed_at")?),
            VoucherOutcome::Released { at_ms } => sqlx::query(
                "UPDATE hub_vouchers SET released_at = to_timestamp($3::bigint / 1000.0) \
                 WHERE channel_id = $1 AND sequence = $2",
            )
            .bind(channel_id.as_slice())
            .bind(i64_of(sequence, "sequence")?)
            .bind(i64_of(at_ms, "released_at")?),
        };
        let result = query.execute(&mut *self.tx).await?;
        if result.rows_affected() == 1 { Ok(()) } else { Err(StoreError("missing voucher row".into())) }
    }

    async fn lock_nonce(&mut self, sender: &Address) -> Result<Option<u64>, StoreError> {
        let next: Option<i64> = sqlx::query_scalar("SELECT next_nonce FROM hub_nonces WHERE sender = $1 FOR UPDATE")
            .bind(sender.as_slice())
            .fetch_optional(&mut *self.tx)
            .await?;
        next.map(|n| u64_col(n, "next_nonce")).transpose()
    }

    async fn set_nonce(&mut self, sender: &Address, next_nonce: u64) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO hub_nonces (sender, next_nonce) VALUES ($1, $2) \
             ON CONFLICT (sender) DO UPDATE SET next_nonce = EXCLUDED.next_nonce",
        )
        .bind(sender.as_slice())
        .bind(i64_of(next_nonce, "next_nonce")?)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    async fn insert_tx(&mut self, tx: &NewTx) -> Result<TxRow, StoreError> {
        let sql = format!(
            "INSERT INTO hub_txs (kind, status, sender, nonce, raw_tx, tx_hash, dedupe_key, payload) \
             VALUES ($1, 'signed', $2, $3, $4, $5, $6, $7) RETURNING {TX_COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tx.kind.as_str())
            .bind(tx.sender.as_slice())
            .bind(i64_of(tx.nonce, "nonce")?)
            .bind(tx.raw_tx.to_vec())
            .bind(tx.tx_hash.as_slice())
            .bind(tx.dedupe_key.as_deref())
            .bind(sqlx::types::Json(&tx.payload))
            .fetch_one(&mut *self.tx)
            .await?;
        tx_from_row(&row)
    }

    async fn tx_by_dedupe(&mut self, key: &str) -> Result<Option<TxRow>, StoreError> {
        let sql = format!("SELECT {TX_COLUMNS} FROM hub_txs WHERE dedupe_key = $1 FOR UPDATE");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(key)
            .fetch_optional(&mut *self.tx)
            .await?
            .as_ref()
            .map(tx_from_row)
            .transpose()
    }

    async fn lock_tx(&mut self, id: i64) -> Result<Option<TxRow>, StoreError> {
        let sql = format!("SELECT {TX_COLUMNS} FROM hub_txs WHERE id = $1 FOR UPDATE");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&mut *self.tx)
            .await?
            .as_ref()
            .map(tx_from_row)
            .transpose()
    }

    async fn update_tx(
        &mut self,
        id: i64,
        status: TxStatus,
        block_number: Option<u64>,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE hub_txs SET status = $2, block_number = COALESCE($3, block_number), \
             error = COALESCE($4, error), updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(status.as_str())
        .bind(block_number.map(|b| i64_of(b, "block_number")).transpose()?)
        .bind(error)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    async fn insert_claim_row(&mut self, row: &ClaimRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO hub_claim_rows (tx_id, channel_id, max_claimable, total_claimed, signature) \
             VALUES ($1, $2, $3::numeric, $4::numeric, $5)",
        )
        .bind(row.tx_id)
        .bind(row.channel_id.as_slice())
        .bind(row.max_claimable.to_string())
        .bind(row.total_claimed.to_string())
        .bind(row.signature.to_vec())
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    async fn claim_rows(&mut self, tx_id: i64) -> Result<Vec<ClaimRow>, StoreError> {
        let sql = format!("{CLAIM_SELECT} WHERE tx_id = $1 ORDER BY channel_id");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tx_id)
            .fetch_all(&mut *self.tx)
            .await?
            .iter()
            .map(claim_from_row)
            .collect()
    }

    async fn open_txs(&mut self) -> Result<Vec<TxRow>, StoreError> {
        let sql = format!("SELECT {TX_COLUMNS} FROM hub_txs WHERE status IN ('signed', 'broadcast') ORDER BY id");
        sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(&mut *self.tx).await?.iter().map(tx_from_row).collect()
    }

    async fn mined_txs(&mut self) -> Result<Vec<TxRow>, StoreError> {
        let sql = format!("SELECT {TX_COLUMNS} FROM hub_txs WHERE status = 'mined' ORDER BY id");
        sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(&mut *self.tx).await?.iter().map(tx_from_row).collect()
    }

    async fn reopen_tx(&mut self, id: i64) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE hub_txs SET status = 'broadcast', block_number = NULL, updated_at = now() \
             WHERE id = $1 AND status = 'mined'",
        )
        .bind(id)
        .execute(&mut *self.tx)
        .await?;
        if result.rows_affected() == 1 {
            Ok(())
        } else {
            Err(StoreError("only a mined transaction is reopened".into()))
        }
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        self.tx.commit().await?;
        Ok(())
    }
}
