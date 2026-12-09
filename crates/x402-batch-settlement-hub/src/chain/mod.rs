//! Chain access.
//!
//! [`ChainClient`] is the JSON-RPC surface the hub needs. [`alloy::AlloyChain`] talks
//! to a node; [`fake::FakeChain`] implements the contract semantics in Rust for
//! tests (it can hold, drop and mine transactions on demand). Contract reads are
//! helpers over [`ChainClient::call`].

pub mod alloy;
pub mod fake;

use alloy_primitives::{Address, B256, Bytes, Log, U256};
use alloy_sol_types::SolCall;
use async_trait::async_trait;

use crate::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement, IToken};

/// RPC failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The call or gas estimation reverted.
    #[error("execution reverted: {0}")]
    Revert(String),
    /// The node rejected a raw transaction.
    #[error("transaction rejected: {0}")]
    Rejected(String),
    /// Transport or decoding failure.
    #[error("rpc: {0}")]
    Rpc(String),
}

/// What happened to `eth_sendRawTransaction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Accepted into the pool.
    Accepted,
    /// The node already has it ("already known").
    AlreadyKnown,
    /// "nonce too low": mined already, or the nonce was used by another transaction.
    NonceTooLow,
}

/// EIP-1559 fees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fees {
    /// `maxFeePerGas`.
    pub max_fee_per_gas: u128,
    /// `maxPriorityFeePerGas`.
    pub max_priority_fee_per_gas: u128,
}

/// A transaction receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Transaction hash.
    pub tx_hash: B256,
    /// `status == 1`.
    pub success: bool,
    /// Block number.
    pub block_number: u64,
    /// Logs.
    pub logs: Vec<Log>,
}

/// A log with its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLog {
    /// Log.
    pub log: Log,
    /// Block number.
    pub block_number: u64,
    /// Transaction hash.
    pub tx_hash: B256,
}

/// Onchain channel state (`channels`, `pendingWithdrawals`, `refundNonce`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelState {
    /// Escrowed balance.
    pub balance: u128,
    /// Claimed so far.
    pub total_claimed: u128,
    /// `pendingWithdrawals(id).initiatedAt` (0 = none).
    pub withdraw_requested_at: u64,
    /// `pendingWithdrawals(id).amount`: what the payer takes back at
    /// `finalizeWithdraw` (capped there at `balance − totalClaimed`).
    pub withdraw_amount: u128,
    /// `refundNonce(id)`.
    pub refund_nonce: U256,
}

/// JSON-RPC surface used by the hub.
#[async_trait]
pub trait ChainClient: Send + Sync + 'static {
    /// `eth_chainId`.
    async fn chain_id(&self) -> Result<u64, ChainError>;
    /// `eth_getCode` at `latest`.
    async fn code(&self, address: Address) -> Result<Bytes, ChainError>;
    /// `eth_call` at `latest`; a revert is [`ChainError::Revert`].
    async fn call(&self, from: Option<Address>, to: Address, data: Bytes) -> Result<Bytes, ChainError>;
    /// `eth_estimateGas` at `latest`; a revert is [`ChainError::Revert`].
    async fn estimate_gas(&self, from: Address, to: Address, data: Bytes) -> Result<u64, ChainError>;
    /// EIP-1559 fee estimate.
    async fn fees(&self) -> Result<Fees, ChainError>;
    /// `eth_getTransactionCount` at `pending` or `latest`.
    async fn nonce(&self, address: Address, pending: bool) -> Result<u64, ChainError>;
    /// `eth_sendRawTransaction`.
    async fn send_raw(&self, raw: Bytes) -> Result<SendOutcome, ChainError>;
    /// `eth_getTransactionReceipt`.
    async fn receipt(&self, hash: B256) -> Result<Option<Receipt>, ChainError>;
    /// `eth_blockNumber`.
    async fn block_number(&self) -> Result<u64, ChainError>;
    /// Number of the `finalized` block.
    async fn finalized_block_number(&self) -> Result<u64, ChainError>;
    /// `eth_getLogs` of `address` with `topic0`, inclusive block range.
    async fn logs(&self, address: Address, topic0: B256, from: u64, to: u64) -> Result<Vec<ChainLog>, ChainError>;
    /// Latest block timestamp (seconds).
    async fn timestamp(&self) -> Result<u64, ChainError>;
}

fn decode<C: SolCall>(raw: &Bytes) -> Result<C::Return, ChainError> {
    C::abi_decode_returns(raw).map_err(|err| ChainError::Rpc(format!("decode {}: {err}", C::SIGNATURE)))
}

/// Reads `channels`, `pendingWithdrawals` and `refundNonce` of a channel at `latest`.
///
/// # Errors
///
/// RPC failure.
pub async fn read_channel(chain: &dyn ChainClient, channel_id: B256) -> Result<ChannelState, ChainError> {
    let to = BATCH_SETTLEMENT_ADDRESS;
    let channels =
        chain.call(None, to, IBatchSettlement::channelsCall { channelId: channel_id }.abi_encode().into()).await?;
    let channels = decode::<IBatchSettlement::channelsCall>(&channels)?;
    let withdrawal = chain
        .call(None, to, IBatchSettlement::pendingWithdrawalsCall { channelId: channel_id }.abi_encode().into())
        .await?;
    let withdrawal = decode::<IBatchSettlement::pendingWithdrawalsCall>(&withdrawal)?;
    let refund_nonce =
        chain.call(None, to, IBatchSettlement::refundNonceCall { channelId: channel_id }.abi_encode().into()).await?;
    let refund_nonce = decode::<IBatchSettlement::refundNonceCall>(&refund_nonce)?;
    Ok(ChannelState {
        balance: channels.balance,
        total_claimed: channels.totalClaimed,
        withdraw_requested_at: withdrawal.initiatedAt.to::<u64>(),
        withdraw_amount: withdrawal.amount,
        refund_nonce,
    })
}

/// `token.balanceOf(owner)`.
///
/// # Errors
///
/// RPC failure.
pub async fn token_balance(chain: &dyn ChainClient, token: Address, owner: Address) -> Result<U256, ChainError> {
    let raw = chain.call(None, token, IToken::balanceOfCall { account: owner }.abi_encode().into()).await?;
    decode::<IToken::balanceOfCall>(&raw)
}
