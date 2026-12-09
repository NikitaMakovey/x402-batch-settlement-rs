//! [`ChainClient`] over an HTTP JSON-RPC node (alloy RPC client).

use std::borrow::Cow;

use alloy::rpc::client::RpcClient;
use alloy::rpc::json_rpc::{RpcError, RpcRecv, RpcSend};
use alloy::rpc::types::TransactionReceipt;
use alloy_primitives::{Address, B256, Bytes, U64, U128};
use async_trait::async_trait;
use serde_json::{Value, json};

use super::{ChainClient, ChainError, ChainLog, Fees, Receipt, SendOutcome};

/// HTTP JSON-RPC chain client.
#[derive(Debug, Clone)]
pub struct AlloyChain {
    client: RpcClient,
}

impl AlloyChain {
    /// Connects to `url` (no request is sent yet).
    ///
    /// # Errors
    ///
    /// [`ChainError::Rpc`] for a malformed URL.
    pub fn new(url: &str) -> Result<Self, ChainError> {
        let url = url.parse().map_err(|err| ChainError::Rpc(format!("rpc url: {err}")))?;
        Ok(Self { client: RpcClient::new_http(url) })
    }

    async fn request<P: RpcSend, R: RpcRecv>(&self, method: &'static str, params: P) -> Result<R, ChainError> {
        self.client.request(Cow::Borrowed(method), params).await.map_err(|err| classify(method, &err))
    }
}

fn classify<E: std::fmt::Display>(method: &str, err: &RpcError<E>) -> ChainError {
    match err {
        RpcError::ErrorResp(payload) => {
            let message = payload.message.to_string();
            let lower = message.to_lowercase();
            let data = payload.data.as_ref().map_or_else(String::new, |d| d.get().to_owned());
            if payload.code == 3 || lower.contains("revert") {
                ChainError::Revert(format!("{message} {data}").trim().to_owned())
            } else if method == "eth_sendRawTransaction" {
                ChainError::Rejected(message)
            } else {
                ChainError::Rpc(format!("{method}: {message} (code {})", payload.code))
            }
        }
        other => ChainError::Rpc(format!("{method}: {other}")),
    }
}

fn block_field(block: &Value, field: &str) -> Result<u128, ChainError> {
    let raw =
        block.get(field).and_then(Value::as_str).ok_or_else(|| ChainError::Rpc(format!("block without {field}")))?;
    u128::from_str_radix(raw.trim_start_matches("0x"), 16).map_err(|err| ChainError::Rpc(format!("{field}: {err}")))
}

#[async_trait]
impl ChainClient for AlloyChain {
    async fn chain_id(&self) -> Result<u64, ChainError> {
        let id: U64 = self.request("eth_chainId", ()).await?;
        Ok(id.to::<u64>())
    }

    async fn code(&self, address: Address) -> Result<Bytes, ChainError> {
        self.request("eth_getCode", (address, "latest")).await
    }

    async fn call(&self, from: Option<Address>, to: Address, data: Bytes) -> Result<Bytes, ChainError> {
        let mut tx = json!({"to": to, "input": data});
        if let Some(from) = from {
            tx["from"] = json!(from);
        }
        self.request("eth_call", (tx, "latest")).await
    }

    async fn estimate_gas(&self, from: Address, to: Address, data: Bytes) -> Result<u64, ChainError> {
        let gas: U64 =
            self.request("eth_estimateGas", (json!({"from": from, "to": to, "input": data}), "latest")).await?;
        Ok(gas.to::<u64>())
    }

    async fn fees(&self) -> Result<Fees, ChainError> {
        let block: Value = self.request("eth_getBlockByNumber", ("latest", false)).await?;
        let base = block_field(&block, "baseFeePerGas")?;
        let priority: u128 = match self.request::<_, U128>("eth_maxPriorityFeePerGas", ()).await {
            Ok(tip) => tip.to::<u128>(),
            Err(_) => 1_000_000_000,
        };
        Ok(Fees {
            max_fee_per_gas: base.saturating_mul(2).saturating_add(priority),
            max_priority_fee_per_gas: priority,
        })
    }

    async fn nonce(&self, address: Address, pending: bool) -> Result<u64, ChainError> {
        let tag = if pending { "pending" } else { "latest" };
        let nonce: U64 = self.request("eth_getTransactionCount", (address, tag)).await?;
        Ok(nonce.to::<u64>())
    }

    async fn send_raw(&self, raw: Bytes) -> Result<SendOutcome, ChainError> {
        match self.request::<_, B256>("eth_sendRawTransaction", (raw,)).await {
            Ok(_) => Ok(SendOutcome::Accepted),
            Err(ChainError::Rejected(message)) => {
                let lower = message.to_lowercase();
                if lower.contains("already known") || lower.contains("already imported") {
                    Ok(SendOutcome::AlreadyKnown)
                } else if lower.contains("nonce too low") || lower.contains("nonce is too low") {
                    Ok(SendOutcome::NonceTooLow)
                } else {
                    Err(ChainError::Rejected(message))
                }
            }
            Err(other) => Err(other),
        }
    }

    async fn receipt(&self, hash: B256) -> Result<Option<Receipt>, ChainError> {
        let receipt: Option<TransactionReceipt> = self.request("eth_getTransactionReceipt", (hash,)).await?;
        Ok(receipt.map(|r| Receipt {
            tx_hash: r.transaction_hash,
            success: r.status(),
            block_number: r.block_number.unwrap_or_default(),
            logs: r.inner.logs().iter().map(|log| log.inner.clone()).collect(),
        }))
    }

    async fn block_number(&self) -> Result<u64, ChainError> {
        let number: U64 = self.request("eth_blockNumber", ()).await?;
        Ok(number.to::<u64>())
    }

    async fn finalized_block_number(&self) -> Result<u64, ChainError> {
        let block: Value = self.request("eth_getBlockByNumber", ("finalized", false)).await?;
        u64::try_from(block_field(&block, "number")?).map_err(|_| ChainError::Rpc("finalized block number".into()))
    }

    async fn logs(&self, address: Address, topic0: B256, from: u64, to: u64) -> Result<Vec<ChainLog>, ChainError> {
        let filter = json!({
            "address": address,
            "topics": [topic0],
            "fromBlock": format!("{from:#x}"),
            "toBlock": format!("{to:#x}"),
        });
        let logs: Vec<alloy::rpc::types::Log> = self.request("eth_getLogs", (filter,)).await?;
        Ok(logs
            .into_iter()
            .map(|log| ChainLog {
                block_number: log.block_number.unwrap_or_default(),
                tx_hash: log.transaction_hash.unwrap_or_default(),
                log: log.inner,
            })
            .collect())
    }

    async fn timestamp(&self) -> Result<u64, ChainError> {
        let block: Value = self.request("eth_getBlockByNumber", ("latest", false)).await?;
        u64::try_from(block_field(&block, "timestamp")?).map_err(|err| ChainError::Rpc(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use alloy::rpc::json_rpc::ErrorPayload;

    use super::*;

    fn resp(code: i64, message: &'static str) -> RpcError<String> {
        RpcError::ErrorResp(ErrorPayload { code, message: Cow::Borrowed(message), data: None })
    }

    #[test]
    fn classifies_errors() {
        assert!(matches!(classify("eth_estimateGas", &resp(3, "execution reverted")), ChainError::Revert(_)));
        assert!(matches!(classify("eth_call", &resp(-32000, "execution reverted: x")), ChainError::Revert(_)));
        assert!(matches!(classify("eth_sendRawTransaction", &resp(-32000, "nonce too low")), ChainError::Rejected(_)));
        assert!(matches!(classify("eth_chainId", &resp(-32000, "boom")), ChainError::Rpc(_)));
    }
}
