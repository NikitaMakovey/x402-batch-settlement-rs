//! In-process chain with the `x402BatchSettlement` semantics, for tests.
//!
//! It implements what the hub touches: `deposit` through the ERC-3009 collector
//! (checks the `ReceiveWithAuthorization` signature, window and nonce like
//! `FiatToken`), `claimWithSignature` (`ClaimBatch` signature, then
//! `_processVoucherClaim` per row with R1 voucher digests and strict ECDSA),
//! `settle`, and the `channels` / `pendingWithdrawals` / `refundNonce` /
//! `balanceOf` reads. Raw transactions are decoded and signature-checked. They wait
//! in a pool until [`FakeChain::mine`] unless auto-mining is on, and tests can drop
//! the pool or the next sends to simulate a node losing transactions.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use alloy::consensus::TxEnvelope;
use alloy::eips::eip2718::Decodable2718;
use alloy_primitives::{Address, B256, Bytes, Log, LogData, U256, address};
use alloy_sol_types::{SolCall, SolEvent, SolStruct, SolValue};
use async_trait::async_trait;
use x402_batch_settlement::eip712;
use x402_batch_settlement::signature::StrictSignature;

use super::{ChainClient, ChainError, ChainLog, Fees, Receipt, SendOutcome};
use crate::contracts::{
    BATCH_SETTLEMENT_ADDRESS, ERC3009_COLLECTOR_ADDRESS, IBatchSettlement, IToken, ReceiveWithAuthorization,
    batch_settlement_artifact, batch_settlement_immutables, claim_batch_digest, erc3009_collector_artifact,
    erc3009_collector_immutables, erc3009_deposit_nonce, from_contract_config, token_domain,
};

/// Gas every successful estimate reports.
pub const FAKE_GAS: u64 = 300_000;

#[derive(Debug, Clone)]
struct PendingTx {
    hash: B256,
    sender: Address,
    nonce: u64,
    to: Address,
    input: Bytes,
}

#[derive(Debug, Clone)]
struct State {
    chain_id: u64,
    token: Address,
    token_name: String,
    token_version: String,
    block: u64,
    timestamp: u64,
    balances: HashMap<Address, U256>,
    used_authorizations: HashSet<(Address, B256)>,
    channels: HashMap<B256, (u128, u128)>,
    /// `pendingWithdrawals(id)`: `(amount, initiatedAt)`.
    withdrawals: HashMap<B256, (u128, u64)>,
    receivers: HashMap<(Address, Address), (u128, u128)>,
    nonces: HashMap<Address, u64>,
    pool: Vec<PendingTx>,
    receipts: HashMap<B256, Receipt>,
    logs: Vec<ChainLog>,
    auto_mine: bool,
    drop_sends: usize,
    sends: usize,
    /// `finalized = block − finality_depth`.
    finality_depth: u64,
}

/// In-memory chain; see the module docs.
#[derive(Debug)]
pub struct FakeChain {
    state: Mutex<State>,
    snapshots: Mutex<Vec<State>>,
}

type Exec = Result<(Vec<Log>, Bytes), String>;

fn revert(reason: &str) -> String {
    reason.to_owned()
}

fn log<E: SolEvent>(event: &E) -> Log {
    Log { address: BATCH_SETTLEMENT_ADDRESS, data: event.encode_log_data() }
}

impl State {
    fn domain(&self) -> alloy_sol_types::Eip712Domain {
        eip712::domain(self.chain_id, BATCH_SETTLEMENT_ADDRESS)
    }

    fn transfer(&mut self, from: Address, to: Address, amount: U256) -> Result<(), String> {
        let balance = self.balances.get(&from).copied().unwrap_or_default();
        if balance < amount {
            return Err(revert("ERC20: transfer amount exceeds balance"));
        }
        self.balances.insert(from, balance - amount);
        *self.balances.entry(to).or_default() += amount;
        Ok(())
    }

    fn execute(&mut self, sender: Address, to: Address, input: &[u8]) -> Exec {
        if input.len() < 4 {
            return Err(revert("no selector"));
        }
        let selector: [u8; 4] = input[..4].try_into().expect("4 bytes");
        if to == self.token {
            return match selector {
                IToken::balanceOfCall::SELECTOR => {
                    let call = IToken::balanceOfCall::abi_decode(input).map_err(|e| e.to_string())?;
                    let balance = self.balances.get(&call.account).copied().unwrap_or_default();
                    Ok((vec![], balance.abi_encode().into()))
                }
                IToken::authorizationStateCall::SELECTOR => {
                    let call = IToken::authorizationStateCall::abi_decode(input).map_err(|e| e.to_string())?;
                    let used = self.used_authorizations.contains(&(call.authorizer, call.nonce));
                    Ok((vec![], used.abi_encode().into()))
                }
                _ => Err(revert("unknown token selector")),
            };
        }
        if to != BATCH_SETTLEMENT_ADDRESS {
            return Err(revert("no contract at address"));
        }
        match selector {
            IBatchSettlement::depositCall::SELECTOR => {
                let call = IBatchSettlement::depositCall::abi_decode(input).map_err(|e| e.to_string())?;
                self.deposit(sender, &call)
            }
            IBatchSettlement::claimWithSignatureCall::SELECTOR => {
                let call = IBatchSettlement::claimWithSignatureCall::abi_decode(input).map_err(|e| e.to_string())?;
                self.claim_with_signature(sender, &call)
            }
            IBatchSettlement::settleCall::SELECTOR => {
                let call = IBatchSettlement::settleCall::abi_decode(input).map_err(|e| e.to_string())?;
                self.settle(sender, call.receiver, call.token)
            }
            IBatchSettlement::channelsCall::SELECTOR => {
                let call = IBatchSettlement::channelsCall::abi_decode(input).map_err(|e| e.to_string())?;
                let (balance, claimed) = self.channels.get(&call.channelId).copied().unwrap_or_default();
                Ok((vec![], (balance, claimed).abi_encode_params().into()))
            }
            IBatchSettlement::pendingWithdrawalsCall::SELECTOR => {
                let call = IBatchSettlement::pendingWithdrawalsCall::abi_decode(input).map_err(|e| e.to_string())?;
                let (amount, at) = self.withdrawals.get(&call.channelId).copied().unwrap_or_default();
                let at = alloy_primitives::aliases::U40::try_from(at).map_err(|e| e.to_string())?;
                Ok((vec![], (amount, at).abi_encode_params().into()))
            }
            IBatchSettlement::receiversCall::SELECTOR => {
                let call = IBatchSettlement::receiversCall::abi_decode(input).map_err(|e| e.to_string())?;
                let (claimed, settled) = self.receivers.get(&(call.receiver, call.token)).copied().unwrap_or_default();
                Ok((vec![], (claimed, settled).abi_encode_params().into()))
            }
            IBatchSettlement::refundNonceCall::SELECTOR => Ok((vec![], U256::ZERO.abi_encode().into())),
            IBatchSettlement::getClaimBatchDigestCall::SELECTOR => {
                let call = IBatchSettlement::getClaimBatchDigestCall::abi_decode(input).map_err(|e| e.to_string())?;
                Ok((vec![], claim_batch_digest(&call.voucherClaims, self.chain_id).abi_encode().into()))
            }
            _ => Err(revert("unknown selector")),
        }
    }

    fn deposit(&mut self, sender: Address, call: &IBatchSettlement::depositCall) -> Exec {
        let config = &call.config;
        if config.payer.is_zero()
            || config.receiver.is_zero()
            || config.receiverAuthorizer.is_zero()
            || config.token.is_zero()
        {
            return Err(revert("InvalidChannel"));
        }
        let delay = config.withdrawDelay.to::<u64>();
        if !(x402_batch_settlement::constants::MIN_WITHDRAW_DELAY
            ..=x402_batch_settlement::constants::MAX_WITHDRAW_DELAY)
            .contains(&delay)
        {
            return Err(revert("WithdrawDelayOutOfRange"));
        }
        if call.amount == 0 {
            return Err(revert("ZeroDeposit"));
        }
        if call.collector != ERC3009_COLLECTOR_ADDRESS {
            return Err(revert("InvalidCollector"));
        }
        if config.token != self.token {
            return Err(revert("unknown token"));
        }
        let channel_id = eip712::channel_id(&from_contract_config(config), &self.domain());
        let (balance, claimed) = self.channels.get(&channel_id).copied().unwrap_or_default();
        let new_balance = balance.checked_add(call.amount).ok_or_else(|| revert("DepositOverflow"))?;

        // ERC3009DepositCollector.collect -> token.receiveWithAuthorization(bytes signature)
        let (valid_after, valid_before, salt, signature) =
            <(U256, U256, U256, Bytes)>::abi_decode_params(&call.collectorData).map_err(|e| e.to_string())?;
        let nonce = erc3009_deposit_nonce(channel_id, salt);
        let now = U256::from(self.timestamp);
        if now <= valid_after {
            return Err(revert("FiatTokenV2: authorization is not yet valid"));
        }
        if now >= valid_before {
            return Err(revert("FiatTokenV2: authorization is expired"));
        }
        if self.used_authorizations.contains(&(config.payer, nonce)) {
            return Err(revert("FiatTokenV2: authorization is used or canceled"));
        }
        let digest = ReceiveWithAuthorization {
            from: config.payer,
            to: ERC3009_COLLECTOR_ADDRESS,
            value: U256::from(call.amount),
            validAfter: valid_after,
            validBefore: valid_before,
            nonce,
        }
        .eip712_signing_hash(&token_domain(&self.token_name, &self.token_version, self.chain_id, self.token));
        let signer = StrictSignature::from_slice(&signature)
            .and_then(|sig| sig.recover(&digest))
            .map_err(|_| revert("FiatTokenV2: invalid signature"))?;
        if signer != config.payer {
            return Err(revert("FiatTokenV2: invalid signature"));
        }
        self.used_authorizations.insert((config.payer, nonce));
        self.transfer(config.payer, BATCH_SETTLEMENT_ADDRESS, U256::from(call.amount))?;
        self.channels.insert(channel_id, (new_balance, claimed));
        let event =
            IBatchSettlement::Deposited { channelId: channel_id, sender, amount: call.amount, newBalance: new_balance };
        Ok((vec![log(&event)], Bytes::new()))
    }

    fn claim_with_signature(&mut self, sender: Address, call: &IBatchSettlement::claimWithSignatureCall) -> Exec {
        let claims = &call.voucherClaims;
        let first = claims.first().ok_or_else(|| revert("EmptyBatch"))?;
        let authorizer = first.voucher.channel.receiverAuthorizer;
        let digest = claim_batch_digest(claims, self.chain_id);
        let recovered = StrictSignature::from_slice(&call.authorizerSignature)
            .and_then(|sig| sig.recover(&digest))
            .map_err(|_| revert("InvalidSignature"))?;
        if recovered != authorizer {
            return Err(revert("InvalidSignature"));
        }
        let domain = self.domain();
        let mut logs = Vec::new();
        for claim in claims {
            let config = &claim.voucher.channel;
            if config.receiverAuthorizer != authorizer {
                return Err(revert("NotReceiverAuthorizer"));
            }
            let channel_id = eip712::channel_id(&from_contract_config(config), &domain);
            let (balance, claimed) = self.channels.get(&channel_id).copied().unwrap_or_default();
            if claim.totalClaimed <= claimed {
                continue;
            }
            if claim.totalClaimed > claim.voucher.maxClaimableAmount {
                return Err(revert("ClaimExceedsCeiling"));
            }
            if claim.totalClaimed > balance {
                return Err(revert("ClaimExceedsBalance"));
            }
            if config.payerAuthorizer.is_zero() {
                return Err(revert("InvalidSignature (EIP-1271 payers are not modelled)"));
            }
            let voucher_digest = eip712::voucher_digest(channel_id, claim.voucher.maxClaimableAmount, &domain);
            let signer = StrictSignature::from_slice(&claim.signature)
                .and_then(|sig| sig.recover(&voucher_digest))
                .map_err(|_| revert("InvalidSignature"))?;
            if signer != config.payerAuthorizer {
                return Err(revert("InvalidSignature"));
            }
            let delta = claim.totalClaimed - claimed;
            self.channels.insert(channel_id, (balance, claim.totalClaimed));
            self.receivers.entry((config.receiver, config.token)).or_default().0 += delta;
            logs.push(log(&IBatchSettlement::Claimed {
                channelId: channel_id,
                sender,
                claimAmount: delta,
                newTotalClaimed: claim.totalClaimed,
            }));
        }
        Ok((logs, Bytes::new()))
    }

    fn settle(&mut self, sender: Address, receiver: Address, token: Address) -> Exec {
        let entry = self.receivers.entry((receiver, token)).or_default();
        let amount = entry.0 - entry.1;
        if amount == 0 {
            return Ok((vec![], Bytes::new()));
        }
        entry.1 = entry.0;
        self.transfer(BATCH_SETTLEMENT_ADDRESS, receiver, U256::from(amount))?;
        Ok((vec![log(&IBatchSettlement::Settled { receiver, token, sender, amount })], Bytes::new()))
    }

    fn account_nonce(&self, address: Address) -> u64 {
        self.nonces.get(&address).copied().unwrap_or_default()
    }

    fn mine(&mut self) -> usize {
        let mut mined = 0;
        loop {
            self.pool.retain(|tx| tx.nonce >= self.nonces.get(&tx.sender).copied().unwrap_or_default());
            let Some(index) = self.pool.iter().position(|tx| tx.nonce == self.account_nonce(tx.sender)) else {
                return mined;
            };
            let tx = self.pool.remove(index);
            self.block += 1;
            self.timestamp += 1;
            let mut next = self.clone();
            let outcome = next.execute(tx.sender, tx.to, &tx.input);
            let (success, logs) = match outcome {
                Ok((logs, _)) => {
                    *self = next;
                    (true, logs)
                }
                Err(_) => (false, vec![]),
            };
            self.nonces.insert(tx.sender, tx.nonce + 1);
            for entry in &logs {
                self.logs.push(ChainLog { log: entry.clone(), block_number: self.block, tx_hash: tx.hash });
            }
            self.receipts.insert(tx.hash, Receipt { tx_hash: tx.hash, success, block_number: self.block, logs });
            mined += 1;
        }
    }
}

/// Construction parameters of a [`FakeChain`].
#[derive(Debug, Clone)]
pub struct FakeChainConfig {
    /// Chain id.
    pub chain_id: u64,
    /// The only token (ERC-3009).
    pub token: Address,
    /// Token EIP-712 name.
    pub token_name: String,
    /// Token EIP-712 version.
    pub token_version: String,
    /// Initial block timestamp (seconds).
    pub timestamp: u64,
}

impl Default for FakeChainConfig {
    fn default() -> Self {
        Self {
            chain_id: 31_337,
            token: address!("0x5FbDB2315678afecb367f032d93F642f64180aa3"),
            token_name: "USDC".to_owned(),
            token_version: "2".to_owned(),
            timestamp: x402_batch_settlement::unix_now_ms() / 1000,
        }
    }
}

impl FakeChain {
    /// A chain with no balances, auto-mining off.
    pub fn new(config: FakeChainConfig) -> Self {
        Self {
            state: Mutex::new(State {
                chain_id: config.chain_id,
                token: config.token,
                token_name: config.token_name,
                token_version: config.token_version,
                block: 1,
                timestamp: config.timestamp,
                balances: HashMap::new(),
                used_authorizations: HashSet::new(),
                channels: HashMap::new(),
                receivers: HashMap::new(),
                nonces: HashMap::new(),
                pool: Vec::new(),
                receipts: HashMap::new(),
                logs: Vec::new(),
                auto_mine: false,
                drop_sends: 0,
                sends: 0,
                finality_depth: 0,
                withdrawals: HashMap::new(),
            }),
            snapshots: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Credits `amount` tokens to `to`.
    pub fn mint(&self, to: Address, amount: u128) {
        *self.lock().balances.entry(to).or_default() += U256::from(amount);
    }

    /// Token balance.
    pub fn balance_of(&self, owner: Address) -> U256 {
        self.lock().balances.get(&owner).copied().unwrap_or_default()
    }

    /// Mines every pool transaction whose nonce is next, one block each.
    pub fn mine(&self) -> usize {
        self.lock().mine()
    }

    /// Mines on every accepted send.
    pub fn set_auto_mine(&self, on: bool) {
        let mut state = self.lock();
        state.auto_mine = on;
        if on {
            state.mine();
        }
    }

    /// Forgets every pool transaction (a node restart without persistence).
    pub fn drop_pool(&self) -> usize {
        let mut state = self.lock();
        let dropped = state.pool.len();
        state.pool.clear();
        dropped
    }

    /// The next `n` sends return success but are discarded.
    pub fn drop_next_sends(&self, n: usize) {
        self.lock().drop_sends = n;
    }

    /// Advances the block timestamp.
    pub fn advance_time(&self, seconds: u64) {
        self.lock().timestamp += seconds;
    }

    /// `(balance, totalClaimed)` of a channel.
    pub fn channel(&self, channel_id: B256) -> (u128, u128) {
        self.lock().channels.get(&channel_id).copied().unwrap_or_default()
    }

    /// Transactions waiting in the pool.
    pub fn pool_len(&self) -> usize {
        self.lock().pool.len()
    }

    /// Number of `eth_sendRawTransaction` calls seen.
    pub fn sends(&self) -> usize {
        self.lock().sends
    }

    /// Every `Claimed` event: `(channelId, claimAmount, newTotalClaimed)`.
    pub fn claimed_events(&self) -> Vec<(B256, u128, u128)> {
        self.lock()
            .logs
            .iter()
            .filter_map(|entry| IBatchSettlement::Claimed::decode_log(&entry.log).ok())
            .map(|event| (event.channelId, event.claimAmount, event.newTotalClaimed))
            .collect()
    }

    /// Blocks behind the head that are not final yet (`eth_getBlockByNumber("finalized")`).
    pub fn set_finality_depth(&self, depth: u64) {
        self.lock().finality_depth = depth;
    }

    /// Saves the whole chain state (`evm_snapshot`); returns its id.
    pub fn snapshot(&self) -> usize {
        let state = self.lock().clone();
        let mut snapshots = self.snapshots.lock().unwrap_or_else(PoisonError::into_inner);
        snapshots.push(state);
        snapshots.len() - 1
    }

    /// Reorg: goes back to snapshot `id` (`evm_revert`). Blocks, receipts, logs and
    /// state after it are gone; transactions mined since are not put back in the
    /// pool (as after a node restart), so they must be re-broadcast.
    pub fn revert(&self, id: usize) {
        let snapshot = self.snapshots.lock().unwrap_or_else(PoisonError::into_inner)[id].clone();
        let mut state = self.lock();
        let (sends, auto_mine) = (state.sends, state.auto_mine);
        *state = snapshot;
        state.sends = sends;
        state.auto_mine = auto_mine;
    }

    /// `initiateWithdraw(config, amount)` by the payer, in a new block (emits
    /// `WithdrawInitiated`).
    ///
    /// # Panics
    ///
    /// When the contract would revert (a withdrawal pending, or more than the
    /// unclaimed balance).
    pub fn initiate_withdraw(&self, channel_id: B256, amount: u128, withdraw_delay: u64) {
        let mut state = self.lock();
        let (balance, claimed) = state.channels.get(&channel_id).copied().unwrap_or_default();
        assert!(!state.withdrawals.contains_key(&channel_id), "WithdrawalAlreadyPending");
        assert!(amount > 0 && amount <= balance - claimed, "initiateWithdraw amount");
        state.block += 1;
        state.timestamp += 1;
        let at = state.timestamp;
        state.withdrawals.insert(channel_id, (amount, at));
        let event = IBatchSettlement::WithdrawInitiated {
            channelId: channel_id,
            amount,
            finalizeAfter: alloy_primitives::aliases::U40::from(at + withdraw_delay),
        };
        let block = state.block;
        state.logs.push(ChainLog { log: log(&event), block_number: block, tx_hash: B256::ZERO });
    }

    /// `finalizeWithdraw(config)`: pays the payer `min(amount, balance −
    /// totalClaimed)` and clears the withdrawal; returns the amount. Does not
    /// check the delay (tests advance time themselves).
    ///
    /// # Panics
    ///
    /// When no withdrawal is pending.
    pub fn finalize_withdraw(&self, channel_id: B256, payer: Address) -> u128 {
        let mut state = self.lock();
        let (amount, _) = state.withdrawals.remove(&channel_id).expect("WithdrawalNotPending");
        let (balance, claimed) = state.channels.get(&channel_id).copied().unwrap_or_default();
        let paid = amount.min(balance - claimed);
        state.channels.insert(channel_id, (balance - paid, claimed));
        state.transfer(BATCH_SETTLEMENT_ADDRESS, payer, U256::from(paid)).expect("escrow holds the balance");
        state.block += 1;
        state.timestamp += 1;
        let block = state.block;
        let event = IBatchSettlement::WithdrawFinalized { channelId: channel_id, sender: payer, amount: paid };
        state.logs.push(ChainLog { log: log(&event), block_number: block, tx_hash: B256::ZERO });
        paid
    }

    /// Every receipt, by block.
    pub fn receipts(&self) -> Vec<Receipt> {
        let mut receipts: Vec<Receipt> = self.lock().receipts.values().cloned().collect();
        receipts.sort_by_key(|receipt| receipt.block_number);
        receipts
    }
}

fn simulate(state: &State, from: Address, to: Address, input: &[u8]) -> Result<Bytes, ChainError> {
    let mut scratch = state.clone();
    scratch.execute(from, to, input).map(|(_, output)| output).map_err(ChainError::Revert)
}

#[async_trait]
impl ChainClient for FakeChain {
    async fn chain_id(&self) -> Result<u64, ChainError> {
        Ok(self.lock().chain_id)
    }

    async fn code(&self, address: Address) -> Result<Bytes, ChainError> {
        let (token, chain_id) = {
            let state = self.lock();
            (state.token, state.chain_id)
        };
        let runtime = |artifact: crate::contracts::Artifact, immutables| -> Bytes {
            artifact.expected_runtime(&immutables).expect("committed artifact").into()
        };
        Ok(if address == BATCH_SETTLEMENT_ADDRESS {
            runtime(batch_settlement_artifact(), batch_settlement_immutables(chain_id))
        } else if address == ERC3009_COLLECTOR_ADDRESS {
            runtime(erc3009_collector_artifact(), erc3009_collector_immutables())
        } else if address == token {
            Bytes::from_static(&[0x60, 0x00])
        } else {
            Bytes::new()
        })
    }

    async fn call(&self, from: Option<Address>, to: Address, data: Bytes) -> Result<Bytes, ChainError> {
        simulate(&self.lock(), from.unwrap_or_default(), to, &data)
    }

    async fn estimate_gas(&self, from: Address, to: Address, data: Bytes) -> Result<u64, ChainError> {
        simulate(&self.lock(), from, to, &data).map(|_| FAKE_GAS)
    }

    async fn fees(&self) -> Result<Fees, ChainError> {
        Ok(Fees { max_fee_per_gas: 2_000_000_000, max_priority_fee_per_gas: 1_000_000_000 })
    }

    async fn nonce(&self, address: Address, pending: bool) -> Result<u64, ChainError> {
        let state = self.lock();
        let mut nonce = state.account_nonce(address);
        if pending {
            while state.pool.iter().any(|tx| tx.sender == address && tx.nonce == nonce) {
                nonce += 1;
            }
        }
        Ok(nonce)
    }

    async fn send_raw(&self, raw: Bytes) -> Result<SendOutcome, ChainError> {
        let envelope = TxEnvelope::decode_2718(&mut raw.as_ref()).map_err(|e| ChainError::Rejected(e.to_string()))?;
        let signed = envelope.as_eip1559().ok_or_else(|| ChainError::Rejected("only EIP-1559".into()))?;
        let tx = signed.tx();
        let sender = signed
            .signature()
            .recover_address_from_prehash(&signed.signature_hash())
            .map_err(|e| ChainError::Rejected(e.to_string()))?;
        let to = tx.to.to().copied().ok_or_else(|| ChainError::Rejected("contract creation".into()))?;
        let hash = *signed.hash();
        let mut state = self.lock();
        state.sends += 1;
        if tx.chain_id != state.chain_id {
            return Err(ChainError::Rejected("invalid chain id".into()));
        }
        if state.receipts.contains_key(&hash) || state.pool.iter().any(|p| p.hash == hash) {
            return Ok(SendOutcome::AlreadyKnown);
        }
        if tx.nonce < state.account_nonce(sender) {
            return Ok(SendOutcome::NonceTooLow);
        }
        if state.drop_sends > 0 {
            state.drop_sends -= 1;
            return Ok(SendOutcome::Accepted);
        }
        state.pool.retain(|p| !(p.sender == sender && p.nonce == tx.nonce));
        state.pool.push(PendingTx { hash, sender, nonce: tx.nonce, to, input: tx.input.clone() });
        if state.auto_mine {
            state.mine();
        }
        Ok(SendOutcome::Accepted)
    }

    async fn receipt(&self, hash: B256) -> Result<Option<Receipt>, ChainError> {
        Ok(self.lock().receipts.get(&hash).cloned())
    }

    async fn block_number(&self) -> Result<u64, ChainError> {
        Ok(self.lock().block)
    }

    async fn finalized_block_number(&self) -> Result<u64, ChainError> {
        let state = self.lock();
        Ok(state.block.saturating_sub(state.finality_depth))
    }

    async fn logs(&self, address: Address, topic0: B256, from: u64, to: u64) -> Result<Vec<ChainLog>, ChainError> {
        Ok(self
            .lock()
            .logs
            .iter()
            .filter(|entry| {
                entry.log.address == address
                    && entry.log.data.topics().first() == Some(&topic0)
                    && (from..=to).contains(&entry.block_number)
            })
            .cloned()
            .collect())
    }

    async fn timestamp(&self) -> Result<u64, ChainError> {
        Ok(self.lock().timestamp)
    }
}

/// Builds a log for tests that inject events (for example `WithdrawInitiated`).
pub fn batch_log(data: LogData) -> Log {
    Log { address: BATCH_SETTLEMENT_ADDRESS, data }
}

impl FakeChain {
    /// Appends a contract log in a new block (tests: `WithdrawInitiated`).
    pub fn push_log(&self, log: Log) {
        let mut state = self.lock();
        state.block += 1;
        let block = state.block;
        state.logs.push(ChainLog { log, block_number: block, tx_hash: B256::ZERO });
    }
}
