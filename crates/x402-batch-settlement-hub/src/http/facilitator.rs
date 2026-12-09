//! x402 facilitator API for `batch-settlement` (R2 contract §4.4), in the shape the
//! Go SDK `HTTPFacilitatorClient` expects. Verdicts are always HTTP 200; 400 only for
//! an undecodable body.

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolEvent};
use axum::Json;
use axum::body::Bytes as BodyBytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use x402_batch_settlement::types::{BatchSettlementPayload, ChannelConfig as WireChannelConfig};
use x402_batch_settlement::{PaymentPayload, PaymentRequirements, VerifiedVoucher, parse, verify_payment};

use super::{AppState, bearer_ok, unauthorized};
use crate::chain::{ChainError, ChannelState, read_channel, token_balance};
use crate::contracts::{BATCH_SETTLEMENT_ADDRESS, IBatchSettlement};
use crate::deposit::Erc3009Deposit;
use crate::error::{HubError, Rejection, reason};
use crate::hub::Hub;
use crate::store::{TxKind, TxStatus};
use crate::txs::TxPlan;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FacilitatorRequest {
    #[serde(default)]
    #[allow(dead_code)]
    x402_version: u32,
    payment_payload: Value,
    payment_requirements: Value,
}

/// `GET /supported`.
pub async fn supported(State(app): State<Arc<AppState>>) -> Json<Value> {
    Json(app.hub.supported())
}

/// `/verify` and `/settle` need `HUB_FACILITATOR_TOKEN`: without one they are
/// off (every call is 401). `/settle` signs and pays gas for transactions, so it
/// is never open to anonymous callers.
fn authorized(app: &AppState, headers: &HeaderMap) -> bool {
    app.facilitator_token.as_deref().is_some_and(|token| bearer_ok(headers, token))
}

/// `POST /verify`.
pub async fn verify(State(app): State<Arc<AppState>>, headers: HeaderMap, body: BodyBytes) -> Response {
    if !authorized(&app, &headers) {
        return unauthorized().into_response();
    }
    let Ok(request) = serde_json::from_slice::<FacilitatorRequest>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"isValid": false, "invalidReason": reason::INVALID_PAYLOAD})))
            .into_response();
    };
    Json(app.hub.facilitator_verify(request.payment_payload, request.payment_requirements).await).into_response()
}

/// `POST /settle`.
pub async fn settle(State(app): State<Arc<AppState>>, headers: HeaderMap, body: BodyBytes) -> Response {
    if !authorized(&app, &headers) {
        return unauthorized().into_response();
    }
    let Ok(request) = serde_json::from_slice::<FacilitatorRequest>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "errorReason": reason::INVALID_PAYLOAD, "transaction": "", "network": ""})),
        )
            .into_response();
    };
    Json(app.hub.facilitator_settle(request.payment_payload, request.payment_requirements).await).into_response()
}

/// A payment that passed `/verify`.
#[derive(Debug, Clone)]
pub struct FacilitatorVerified {
    /// Statelessly verified voucher.
    pub voucher: VerifiedVoucher,
    /// Onchain state read for the check.
    pub state: ChannelState,
    /// Decoded deposit, for deposit payloads.
    pub deposit: Option<Erc3009Deposit>,
}

fn channel_state_extra(channel_id: B256, state: &ChannelState) -> Value {
    json!({
        "channelId": format!("{channel_id:#x}"),
        "balance": state.balance.to_string(),
        "totalClaimed": state.total_claimed.to_string(),
        "withdrawRequestedAt": state.withdraw_requested_at,
        "refundNonce": state.refund_nonce.to_string(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVoucher {
    channel: WireChannelConfig,
    max_claimable_amount: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireClaim {
    voucher: WireVoucher,
    signature: String,
    total_claimed: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireClaimPayload {
    claims: Vec<WireClaim>,
    #[serde(default)]
    claim_authorizer_signature: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireSettlePayload {
    receiver: String,
    token: String,
}

fn contract_config(wire: &WireChannelConfig) -> Option<IBatchSettlement::ChannelConfig> {
    Some(IBatchSettlement::ChannelConfig {
        payer: parse::address(&wire.payer)?,
        payerAuthorizer: parse::address(&wire.payer_authorizer)?,
        receiver: parse::address(&wire.receiver)?,
        receiverAuthorizer: parse::address(&wire.receiver_authorizer)?,
        token: parse::address(&wire.token)?,
        // Checked: an unauthenticated body may carry any number (U40::from panics at 2^40).
        withdrawDelay: x402_batch_settlement::eip712::withdraw_delay(wire.withdraw_delay)?,
        salt: parse::bytes32(&wire.salt)?,
    })
}

fn claim_calldata(payload: &WireClaimPayload) -> Result<Bytes, Rejection> {
    let bad = |what: &str| Rejection::new(reason::INVALID_CLAIM_PAYLOAD, format!("malformed {what}"));
    if payload.claims.is_empty() {
        return Err(bad("claims (empty)"));
    }
    let signature = payload
        .claim_authorizer_signature
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Rejection::new(
                reason::AUTHORIZER_NOT_CONFIGURED,
                "claimAuthorizerSignature is required: the hub never signs relayed claims",
            )
        })
        .and_then(|s| parse::hex_bytes(s).ok_or_else(|| bad("claimAuthorizerSignature")))?;
    let mut claims = Vec::with_capacity(payload.claims.len());
    for claim in &payload.claims {
        claims.push(IBatchSettlement::VoucherClaim {
            voucher: IBatchSettlement::Voucher {
                channel: contract_config(&claim.voucher.channel).ok_or_else(|| bad("channel"))?,
                maxClaimableAmount: parse::canonical_u128(&claim.voucher.max_claimable_amount)
                    .ok_or_else(|| bad("maxClaimableAmount"))?,
            },
            signature: parse::hex_bytes(&claim.signature).ok_or_else(|| bad("signature"))?.into(),
            totalClaimed: parse::canonical_u128(&claim.total_claimed).ok_or_else(|| bad("totalClaimed"))?,
        });
    }
    Ok(IBatchSettlement::claimWithSignatureCall { voucherClaims: claims, authorizerSignature: signature.into() }
        .abi_encode()
        .into())
}

impl Hub {
    /// `GET /supported` body. No `extra.receiverAuthorizer`: the hub does not
    /// authenticate callers, and the spec forbids advertising one then.
    pub fn supported(&self) -> Value {
        json!({
            "kinds": [{"x402Version": 2, "scheme": x402_batch_settlement::constants::SCHEME, "network": self.params.network()}],
            "extensions": [],
            "signers": {"eip155:*": [self.sender.address().to_checksum(None)]},
        })
    }

    /// Facilitator verification: stateless R1 checks plus onchain bounds from a
    /// fresh `channels(id)` read; deposits also check the payer's token balance, the
    /// ERC-3009 window and simulate `deposit(...)` from the transaction sender.
    ///
    /// # Errors
    ///
    /// The [`Rejection`] and the payer when known.
    pub async fn check_payment(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<FacilitatorVerified, (Rejection, Option<Address>)> {
        let voucher =
            verify_payment(&self.verifier, payment, requirements).map_err(|err| (Rejection::from(&err), None))?;
        let payer = Some(voucher.payer());
        let state = read_channel(self.chain.as_ref(), voucher.channel_id)
            .await
            .map_err(|err| (Rejection::new(reason::CHANNEL_STATE_READ_FAILED, err.to_string()), payer))?;
        let ceiling = U256::from(voucher.max_claimable);
        let minimum = U256::from(state.total_claimed).saturating_add(voucher.price);
        let below = ceiling < minimum || voucher.max_claimable <= state.total_claimed;
        let fail = |r: &str, m: String| Err((Rejection::new(r, m), payer));
        let mut deposit = None;
        match &payment.payload {
            BatchSettlementPayload::Voucher(_) => {
                if state.balance == 0 {
                    return fail(reason::CHANNEL_NOT_FOUND, "channel has no balance".into());
                }
                if below {
                    return fail(
                        reason::CUMULATIVE_BELOW_CLAIMED,
                        format!("{ceiling} < totalClaimed + amount {minimum}"),
                    );
                }
                if voucher.max_claimable > state.balance {
                    return fail(reason::CUMULATIVE_EXCEEDS_BALANCE, format!("{ceiling} > balance {}", state.balance));
                }
            }
            BatchSettlementPayload::Deposit(payload) => {
                let parsed = Erc3009Deposit::parse(voucher.channel_id, &payload.deposit).map_err(|r| (r, payer))?;
                let effective = U256::from(state.balance) + U256::from(parsed.amount);
                if ceiling > effective {
                    return fail(
                        reason::CUMULATIVE_EXCEEDS_BALANCE,
                        format!("{ceiling} > balance + deposit {effective}"),
                    );
                }
                if below {
                    return fail(
                        reason::CUMULATIVE_BELOW_CLAIMED,
                        format!("{ceiling} < totalClaimed + amount {minimum}"),
                    );
                }
                let now = U256::from(self.clock.now_ms() / 1000);
                if parsed.valid_before <= now {
                    return fail(reason::VALID_BEFORE_EXPIRED, "authorization expired".into());
                }
                if parsed.valid_after >= now {
                    return fail(reason::VALID_AFTER_IN_FUTURE, "authorization not yet valid".into());
                }
                let balance = token_balance(self.chain.as_ref(), voucher.channel.token, voucher.payer())
                    .await
                    .map_err(|err| (Rejection::new(reason::CHANNEL_STATE_READ_FAILED, err.to_string()), payer))?;
                if balance < U256::from(parsed.amount) {
                    return fail(reason::INSUFFICIENT_BALANCE, format!("payer balance {balance}"));
                }
                let data = parsed.calldata(&voucher.channel);
                match self.chain.call(Some(self.sender.address()), BATCH_SETTLEMENT_ADDRESS, data).await {
                    Ok(_) => {}
                    Err(ChainError::Revert(message)) => return fail(reason::DEPOSIT_SIMULATION_FAILED, message),
                    Err(err) => return fail(reason::CHANNEL_STATE_READ_FAILED, err.to_string()),
                }
                deposit = Some(parsed);
            }
            BatchSettlementPayload::Refund(_) | BatchSettlementPayload::Unknown => {
                return fail(reason::INVALID_PAYLOAD_TYPE, "only deposit and voucher payloads".into());
            }
        }
        Ok(FacilitatorVerified { voucher, state, deposit })
    }

    fn decode_request(payload: Value, requirements: Value) -> Result<(PaymentPayload, PaymentRequirements), Rejection> {
        let requirements = PaymentRequirements::from_json_value(requirements).map_err(|err| Rejection::from(&err))?;
        let payment = PaymentPayload::from_json_value(payload).map_err(|err| Rejection::from(&err))?;
        Ok((payment, requirements))
    }

    /// `POST /verify` body.
    pub async fn facilitator_verify(&self, payload: Value, requirements: Value) -> Value {
        let (payment, requirements) = match Self::decode_request(payload, requirements) {
            Ok(decoded) => decoded,
            Err(rejection) => {
                return json!({"isValid": false, "invalidReason": rejection.reason, "invalidMessage": rejection.message});
            }
        };
        match self.check_payment(&payment, &requirements).await {
            Ok(verified) => json!({
                "isValid": true,
                "payer": format!("{:#x}", verified.voucher.payer()),
                "extra": channel_state_extra(verified.voucher.channel_id, &verified.state),
            }),
            Err((rejection, payer)) => {
                let mut body =
                    json!({"isValid": false, "invalidReason": rejection.reason, "invalidMessage": rejection.message});
                if let Some(payer) = payer {
                    body["payer"] = json!(format!("{payer:#x}"));
                }
                body
            }
        }
    }

    /// `POST /settle` body.
    pub async fn facilitator_settle(&self, payload: Value, requirements: Value) -> Value {
        let network = self.params.network();
        let failure = |reason: &str, message: &str, transaction: &str| json!({"success": false, "errorReason": reason, "errorMessage": message, "transaction": transaction, "network": network});
        let kind =
            payload.get("payload").and_then(|p| p.get("type")).and_then(Value::as_str).unwrap_or_default().to_owned();
        let requirements_network = requirements.get("network").and_then(Value::as_str).unwrap_or_default().to_owned();
        if requirements_network != network {
            return failure(reason::NETWORK_MISMATCH, &format!("hub serves {network}"), "");
        }
        match kind.as_str() {
            "deposit" => {
                let (payment, requirements) = match Self::decode_request(payload, requirements) {
                    Ok(decoded) => decoded,
                    Err(rejection) => return failure(&rejection.reason, &rejection.message, ""),
                };
                let BatchSettlementPayload::Deposit(deposit) = &payment.payload else {
                    return failure(reason::INVALID_DEPOSIT_PAYLOAD, "not a deposit", "");
                };
                // A re-sent deposit whose transaction is already stored (an earlier
                // call answered `settlement_pending`) returns that transaction's
                // result: the chain checks would refuse it now that its ERC-3009
                // nonce is used (R2 contract §4.7).
                let verified = match self.stored_deposit(&payment, &requirements, &deposit.deposit).await {
                    Ok(Some(verified)) => verified,
                    Ok(None) => match self.check_payment(&payment, &requirements).await {
                        Ok(verified) => verified,
                        Err((rejection, _)) => return failure(&rejection.reason, &rejection.message, ""),
                    },
                    Err(rejection) => return failure(&rejection.reason, &rejection.message, ""),
                };
                let channel_id = verified.voucher.channel_id;
                match self.execute_deposit(channel_id, &verified.voucher.channel, &deposit.deposit).await {
                    Ok(outcome) => {
                        let mut state = verified.state;
                        state.balance = outcome.new_balance;
                        json!({
                            "success": true,
                            "transaction": format!("{:#x}", outcome.tx_hash),
                            "network": network,
                            "payer": format!("{:#x}", verified.voucher.payer()),
                            "amount": outcome.amount.to_string(),
                            "extra": {"channelState": channel_state_extra(channel_id, &state)},
                        })
                    }
                    Err(rejection) if rejection.reason == reason::SETTLEMENT_PENDING => {
                        failure(reason::SETTLEMENT_PENDING, "receipt not seen yet", &rejection.message)
                    }
                    Err(rejection) => failure(&rejection.reason, &rejection.message, ""),
                }
            }
            "claim" => {
                let parsed = payload.get("payload").cloned().map(serde_json::from_value::<WireClaimPayload>);
                let Some(Ok(claim)) = parsed else {
                    return failure(reason::INVALID_CLAIM_PAYLOAD, "malformed claim payload", "");
                };
                let data = match claim_calldata(&claim) {
                    Ok(data) => data,
                    Err(rejection) => return failure(&rejection.reason, &rejection.message, ""),
                };
                let detail = json!({"relayed": true, "rows": claim.claims.len()});
                self.relay(TxKind::Claim, data, detail, reason::CLAIM_SIMULATION_FAILED, None).await
            }
            "settle" => {
                let parsed = payload.get("payload").cloned().map(serde_json::from_value::<WireSettlePayload>);
                let Some(Ok(settle)) = parsed else {
                    return failure(reason::INVALID_SETTLE_PAYLOAD, "malformed settle payload", "");
                };
                let (Some(receiver), Some(token)) = (parse::address(&settle.receiver), parse::address(&settle.token))
                else {
                    return failure(reason::INVALID_SETTLE_PAYLOAD, "malformed receiver or token", "");
                };
                // As the Go facilitator (`settle.go`): nothing claimed past the last
                // settle means no transaction (`settle` would return without moving
                // tokens and only spend the sender's gas and a nonce).
                match self.receiver_totals(receiver, token).await {
                    Ok((claimed, settled)) if claimed <= settled => {
                        return failure(reason::NOTHING_TO_SETTLE, "nothing to settle for receiver and token", "");
                    }
                    Ok(_) => {}
                    Err(err) => return failure(reason::RPC_READ_FAILED, &err.to_string(), ""),
                }
                let data: Bytes = IBatchSettlement::settleCall { receiver, token }.abi_encode().into();
                let detail = json!({"receiver": format!("{receiver:#x}"), "token": format!("{token:#x}")});
                self.relay(TxKind::Settle, data, detail, reason::SETTLE_SIMULATION_FAILED, Some(receiver)).await
            }
            _ => failure(reason::UNKNOWN_SETTLE_ACTION, &format!("unsupported settle action `{kind}`"), ""),
        }
    }

    /// `receivers(receiver, token)` = `(totalClaimed, totalSettled)` at `latest`.
    async fn receiver_totals(&self, receiver: Address, token: Address) -> Result<(u128, u128), ChainError> {
        let raw = self
            .chain
            .call(
                None,
                BATCH_SETTLEMENT_ADDRESS,
                IBatchSettlement::receiversCall { receiver, token }.abi_encode().into(),
            )
            .await?;
        let totals = IBatchSettlement::receiversCall::abi_decode_returns(&raw)
            .map_err(|err| ChainError::Rpc(format!("decode receivers: {err}")))?;
        Ok((totals.totalClaimed, totals.totalSettled))
    }

    /// The facilitator view of a deposit payload whose transaction the hub already
    /// stored (same `deposit:{payer}:{nonce}` key): stateless checks only, plus a
    /// fresh channel read for `channelState`. `Ok(None)` when it is new.
    async fn stored_deposit(
        &self,
        payment: &PaymentPayload,
        requirements: &PaymentRequirements,
        deposit: &x402_batch_settlement::types::DepositData,
    ) -> Result<Option<FacilitatorVerified>, Rejection> {
        let voucher = verify_payment(&self.verifier, payment, requirements).map_err(|err| Rejection::from(&err))?;
        let parsed = Erc3009Deposit::parse(voucher.channel_id, deposit)?;
        let key = parsed.dedupe_key(voucher.payer());
        let infra = |err: HubError| Rejection::new(reason::DEPOSIT_TRANSACTION_FAILED, err.to_string());
        let mut tx = self.store.begin().await.map_err(|e| infra(e.into()))?;
        let stored = tx.tx_by_dedupe(&key).await.map_err(|e| infra(e.into()))?;
        drop(tx);
        if stored.is_none() {
            return Ok(None);
        }
        let state = read_channel(self.chain.as_ref(), voucher.channel_id)
            .await
            .map_err(|err| Rejection::new(reason::CHANNEL_STATE_READ_FAILED, err.to_string()))?;
        Ok(Some(FacilitatorVerified { voucher, state, deposit: Some(parsed) }))
    }

    /// Sends a relayed contract call through the write-ahead pipeline and waits for
    /// the receipt.
    async fn relay(
        &self,
        kind: TxKind,
        data: Bytes,
        detail: Value,
        simulation_reason: &str,
        settle_receiver: Option<Address>,
    ) -> Value {
        let network = self.params.network();
        let failure = |reason: &str, message: &str, transaction: &str| json!({"success": false, "errorReason": reason, "errorMessage": message, "transaction": transaction, "network": network});
        let prepared: Result<_, HubError> = async {
            let mut tx = self.store.begin().await?;
            let plan = TxPlan { kind, dedupe_key: None, to: BATCH_SETTLEMENT_ADDRESS, data, payload: detail };
            let row = self.prepare_tx(tx.as_mut(), plan).await?;
            tx.commit().await?;
            Ok(row)
        }
        .await;
        let row = match prepared {
            Ok(row) => row,
            Err(HubError::Chain(ChainError::Revert(message))) => return failure(simulation_reason, &message, ""),
            Err(err) => return failure(reason::TRANSACTION_REVERTED, &err.to_string(), ""),
        };
        let hash = format!("{:#x}", row.tx_hash);
        if let Err(err) = self.broadcast(&row).await {
            tracing::warn!(%err, "relay broadcast failed; the monitor retries");
        }
        let Ok(Some(settled)) = self.wait_tx(row.id, self.params.receipt_timeout).await else {
            return failure(reason::SETTLEMENT_PENDING, "receipt not seen yet", &hash);
        };
        match settled.status {
            TxStatus::Mined | TxStatus::Finalized => {}
            TxStatus::Signed | TxStatus::Broadcast => {
                return failure(reason::SETTLEMENT_PENDING, "receipt not seen yet", &hash);
            }
            TxStatus::Reverted | TxStatus::Failed => return failure(reason::TRANSACTION_REVERTED, "reverted", &hash),
        }
        let mut amount = String::new();
        if let Some(receiver) = settle_receiver {
            let receipt = self.chain.receipt(settled.tx_hash).await.ok().flatten();
            let settled_amount = receipt
                .iter()
                .flat_map(|r| r.logs.iter())
                .filter_map(|log| IBatchSettlement::Settled::decode_log(log).ok())
                .find(|event| event.receiver == receiver)
                .map_or(0, |event| event.amount);
            amount = settled_amount.to_string();
        }
        json!({"success": true, "transaction": hash, "network": network, "amount": amount})
    }
}
