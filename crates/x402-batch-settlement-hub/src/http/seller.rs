//! x402 v2 resource server: `GET /paid/{*path}` (R2 contract §4.3).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use x402_batch_settlement::types::BatchSettlementPayload;
use x402_batch_settlement::{PaymentPayload, VerifyError};

use super::{AppState, decode_header, encode_header};
use crate::error::{HubError, reason};
use crate::hub::Hub;
use crate::store::ChannelRow;

/// Header with the client payment.
pub const PAYMENT_SIGNATURE: &str = "payment-signature";
/// Header with the 402 body.
pub const PAYMENT_REQUIRED: &str = "payment-required";
/// Header with the settle response.
pub const PAYMENT_RESPONSE: &str = "payment-response";

/// `GET /healthz`.
pub async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// `GET /readyz`: database reachable and startup checks passed.
pub async fn readyz(State(app): State<Arc<AppState>>) -> StatusCode {
    if app.is_ready() && app.hub.store().ping().await.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn base_url(hub: &Hub, headers: &HeaderMap) -> String {
    if let Some(url) = &hub.params().public_url {
        return url.clone();
    }
    let host = headers.get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost");
    format!("http://{host}")
}

/// The 402 body for `url`, with the corrective channel state when given.
pub fn payment_required_body(hub: &Hub, url: &str, error: &str, channel: Option<&ChannelRow>) -> Value {
    json!({
        "x402Version": 2,
        "error": error,
        "resource": {"url": url, "description": "x402 hub demo resource", "mimeType": "application/json"},
        "accepts": [hub.accepts_entry(channel)],
        "extensions": {},
    })
}

fn payment_required(hub: &Hub, url: &str, error: &str, channel: Option<&ChannelRow>) -> Response {
    let body = payment_required_body(hub, url, error, channel);
    let mut response = (StatusCode::PAYMENT_REQUIRED, Json(body.clone())).into_response();
    if let Ok(value) = HeaderValue::from_str(&encode_header(&body)) {
        response.headers_mut().insert(PAYMENT_REQUIRED, value);
    }
    response
}

fn corrective(reason: &str) -> bool {
    reason == reason::CUMULATIVE_AMOUNT_MISMATCH || reason == reason::CUMULATIVE_BELOW_CLAIMED
}

/// `GET /paid/{*path}`: every path is a paid resource at `HUB_PRICE`.
#[allow(clippy::too_many_lines)]
pub async fn paid(State(app): State<Arc<AppState>>, Path(path): Path<String>, headers: HeaderMap) -> Response {
    let hub = app.hub.as_ref();
    let url = format!("{}/paid/{path}", base_url(hub, &headers));
    let Some(raw) = headers.get(PAYMENT_SIGNATURE).and_then(|v| v.to_str().ok()) else {
        return payment_required(hub, &url, "PAYMENT-SIGNATURE header is required", None);
    };
    let payment = match decode_header(raw).map_err(|detail| VerifyError::MalformedPayload { kind: None, detail }) {
        Ok(value) => PaymentPayload::from_json_value(value),
        Err(err) => Err(err),
    };
    let payment = match payment {
        Ok(payment) => payment,
        Err(err) => return payment_required(hub, &url, err.reason(), None),
    };
    if !matches!(payment.payload, BatchSettlementPayload::Deposit(_) | BatchSettlementPayload::Voucher(_)) {
        return payment_required(hub, &url, reason::INVALID_PAYLOAD_TYPE, None);
    }

    // tx A: verify and reserve.
    let acceptance = match hub.accept(&payment).await {
        Ok(acceptance) => acceptance,
        Err(rejected) => {
            let channel = rejected.channel.as_deref().filter(|_| corrective(&rejected.rejection.reason));
            tracing::debug!(reason = %rejected.rejection.reason, message = %rejected.rejection.message, "payment rejected");
            return payment_required(hub, &url, &rejected.rejection.reason, channel);
        }
    };

    // Deposit payloads: execute the deposit before serving.
    let mut deposit_tx = String::new();
    let mut deposit_amount = String::new();
    if let BatchSettlementPayload::Deposit(deposit) = &payment.payload {
        let config = match hub.channel(&acceptance.channel_id).await {
            Ok(Some(row)) => row.config,
            other => {
                let _ = hub.release(&acceptance).await;
                tracing::error!(?other, "accepted channel row missing");
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "channel row missing"})))
                    .into_response();
            }
        };
        match hub.execute_deposit(acceptance.channel_id, &config, &deposit.deposit).await {
            Ok(outcome) => {
                deposit_tx = format!("{:#x}", outcome.tx_hash);
                deposit_amount = outcome.amount.to_string();
            }
            Err(rejection) => {
                if let Err(err) = hub.release(&acceptance).await {
                    tracing::warn!(%err, "release after failed deposit");
                }
                // A deposit still pending (`settlement_pending`) is reported the same way:
                // its receipt is applied by the monitor if it lands, and the
                // ERC-3009 nonce makes a retry with the same authorization a no-op.
                tracing::warn!(reason = %rejection.reason, message = %rejection.message, "deposit failed");
                return payment_required(hub, &url, reason::DEPOSIT_TRANSACTION_FAILED, None);
            }
        }
    }

    // The handler: a fixed JSON document, charged at price × bps.
    let charge = hub.params().charge();

    // tx B: commit the charge; only then answer 200.
    let row = match hub.commit(&acceptance, charge).await {
        Ok(row) => row,
        Err(HubError::Verify(err)) => {
            tracing::warn!(%err, "commit refused");
            return payment_required(hub, &url, err.reason(), None);
        }
        Err(err) => {
            tracing::error!(%err, "commit failed");
            let _ = hub.release(&acceptance).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "commit failed"}))).into_response();
        }
    };
    let settle = json!({
        "success": true,
        "transaction": deposit_tx,
        "network": hub.params().network(),
        "payer": format!("{:#x}", acceptance.payer),
        "amount": deposit_amount,
        "extra": {
            "chargedAmount": charge.to_string(),
            "channelState": Hub::channel_state_json(&row),
        },
    });
    let body = json!({"ok": true, "path": path, "charged": charge.to_string()});
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&encode_header(&settle)) {
        response.headers_mut().insert(PAYMENT_RESPONSE, value);
    }
    response
}
