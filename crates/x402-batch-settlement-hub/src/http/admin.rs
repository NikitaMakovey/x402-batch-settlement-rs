//! Admin API (`HUB_ADMIN_ADDR`, `Authorization: Bearer HUB_ADMIN_TOKEN`).

use std::sync::Arc;

use alloy_primitives::B256;
use axum::Json;
use axum::body::Bytes as BodyBytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AppState, bearer_ok, unauthorized};
use crate::store::{ChannelRow, TxKind};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ClaimRequest {
    channel_ids: Option<Vec<B256>>,
    wait: bool,
}

fn error(status: StatusCode, message: impl std::fmt::Display) -> Response {
    (status, Json(json!({"error": message.to_string()}))).into_response()
}

/// `POST /admin/claim {"channelIds"?: [...], "wait": bool}`.
pub async fn claim(State(app): State<Arc<AppState>>, headers: HeaderMap, body: BodyBytes) -> Response {
    if !bearer_ok(&headers, &app.admin_token) {
        return unauthorized().into_response();
    }
    let request = if body.iter().all(u8::is_ascii_whitespace) {
        ClaimRequest::default()
    } else {
        match serde_json::from_slice::<ClaimRequest>(&body) {
            Ok(request) => request,
            Err(err) => return error(StatusCode::BAD_REQUEST, err),
        }
    };
    match app.hub.claim(request.channel_ids, request.wait).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// One `/admin/channels` entry.
pub fn channel_json(row: &ChannelRow) -> Value {
    json!({
        "channelId": format!("{:#x}", row.channel_id),
        "payer": row.config.payer.to_checksum(None),
        "ceiling": row.record.ceiling.to_string(),
        "charged": row.record.charged.to_string(),
        "claimTarget": row.claim_target.to_string(),
        "onchainBalance": row.record.balance.map(|b| b.to_string()),
        "onchainTotalClaimed": row.record.total_claimed.to_string(),
        "withdrawRequestedAt": row.withdraw_requested_at,
        "sequence": row.record.sequence,
        "claimTxId": row.claim_tx_id,
    })
}

/// `GET /admin/channels`.
pub async fn channels(State(app): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !bearer_ok(&headers, &app.admin_token) {
        return unauthorized().into_response();
    }
    match app.hub.store().channels().await {
        Ok(rows) => Json(rows.iter().map(channel_json).collect::<Vec<_>>()).into_response(),
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// `GET /admin/txs` query.
#[derive(Debug, Deserialize)]
pub struct TxQuery {
    /// Optional `hub_txs.kind` filter.
    pub kind: Option<String>,
}

/// `GET /admin/txs?kind=claim`.
pub async fn txs(State(app): State<Arc<AppState>>, headers: HeaderMap, Query(query): Query<TxQuery>) -> Response {
    if !bearer_ok(&headers, &app.admin_token) {
        return unauthorized().into_response();
    }
    let kind = match query.kind.as_deref() {
        None | Some("") => None,
        Some(raw) => match TxKind::parse(raw) {
            Some(kind) => Some(kind),
            None => return error(StatusCode::BAD_REQUEST, format!("unknown kind `{raw}`")),
        },
    };
    let store = app.hub.store();
    let rows = match store.txs(kind).await {
        Ok(rows) => rows,
        Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let claim_rows = match store.claim_rows(row.id).await {
            Ok(claim_rows) => claim_rows,
            Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, err),
        };
        let mut value = serde_json::to_value(&row).unwrap_or_default();
        value["rows"] = serde_json::to_value(claim_rows).unwrap_or_default();
        out.push(value);
    }
    Json(out).into_response()
}
