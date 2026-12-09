//! HTTP surface: seller + facilitator on one listener, admin on another.

pub mod admin;
pub mod facilitator;
pub mod seller;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::hub::Hub;

/// Shared handler state.
#[derive(Debug)]
pub struct AppState {
    /// The hub.
    pub hub: Arc<Hub>,
    /// Admin bearer token.
    pub admin_token: String,
    /// Facilitator bearer token (`None` = `/verify` and `/settle` are off).
    pub facilitator_token: Option<String>,
    /// Set once the database and contract-code checks passed.
    pub ready: AtomicBool,
}

impl AppState {
    /// State with `ready = true`.
    pub fn new(hub: Arc<Hub>, admin_token: String, facilitator_token: Option<String>) -> Arc<Self> {
        Arc::new(Self { hub, admin_token, facilitator_token, ready: AtomicBool::new(true) })
    }

    /// Whether startup checks passed.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }
}

/// Request body limit for every route.
pub const BODY_LIMIT: usize = 256 * 1024;

/// Seller + facilitator router (`HUB_LISTEN_ADDR`).
pub fn public_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(seller::healthz))
        .route("/readyz", get(seller::readyz))
        .route("/paid/{*path}", get(seller::paid))
        .route("/supported", get(facilitator::supported))
        .route("/verify", post(facilitator::verify))
        .route("/settle", post(facilitator::settle))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

/// Admin router (`HUB_ADMIN_ADDR`).
pub fn admin_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/admin/claim", post(admin::claim))
        .route("/admin/channels", get(admin::channels))
        .route("/admin/txs", get(admin::txs))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

/// Base64 (standard, padded) of a JSON value, as x402 headers carry it.
pub fn encode_header(value: &serde_json::Value) -> String {
    STANDARD.encode(value.to_string())
}

/// Decodes a base64 JSON header.
///
/// # Errors
///
/// Not base64 or not JSON.
pub fn decode_header(raw: &str) -> Result<serde_json::Value, String> {
    let bytes = STANDARD.decode(raw.trim()).map_err(|err| format!("base64: {err}"))?;
    serde_json::from_slice(&bytes).map_err(|err| format!("json: {err}"))
}

/// Constant-time comparison of `Authorization: Bearer <token>`.
pub fn bearer_ok(headers: &HeaderMap, token: &str) -> bool {
    let Some(given) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let (a, b) = (given.as_bytes(), token.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `401` with a JSON body.
pub fn unauthorized() -> (StatusCode, axum::Json<serde_json::Value>) {
    (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "unauthorized"})))
}
