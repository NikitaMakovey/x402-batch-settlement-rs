//! Shared helpers for the hub integration tests.
#![allow(dead_code, missing_docs)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;
use x402_batch_settlement_hub::http::{AppState, admin_router, decode_header, encode_header, public_router};
use x402_batch_settlement_hub::hub::Hub;

pub const ADMIN_TOKEN: &str = "admin-secret";

pub struct Routers {
    pub public: Router,
    pub admin: Router,
}

pub fn routers(hub: &Arc<Hub>, facilitator_token: Option<&str>) -> Routers {
    let state = AppState::new(Arc::clone(hub), ADMIN_TOKEN.to_owned(), facilitator_token.map(str::to_owned));
    Routers { public: public_router(Arc::clone(&state)), admin: admin_router(state) }
}

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
    pub payment_required: Option<Value>,
    pub payment_response: Option<Value>,
}

pub async fn send(router: &Router, request: Request<Body>) -> Reply {
    let response = router.clone().oneshot(request).await.expect("router");
    let status = response.status();
    let header =
        |name: &str| response.headers().get(name).map(|v| decode_header(v.to_str().unwrap()).expect("header json"));
    let payment_required = header("payment-required");
    let payment_response = header("payment-response");
    let bytes = response.into_body().collect().await.expect("body").to_bytes();
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    Reply { status, body, payment_required, payment_response }
}

pub async fn pay(router: &Router, path: &str, payment: Option<&Value>) -> Reply {
    let mut builder = Request::get(format!("/paid/{path}")).header("host", "127.0.0.1:8402");
    if let Some(payment) = payment {
        builder = builder.header("payment-signature", encode_header(payment));
    }
    send(router, builder.body(Body::empty()).unwrap()).await
}

pub async fn post_json(router: &Router, path: &str, body: &Value, bearer: Option<&str>) -> Reply {
    let mut builder = Request::post(path).header("content-type", "application/json");
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    send(router, builder.body(Body::from(body.to_string())).unwrap()).await
}

pub async fn get(router: &Router, path: &str, bearer: Option<&str>) -> Reply {
    let mut builder = Request::get(path);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    send(router, builder.body(Body::empty()).unwrap()).await
}
