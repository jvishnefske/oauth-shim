//! A local stand-in for the OAuth providers, used by the unit tests.
//!
//! It serves a token endpoint and the identity endpoints of both provider
//! flavours (OIDC userinfo and GitHub's /user + /user/emails) on 127.0.0.1,
//! so the real request and parsing code runs without leaving the machine.

use crate::providers::Endpoints;
use axum::{
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;

/// Access token the mock token endpoint issues for the authorization code `good`.
pub const ACCESS_TOKEN: &str = "at-good";

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {ACCESS_TOKEN}"))
}

async fn token(body: String) -> Response {
    if body.split('&').any(|kv| kv == "code=good") {
        Json(json!({"access_token": ACCESS_TOKEN, "token_type": "bearer", "expires_in": 3600}))
            .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response()
    }
}

async fn oidc_userinfo(headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"sub": "oidc-1", "email": "Ada@Example.COM", "name": "Ada <Admin>"}))
        .into_response()
}

async fn github_user(headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"id": 42, "login": "octocat", "name": null, "email": null})).into_response()
}

async fn github_public_user(headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"id": 7, "login": "pub", "name": "Pub Lic", "email": "Pub@Example.com"}))
        .into_response()
}

async fn github_emails(headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!([
        {"email": "old@example.com", "primary": false, "verified": true},
        {"email": "unverified@example.com", "primary": true, "verified": false},
        {"email": "Octo@Example.com", "primary": true, "verified": true}
    ]))
    .into_response()
}

async fn github_emails_unverified() -> Response {
    Json(json!([{"email": "a@example.com", "primary": true, "verified": false}])).into_response()
}

async fn garbled() -> &'static str {
    "this is not json"
}

/// Start the mock provider and return its base URL (`http://127.0.0.1:<port>`).
pub async fn spawn() -> String {
    let app = Router::new()
        .route("/token", post(token))
        .route("/oidc/userinfo", get(oidc_userinfo))
        .route("/gh/user", get(github_user))
        .route("/gh/user-public", get(github_public_user))
        .route("/gh/emails", get(github_emails))
        .route("/gh/emails-unverified", get(github_emails_unverified))
        .route("/garbled", get(garbled));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock provider");
    let addr = listener.local_addr().expect("mock provider address");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("mock provider");
    });
    format!("http://{addr}")
}

/// Endpoints of an OIDC provider (Google / Microsoft) served by the mock at `base`.
pub fn oidc(base: &str) -> Endpoints {
    Endpoints {
        auth: format!("{base}/authorize"),
        token: format!("{base}/token"),
        userinfo: format!("{base}/oidc/userinfo"),
        emails: None,
    }
}

/// Endpoints of GitHub served by the mock at `base`.
pub fn github(base: &str) -> Endpoints {
    Endpoints {
        auth: format!("{base}/authorize"),
        token: format!("{base}/token"),
        userinfo: format!("{base}/gh/user"),
        emails: Some(format!("{base}/gh/emails")),
    }
}

/// An address nothing listens on, for connection-failure paths.
pub const UNREACHABLE: &str = "http://127.0.0.1:9";
