//! oauth-shim: a small containerized login shim.
//!
//! Flow: /auth/{provider}/login → provider consent → /auth/{provider}/callback
//! → user upserted into SQLite → opaque session cookie → /admin.
//!
//! Also exposes GET /auth/verify for reverse-proxy ForwardAuth (Traefik,
//! nginx auth_request): 200 + X-Auth-* headers when authorized, otherwise a
//! redirect into the login flow that returns to the original URL.

mod db;
mod providers;
// Mock OAuth provider for the unit tests; kept under tests/ with the other test code.
#[cfg(test)]
#[path = "../tests/support/mock_provider.rs"]
mod test_support;

use axum::{
    extract::{Path, Query, State},
    http::{header::HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use oauth2::reqwest::async_http_client;
use oauth2::{
    AuthorizationCode, CsrfToken, PkceCodeChallenge, PkceCodeVerifier, Scope, TokenResponse,
};
use oauth_shim::{html_escape, original_url, urlencode};
use providers::{Provider, ProviderConfig};
use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const SESSION_COOKIE: &str = "shim_session";
const STATE_TTL_SECS: i64 = 10 * 60;

struct PendingAuth {
    provider: Provider,
    verifier: String,
    return_to: Option<String>,
    expires_at: i64,
}

struct AppState {
    db: Mutex<Connection>,
    http: reqwest::Client,
    base_url: String,
    /// e.g. "example.com" to share the session across *.example.com.
    cookie_domain: Option<String>,
    /// If true (default), /auth/verify requires is_admin, not just a login.
    verify_requires_admin: bool,
    admin_emails: HashSet<String>,
    providers: HashMap<&'static str, ProviderConfig>,
    /// state -> pending auth. Single-instance only.
    pending: Mutex<HashMap<String, PendingAuth>>,
}

type Shared = Arc<AppState>;

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn load_state() -> Shared {
    load_state_from(&env_opt)
}

/// Build the shared state from configuration looked up by `env` (the process
/// environment in production, a fixed map in tests).
fn load_state_from(env: &dyn Fn(&str) -> Option<String>) -> Shared {
    let base_url = env("BASE_URL").unwrap_or_else(|| "http://localhost:8080".to_string());
    let base_url = base_url.trim_end_matches('/').to_string();
    if !oauth_shim::secure_cookies_work(&base_url) {
        // The session cookie is always `Secure`; a browser would drop it here and
        // no sign-in could ever stick.
        tracing::error!(
            "BASE_URL must be an https:// URL (or http:// on localhost for development): {base_url:?}"
        );
        std::process::exit(2);
    }
    let db_path = env("DB_PATH").unwrap_or_else(|| "/data/shim.db".to_string());
    let cookie_domain = env("COOKIE_DOMAIN").and_then(|d| {
        let normalized = oauth_shim::normalize_cookie_domain(&d);
        if normalized.is_none() {
            tracing::warn!("COOKIE_DOMAIN is not a valid DNS name, ignoring it: {d:?}");
        }
        normalized
    });
    let verify_requires_admin = env("VERIFY_REQUIRE_ADMIN")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);

    let admin_emails: HashSet<String> = env("ADMIN_EMAILS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if admin_emails.is_empty() {
        tracing::warn!("ADMIN_EMAILS is empty: no account will receive admin access");
    }

    let mut providers = HashMap::new();
    for (provider, id_var, secret_var) in [
        (Provider::Google, "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"),
        (
            Provider::Microsoft,
            "MICROSOFT_CLIENT_ID",
            "MICROSOFT_CLIENT_SECRET",
        ),
        (Provider::Github, "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"),
    ] {
        let name = provider.as_str();
        match (env(id_var), env(secret_var)) {
            (Some(client_id), Some(client_secret)) => {
                providers.insert(
                    name,
                    ProviderConfig {
                        client_id,
                        client_secret,
                        endpoints: provider.endpoints(),
                    },
                );
                tracing::info!("provider enabled: {name}");
            }
            _ => tracing::warn!("provider disabled (missing {id_var}/{secret_var}): {name}"),
        }
    }

    let conn = db::open(&db_path).expect("failed to open sqlite database");
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("failed to build http client");

    Arc::new(AppState {
        db: Mutex::new(conn),
        http,
        cookie_domain,
        verify_requires_admin,
        base_url,
        admin_emails,
        providers,
        pending: Mutex::new(HashMap::new()),
    })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let state = load_state();
    let listen = env_opt("LISTEN_ADDR").unwrap_or_else(|| "0.0.0.0:8080".to_string());

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .expect("failed to bind listen address");
    tracing::info!("listening on {listen}");
    axum::serve(listener, app(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}

fn app(state: Shared) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(|| async { "ok" }))
        .route("/whoami", get(whoami))
        .route("/auth/verify", get(verify))
        .route("/auth/:provider/login", get(login))
        .route("/auth/:provider/callback", get(callback))
        .route("/admin", get(admin))
        .route("/logout", post(logout))
        .with_state(state)
}

/// Accept a return-to URL only if it points at our own host or a subdomain of
/// COOKIE_DOMAIN, to prevent use as an open redirector.
fn validate_return_to(state: &AppState, rd: &str) -> Option<String> {
    let accepted =
        oauth_shim::validate_return_to(&state.base_url, state.cookie_domain.as_deref(), rd);
    if accepted.is_none() {
        tracing::warn!("rejected return-to URL outside allowed domain: {rd:?}");
    }
    accepted
}

#[derive(Deserialize, Default)]
struct RdQuery {
    rd: Option<String>,
}

async fn index(State(state): State<Shared>, Query(q): Query<RdQuery>, jar: CookieJar) -> Response {
    let user = current_user(&state, &jar);
    let rd = q.rd.as_deref().and_then(|r| validate_return_to(&state, r));
    let rd_suffix = rd
        .as_deref()
        .map(|r| format!("?rd={}", urlencode(r)))
        .unwrap_or_default();
    let session_block = match user {
        Some(u) => format!(
            "<p>Signed in as <b>{}</b> via {}{}</p>\
             <p><a href=\"/admin\">Admin</a></p>\
             <form method=\"post\" action=\"/logout\"><button>Sign out</button></form>",
            html_escape(u.email.as_deref().unwrap_or("(no email)")),
            html_escape(&u.provider),
            if u.is_admin { " — admin" } else { "" },
        ),
        None => {
            let mut buttons = String::new();
            for p in ["google", "microsoft", "github"] {
                if state.providers.contains_key(p) {
                    buttons.push_str(&format!(
                        "<p><a href=\"/auth/{p}/login{}\">Sign in with {p}</a></p>",
                        html_escape(&rd_suffix)
                    ));
                }
            }
            if buttons.is_empty() {
                buttons = "<p>No providers configured.</p>".to_string();
            }
            buttons
        }
    };
    Html(format!(
        "<!doctype html><meta charset=\"utf-8\"><title>oauth-shim</title>\
         <body style=\"font-family:sans-serif;max-width:32rem;margin:4rem auto\">\
         <h1>oauth-shim</h1>{session_block}</body>"
    ))
    .into_response()
}

// axum handlers return `Response` as the error type; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn login(
    State(state): State<Shared>,
    Path(provider): Path<String>,
    Query(q): Query<RdQuery>,
) -> Result<Redirect, Response> {
    let provider = Provider::from_str(&provider)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown provider"))?;
    let cfg = state
        .providers
        .get(provider.as_str())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not configured"))?;

    let redirect_uri = format!("{}/auth/{}/callback", state.base_url, provider.as_str());
    let client = providers::build_client(cfg, &redirect_uri)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "bad provider config"))?;

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = client
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(pkce_challenge);
    for s in provider.scopes() {
        req = req.add_scope(Scope::new((*s).to_string()));
    }
    let (auth_url, csrf) = req.url();

    let return_to = q.rd.as_deref().and_then(|r| validate_return_to(&state, r));

    // Remember state -> verifier, and drop anything stale.
    {
        let mut pending = state.pending.lock().expect("pending lock poisoned");
        let t = db::now();
        pending.retain(|_, p| p.expires_at >= t);
        pending.insert(
            csrf.secret().clone(),
            PendingAuth {
                provider,
                verifier: pkce_verifier.secret().clone(),
                return_to,
                expires_at: t + STATE_TTL_SECS,
            },
        );
    }

    Ok(Redirect::to(auth_url.as_str()))
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

// axum handlers return `Response` as the error type; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn callback(
    State(state): State<Shared>,
    Path(provider): Path<String>,
    Query(q): Query<CallbackQuery>,
    jar: CookieJar,
) -> Result<(CookieJar, Redirect), Response> {
    let provider = Provider::from_str(&provider)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown provider"))?;
    let cfg = state
        .providers
        .get(provider.as_str())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not configured"))?;

    if let Some(e) = q.error {
        tracing::warn!(
            "provider returned error: {e}: {}",
            q.error_description.unwrap_or_default()
        );
        return Err(err(StatusCode::BAD_REQUEST, "authorization was denied"));
    }
    let code = q
        .code
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "missing code"))?;
    let csrf = q
        .state
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "missing state"))?;

    // CSRF check: the state must be one we issued, unexpired, for this provider.
    let (verifier, return_to) = {
        let mut pending = state.pending.lock().expect("pending lock poisoned");
        match pending.remove(&csrf) {
            Some(p) if p.provider == provider && p.expires_at >= db::now() => {
                (p.verifier, p.return_to)
            }
            _ => return Err(err(StatusCode::BAD_REQUEST, "invalid or expired state")),
        }
    };

    let redirect_uri = format!("{}/auth/{}/callback", state.base_url, provider.as_str());
    let client = providers::build_client(cfg, &redirect_uri)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "bad provider config"))?;

    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(async_http_client)
        .await
        .map_err(|e| {
            tracing::warn!("token exchange failed: {e}");
            err(StatusCode::BAD_GATEWAY, "token exchange failed")
        })?;

    let identity = providers::fetch_identity(
        &state.http,
        provider,
        &cfg.endpoints,
        token.access_token().secret(),
    )
    .await
    .map_err(|e| {
        tracing::warn!("{e}");
        err(StatusCode::BAD_GATEWAY, "failed to fetch user identity")
    })?;

    let is_admin = identity
        .email
        .as_deref()
        .map(|e| state.admin_emails.contains(e))
        .unwrap_or(false);

    let session_token = random_token();
    {
        let conn = state.db.lock().expect("db lock poisoned");
        let user = db::upsert_user(
            &conn,
            provider.as_str(),
            &identity.subject,
            identity.email.as_deref(),
            identity.name.as_deref(),
            is_admin,
        )
        .map_err(|e| {
            tracing::error!("db upsert failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
        })?;
        db::create_session(&conn, user.id, &session_token).map_err(|e| {
            tracing::error!("session create failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
        })?;
        tracing::info!(
            "login ok: user={} provider={} admin={}",
            user.email.as_deref().unwrap_or("?"),
            provider.as_str(),
            user.is_admin
        );
    }

    let mut cookie = Cookie::build((SESSION_COOKIE, session_token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .max_age(time::Duration::seconds(db::SESSION_TTL_SECS));
    if let Some(domain) = &state.cookie_domain {
        cookie = cookie.domain(domain.clone());
    }

    let dest = return_to.unwrap_or_else(|| "/admin".to_string());
    Ok((jar.add(cookie.build()), Redirect::to(&dest)))
}

fn current_user(state: &AppState, jar: &CookieJar) -> Option<db::User> {
    let token = jar.get(SESSION_COOKIE)?.value().to_string();
    let conn = state.db.lock().expect("db lock poisoned");
    db::user_for_token(&conn, &token).ok().flatten()
}

/// Identity of the current session as JSON, for browser/SPA clients that can't
/// see ForwardAuth headers (e.g. a WASM single-page app served on the same
/// origin). Always 200; `authenticated` is false when there is no valid session
/// so clients can branch without treating "logged out" as an error.
///
/// Same-origin only: the shim sets no CORS headers, so deploy SPA clients
/// behind the same domain (the session cookie rides along automatically).
#[derive(Serialize)]
struct WhoAmI {
    authenticated: bool,
    email: Option<String>,
    name: Option<String>,
    provider: Option<String>,
    is_admin: bool,
}

async fn whoami(State(state): State<Shared>, jar: CookieJar) -> Response {
    let body = match current_user(&state, &jar) {
        Some(u) => WhoAmI {
            authenticated: true,
            email: u.email,
            name: u.name,
            provider: Some(u.provider),
            is_admin: u.is_admin,
        },
        None => WhoAmI {
            authenticated: false,
            email: None,
            name: None,
            provider: None,
            is_admin: false,
        },
    };
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

/// ForwardAuth endpoint for Traefik / nginx auth_request.
///
/// 200 + X-Auth-User / X-Auth-Name / X-Auth-Provider when authorized;
/// 303 redirect into the login flow (preserving the original URL via
/// X-Forwarded-* headers) when not logged in; 403 when logged in but not
/// permitted.
async fn verify(State(state): State<Shared>, headers: HeaderMap, jar: CookieJar) -> Response {
    match current_user(&state, &jar) {
        Some(u) if !state.verify_requires_admin || u.is_admin => {
            let mut resp = StatusCode::OK.into_response();
            let h = resp.headers_mut();
            if let Some(email) = u.email.as_deref() {
                if let Ok(v) = email.parse() {
                    h.insert("X-Auth-User", v);
                }
            }
            if let Some(name) = u.name.as_deref() {
                if let Ok(v) = name.parse() {
                    h.insert("X-Auth-Name", v);
                }
            }
            if let Ok(v) = u.provider.parse() {
                h.insert("X-Auth-Provider", v);
            }
            resp
        }
        Some(_) => err(StatusCode::FORBIDDEN, "not permitted"),
        None => {
            // Rebuild the URL the user originally requested so we can send
            // them back after login.
            let hv = |n: &str| {
                headers
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let original = original_url(
                hv("x-forwarded-proto").as_deref(),
                hv("x-forwarded-host").as_deref(),
                hv("x-forwarded-uri").as_deref(),
            );
            let rd = original
                .as_deref()
                .and_then(|r| validate_return_to(&state, r))
                .map(|r| format!("?rd={}", urlencode(&r)))
                .unwrap_or_default();
            Redirect::to(&format!("{}/{rd}", state.base_url)).into_response()
        }
    }
}

async fn admin(State(state): State<Shared>, jar: CookieJar) -> Response {
    match current_user(&state, &jar) {
        None => Redirect::to("/").into_response(),
        Some(u) if !u.is_admin => err(StatusCode::FORBIDDEN, "not an admin"),
        Some(u) => Html(format!(
            "<!doctype html><meta charset=\"utf-8\"><title>admin</title>\
             <body style=\"font-family:sans-serif;max-width:32rem;margin:4rem auto\">\
             <h1>Admin</h1><p>Hello, <b>{}</b>. You are an admin (via {}).</p>\
             <p><a href=\"/\">Home</a></p></body>",
            html_escape(u.name.as_deref().unwrap_or("admin")),
            html_escape(&u.provider),
        ))
        .into_response(),
    }
}

async fn logout(State(state): State<Shared>, jar: CookieJar) -> (CookieJar, Redirect) {
    if let Some(c) = jar.get(SESSION_COOKIE) {
        let token = c.value().to_string();
        let conn = state.db.lock().expect("db lock poisoned");
        let _ = db::delete_session(&conn, &token);
    }
    // Same attributes as the cookie set at sign-in, so the browser matches and clears it.
    let mut removal = Cookie::build((SESSION_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true);
    if let Some(domain) = &state.cookie_domain {
        removal = removal.domain(domain.clone());
    }
    (jar.remove(removal.build()), Redirect::to("/"))
}

fn err(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use axum::body::Body;
    use axum::http::{header, Request};
    use oauth2::url::Url;
    use tower::ServiceExt;

    const BASE: &str = "https://auth.example.com";

    struct Setup {
        cookie_domain: Option<&'static str>,
        verify_requires_admin: bool,
        providers: Vec<(Provider, providers::Endpoints)>,
    }

    impl Default for Setup {
        fn default() -> Self {
            Setup {
                cookie_domain: Some("example.com"),
                verify_requires_admin: true,
                providers: Vec::new(),
            }
        }
    }

    fn state(setup: Setup) -> Shared {
        let providers = setup
            .providers
            .into_iter()
            .map(|(p, endpoints)| {
                (
                    p.as_str(),
                    ProviderConfig {
                        client_id: format!("{}-client", p.as_str()),
                        client_secret: "s3cret".into(),
                        endpoints,
                    },
                )
            })
            .collect();
        Arc::new(AppState {
            db: Mutex::new(db::open(":memory:").expect("in-memory db")),
            http: reqwest::Client::new(),
            base_url: BASE.to_string(),
            cookie_domain: setup.cookie_domain.map(str::to_string),
            verify_requires_admin: setup.verify_requires_admin,
            admin_emails: ["ada@example.com".to_string()].into_iter().collect(),
            providers,
            pending: Mutex::new(HashMap::new()),
        })
    }

    /// Log a user in directly in the database; returns the session cookie header.
    fn session(state: &AppState, email: &str, admin: bool) -> String {
        let conn = state.db.lock().expect("db");
        let user = db::upsert_user(&conn, "github", email, Some(email), Some("Tess <T>"), admin)
            .expect("user");
        let token = format!("tok-{email}");
        db::create_session(&conn, user.id, &token).expect("session");
        format!("{SESSION_COOKIE}={token}")
    }

    async fn send(state: &Shared, req: Request<Body>) -> Response {
        app(state.clone()).oneshot(req).await.expect("infallible")
    }

    async fn get(state: &Shared, uri: &str, cookie: Option<&str>) -> Response {
        let mut req = Request::builder().uri(uri);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        send(state, req.body(Body::empty()).expect("request")).await
    }

    async fn body(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("utf-8 body")
    }

    fn location(resp: &Response) -> &str {
        resp.headers()
            .get(header::LOCATION)
            .expect("location header")
            .to_str()
            .expect("ascii location")
    }

    fn set_cookie(resp: &Response) -> String {
        resp.headers()
            .get(header::SET_COOKIE)
            .expect("set-cookie header")
            .to_str()
            .expect("ascii cookie")
            .to_string()
    }

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).filter(|v| !v.is_empty()).cloned()
    }

    #[test]
    fn configuration_comes_from_the_environment() {
        let env = env_map(&[
            ("BASE_URL", "https://login.example.org/"),
            ("DB_PATH", ":memory:"),
            ("COOKIE_DOMAIN", ".Example.org"),
            ("VERIFY_REQUIRE_ADMIN", "false"),
            ("ADMIN_EMAILS", " Ada@Example.com , ,bob@example.com"),
            ("GOOGLE_CLIENT_ID", "gid"),
            ("GOOGLE_CLIENT_SECRET", "gsecret"),
            ("GITHUB_CLIENT_ID", "only-an-id"),
        ]);
        let s = load_state_from(&env);
        assert_eq!(s.base_url, "https://login.example.org");
        assert!(oauth_shim::secure_cookies_work(&s.base_url));
        assert_eq!(s.cookie_domain.as_deref(), Some("example.org"));
        assert!(!s.verify_requires_admin);
        let mut admins: Vec<_> = s.admin_emails.iter().cloned().collect();
        admins.sort();
        assert_eq!(admins, ["ada@example.com", "bob@example.com"]);
        assert_eq!(s.providers.len(), 1, "github lacks a secret");
        let google = &s.providers["google"];
        assert_eq!(google.client_id, "gid");
        assert_eq!(google.endpoints, Provider::Google.endpoints());
    }

    #[test]
    fn configuration_defaults_are_safe() {
        let s = load_state_from(&env_map(&[
            ("DB_PATH", ":memory:"),
            ("COOKIE_DOMAIN", "not a domain"),
        ]));
        assert_eq!(s.base_url, "http://localhost:8080");
        assert!(
            oauth_shim::secure_cookies_work(&s.base_url),
            "the default base URL is loopback http, where Secure cookies work"
        );
        assert_eq!(s.cookie_domain, None, "an invalid domain is ignored");
        assert!(s.verify_requires_admin);
        assert!(s.admin_emails.is_empty());
        assert!(s.providers.is_empty());

        for (value, requires) in [("0", false), ("true", true), ("yes", true)] {
            let s = load_state_from(&env_map(&[
                ("DB_PATH", ":memory:"),
                ("VERIFY_REQUIRE_ADMIN", value),
            ]));
            assert_eq!(s.verify_requires_admin, requires, "{value}");
        }
    }

    #[test]
    fn session_tokens_are_random_hex() {
        let a = random_token();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, random_token());
    }

    #[tokio::test]
    async fn healthz_answers_ok() {
        let s = state(Setup::default());
        let resp = get(&s, "/healthz", None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body(resp).await, "ok");
    }

    #[tokio::test]
    async fn index_offers_configured_providers_and_keeps_a_valid_return_url() {
        let s = state(Setup {
            providers: vec![
                (Provider::Google, Provider::Google.endpoints()),
                (Provider::Github, Provider::Github.endpoints()),
            ],
            ..Setup::default()
        });
        let page = body(get(&s, "/?rd=https%3A%2F%2Fci.example.com%2Fjob", None).await).await;
        assert!(page.contains(
            "<a href=\"/auth/google/login?rd=https%3A%2F%2Fci.example.com%2Fjob\">Sign in with google</a>"
        ));
        assert!(page.contains("/auth/github/login?rd="));
        assert!(!page.contains("microsoft"));

        let page = body(get(&s, "/?rd=https%3A%2F%2Fevil.test%2F", None).await).await;
        assert!(page.contains("<a href=\"/auth/google/login\">"), "{page}");
        assert!(!page.contains("evil.test"));
    }

    #[tokio::test]
    async fn index_without_providers_says_so() {
        let s = state(Setup::default());
        let page = body(get(&s, "/", None).await).await;
        assert!(page.contains("No providers configured."));
    }

    #[tokio::test]
    async fn index_shows_the_signed_in_user_escaped() {
        let s = state(Setup::default());
        let admin = session(&s, "ada@example.com", true);
        let page = body(get(&s, "/", Some(&admin)).await).await;
        assert!(page.contains("Signed in as <b>ada@example.com</b> via github — admin"));
        assert!(page.contains("action=\"/logout\""));

        let user = session(&s, "<b>@example.com", false);
        let page = body(get(&s, "/", Some(&user)).await).await;
        assert!(page.contains("Signed in as <b>&lt;b&gt;@example.com</b> via github</p>"));

        let stale = body(get(&s, "/", Some("shim_session=unknown")).await).await;
        assert!(
            stale.contains("No providers configured."),
            "unknown token = logged out"
        );
    }

    #[tokio::test]
    async fn whoami_reports_the_session() {
        let s = state(Setup::default());
        let resp = get(&s, "/whoami", None).await;
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let anon: serde_json::Value = serde_json::from_str(&body(resp).await).expect("json");
        assert_eq!(
            anon,
            serde_json::json!({"authenticated": false, "email": null, "name": null,
                               "provider": null, "is_admin": false})
        );

        let cookie = session(&s, "ada@example.com", true);
        let me: serde_json::Value =
            serde_json::from_str(&body(get(&s, "/whoami", Some(&cookie)).await).await)
                .expect("json");
        assert_eq!(
            me,
            serde_json::json!({"authenticated": true, "email": "ada@example.com",
                               "name": "Tess <T>", "provider": "github", "is_admin": true})
        );
    }

    async fn verify_with(s: &Shared, cookie: Option<&str>, forwarded: &[(&str, &str)]) -> Response {
        let mut req = Request::builder().uri("/auth/verify");
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        for (k, v) in forwarded {
            req = req.header(*k, *v);
        }
        send(s, req.body(Body::empty()).expect("request")).await
    }

    #[tokio::test]
    async fn verify_passes_admins_with_identity_headers() {
        let s = state(Setup::default());
        let cookie = session(&s, "ada@example.com", true);
        let resp = verify_with(&s, Some(&cookie), &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["X-Auth-User"], "ada@example.com");
        assert_eq!(resp.headers()["X-Auth-Name"], "Tess <T>");
        assert_eq!(resp.headers()["X-Auth-Provider"], "github");
    }

    #[tokio::test]
    async fn verify_forbids_non_admins_unless_configured_otherwise() {
        let strict = state(Setup::default());
        let cookie = session(&strict, "bob@example.com", false);
        assert_eq!(
            verify_with(&strict, Some(&cookie), &[]).await.status(),
            StatusCode::FORBIDDEN
        );

        let open = state(Setup {
            verify_requires_admin: false,
            ..Setup::default()
        });
        let cookie = session(&open, "bob@example.com", false);
        let resp = verify_with(&open, Some(&cookie), &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["X-Auth-User"], "bob@example.com");
    }

    #[tokio::test]
    async fn verify_sends_anonymous_users_to_login_and_back() {
        let s = state(Setup::default());
        let resp = verify_with(
            &s,
            None,
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "grafana.example.com"),
                ("x-forwarded-uri", "/d/abc?x=1"),
            ],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            location(&resp),
            "https://auth.example.com/?rd=https%3A%2F%2Fgrafana.example.com%2Fd%2Fabc%3Fx%3D1"
        );

        // A forwarded host outside the cookie domain is not a valid return URL.
        let resp = verify_with(
            &s,
            None,
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "evil.test"),
            ],
        )
        .await;
        assert_eq!(location(&resp), "https://auth.example.com/");

        let resp = verify_with(&s, None, &[]).await;
        assert_eq!(location(&resp), "https://auth.example.com/");
    }

    #[tokio::test]
    async fn admin_page_needs_an_admin_session() {
        let s = state(Setup::default());
        let resp = get(&s, "/admin", None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), "/");

        let bob = session(&s, "bob@example.com", false);
        assert_eq!(
            get(&s, "/admin", Some(&bob)).await.status(),
            StatusCode::FORBIDDEN
        );

        let ada = session(&s, "ada@example.com", true);
        let page = body(get(&s, "/admin", Some(&ada)).await).await;
        assert!(page.contains("Hello, <b>Tess &lt;T&gt;</b>. You are an admin (via github)."));
    }

    #[tokio::test]
    async fn logout_ends_the_session_and_clears_the_cookie() {
        let s = state(Setup::default());
        let cookie = session(&s, "ada@example.com", true);
        let req = Request::builder()
            .method("POST")
            .uri("/logout")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request");
        let resp = send(&s, req).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), "/");
        let removal = set_cookie(&resp);
        assert!(removal.starts_with("shim_session="), "{removal}");
        assert!(removal.contains("Domain=example.com"), "{removal}");
        assert!(removal.contains("Max-Age=0"), "{removal}");

        let after = body(get(&s, "/whoami", Some(&cookie)).await).await;
        assert!(after.contains("\"authenticated\":false"), "{after}");
    }

    #[tokio::test]
    async fn logout_without_a_cookie_domain_clears_a_host_cookie() {
        let s = state(Setup {
            cookie_domain: None,
            ..Setup::default()
        });
        let cookie = session(&s, "ada@example.com", true);
        let req = Request::builder()
            .method("POST")
            .uri("/logout")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request");
        let removal = set_cookie(&send(&s, req).await);
        assert!(removal.starts_with("shim_session="), "{removal}");
        assert!(!removal.contains("Domain="), "{removal}");
    }

    #[tokio::test]
    async fn logout_without_a_session_still_redirects() {
        let s = state(Setup {
            cookie_domain: None,
            ..Setup::default()
        });
        let req = Request::builder()
            .method("POST")
            .uri("/logout")
            .body(Body::empty())
            .expect("request");
        let resp = send(&s, req).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), "/");
        assert!(
            resp.headers().get(header::SET_COOKIE).is_none(),
            "nothing to clear without a session cookie"
        );
    }

    #[tokio::test]
    async fn login_rejects_unknown_and_unconfigured_providers() {
        let s = state(Setup::default());
        for uri in ["/auth/facebook/login", "/auth/github/login"] {
            assert_eq!(
                get(&s, uri, None).await.status(),
                StatusCode::NOT_FOUND,
                "{uri}"
            );
        }
        for uri in ["/auth/facebook/callback", "/auth/github/callback"] {
            assert_eq!(
                get(&s, uri, None).await.status(),
                StatusCode::NOT_FOUND,
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn login_with_a_broken_provider_config_is_a_server_error() {
        let mut endpoints = Provider::Google.endpoints();
        endpoints.auth = "not a url".into();
        let s = state(Setup {
            providers: vec![(Provider::Google, endpoints)],
            ..Setup::default()
        });
        let resp = get(&s, "/auth/google/login", None).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Start a login and return the `state` the provider would echo back.
    async fn start_login(s: &Shared, provider: &str, rd: Option<&str>) -> String {
        let uri = match rd {
            Some(rd) => format!("/auth/{provider}/login?rd={}", urlencode(rd)),
            None => format!("/auth/{provider}/login"),
        };
        let resp = get(s, &uri, None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let url = Url::parse(location(&resp)).expect("absolute consent URL");
        let pairs: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs["client_id"], format!("{provider}-client"));
        assert_eq!(
            pairs["redirect_uri"],
            format!("{BASE}/auth/{provider}/callback")
        );
        assert_eq!(pairs["code_challenge_method"], "S256");
        assert!(url.path().ends_with("/authorize"));
        pairs["state"].clone()
    }

    async fn mock_state(setup: Setup) -> (Shared, String) {
        let base = test_support::spawn().await;
        let s = state(Setup {
            providers: vec![
                (Provider::Google, test_support::oidc(&base)),
                (Provider::Github, test_support::github(&base)),
            ],
            ..setup
        });
        (s, base)
    }

    #[tokio::test]
    async fn full_login_sets_a_session_and_returns_to_the_original_page() {
        let (s, _) = mock_state(Setup::default()).await;
        let csrf = start_login(&s, "google", Some("https://ci.example.com/job/1")).await;
        let resp = get(
            &s,
            &format!("/auth/google/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), "https://ci.example.com/job/1");
        let cookie = set_cookie(&resp);
        for attr in [
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
            "Path=/",
            "Domain=example.com",
        ] {
            assert!(cookie.contains(attr), "{attr} missing from {cookie}");
        }
        let pair = cookie.split(';').next().expect("name=value").to_string();

        // ada@example.com is in ADMIN_EMAILS, so the new session is an admin.
        let page = body(get(&s, "/admin", Some(&pair)).await).await;
        assert!(page.contains("Hello, <b>Ada &lt;Admin&gt;</b>"), "{page}");
        assert!(page.contains("(via google)"));

        // The state is single use.
        let replay = get(
            &s,
            &format!("/auth/google/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn github_login_without_return_url_lands_on_admin_as_non_admin() {
        let (s, _) = mock_state(Setup {
            cookie_domain: None,
            ..Setup::default()
        })
        .await;
        let csrf = start_login(&s, "github", None).await;
        let resp = get(
            &s,
            &format!("/auth/github/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(location(&resp), "/admin");
        let cookie = set_cookie(&resp);
        assert!(!cookie.contains("Domain="), "{cookie}");
        let pair = cookie.split(';').next().expect("name=value").to_string();
        let me = body(get(&s, "/whoami", Some(&pair)).await).await;
        assert!(me.contains("\"email\":\"octo@example.com\""), "{me}");
        assert!(me.contains("\"is_admin\":false"), "{me}");
    }

    #[tokio::test]
    async fn callback_rejects_bad_requests() {
        let (s, _) = mock_state(Setup::default()).await;
        let csrf = start_login(&s, "google", None).await;
        for (query, why) in [
            ("error=access_denied&error_description=no", "provider error"),
            ("state=x", "missing code"),
            ("code=good", "missing state"),
            ("code=good&state=forged", "unknown state"),
        ] {
            let resp = get(&s, &format!("/auth/google/callback?{query}"), None).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{why}");
        }
        // A state issued for google is not valid at github's callback.
        let resp = get(
            &s,
            &format!("/auth/github/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn expired_state_is_rejected() {
        let (s, _) = mock_state(Setup::default()).await;
        let csrf = start_login(&s, "google", None).await;
        s.pending
            .lock()
            .expect("pending")
            .get_mut(&csrf)
            .expect("pending login")
            .expires_at = db::now() - 1;
        let resp = get(
            &s,
            &format!("/auth/google/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_new_login_drops_stale_pending_states() {
        let (s, _) = mock_state(Setup::default()).await;
        let old = start_login(&s, "google", None).await;
        s.pending
            .lock()
            .expect("pending")
            .get_mut(&old)
            .expect("pending login")
            .expires_at = db::now() - 1;
        let fresh = start_login(&s, "google", Some("https://evil.test/")).await;
        let pending = s.pending.lock().expect("pending");
        assert!(!pending.contains_key(&old));
        assert_eq!(
            pending[&fresh].return_to, None,
            "outside return URL dropped"
        );
    }

    #[tokio::test]
    async fn upstream_failures_are_bad_gateway() {
        let (s, base) = mock_state(Setup::default()).await;
        let csrf = start_login(&s, "google", None).await;
        let resp = get(
            &s,
            &format!("/auth/google/callback?code=bad&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "token exchange fails"
        );

        let mut endpoints = test_support::oidc(&base);
        endpoints.userinfo = format!("{base}/garbled");
        let s = state(Setup {
            providers: vec![(Provider::Google, endpoints)],
            ..Setup::default()
        });
        let csrf = start_login(&s, "google", None).await;
        let resp = get(
            &s,
            &format!("/auth/google/callback?code=good&state={csrf}"),
            None,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "identity fetch fails"
        );
        assert_eq!(body(resp).await, "failed to fetch user identity");
    }
}
