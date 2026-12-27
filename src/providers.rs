//! OAuth provider definitions and userinfo retrieval.

use oauth2::basic::BasicClient;
use oauth2::{AuthUrl, ClientId, ClientSecret, RedirectUrl, TokenUrl};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Google,
    Microsoft,
    Github,
}

impl Provider {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "google" => Some(Self::Google),
            "microsoft" => Some(Self::Microsoft),
            "github" => Some(Self::Github),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::Github => "github",
        }
    }

    /// The provider's real OAuth and identity endpoints.
    pub fn endpoints(self) -> Endpoints {
        let (userinfo, emails) = match self {
            Self::Google => ("https://openidconnect.googleapis.com/v1/userinfo", None),
            Self::Microsoft => ("https://graph.microsoft.com/oidc/userinfo", None),
            Self::Github => (
                "https://api.github.com/user",
                Some("https://api.github.com/user/emails"),
            ),
        };
        Endpoints {
            auth: self.auth_url().to_string(),
            token: self.token_url().to_string(),
            userinfo: userinfo.to_string(),
            emails: emails.map(str::to_string),
        }
    }

    pub fn auth_url(self) -> &'static str {
        match self {
            Self::Google => "https://accounts.google.com/o/oauth2/v2/auth",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Self::Github => "https://github.com/login/oauth/authorize",
        }
    }

    pub fn token_url(self) -> &'static str {
        match self {
            Self::Google => "https://oauth2.googleapis.com/token",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            Self::Github => "https://github.com/login/oauth/access_token",
        }
    }

    pub fn scopes(self) -> &'static [&'static str] {
        match self {
            Self::Google | Self::Microsoft => &["openid", "email", "profile"],
            Self::Github => &["read:user", "user:email"],
        }
    }
}

/// Where a provider's OAuth and identity endpoints live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Authorization (consent) URL.
    pub auth: String,
    /// Token exchange URL.
    pub token: String,
    /// URL returning the signed-in user (OIDC userinfo, or GitHub's `/user`).
    pub userinfo: String,
    /// GitHub only: `/user/emails`, used when the profile email is hidden.
    pub emails: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub client_id: String,
    pub client_secret: String,
    pub endpoints: Endpoints,
}

/// Build an oauth2 client for `provider` with the given redirect URI.
pub fn build_client(
    cfg: &ProviderConfig,
    redirect_uri: &str,
) -> Result<BasicClient, oauth2::url::ParseError> {
    Ok(BasicClient::new(
        ClientId::new(cfg.client_id.clone()),
        Some(ClientSecret::new(cfg.client_secret.clone())),
        AuthUrl::new(cfg.endpoints.auth.clone())?,
        Some(TokenUrl::new(cfg.endpoints.token.clone())?),
    )
    .set_redirect_uri(RedirectUrl::new(redirect_uri.to_string())?))
}

/// Normalized identity returned by every provider.
#[derive(Debug, Clone)]
pub struct Identity {
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct OidcUserInfo {
    sub: String,
    email: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct GithubUser {
    id: i64,
    login: String,
    name: Option<String>,
    email: Option<String>,
}

#[derive(Deserialize)]
struct GithubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

/// Fetch the user's identity from the provider using the access token.
pub async fn fetch_identity(
    http: &reqwest::Client,
    provider: Provider,
    endpoints: &Endpoints,
    access_token: &str,
) -> Result<Identity, String> {
    match provider {
        Provider::Google | Provider::Microsoft => {
            let info: OidcUserInfo = http
                .get(&endpoints.userinfo)
                .bearer_auth(access_token)
                .send()
                .await
                .map_err(|e| format!("userinfo request failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("userinfo returned error: {e}"))?
                .json()
                .await
                .map_err(|e| format!("userinfo parse failed: {e}"))?;
            Ok(Identity {
                subject: info.sub,
                email: info.email.map(|e| e.to_lowercase()),
                name: info.name,
            })
        }
        Provider::Github => {
            let user: GithubUser = github_get(http, &endpoints.userinfo, access_token)
                .send()
                .await
                .map_err(|e| format!("github user request failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("github user returned error: {e}"))?
                .json()
                .await
                .map_err(|e| format!("github user parse failed: {e}"))?;

            // The public profile email is often null; fall back to the
            // verified primary address from /user/emails.
            let email = match (user.email, endpoints.emails.as_deref()) {
                (Some(email), _) => Some(email),
                (None, Some(url)) => github_primary_email(http, url, access_token).await,
                (None, None) => None,
            };

            Ok(Identity {
                subject: user.id.to_string(),
                email: email.map(|e| e.to_lowercase()),
                name: user.name.or(Some(user.login)),
            })
        }
    }
}

fn github_get(http: &reqwest::Client, url: &str, access_token: &str) -> reqwest::RequestBuilder {
    http.get(url)
        .bearer_auth(access_token)
        .header("User-Agent", "oauth-shim")
        .header("Accept", "application/vnd.github+json")
}

/// The verified primary address from GitHub's `/user/emails`, if any.
async fn github_primary_email(
    http: &reqwest::Client,
    url: &str,
    access_token: &str,
) -> Option<String> {
    let resp = github_get(http, url, access_token).send().await.ok()?;
    let emails = resp.json::<Vec<GithubEmail>>().await.ok()?;
    emails
        .into_iter()
        .find(|e| e.primary && e.verified)
        .map(|e| e.email)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, ACCESS_TOKEN, UNREACHABLE};

    const ALL: [Provider; 3] = [Provider::Google, Provider::Microsoft, Provider::Github];

    #[test]
    fn names_round_trip() {
        for p in ALL {
            assert_eq!(Provider::from_str(p.as_str()), Some(p));
        }
        assert_eq!(
            Provider::from_str("Google"),
            None,
            "names are case-sensitive"
        );
        assert_eq!(Provider::from_str("facebook"), None);
        assert_eq!(Provider::from_str(""), None);
    }

    #[test]
    fn real_endpoints_are_https_and_match_the_urls() {
        for p in ALL {
            let e = p.endpoints();
            assert_eq!(e.auth, p.auth_url());
            assert_eq!(e.token, p.token_url());
            for url in [&e.auth, &e.token, &e.userinfo] {
                assert!(url.starts_with("https://"), "{p:?}: {url}");
            }
        }
        assert_eq!(
            Provider::Github.endpoints().emails.as_deref(),
            Some("https://api.github.com/user/emails")
        );
        assert_eq!(Provider::Google.endpoints().emails, None);
        assert_eq!(Provider::Microsoft.endpoints().emails, None);
    }

    #[test]
    fn scopes_ask_for_email() {
        assert!(Provider::Google.scopes().contains(&"email"));
        assert!(Provider::Microsoft.scopes().contains(&"openid"));
        assert!(Provider::Github.scopes().contains(&"user:email"));
    }

    fn config(endpoints: Endpoints) -> ProviderConfig {
        ProviderConfig {
            client_id: "client-1".into(),
            client_secret: "s3cret".into(),
            endpoints,
        }
    }

    #[test]
    fn client_targets_the_configured_endpoints() {
        let cfg = config(Provider::Google.endpoints());
        let client =
            build_client(&cfg, "https://auth.example.com/auth/google/callback").expect("client");
        let (url, _csrf) = client.authorize_url(oauth2::CsrfToken::new_random).url();
        assert!(url
            .as_str()
            .starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs["client_id"], "client-1");
        assert_eq!(
            pairs["redirect_uri"],
            "https://auth.example.com/auth/google/callback"
        );
        assert!(
            !url.as_str().contains("s3cret"),
            "the secret stays server-side"
        );
    }

    #[test]
    fn client_rejects_malformed_urls() {
        let mut bad_auth = Provider::Github.endpoints();
        bad_auth.auth = "not a url".into();
        assert!(build_client(&config(bad_auth), "https://a.example/cb").is_err());
        let mut bad_token = Provider::Github.endpoints();
        bad_token.token = "::".into();
        assert!(build_client(&config(bad_token), "https://a.example/cb").is_err());
        assert!(build_client(&config(Provider::Github.endpoints()), "relative/cb").is_err());
    }

    #[tokio::test]
    async fn oidc_identity_lowercases_the_email() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        for p in [Provider::Google, Provider::Microsoft] {
            let id = fetch_identity(&http, p, &test_support::oidc(&base), ACCESS_TOKEN)
                .await
                .expect("identity");
            assert_eq!(id.subject, "oidc-1");
            assert_eq!(id.email.as_deref(), Some("ada@example.com"));
            assert_eq!(id.name.as_deref(), Some("Ada <Admin>"));
        }
    }

    #[tokio::test]
    async fn oidc_errors_are_reported() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        let endpoints = test_support::oidc(&base);

        let denied = fetch_identity(&http, Provider::Google, &endpoints, "wrong-token")
            .await
            .expect_err("401 from userinfo");
        assert!(denied.starts_with("userinfo returned error"), "{denied}");

        let mut garbled = endpoints.clone();
        garbled.userinfo = format!("{base}/garbled");
        let parse = fetch_identity(&http, Provider::Google, &garbled, ACCESS_TOKEN)
            .await
            .expect_err("not json");
        assert!(parse.starts_with("userinfo parse failed"), "{parse}");

        let mut down = endpoints;
        down.userinfo = format!("{UNREACHABLE}/userinfo");
        let request = fetch_identity(&http, Provider::Microsoft, &down, ACCESS_TOKEN)
            .await
            .expect_err("nothing listening");
        assert!(request.starts_with("userinfo request failed"), "{request}");
    }

    #[tokio::test]
    async fn github_falls_back_to_the_verified_primary_email() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        let id = fetch_identity(
            &http,
            Provider::Github,
            &test_support::github(&base),
            ACCESS_TOKEN,
        )
        .await
        .expect("identity");
        assert_eq!(id.subject, "42");
        assert_eq!(id.email.as_deref(), Some("octo@example.com"));
        assert_eq!(
            id.name.as_deref(),
            Some("octocat"),
            "login when name is null"
        );
    }

    #[tokio::test]
    async fn github_public_email_and_name_win() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        let mut endpoints = test_support::github(&base);
        endpoints.userinfo = format!("{base}/gh/user-public");
        // The emails endpoint would fail; it must not be needed.
        endpoints.emails = Some(format!("{UNREACHABLE}/emails"));
        let id = fetch_identity(&http, Provider::Github, &endpoints, ACCESS_TOKEN)
            .await
            .expect("identity");
        assert_eq!(id.subject, "7");
        assert_eq!(id.email.as_deref(), Some("pub@example.com"));
        assert_eq!(id.name.as_deref(), Some("Pub Lic"));
    }

    #[tokio::test]
    async fn github_without_a_usable_email_has_none() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        let mut endpoints = test_support::github(&base);
        for emails in [
            Some(format!("{base}/gh/emails-unverified")),
            Some(format!("{base}/garbled")),
            Some(format!("{UNREACHABLE}/emails")),
            None,
        ] {
            endpoints.emails = emails.clone();
            let id = fetch_identity(&http, Provider::Github, &endpoints, ACCESS_TOKEN)
                .await
                .expect("identity");
            assert_eq!(id.email, None, "{emails:?}");
        }
    }

    #[tokio::test]
    async fn github_errors_are_reported() {
        let base = test_support::spawn().await;
        let http = reqwest::Client::new();
        let mut endpoints = test_support::github(&base);

        let denied = fetch_identity(&http, Provider::Github, &endpoints, "wrong-token")
            .await
            .expect_err("401 from /user");
        assert!(denied.starts_with("github user returned error"), "{denied}");

        endpoints.userinfo = format!("{base}/garbled");
        let parse = fetch_identity(&http, Provider::Github, &endpoints, ACCESS_TOKEN)
            .await
            .expect_err("not json");
        assert!(parse.starts_with("github user parse failed"), "{parse}");

        endpoints.userinfo = format!("{UNREACHABLE}/user");
        let request = fetch_identity(&http, Provider::Github, &endpoints, ACCESS_TOKEN)
            .await
            .expect_err("nothing listening");
        assert!(
            request.starts_with("github user request failed"),
            "{request}"
        );
    }
}
