//! Pure helpers used by the oauth-shim HTTP handlers.
//!
//! Everything here takes plain strings and returns plain values, so it can be
//! unit tested and fuzzed without a running server (see `fuzz/`).

use oauth2::url::{form_urlencoded, Host, Url};

/// Escape text for HTML element content and quoted attribute values.
///
/// The output never contains a raw `<`, `>`, `&` (other than as the start of
/// one of the entities below), `"` or `'`.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `application/x-www-form-urlencoded` encoding of `s`.
pub fn urlencode(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Normalize a configured `COOKIE_DOMAIN`: lowercase, without leading or
/// trailing dots. Anything that is not then a valid DNS name (an empty value
/// included) means "no cookie domain".
pub fn normalize_cookie_domain(domain: &str) -> Option<String> {
    let d = domain.trim().trim_matches('.').to_ascii_lowercase();
    is_dns_name(&d).then_some(d)
}

/// Is `name` a DNS host name in ASCII form: 1 to 253 characters, made of dot
/// separated labels of 1 to 63 letters, digits or hyphens, none of which
/// starts or ends with a hyphen? Internationalized names qualify in their
/// `xn--` form, which is how the URL parser hands them over.
pub fn is_dns_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Whether a browser keeps a `Secure` cookie that the shim sets when it is
/// served from `base_url`.
///
/// The session cookie is always `Secure`. Browsers store such a cookie from an
/// `https` origin, and from plain `http` only on a loopback host (`localhost`,
/// `*.localhost`, `127.0.0.0/8`, `[::1]`), which they treat as a secure
/// context for local development. Any other `base_url` can never hold a
/// session, so the server refuses to start with it.
pub fn secure_cookies_work(base_url: &str) -> bool {
    let Ok(url) = Url::parse(base_url) else {
        return false;
    };
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => match url.host() {
            Some(Host::Domain(name)) => {
                let name = name.trim_end_matches('.');
                name == "localhost" || name.ends_with(".localhost")
            }
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// Accept a return-to URL only if it points at our own host or a subdomain of
/// `cookie_domain`, to prevent use as an open redirector.
///
/// `base_url` is the shim's own public URL. On success the URL is returned in
/// normalized (WHATWG-serialized) form; it is always `http` or `https`, carries
/// no userinfo, and its host is either the host of `base_url` or a DNS name
/// equal to or under `cookie_domain` (matched on label boundaries).
pub fn validate_return_to(base_url: &str, cookie_domain: Option<&str>, rd: &str) -> Option<String> {
    let url = Url::parse(rd).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    // `https://own.host@evil.example/` and friends: never hand a URL with
    // credentials back to the browser, whatever its host.
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host()?;
    let own = Url::parse(base_url).ok()?;
    let own_host = own.host()?;
    if host_eq(&host, &own_host) {
        return Some(url.to_string());
    }
    // Suffix matching only makes sense for DNS names, never for IP literals.
    let Host::Domain(name) = host else {
        return None;
    };
    let domain = normalize_cookie_domain(cookie_domain?)?;
    let name = name.trim_end_matches('.');
    // Only a well-formed DNS name may match by suffix. Hosts such as
    // `..,..(..` have empty or odd labels that a plain suffix test would
    // line up with a malformed cookie domain.
    if !is_dns_name(name) {
        return None;
    }
    let under = name == domain
        || name
            .strip_suffix(domain.as_str())
            .is_some_and(|prefix| prefix.ends_with('.'));
    if under {
        Some(url.to_string())
    } else {
        None
    }
}

fn host_eq(a: &Host<&str>, b: &Host<&str>) -> bool {
    match (a, b) {
        (Host::Domain(x), Host::Domain(y)) => x.trim_end_matches('.') == y.trim_end_matches('.'),
        (Host::Ipv4(x), Host::Ipv4(y)) => x == y,
        (Host::Ipv6(x), Host::Ipv6(y)) => x == y,
        _ => false,
    }
}

/// First element of a possibly comma-separated forwarded header value, as
/// appended by a chain of proxies.
fn first_forwarded(v: &str) -> &str {
    v.split(',').next().unwrap_or_default().trim()
}

/// Rebuild the URL a client originally requested from the reverse proxy's
/// `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Uri` headers.
///
/// Returns `None` unless the scheme is `http`/`https` and the host is a bare
/// `host[:port]` authority (no userinfo, path, query or fragment smuggled in).
/// A missing URI, or one that is not an absolute path, becomes `/`. The result
/// parses as a URL whose authority is exactly the forwarded host.
pub fn original_url(proto: Option<&str>, host: Option<&str>, uri: Option<&str>) -> Option<String> {
    let proto = first_forwarded(proto?).to_ascii_lowercase();
    if proto != "http" && proto != "https" {
        return None;
    }
    let host = first_forwarded(host?);
    if host.is_empty()
        || host.chars().any(|c| {
            matches!(c, '/' | '\\' | '@' | '?' | '#') || c.is_whitespace() || c.is_control()
        })
    {
        return None;
    }
    let uri = match uri {
        Some(u) if u.starts_with('/') && !u.chars().any(|c| c.is_control()) => u,
        _ => "/",
    };
    let url = Url::parse(&format!("{proto}://{host}{uri}")).ok()?;
    // The authority must have come from `host` alone.
    let authority = Url::parse(&format!("{proto}://{host}/")).ok()?;
    if url.host() != authority.host() || url.port() != authority.port() {
        return None;
    }
    Some(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_cookies_work_on_https_and_loopback_http() {
        assert!(secure_cookies_work("https://auth.example.com"));
        assert!(secure_cookies_work("https://auth.example.com:8443/base"));
        assert!(secure_cookies_work("http://localhost:8080"));
        assert!(secure_cookies_work("http://LOCALHOST:8080"));
        assert!(secure_cookies_work("http://shim.localhost"));
        assert!(secure_cookies_work("http://127.0.0.1:8080"));
        assert!(secure_cookies_work("http://127.10.0.1"));
        assert!(secure_cookies_work("http://[::1]:8080"));
    }

    #[test]
    fn secure_cookies_never_work_on_plain_http_elsewhere() {
        assert!(!secure_cookies_work("http://auth.example.com"));
        assert!(!secure_cookies_work("http://localhost.example.com"));
        assert!(!secure_cookies_work("http://10.0.0.5:8080"));
        assert!(!secure_cookies_work("http://[2001:db8::1]"));
        assert!(!secure_cookies_work("ftp://localhost"));
        assert!(!secure_cookies_work("not a url"));
        assert!(!secure_cookies_work(""));
    }

    const BASE: &str = "https://auth.example.com";

    fn rd(cookie_domain: Option<&str>, s: &str) -> Option<String> {
        validate_return_to(BASE, cookie_domain, s)
    }

    #[test]
    fn escapes_all_html_special_characters() {
        assert_eq!(
            html_escape(r#"<a href="x">Tom & Jerry's</a>"#),
            "&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&#39;s&lt;/a&gt;"
        );
        assert_eq!(html_escape("plain ünïcode"), "plain ünïcode");
    }

    #[test]
    fn urlencode_is_form_encoding() {
        assert_eq!(
            urlencode("https://a.b/?x=1&y=2 3"),
            "https%3A%2F%2Fa.b%2F%3Fx%3D1%26y%3D2+3"
        );
    }

    #[test]
    fn return_to_accepts_own_host_and_cookie_domain() {
        assert_eq!(
            rd(None, "https://auth.example.com/admin").as_deref(),
            Some("https://auth.example.com/admin")
        );
        assert_eq!(
            rd(Some("example.com"), "https://jenkins.example.com/job/x?y=1").as_deref(),
            Some("https://jenkins.example.com/job/x?y=1")
        );
        assert!(rd(Some("example.com"), "http://example.com/").is_some());
        assert!(rd(Some("Example.COM"), "https://ci.EXAMPLE.com/").is_some());
        assert!(rd(Some(".example.com"), "https://ci.example.com/").is_some());
    }

    #[test]
    fn return_to_rejects_foreign_hosts_and_schemes() {
        assert!(rd(None, "https://evil.example/").is_none());
        assert!(rd(Some("example.com"), "https://evilexample.com/").is_none());
        assert!(rd(Some("example.com"), "https://example.com.evil.net/").is_none());
        assert!(rd(None, "javascript:alert(1)").is_none());
        assert!(rd(None, "ftp://auth.example.com/").is_none());
        assert!(rd(None, "/relative").is_none());
        assert!(rd(None, "//evil.example/").is_none());
        // Backslashes and extra slashes are normalized before the host check.
        assert!(rd(None, "https:\\\\evil.example/").is_none());
        assert!(rd(None, "https:///evil.example/").is_none());
    }

    #[test]
    fn return_to_rejects_userinfo() {
        assert!(rd(None, "https://auth.example.com@evil.example/").is_none());
        assert!(rd(None, "https://evil.example@auth.example.com/").is_none());
        assert!(rd(None, "https://user:pw@auth.example.com/").is_none());
        assert!(rd(None, "https://:pw@auth.example.com/").is_none());
    }

    #[test]
    fn empty_cookie_domain_does_not_match_trailing_dot_hosts() {
        // `COOKIE_DOMAIN=.` used to become "" and match every host ending in '.'.
        assert!(rd(Some(""), "https://evil.example./").is_none());
        assert!(rd(Some("."), "https://evil.example./").is_none());
        assert_eq!(normalize_cookie_domain("."), None);
    }

    #[test]
    fn malformed_cookie_domain_is_ignored() {
        // Found by the return_to fuzz target in CI.
        assert_eq!(normalize_cookie_domain(".,..(."), None);
        assert_eq!(rd(Some(".,..(."), "http:..,..(.."), None);
        assert_eq!(normalize_cookie_domain("a..b"), None);
        assert_eq!(normalize_cookie_domain("-example.com"), None);
        assert_eq!(
            normalize_cookie_domain(" .Example.COM. ").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn suffix_match_requires_a_dns_host() {
        assert_eq!(rd(Some("example.com"), "https://a..example.com/"), None);
        assert_eq!(rd(Some("example.com"), "https://a_b.example.com/"), None);
        assert_eq!(
            rd(Some("example.com"), "https://app.example.com/x").as_deref(),
            Some("https://app.example.com/x")
        );
    }

    #[test]
    fn dns_name_limits() {
        assert!(is_dns_name("a"));
        assert!(is_dns_name("xn--bcher-kva.example"));
        assert!(is_dns_name(&"a".repeat(63)));
        assert!(!is_dns_name(&"a".repeat(64)));
        assert!(!is_dns_name(""));
        assert!(!is_dns_name("a-.b"));
        assert!(!is_dns_name(&["a"; 128].join(".")));
    }

    #[test]
    fn cookie_domain_never_suffix_matches_ip_literals() {
        assert!(rd(Some("0.1"), "http://10.0.0.1/").is_none());
        assert!(rd(Some("1"), "http://10.0.0.1/").is_none());
        assert!(validate_return_to("http://10.0.0.1:8080", None, "http://10.0.0.1/x").is_some());
    }

    #[test]
    fn original_url_from_forwarded_headers() {
        assert_eq!(
            original_url(Some("https"), Some("ci.example.com"), Some("/job/a?b=c")).as_deref(),
            Some("https://ci.example.com/job/a?b=c")
        );
        assert_eq!(
            original_url(Some("http"), Some("ci.example.com:8080"), None).as_deref(),
            Some("http://ci.example.com:8080/")
        );
        assert_eq!(
            original_url(
                Some("https, http"),
                Some("ci.example.com, proxy.local"),
                Some("/x")
            )
            .as_deref(),
            Some("https://ci.example.com/x")
        );
        assert_eq!(original_url(None, Some("ci.example.com"), Some("/")), None);
        assert_eq!(original_url(Some("https"), None, Some("/")), None);
        assert_eq!(
            original_url(Some("gopher"), Some("ci.example.com"), Some("/")),
            None
        );
    }

    #[test]
    fn original_url_keeps_authority_to_the_forwarded_host() {
        // A URI that does not start with '/' cannot extend the host.
        assert_eq!(
            original_url(
                Some("https"),
                Some("auth.example.com"),
                Some("@evil.example/")
            )
            .as_deref(),
            Some("https://auth.example.com/")
        );
        assert_eq!(
            original_url(
                Some("https"),
                Some("auth.example.com"),
                Some(".evil.example/")
            )
            .as_deref(),
            Some("https://auth.example.com/")
        );
        assert_eq!(
            original_url(Some("https"), Some("evil.example/x@a"), Some("/")),
            None
        );
        assert_eq!(
            original_url(Some("https"), Some("a@evil.example"), Some("/")),
            None
        );
        assert_eq!(
            original_url(Some("https"), Some("evil.example\\a"), Some("/")),
            None
        );
        assert_eq!(original_url(Some("https"), Some(""), Some("/")), None);
    }
}
