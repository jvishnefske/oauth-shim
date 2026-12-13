//! `validate_return_to` must never accept an open redirect.
//!
//! Oracle, for every accepted URL: it is the WHATWG serialization of the
//! input, its scheme is http or https, it carries no userinfo, its host is the
//! shim's own host or a DNS name equal to or under the cookie domain (checked
//! label by label, independently of the implementation), and validating it
//! again gives the same answer.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use url::{Host, Url};

const BASES: [&str; 4] = [
    "https://auth.example.com",
    "http://localhost:8080",
    "http://10.0.0.1:8080",
    "https://[::1]",
];
const COOKIE_DOMAINS: [&str; 6] = ["example.com", ".example.com", "EXAMPLE.com", "", ".", "com"];
const HOSTS: [&str; 10] = [
    "auth.example.com",
    "example.com",
    "ci.example.com",
    "evil.example",
    "example.com.evil.example",
    "evilexample.com",
    "localhost",
    "10.0.0.1",
    "[::1]",
    "AUTH.EXAMPLE.COM.",
];
const SEPARATORS: [&str; 7] = ["//", "\\\\", "/\\", "///", "", "\t//", "%2f%2f"];

#[derive(Arbitrary, Debug)]
enum Rd<'a> {
    Raw(&'a str),
    Built {
        https: bool,
        separator: u8,
        userinfo: Option<&'a str>,
        host: u8,
        custom_host: &'a str,
        path: &'a str,
    },
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    base: u8,
    cookie_domain: Option<u8>,
    custom_cookie_domain: &'a str,
    rd: Rd<'a>,
}

fn pick<'a>(list: &[&'a str], i: u8) -> &'a str {
    list[usize::from(i) % list.len()]
}

fn same_host(a: &Host<&str>, b: &Host<&str>) -> bool {
    match (a, b) {
        (Host::Domain(x), Host::Domain(y)) => x.trim_end_matches('.') == y.trim_end_matches('.'),
        (Host::Ipv4(x), Host::Ipv4(y)) => x == y,
        (Host::Ipv6(x), Host::Ipv6(y)) => x == y,
        _ => false,
    }
}

/// Is `name` the cookie domain or a subdomain of it, label by label?
fn under_cookie_domain(name: &str, cookie_domain: &str) -> bool {
    let domain: Vec<String> = cookie_domain
        .trim()
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if domain.is_empty() {
        return false;
    }
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    labels.len() >= domain.len()
        && labels[labels.len() - domain.len()..]
            .iter()
            .zip(&domain)
            .all(|(l, d)| *l == d.as_str())
}

fuzz_target!(|input: Input| {
    let base = pick(&BASES, input.base);
    let cookie_domain = input.cookie_domain.map(|i| {
        if usize::from(i) < COOKIE_DOMAINS.len() {
            COOKIE_DOMAINS[usize::from(i)]
        } else {
            input.custom_cookie_domain
        }
    });
    let rd = match input.rd {
        Rd::Raw(s) => s.to_owned(),
        Rd::Built {
            https,
            separator,
            userinfo,
            host,
            custom_host,
            path,
        } => {
            let host = if usize::from(host) < HOSTS.len() {
                HOSTS[usize::from(host)]
            } else {
                custom_host
            };
            format!(
                "{}:{}{}{host}{path}",
                if https { "https" } else { "http" },
                pick(&SEPARATORS, separator),
                userinfo.map(|u| format!("{u}@")).unwrap_or_default(),
            )
        }
    };

    let Some(out) = oauth_shim::validate_return_to(base, cookie_domain, &rd) else {
        return;
    };
    let parsed = Url::parse(&rd).expect("accepted input must parse");
    assert_eq!(
        out,
        parsed.as_str(),
        "accepted URL is the input's serialization"
    );
    let url = Url::parse(&out).expect("accepted output must parse");
    assert!(matches!(url.scheme(), "http" | "https"), "scheme: {out}");
    assert!(
        url.username().is_empty() && url.password().is_none(),
        "userinfo: {out}"
    );
    let host = url.host().expect("accepted URL has a host");
    let own = Url::parse(base).expect("base parses");
    let own_host = own.host().expect("base has a host");
    let allowed = same_host(&host, &own_host)
        || match (&host, cookie_domain) {
            (Host::Domain(name), Some(d)) => under_cookie_domain(name, d),
            _ => false,
        };
    assert!(
        allowed,
        "open redirect: base={base} cookie_domain={cookie_domain:?} rd={rd:?} -> {out}"
    );
    assert_eq!(
        oauth_shim::validate_return_to(base, cookie_domain, &out).as_deref(),
        Some(out.as_str()),
        "validation is idempotent"
    );
});
