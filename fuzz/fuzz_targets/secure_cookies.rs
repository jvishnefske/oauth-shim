//! `secure_cookies_work` decides whether the server may start with a
//! `BASE_URL`; it must never accept one where a browser drops the always-
//! `Secure` session cookie.
//!
//! Oracle: an accepted URL parses, and is either `https` with a host or
//! `http` on a loopback host (`localhost`, `*.localhost`, `127.0.0.0/8`,
//! `[::1]`), checked here on the octets and labels independently of the
//! implementation; every such URL is accepted.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use url::{Host, Url};

fn loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => {
            let last = name.trim_end_matches('.').rsplit('.').next().unwrap_or("");
            last == "localhost"
        }
        Host::Ipv4(ip) => ip.octets()[0] == 127,
        Host::Ipv6(ip) => ip.segments() == [0, 0, 0, 0, 0, 0, 0, 1],
    }
}

fuzz_target!(|data: &str| {
    let accepted = oauth_shim::secure_cookies_work(data);
    let expected = match Url::parse(data) {
        Ok(url) => match (url.scheme(), url.host()) {
            ("https", Some(_)) => true,
            ("http", Some(host)) => loopback(&host),
            _ => false,
        },
        Err(_) => false,
    };
    assert_eq!(accepted, expected, "base_url={data:?}");
});
