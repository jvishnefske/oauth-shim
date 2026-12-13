//! `original_url` must rebuild the forwarded URL without letting the URI (or
//! anything else) change the authority.
//!
//! Oracle, for every rebuilt URL: it parses, is its own serialization, has the
//! first forwarded scheme, no userinfo, and exactly the host and port of the
//! first `X-Forwarded-Host` value. With that host as the shim's own base URL,
//! `validate_return_to` accepts it.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use url::Url;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    proto: Option<&'a str>,
    host: Option<&'a str>,
    uri: Option<&'a str>,
}

fuzz_target!(|input: Input| {
    let Some(out) = oauth_shim::original_url(input.proto, input.host, input.uri) else {
        return;
    };
    let url = Url::parse(&out).expect("rebuilt URL parses");
    assert_eq!(url.as_str(), out, "rebuilt URL is normalized");
    let proto = input.proto.expect("a scheme was forwarded");
    let proto = proto
        .split(',')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    assert_eq!(url.scheme(), proto);
    assert!(
        url.username().is_empty() && url.password().is_none(),
        "userinfo: {out}"
    );

    let host = input.host.expect("a host was forwarded");
    let host = host.split(',').next().unwrap_or_default().trim();
    let authority = Url::parse(&format!("{proto}://{host}/")).expect("forwarded host parses");
    assert_eq!(
        url.host(),
        authority.host(),
        "host changed: {input:?} -> {out}"
    );
    assert_eq!(
        url.port(),
        authority.port(),
        "port changed: {input:?} -> {out}"
    );

    let base = format!("{proto}://{host}");
    assert_eq!(
        oauth_shim::validate_return_to(&base, None, &out).as_deref(),
        Some(out.as_str()),
        "own-host URL is accepted"
    );
});
