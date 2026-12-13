//! `html_escape` output is safe in element content and in quoted attributes,
//! and loses nothing.
//!
//! Oracle: no raw `<`, `>`, `"` or `'`; every `&` starts one of the five
//! entities it emits; decoding those entities gives back the input.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

const ENTITIES: [(&str, char); 5] = [
    ("&amp;", '&'),
    ("&lt;", '<'),
    ("&gt;", '>'),
    ("&quot;", '"'),
    ("&#39;", '\''),
];

fuzz_target!(|s: &str| {
    let out = oauth_shim::html_escape(s);
    assert!(
        !out.contains(['<', '>', '"', '\'']),
        "raw special character in {out:?}"
    );

    let mut decoded = String::with_capacity(s.len());
    let mut rest = out.as_str();
    while let Some(i) = rest.find('&') {
        decoded.push_str(&rest[..i]);
        rest = &rest[i..];
        let (entity, c) = ENTITIES
            .iter()
            .find(|(e, _)| rest.starts_with(e))
            .unwrap_or_else(|| panic!("bare '&' in {out:?}"));
        decoded.push(*c);
        rest = &rest[entity.len()..];
    }
    decoded.push_str(rest);
    assert_eq!(decoded, s);
});
