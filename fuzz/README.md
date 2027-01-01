# Fuzzing oauth-shim

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) targets for
the pure helpers in `src/lib.rs` that handle attacker-controlled strings.

| target | function | oracle |
| --- | --- | --- |
| `return_to` | `validate_return_to` | every accepted URL is the input's serialization, `http`/`https`, has no userinfo, and its host is the shim's own host or a DNS name equal to or under `COOKIE_DOMAIN` (checked label by label); validating it again accepts it unchanged |
| `forwarded_url` | `original_url` (`X-Forwarded-Proto/Host/Uri`) | the rebuilt URL parses, is normalized, keeps the first forwarded scheme, has no userinfo, and has exactly the forwarded host and port; it is accepted as an own-host return-to URL |
| `html_escape` | `html_escape` | no raw `<`, `>`, `"` or `'`; every `&` starts an emitted entity; decoding gives back the input |
| `secure_cookies` | `secure_cookies_work` (`BASE_URL` check) | accepts exactly the URLs that parse as `https` with a host or `http` on a loopback host (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`) |

`return_to` mixes raw strings with URLs built from known hosts, separators
(`//`, `\\`, `///`, tab-split, ...) and optional userinfo, against several
base URLs and cookie domains (including `.` and IP-literal hosts).

## Running

```sh
cargo install cargo-fuzz --locked
cd fuzz
mkdir -p corpus-work/return_to
cargo +nightly fuzz run return_to corpus-work/return_to corpus/return_to -- -max_total_time=60
```

`corpus/<target>/` holds small checked-in seeds; `corpus-work/` (ignored)
collects what a run discovers. A crash is written to `artifacts/<target>/`;
reproduce it with `cargo +nightly fuzz run <target> <file>`, fix the library,
and add a unit test for the input in `src/lib.rs`.

CI (`.github/workflows/fuzz.yml`) fuzzes each target for 60 seconds on pull
requests and pushes to `main`, and for 600 seconds nightly; the grown corpus
is cached between runs and crashes are uploaded as artifacts.
