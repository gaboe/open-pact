# Client dependencies

Every direct dependency of `open-pact-client` and `open-pact-core` is listed here with the reason it stays. The server crates (`open-pact-gateway`, `open-pact-witness`) are not in the client graph: `cargo tree -p open-pact-client` shows no `sqlx`, `axum` or other server crate.

Rule for a change: a new direct dependency needs a line in this file. A security-critical crate (`aws-lc-rs`, `rustls`, `rcgen`, `x509-parser`, `p256`, `ed25519-dalek`, `sha2`) is never replaced with hand-written code.

## open-pact-core

| Crate | Why |
| --- | --- |
| `serde`, `serde_json` | Manifest and claim data types. |
| `serde_jcs` | RFC 8785 canonical JSON, the bytes that signatures cover. |
| `toml` | Parses the signed manifest body. |
| `p256` | ECDSA P-256 signatures on manifests and claims. |
| `ed25519-dalek` | Witness checkpoint signatures (tree head notes). |
| `sha2` | SHA-256 and SHA-512 digests for hashes and log entries. |
| `base64`, `hex` | Wire encodings of keys, signatures and hashes. |
| `time` | Validity windows and RFC 3339 timestamps. Features: `macros`, `parsing`. Replaced `chrono` (RUSTSEC-2026-0543, unmaintained). |
| `thiserror` | Error enums for manifest, invitation and narrowing checks. |

## open-pact-client

| Crate | Why |
| --- | --- |
| `open-pact-core` | Manifest verification, evaluation and claim signing. |
| `serde`, `serde_json`, `toml` | Local config, local log and the example manifest. |
| `tokio` | Runtime, `process` (run OS probes), `signal` (Ctrl-C), `time`, `net` (loopback probe), `sync` (oneshot). `sync` is now listed explicitly instead of coming in through `reqwest`. |
| `reqwest` | HTTPS client for the gateway. `rustls` (aws-lc-rs provider) only, no default features, redirects off. Every client is built with `use_preconfigured_tls` and the config of `tls_config` in `lib.rs`, so reqwest never loads the operating system CA store. |
| `rustls` | Builds the `ClientConfig` of `tls_config`. Its `prefer-post-quantum` feature makes the hybrid X25519MLKEM768 key exchange first in the aws-lc-rs provider. Tests in `lib.rs` and `schedule.rs` check the first group and the negotiated group. Features: `std`, `aws-lc-rs`, `prefer-post-quantum`, `tls12`. |
| `webpki-roots` | The Mozilla trust roots of every HTTPS client, the same roots that reqwest 0.12 shipped. The client does not trust the operating system store. |
| `aws-lc-rs` | ECDSA P-256 verification of release signatures (`release_verify`). Replaced `ring`, which has no post-quantum key exchange; `deny.toml` bans `ring`. |
| `clap` | Command line. Features: `derive` plus defaults; colour and "did you mean" suggestions stay on for owners. |
| `time` | Timestamps in claims and local log. Default features only. |
| `anyhow` | Error context in the binary. |
| `uuid` | Random temporary file names (`v4`). |
| `base64`, `hex`, `sha2` | Encode and hash claim payloads, log entries and Linux package index files. |
| `rcgen` | Builds the device certificate signing request. Features: `crypto`, `aws_lc_rs`, `pem`. The unused `x509-parser` feature is off. |
| `x509-parser` | Reads and verifies the certificate the gateway returns (`verify-aws` feature, on aws-lc-rs). |
| `libc` (unix) | `geteuid`, `setpriority`, `confstr` for the trusted `PATH`. |
| `core-foundation`, `security-framework`, `security-framework-sys` (macOS) | Keychain device key and certificate access. |
| `windows-sys` (Windows) | CNG key storage (device key), security descriptors and process token access. Only the three used feature groups. |

Dev-only (not in the release graph): `p256`, `ed25519-dalek`, `tempfile`.

## Removed

- `url` from `open-pact-core`: unused in the crate. `reqwest` still pulls `url` in transitively.
- `rcgen` feature `x509-parser`: no call site used it.

## Duplicate versions

`cargo tree -d -e normal` shows these. None can move with a semver-compatible bump.

| Crate | Versions | Cause |
| --- | --- | --- |
| `untrusted` | 0.7, 0.9 | `aws-lc-rs` uses 0.7, `rustls-webpki` uses 0.9. |
| `syn` | 2, 3 | Proc-macro crates only. Build time, not binary size. |

## Crates in the release graph per target

Command: `cargo tree -p open-pact-client -e normal --target <t> --prefix none | sed 's/ (\*)$//' | sort -u | wc -l`

| Target | Crates |
| --- | --- |
| x86_64-apple-darwin | 184 |
| aarch64-apple-darwin | 183 |
| x86_64-unknown-linux-musl | 182 |
| x86_64-pc-windows-msvc | 182 |

The aws-lc-rs and reqwest 0.13 change lowered these counts. `url` stays in the graph through `reqwest`, and the client still uses `x509-parser` directly. The audit removes unused declarations and features, not crates from the shipped binary.
