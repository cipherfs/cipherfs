# Package and features

CipherFS has one product package, `cipherfs`, providing a Rust library and the
`cipherfs` executable. The desktop workspace and language bindings are separate
consumers. Protobuf generation is an unpublished tool at `tools/protogen` and
is excluded from ordinary builds.

The default `full` feature provides the complete CLI, serving, bindings facade,
S3 storage and gateway, WebDAV, P2P and FUSE-T. Native mounting
requires the matching platform installation.

| Feature | Capability |
| --- | --- |
| No features | `cipherfs::protocol`: serde types only; no database, runtime, CLI or server |
| `core` | Local encrypted vault, metadata, chunking, content compression (libzstd, linked statically), recovery and export |
| `sync` | Asynchronous synchronization and Directory stores, HTTP/TLS transport and platform credential sources |
| `s3` | S3 storage backend; enables `sync` |
| `webdav` | WebDAV storage backend; enables `sync` |
| `iroh-p2p` | Iroh peers, pairing and the existing `SyncedVault` application interface |
| `api` | Blocking application facade and stable binding error codes; currently needs `iroh-p2p` because `Client` owns `SyncedVault` |
| `client` | Authenticated private owner discovery and bounded streaming requests; no Axum router, JWT or TLS server |
| `serve` | Shared owner, sessions, credentials, local API and optional TCP/TLS listeners |
| `s3-gateway` | S3-compatible server front door; distinct from the S3 storage backend |
| `fuse` | Native filesystem adapter |
| `fuse-t` | macOS FUSE-T bridge; enables `fuse` and its C build dependency |
| `cli` | Command-line binary and private owner client; does not imply the server |
| `work-metrics` | Optional diagnostic counters |

```sh
cargo check --locked --no-default-features
cargo check --locked --no-default-features --features core
cargo run --locked --no-default-features --features cli -- --help
cargo run --locked --features full -- serve --help
```

A CLI build without `serve` can still connect to an existing owner. Serving and
standalone mounting need `serve`; the native mount adapter remains independently
selectable as a library. Disabled command capabilities report an explicit error.

External applications should disable defaults and select their capabilities:

```toml
# Shared UI contracts only.
cipherfs = { path = "../cipherfs", default-features = false }

# A language adapter uses the blocking facade and supported backends.
# cipherfs = { path = "../cipherfs", default-features = false, features = ["api", "s3", "webdav"] }
```

Core and Sync retain their former crate-private visibility inside their modules.
The merge changes Rust import paths, test target names and Cargo feature selection;
it does not change protocol schemas, stored ciphertext, C symbols or error codes.
Integration test targets are prefixed with their module, for example
`core_golden_vectors`, `sync_frozen_core_v1` and `cli_basic_tests`.
