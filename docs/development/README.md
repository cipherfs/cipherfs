# Development and acceptance

Use the [technical commitments](../commitments.md) for acceptance criteria and the [scale acceptance procedure](scale-budget.md) for reproducible measurements. [Format-1 limits](format-limits.md) lists every hard limit and [What recovery proves](recovery-trust.md) lists what each recovery input guarantees.

## Build from source

Build the product on the host from the directory containing its Cargo manifest. [Cargo features](features.md) lists the available build profiles and [Architecture](architecture.md) explains the module boundaries.

```sh
cargo check --locked --all-targets --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

The desktop app lives in the sibling `cipherfs-app` workspace. Build it with the host Rust toolchain and system webview. In that workspace, `cargo test --locked -p cipherfs-ui` runs UI component tests, and `cargo test --locked -p cipherfs-app --lib --test native` exercises the app and native integration.

## Verification

From the development monorepo root, `scripts/run.sh test cipherfs all` runs the product checks with owned WebDAV and SigV4 fixtures. Use the repository test drivers for the C, Python and Go bindings and for Linux FUSE and Secret Service. On macOS the Linux drivers cross-compile on the host with Zig and run the resulting executables in the Linux runtime.

Use `scripts/run.sh cipherfs proto --check` to compare generated Rust protobuf sources. Put protobuf comments on the line above the declaration. Use `scripts/run.sh sites build` to verify the published documentation and links.

## Documentation ownership

Keep [Requirements](../requirements.md) as the owner's source of product requirements. Update [technical commitments](../commitments.md) when the acceptance criteria change and [status](../roadmap.md) when delivery changes. Record byte-level compatibility in [FORMAT.md](../FORMAT.md) and the [algorithm registry](algorithms.md). Keep investigation history and machine-specific validation evidence in the development monorepo's working documents.

Write public repository documentation in English. Website translations live under the monorepo's `site/locales/` tree.

## Live S3 acceptance

Real S3/R2 coverage is opt-in. Set `CIPHERFS_S3_TEST_CONFIG` to a private
(`chmod 600`) JSON file with `bucket`, `region`, `endpoint_url`,
`access_key_id_secret`, `secret_access_key_secret`, and optionally
`session_token_secret`. For R2, use region `auto` and the account's HTTPS S3
endpoint. Credentials need object read, write, list and delete permission on a
dedicated test bucket. Keep this file outside the repository.

```sh
CIPHERFS_S3_TEST_CONFIG="$HOME/.config/cipherfs/r2-test.json" \
  cargo test --locked -p cipherfs --features sync --no-default-features --features s3 \
  --test sync_s3_live_test -- --ignored --nocapture
```

The live test checks object reads, writes, idempotence, paginated listing,
streaming, Range and deletion, then synchronizes two local devices through the
bucket, including a 12 MiB file and a return write. Every run uses a random
`cipherfs-live-test/<UUID>` prefix and removes its objects and descriptor on
completion; failures also attempt cleanup and print the prefix if cleanup fails.
