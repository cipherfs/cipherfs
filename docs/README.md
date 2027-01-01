# CipherFS documentation

[Requirements](requirements.md) records the product requirements and exclusions. [Status and roadmap](roadmap.md) lists every component and its delivery status.

## Use and operate

| Guide | What you can find |
| --- | --- |
| [Use CipherFS](usage.md) | Installation and CLI entry points, storage setup, export and recovery |
| [Deployment and operations](operations/README.md) | Serve configuration, TLS, credentials, diagnostics and audit |
| [Application integration](integration/README.md) | HTTP, S3, Rust and language bindings |

## Development

| Guide | What you can find |
| --- | --- |
| [Architecture and format](development/architecture.md) | System boundaries, persistence, format and design decisions |
| [Benchmarks and storage engines](benchmarks.md) | Real-world Google Drive & 136M-row 10-HDD benchmarks (`redb` vs `LMDB` vs `Fjall`) |
| [Development and acceptance](development/README.md) | Build commands, test fixtures, acceptance criteria and scale measurements |

For implementation or review, start with the relevant requirement and check its [acceptance criteria](commitments.md) and [delivery status](roadmap.md). For a compatibility change, use the [format specification](FORMAT.md) and [algorithm registry](development/algorithms.md).
