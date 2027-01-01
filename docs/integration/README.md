# Application integration

| Interface | Use it for |
| --- | --- |
| [HTTP and S3 API](server-api.md) | Connect to a running owner, choose a durability guarantee, read by FileId and configure cache policy |
| [Rust API](rust-api.md) | Open a vault in-process, stream data and control background sync |
| [C binding](https://github.com/cipherfs/cipherfs-ffi) | Embed the blocking facade through a C ABI |
| [Python binding](https://github.com/cipherfs/cipherfs-python) | Use the blocking facade from Python |
| [Go binding](https://github.com/cipherfs/cipherfs-go) | Use the blocking facade through cgo |

Use [Cargo features](../development/features.md) to choose build capabilities. Use [Deployment and operations](../operations/README.md) to configure a running owner and its listeners.
