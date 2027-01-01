# Use CipherFS

| Task | Go to |
| --- | --- |
| Install, create a vault or use the CLI | [Install](#install) · [Set up a vault](#set-up-a-vault) |
| Configure storage or peer connectivity | [WebDAV stores](operations/webdav.md) · [Peer connectivity](operations/relay-setup.md) |
| Export plaintext or recover access | [Export and recovery](#export-and-recovery) · [Recover access or rebuild a device](#recover-access-or-rebuild-a-device) |

<a id="install"></a>

## Install

Install prebuilt packages or build from source:

```sh
brew install cipherfs/tap/cipherfs                                                            # macOS / Linux
scoop bucket add cipherfs https://github.com/cipherfs/scoop-bucket && scoop install cipherfs  # Windows
cargo install --git https://github.com/cipherfs/cipherfs                                      # From source
```

Prebuilt release archives are on [GitHub Releases](https://github.com/cipherfs/cipherfs/releases).

## Discover commands and automate operations

Use `cipherfs -h` for the human overview and `cipherfs --docs` for the complete Markdown reference. Use `cipherfs --help` for a JSON
AFDATA help-v2 result. Follow `result.help.subcommands` one command at a time.
For example, `cipherfs file list --help` describes the valid options for listing
files. `cipherfs --version` returns a version event.

```sh
cipherfs help vault init
cipherfs vault init --path ./vault --password-secret-file ./password --recovery-key-path ./recovery --output json
cipherfs file list --vault ./vault --password-secret-file ./password --output json
cipherfs stats --vault ./vault --samples-count 3 --output json --output-to stdout
```

The last command needs a running owner. Without output options, actions use
their human or native presentation. Select `--output json|yaml|plain` for
AFDATA events. The default `--output-to split` sends a final result to stdout
and progress, logs and errors to stderr. Select `stdout` or `stderr` to keep
the complete stream together. In JSON mode, consume one event per line.
For paged responses, collect earlier pages from `progress.data` and the final
page from `result.data`. A successful mutation may return just the action and
code. Check `error.code` on failure. Usage errors exit with 2 and operation
errors with 1. Invalid invocations return JSON diagnostics without quoting argv.

The password, replacement password and recovery key can also come from
`CIPHERFS_PASSWORD_SECRET`, `CIPHERFS_NEW_PASSWORD_SECRET` and
`CIPHERFS_RECOVERY_KEY_SECRET`. Explicit files take priority. The offline
`recover.py` and `recover_stream.py` readers ship with the vault or store.
They use the reader dependencies documented in their source and write
diagnostics to stderr. They require neither the AFDATA Python package nor
the AFDATA executable.

Password files contain verbatim UTF-8, including trailing line breaks. Keep
them private. Use a fresh private recovery-key path when automating vault
creation. `cipherfs vault pair accept --vault ./vault` reads a ticket from
stdin by default. Use `--ticket-secret-file PATH` to select a file. Confirm
the SAS interactively. Omit output flags for raw byte streams, shell
completions and interactive key or pairing displays.

<a id="set-up-a-vault"></a>

## Set up a vault

Create a vault in a new directory and record the recovery information before adding data.

```sh
cipherfs vault init --path /data/vault
cipherfs file put --vault /data/vault --source ./notes.txt --target notes.txt
cipherfs file get --vault /data/vault --source notes.txt --target ./notes-copy.txt
```

Compare the retrieved file with the original. To pair a second device, run `cipherfs vault pair --help` on an existing device and the new one. Use [WebDAV stores](operations/webdav.md) for WebDAV setup or [peer connectivity](operations/relay-setup.md) for direct synchronization and relay options. If an owner already has the vault open, use its supported local commands from the same OS account.

If the existing device has admitted an anchor, sync the new device against a store that holds the vault's full log and the checkpoints and retained state named by its anchors. The new device receives data while it verifies the chain. `cipherfs status` shows the anchor it is waiting for, and the device accepts writes once it has admitted that anchor.

Full and Partial members each hold the whole vault index. The
million-object acceptance ceiling is 900 bytes of local index per object
on Partial devices. It includes database allocation, free pages and
retained checkpoint objects. Full allocation is measured separately.
[Acceptance budgets](commitments.md)

Leave room for checkpoint verification and publication as well as the
steady index. The join peak target is three times the reclosed index.
In the 100,000-object rehearsal on a private filesystem, the Partial
join used 472.2 MB of additional space at its peak. After cleanup and
reopen, the index occupied 87.3 MB. The measured peak was 5.41 times
that allocation, above the 3× target. The preflight uses 5.5 times the
estimated steady index.

Long keys, retained versions and files with many content units affect
the space a vault needs. Checkpoint pairing and store bootstrap use the
signed manifest to report the estimated steady index, estimated join peak,
available filesystem space and whether the estimate fits. If the device
has too little room, use another member's HTTP file endpoint
(`/api/v1/server/file`) or S3 gateway. [HTTP API](integration/server-api.md)

If a directory or S3 store is unreachable, CipherFS keeps prepared encrypted packs in the vault's `staging/` directory and retries them in later sync rounds. These files can accumulate on disk during an outage. Leave them in the vault so CipherFS can retry the same uploads after the store returns.

<a id="export-and-recovery"></a>

## Export and recovery

Use a Full device with the bodies you need for an offline plaintext export. A Partial device may need to retrieve missing bodies before export. For each export, choose a new destination with enough space and an existing parent directory.

```sh
cipherfs file export --vault /data/vault --target /data/plaintext
```

Use `--history` when you need retained versions and `--include-local-only` when you also need files held only by that device. Review the export report and verify that the expected paths and contents are present before discarding the encrypted source.

## Read a vault independently

Vaults created with the description files enabled carry the [format specification](FORMAT.md), public format vectors and a standalone `recover.py`. The header of the bundled script lists its tested Python dependencies. Install those in a dedicated environment and run the copy supplied with the vault.

```sh
python3 /data/vault/recover.py list /data/vault
python3 /data/vault/recover.py export /data/vault /data/independent-export
```

The reader can prompt for the password. For a recovery key or an independent service key, see `recover.py export --help`. The standalone reader exports current files. Check its report for missing content and errors, then compare the plaintext with what you expected to recover.

The vault root and every store or volume root also carry `recover_stream.py`, which exports a store spread over several volumes. It uses the `recover.py` beside it and needs the same Python packages. Without a password or a device, the recovery key alone opens a store:

```sh
CIPHERFS_RECOVERY_KEY_SECRET=... python3 /data/store/recover.py export-store /data/store /data/independent-export
CIPHERFS_RECOVERY_KEY_SECRET=... python3 /mnt/disk1/store/recover_stream.py export-store /data/independent-export \
  --volume /mnt/disk1/store --volume /mnt/disk2/store --trust-anchor /safe/init-info.json
```

Give every volume you can reach; a missing volume leaves its files listed in `missing.json`, and the exit status says the export is partial. Run `recover.py` from one store or volume root and `recover_stream.py` for the union of volumes; both write the same files.

What each input proves:

| You have | Export | What it shows |
| --- | --- | --- |
| Store and recovery key | Works | The content decrypts, and a signed recovery-key rotation in the store binds your key, so a forged store made without your key is refused. The report says whether your key is current in this store or only in older history |
| Store, recovery key and the `init-info.json` saved when the vault was created (`--trust-anchor`) | Works | The same, and the store must also be the vault whose genesis you saved |
| Either of the above | Cannot tell | Whether this is the latest state: a signature does not prove freshness, so compare with another copy if that matters |

Rebuilding a device from storage (`cipherfs recovery`) needs the saved `init-info.json`; an independent export does not.

[What recovery proves](development/recovery-trust.md) covers wrong keys, missing volumes, compacted history, rolled-back and replaced stores.

<a id="recover-access-or-rebuild-a-device"></a>

## Recover access or rebuild a device

Use the recovery key to reset a forgotten password or join when an existing device cannot approve enrollment (`cipherfs vault recovery --help`). Keep the encrypted data and the corresponding recovery material available, and use the [format specification](FORMAT.md) for the store layout and recovery envelopes when reconstructing from storage.

When joining from a store with anchors, recovery replays the log and verifies the anchor chain in order before the device can write. Keep the store available until the recovery join finishes.

Use `cipherfs admin fsck --vault /data/vault` to inspect a local vault. Add `--verify-data` to hash the ciphertext already cached locally. On a Partial device, missing cache bodies can be expected. Inspect the report and confirm the source of missing bodies before relying on the device for offline recovery.
