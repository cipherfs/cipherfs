# ADR 007: Compress content per unit under its own content scheme

## Status

Accepted - 2026-12-16. Implemented in the format-1 candidate; measured in December 2026 (see the results below).

## Context

Requirement 24 asks that content take no more storage than it needs: what compresses is stored compressed, what does not is stored as it is, without parameters, and later versions can adopt better compression without rewriting what is stored. Format 1 encrypted every unit's plaintext directly, so text, logs and database dumps were stored at full size.

Some things had to stay fixed. A unit's identity is a keyed hash of its plaintext and names it in every version, so compression must not change any identity, page or version. Requirement 21 asks for transfer-friendly objects, so small compressed units must still share packs. And an older reader must be able to meet a newer scheme without rejecting the index around it.

## Decision

**C1: compression changes only the stored copy.** Content is still chunked and identified by plaintext. Each copy names its scheme in the encryption group of the pack locator: scheme 1 encrypts the plaintext, scheme 2 encrypts one Zstandard frame of it. The scheme number is bound into the unit key and AAD. Each future algorithm gets its own scheme number, so a reader knows from the locator alone whether it can open a copy, with no algorithm byte inside the plaintext.

**C2: both readers check the same frame.** Before allocating output, the Rust reader and the independent Python reader each parse the frame header and accept only one frame with a declared content size of 1 B to 16 MiB, a window of at most 16 MiB, no dictionary and no checksum. The frame must be strictly shorter than the content, decode in one bounded call and end exactly at the end of the input. A frame that fails removes only that location.

**C3: an unknown scheme is kept, not rejected.** Any number from 1 to 2^31 − 1 is a valid locator value. A reader stores and hashes an unknown number unchanged, skips those copies, reads another copy if one opens and otherwise reports that a newer version is needed. Missing, zero, negative or wider values still reject the record. Numbers are never reused; a writer starts a new scheme only when every active member has declared that it reads it.

**C5: the writer chooses per unit and packs by ciphertext.** A writer compresses each new unit once at Zstandard level 3 and keeps the frame when it is at most `floor(9 × P / 10)` bytes for a `P`-byte plaintext. Units of 64 KiB or more are first sampled at three 16 KiB windows, and a unit whose samples keep at least 95% of their bytes is stored under scheme 1 without a whole-unit attempt. Packs are filled and charged by ciphertext bytes, so compressed small files still collect into shared packs of about 6 MiB. Reuse accepts any copy the program can open, so an existing scheme-1 copy is never sealed again.

## Considered options

1. **One scheme with an algorithm byte inside the plaintext.** Rejected: a reader would have to decrypt before knowing whether it can use a copy, and an unknown byte would look like corruption.
2. **Compress whole files or packs.** Rejected: range reads, deduplication and repack work on units, and a whole-pack frame would tie unrelated files together.
3. **Raise the wire format for every new algorithm.** Rejected: requirement 24 asks that later compression be adopted without rewriting stored content or stranding older readers.
4. **A user setting per file or entry point.** Rejected: requirement 24 asks for automatic choice. Every entry point, the S3 gateway included, follows the same rule.

## Consequences

- Stores see the length of each stored range and can estimate how well a unit compressed. A party that can place its own bytes beside a secret in the same unit, write repeatedly and watch lengths may learn about the secret (a CRIME-style risk). This is stated in [commitments](../../commitments.md#threat-model) and FORMAT section 6.8.
- A reader holds at most 16 MiB of extra decompression output per unit, and a writer at most 14.4 MiB of compression output plus the Zstandard workspace.
- Native builds link libzstd statically through the `zstd` crate; offline recovery uses `compression.zstd` on Python 3.14 and later, and `backports.zstd` before that.

Measured in December 2026 on pro6000 (medians of three rounds, 1 GiB per load, one writer): compressible input wrote at 584.7 MB/s and stored 107,616,098 B instead of 1,074,165,216 B; incompressible input wrote at 236.9 MB/s against 176.3 MB/s before, with about 3.5% more CPU time. Peak process RSS stayed under 125 MiB and live heap under 67 MiB with four writers. The same 100 files of 5 MiB stored as 8 objects of 52,360,163 B in total through the S3 gateway, the CLI and a FUSE mount, against 100 objects of 524,292,480 B before; none was below 4 MiB. Opening the correct epoch at position 2,000 of 2,000 took about 34.7 ms, the same as before. Recovery on CPython 3.13 with `backports.zstd` and on CPython 3.14 with `compression.zstd` exported a mixed store byte for byte.
