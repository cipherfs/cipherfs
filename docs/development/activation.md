# Wire-format activation draft

This is a rehearsal protocol. It assigns no production successor version, code point or protobuf field.

## Prepare a common cut

Announce reader capability through format-1 `MemberUpdate.max_format` and continue writing format 1. Verify each announcement from retained authority originals under the usual membership rules. At anchor H list every member, including control-only and read-only members. Exclude only a revocation or a dormancy closure already admitted at H. Show each remaining insufficient capability with its device name and reason. Connectivity and local inactivity grant no exception.

A capable writer keeps old semantics until activation. A stale local view cannot increase or lower the active generation. If the capability evidence cannot be reconstructed, defer activation. A returning dormant device verifies the complete activation chain and upgrades before reopening its position.

## Notify before changing semantics

Place a durable, independently discoverable signed stop notice and the format-1 proof of the author's permission at that position at every store snapshot entry point before relying on the switch. Preserve this evidence past reclamation, credential retirement and later revocation. A descriptor is an additional signal only. A store which cannot retain or return this evidence cannot participate. Each newly attached store must receive the proof before accepting ordinary successor objects.

An old program authenticates the familiar outer signature and historical authority before recording a persistent publication barrier. Reopening, reclamation of the original packet and later changes to membership leave that barrier intact. Local changes remain available. Do not write, overwrite, delete, vote on or veto an unrecognized successor object. An old independent reader must report that a reader upgrade is required. A separately requested historical export identifies its exact verified boundary and makes no claim of freshness.

## Decide once

After H allow successor encoding only for the switch proposal and required evidence. Recheck the complete member set, closure positions and capability proofs against H and the proposed cut. A changed member set, reduced capability or uncovered return requires a new common cut. Use one durable vote lock per predecessor across both formats. Bind each vote to the same predecessor, cut, configuration, candidate and target generation. Require the complete signer set exactly once before activating ordinary successor semantics.

A partial vote set waits. Views split between stores reconcile by fetching authenticated originals. Never unlock for timeout, store order or an unverified competing claim. Before voting, replace an obsolete proposal from a fresh common cut. After voting, reuse the same vote or advance only under a certified predecessor transition allowed by the existing lock rules. If no such transition is possible, halt and report the conflict. Two certified incompatible children halt the chain. An old program may already have stopped on notice alone. A capable program that verifies no activation continues format 1 under the same locks and preserves offline edits. Once activated, no local capability regression causes a downgrade.

## Change the signing key

Use the permanent device name everywhere. The current key authorizes the successor key and the new key proves possession, binding the vault, device, predecessor and complete set of purpose boundaries. Keep this proof with authority history. Define separate inclusive last-old positions for index segments, checkpoint publication sequences and audit sequences. Bind votes to their predecessor and height. Use the certified transition chain, never fetch order, to resolve repeated rotations. Reject overlapping validity and gaps. Keep the old verification keys. Disable the former private signing operation for all subsequent positions. Transport and key exchange are independent uses.

A vault-wide algorithm cutoff requires a certified anchor. Before the cutoff, upgrade, revoke or admit dormancy for every missing device. Keep references at 32 bytes. Signature size limits belong to the original generation. The rehearsal uses 2,420- and 3,309-byte stand-ins and bounded ordered vote batches. Reconstruct the entire required set and reject omissions, reordering and duplicates before admitting an archived height. The old 1,024-byte vote bound still applies to every format-1 vote.
