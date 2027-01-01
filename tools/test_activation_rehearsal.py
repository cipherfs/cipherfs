"""Test-only activation and large-vote vectors. No production identifiers."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import struct
import sys
import unittest
from dataclasses import dataclass
from recover import Ed25519PrivateKey, blake3_hash, ed25519_verify, require, FormatError

SIG = (64, 2420, 3309)
PUB = (32, 1312, 1952)
LIMIT = 32 << 20
ROLES = (b"I", b"C", b"A", b"V")


def fixed(raw, size):
    require(len(raw) <= size, "oversized stand-in")
    return raw.ljust(size, b"\0")


def signed(key, generation, body):
    return fixed(key.sign(body), SIG[generation])


def verify(public, generation, body, signature):
    require(signature == fixed(signature[:64], SIG[generation]), "wrong signature envelope")
    ed25519_verify(public, signature[:64], body)


@dataclass(frozen=True)
class Member:
    capability: int
    closed: str = ""
    online: bool = True
    writer: bool = True


class Switch:
    def __init__(self):
        self.locks = {}
        self.active = 1

    def blockers(self, members):
        return {name: "reader below 2" for name, m in members.items()
                if m.closed not in ("dormant", "revoked") and m.capability < 2}

    def status(self, members):
        return [f"{name} ({'online' if members[name].online else 'offline'}): {reason}"
                for name, reason in sorted(self.blockers(members).items())]

    def vote(self, predecessor, proposal, voter, members, common):
        require(members == common and not self.blockers(common), "refresh common cut")
        require(members[voter].writer and not members[voter].closed, "ineligible voter")
        lock = self.locks.setdefault((predecessor, voter), proposal)
        require(lock == proposal, "conflicting child")

    def admit(self, predecessor, proposal, members, common):
        require(members == common and not self.blockers(common), "refresh common cut")
        required = {name for name, m in common.items() if m.writer and not m.closed}
        require(required and all(self.locks.get((predecessor, name)) == proposal
                                 for name in required), "missing vote")
        self.active = 2


def verify_batches(batches, required, generation, predecessor):
    width = 32 + SIG[generation]
    require(width <= (1024 if generation == 0 else 4096), "wrong vote limit")
    seen = 0
    for page in batches:
        require(0 < len(page) <= LIMIT and len(page) % width == 0, "invalid batch")
        for offset in range(0, len(page), width):
            author = page[offset:offset + 32]
            require(seen < len(required) and author == required[seen][0], "unexpected voter")
            verify(required[seen][1], generation, b"V" + predecessor + author,
                   page[offset + 32:offset + width])
            seen += 1
    require(seen == len(required), "incomplete proof")


def large_votes(generation, count):
    keys = sorted((blake3_hash(b"name" + i.to_bytes(4, "big")),
                   Ed25519PrivateKey.from_private_bytes(blake3_hash(i.to_bytes(4, "big"))))
                  for i in range(count))
    required = [(name, key.public_key().public_bytes_raw()) for name, key in keys]
    predecessor = blake3_hash(b"admitted H")
    pages = [bytearray()]
    for name, key in keys:
        vote = name + signed(key, generation, b"V" + predecessor + name)
        if len(pages[-1]) + len(vote) > LIMIT:
            pages.append(bytearray())
        pages[-1].extend(vote)
    pages = list(map(bytes, pages))
    verify_batches(pages, required, generation, predecessor)
    return pages, required, predecessor


def read_history(root, original, vault, anchor):
    # Reconstruct the two changes using public evidence only.
    keys = [original]
    previous = anchor
    boundaries, parents = [], [anchor]
    for generation in (1, 2):
        wire = (root / f"rotation{generation}").read_bytes()
        size = 1 + 16 + 32 + 32 + 32 + PUB[generation]
        body = wire[:size]
        require(body[:81] == bytes([generation]) + vault + original + previous, "wrong predecessor")
        limits = struct.unpack(">4Q", body[81:113])
        require(not boundaries or all(a < b for a, b in zip(boundaries[-1], limits)), "overlap")
        public = body[113:145]
        require(body[113:] == fixed(public, PUB[generation]), "public key padding")
        split = size + SIG[generation - 1]
        verify(keys[-1], generation - 1, b"authorize" + body, wire[size:split])
        verify(public, generation, b"possess" + body, wire[split:])
        vote = (root / f"switch{generation}").read_bytes()
        verify(keys[-1], generation - 1, b"switch" + previous + blake3_hash(wire), vote)
        previous = blake3_hash(wire + vote)
        parents.append(previous)
        keys.append(public)
        boundaries.append(limits)
    files = sorted([*root.glob("object*"), *root.glob("proof*")], reverse=True)
    require(len(files) == 12, "missing signed object")
    seen, refs = {}, {}
    for path in files:
        raw = path.read_bytes()
        role = ROLES.index(raw[:1])
        position = int.from_bytes(raw[1:9], "big")
        generation = sum(position > cut[role] for cut in boundaries)
        require(raw[9:41] == original and raw[41] == generation, "wrong key reference")
        require(raw[42:58] == vault and raw[58:90] == parents[generation], "wrong history")
        width = SIG[generation]
        verify(keys[generation], generation, raw[:-width], raw[-width:])
        seen[role, generation] = blake3_hash(raw)
        refs[role, generation] = raw[90:-width]
    require(len(seen) == 12, "duplicate object")
    for g in range(3):
        require(refs[3, g] == seen[1, g], "vote does not bind checkpoint")
        require(refs[1, g] == refs[2, g] == seen[0, g], "checkpoint or audit omits segment")
        require(refs[0, g] == f"set title revision {g}".encode(), "wrong title")


class Rehearsal(unittest.TestCase):
    def test_views(self):
        for closure in ("dormant", "revoked"):
            s = Switch()
            members = {"full": Member(2), "partial": Member(2), "reader": Member(1, online=False, writer=False)}
            self.assertEqual(s.blockers(members), {"reader": "reader below 2"})
            self.assertEqual(s.status(members), ["reader (offline): reader below 2"])
            self.assertEqual(s.active, 1)
            members["reader"] = Member(1, writer=False)
            self.assertEqual(s.status(members), ["reader (online): reader below 2"])
            self.assertTrue(s.blockers(members))
            common = dict(members, reader=Member(1, closure, writer=False))
            self.assertFalse(s.blockers(common))
            with self.assertRaises(FormatError):
                s.vote("H", "new", "full", members, common)
            s.vote("H", "new", "full", common, common)
            with self.assertRaises(FormatError):
                s.vote("H", "old", "full", common, common)
            with self.assertRaises(FormatError):
                s.admit("H", "new", common, common)
            self.assertEqual(s.active, 1)
            s.vote("H", "new", "partial", common, common)
            with self.assertRaises(FormatError):
                s.admit("H", "new", members, common)
            s.admit("H", "new", common, common)
            self.assertEqual(s.active, 2)
            self.assertTrue(s.blockers(members))
            self.assertEqual(s.active, 2)

    def test_batched_votes(self):
        for generation in (1, 2):
            pages, required, previous = large_votes(generation, 16384)
            self.assertEqual(len(pages), 2)
            width = 32 + SIG[generation]
            self.assertEqual(sum(map(len, pages)), 16384 * width)
            print("votes", generation, list(map(len, pages)), flush=True)
            for bad in (pages[::-1], [pages[0][:width] * 2], [pages[0][:width]], [pages[0][1:]]):
                with self.assertRaises(FormatError):
                    verify_batches(bad, required, generation, previous)
            with self.assertRaises(FormatError):
                verify_batches(pages, required, 0, previous)


def rehearse_deployment(paths, key_text):
    """Publish a reader beside each test backup, interrupt before descriptor commit."""
    with tempfile.TemporaryDirectory() as scratch:
        roots = []
        for i, source in enumerate(paths):
            base = pathlib.Path(scratch) / str(i)
            backup = base / "backup"
            shutil.copytree(source, backup)
            reader = base / "reader"
            reader.mkdir()
            # Execute only the project's copy, never a file supplied by a store.
            for filename in ("recover.py", "test_activation_rehearsal.py"):
                shutil.copyfile(pathlib.Path(__file__).with_name(filename), reader / filename)
            roots.append((backup, reader / "test_activation_rehearsal.py"))

        def check(i, mode):
            backup, program = roots[i]
            subprocess.run([sys.executable, "-B", str(program), "store", str(backup), mode],
                           input=key_text.encode(), check=True, cwd=program.parent)

        for i, (backup, _) in enumerate(roots):
            descriptor = backup / "cipherfs-store.json"
            before = descriptor.read_bytes()
            pending = backup / ".pending"
            pending.write_text(json.dumps(dict(json.loads(before), version=2)))
            check(i, "read")
            require(descriptor.read_bytes() == before, "premature activation")
            pending.replace(descriptor)
            check(i, "stop")
            if i == 0:
                check(1, "read")
            else:
                check(0, "stop")


def merge_stores(paths, expected, recovery_key):
    from recover import (Store, Message, ed25519_key, parse_anchor_candidate,
                         verify_anchor_vote_set)
    votes = {}
    common = None
    for path in paths:
        store = Store(path, recovery_key)
        root = pathlib.Path(path) / "next-test-only"
        proof = Message((root / "H").read_bytes())
        candidate = parse_anchor_candidate(proof.bytes(1))
        require(candidate["identity"] == expected and candidate["vault_id"] == store.vault_id,
                "unrelated switch proof")
        frontier = {author: seq for author, seq, _ in candidate["frontier"]}
        announced = {}
        for (author, sequence), source in sorted(store.accepted.items()):
            if sequence > frontier.get(author, 0):
                continue
            for record in source.records:
                body = Message(record)
                if body.has(18):
                    update = body.message(18)
                    if update.has(4):
                        require(ed25519_key(update.message(1)) == author, "foreign announcement")
                        announced[author] = update.uint(4)
        required = sorted(announced)
        require(len(required) == 2 and min(announced.values()) == 2, "incomplete capability view")
        originals = [Message(wire) for wire in proof._values(2, 2)]
        verify_anchor_vote_set(candidate, required,
                               [(ed25519_key(row.message(1)), row.bytes(2)) for row in originals])
        proposal = b"rehearsal-only" + expected + b"".join(required)
        require((root / expected.hex()).read_bytes() == proposal, "incompatible lock")
        require(common is None or common == proposal, "split cut")
        common = proposal
        vote = (root / "vote").read_bytes()
        require(vote[:32] in required and vote[:32] not in votes, "unexpected author")
        ed25519_verify(vote[:32], vote[32:], proposal)
        votes[vote[:32]] = vote[32:]
    require(sorted(votes) == required, "missing switch votes")
    activated = blake3_hash(common + b"".join(votes[key] for key in required))
    recovered = {}
    for path in paths:
        root = pathlib.Path(path) / "next-test-only"
        binding = (root / "binding").read_bytes()
        name, public = binding[32:64], binding[64:96]
        require(binding[:32] == activated and name in required and name not in recovered, "wrong binding")
        require(binding[64:1376] == fixed(public, PUB[1]), "invalid public envelope")
        verify(name, 0, b"authorize" + binding[:1376], binding[1376:1440])
        verify(public, 1, b"possess" + binding[:1376], binding[1440:])
        entry = (root / "entry").read_bytes()
        require(entry[:-SIG[1]] == activated + name + b"append after switch", "foreign entry")
        verify(public, 1, entry[:-SIG[1]], entry[-SIG[1]:])
        recovered[name] = public, blake3_hash(entry), (root / "accepted").read_bytes()
    require(sorted(recovered) == required, "missing successor")
    checkpoint = (activated + (candidate["height"] + 2).to_bytes(8, "big")
                  + b"".join(name + recovered[name][1] for name in required))
    for name in required:
        public, _, vote = recovered[name]
        verify(public, 1, checkpoint, vote)
    return blake3_hash(checkpoint)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "extension":
        from recover import Message, StoredVersion, checkpoint_field
        retained = Message(sys.stdin.buffer.read()).bytes(1)
        row = (checkpoint_field(1, bytes(32)) + checkpoint_field(2, bytes([7]) * 32)
               + b"\x18\x01\x20\x01" + checkpoint_field(5, retained))
        decoded = StoredVersion(Message(row), bytes.fromhex(sys.argv[2]), master_key=bytes([0x72]) * 32)
        require(decoded.original_record == retained, "lost extension")
        require(Message(retained).message(1).bytes(1).endswith(b"\x98\x06\x07"), "lost unknown field")
        require(decoded.attributes == [("org.example.color", b"blue")], "lost open attribute")
    elif len(sys.argv) == 5 and sys.argv[1] == "merge":
        from recover import parse_recovery_key
        key_text = sys.stdin.read()
        key = parse_recovery_key(key_text)
        h = bytes.fromhex(sys.argv[4])
        paths = sys.argv[2:4]
        with unittest.TestCase().assertRaisesRegex(FormatError, "missing switch votes"):
            merge_stores(paths[:1], h, key)
        require(merge_stores(paths, h, key) == merge_stores(paths[::-1], h, key), "order changed decision")
        rehearse_deployment(paths, key_text)
    elif len(sys.argv) == 4 and sys.argv[1] == "store":
        from recover import Store, parse_recovery_key, UnsupportedVersion
        try:
            store = Store(sys.argv[2], parse_recovery_key(sys.stdin.read()))
        except UnsupportedVersion as error:
            require(sys.argv[3] in ("stop", "certified") and "upgrade" in str(error), "unexpected barrier")
            if sys.argv[3] == "certified":
                require("requires format 2" in str(error), "archive voter was not verified")
        else:
            require(sys.argv[3] == "read", "stale export")
            files = {name: version for name, version, _ in store.current_files()}
            require(store.read(files["local"]) == b"still readable", "full data differ")
            require(store.read(files["remote"]) == b"old reader", "partial data differ")
    elif len(sys.argv) == 5:
        read_history(pathlib.Path(sys.argv[1]), *map(bytes.fromhex, sys.argv[2:]))
    else:
        unittest.main()
