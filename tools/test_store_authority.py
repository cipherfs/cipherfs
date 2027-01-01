"""Compare independent authority replay with actual signed native store fixtures."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import recover
from test_algorithm_sources import AlgorithmSources
from test_recover import bytes_field, varint, device_public_key


class EpochParentTests(unittest.TestCase):
    def test_recovery_envelope_requires_authenticated_epoch_and_publisher(self):
        epoch, publisher, recipient = (bytes([n]) * 32 for n in (1, 2, 3))
        anchor = (bytes(16), publisher, bytes(32))
        authority = recover.CoreStoreAuthority.__new__(recover.CoreStoreAuthority)
        authority.store = SimpleNamespace(genesis=anchor)
        authority.members = {publisher: object()}
        authority.cutoffs = {}
        authority.epochs = {epoch: {"generation": 3, "recipient": recipient}}
        envelope = {"anchor": anchor, "publisher": publisher, "epoch": epoch,
                    "generation": 3, "recipient": recipient}
        self.assertTrue(authority.valid_recovery_envelope(envelope))
        for changed in ({"generation": 4}, {"epoch": bytes(32)},
                        {"recipient": bytes(32)}, {"publisher": bytes(32)}):
            self.assertFalse(authority.valid_recovery_envelope({**envelope, **changed}))
        authority.cutoffs[publisher] = 100
        self.assertFalse(authority.valid_recovery_envelope(envelope))

    def test_known_distinct_incomparable_parents(self):
        zero, left, right, tip, unknown = (bytes([n]) * 32 for n in range(5))
        authority = recover.CoreStoreAuthority.__new__(recover.CoreStoreAuthority)
        authority.epochs = {
            zero: {"parents": ()},
            left: {"parents": (zero,)},
            right: {"parents": (zero,)},
            tip: {"parents": (left,)},
        }
        for parents, valid in (
                ((), False), ((unknown,), False), ((left, left), False),
                ((zero, tip), False), ((left, tip), False),
                ((tip,), True), ((right, tip), True)):
            with self.subTest(parents=parents):
                self.assertEqual(authority.valid_epoch_parents(parents), valid)


    def test_historical_epoch_chain_checks_declaration_and_every_key(self):
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

        vault, key, historical_key, master = bytes(16), bytes([7]) * 32, bytes([8]) * 32, bytes([9]) * 32
        zero = recover.derive_key(recover.EPOCH_IDENTITY, master)
        epoch = recover.derive_key(recover.EPOCH_IDENTITY, key)
        historical = recover.derive_key(recover.EPOCH_IDENTITY, historical_key)
        unknown = recover.derive_key(recover.EPOCH_IDENTITY, bytes([10]) * 32)
        digest = lambda identity: b"\x08\x01" + bytes_field(2, identity)
        nonce = bytes(24)
        aad = recover.EPOCH_CHAIN.encode() + b"\0\0\0\0\x01" + vault + b"\0\0\0\x01" + epoch

        def opening(parents, history, materials):
            plain = b"".join(bytes_field(1, bytes_field(1, digest(identity)) + bytes_field(2, secret))
                             for identity, secret in sorted(materials.items()))
            cipher = crypto_aead_xchacha20poly1305_ietf_encrypt(
                plain, aad, nonce, recover.derive_key(recover.EPOCH_CHAIN_KEY, key))
            frame = b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, cipher)
            return recover.Message(b"".join(bytes_field(2, digest(parent)) for parent in parents)
                                   + b"".join(bytes_field(3, digest(identity)) for identity in history)
                                   + bytes_field(4, frame))

        material = {zero: master, historical: historical_key}
        valid = opening([zero], [historical], material)
        self.assertTrue(recover.valid_epoch_chain(valid, epoch, zero))
        self.assertEqual(recover.open_epoch_chain(valid, vault, epoch, key, zero), material)
        for parents, history in (
                ([zero], sorted([historical, unknown], reverse=True)),
                ([zero], [historical, historical]), ([historical], [historical]),
                ([zero], [zero]), ([zero], [epoch]), ([zero], [])):
            with self.subTest(parents=parents, history=history):
                self.assertFalse(recover.valid_epoch_chain(opening(parents, history, material), epoch, zero))
        invalid_key = opening([zero], [historical], {zero: master, historical: master})
        self.assertTrue(recover.valid_epoch_chain(invalid_key, epoch, zero))
        with self.assertRaises(recover.FormatError):
            recover.open_epoch_chain(invalid_key, vault, epoch, key, zero)

    def test_supplemental_wraps_preserve_the_opening_and_ciphertext_length(self):
        def typed(value, algorithm=1):
            return b"\x08" + varint(algorithm) + bytes_field(2, value)

        def uint(tag, value):
            return varint(tag << 3) + varint(value)

        epoch, parent = (bytes([n]) * 32 for n in (1, 2))
        verifier = device_public_key(4)
        recipient = recover.XWingPrivateKey(bytes([5]) * 32).public
        fields = {
            1: bytes_field(1, typed(epoch)),
            2: bytes_field(2, typed(parent)),
            3: bytes_field(3, typed(bytes([8]) * 32)),
            4: bytes_field(4, uint(1, 1) + bytes_field(2, bytes(24)) + bytes_field(3, bytes(164))),
            16: bytes_field(16, typed(recipient, recover.PUBLIC_KEY_X_WING)),
            17: bytes_field(17, typed(verifier)),
        }
        original = SimpleNamespace(
            tag=32, value=recover.Message(b"".join(fields.values())), reference=lambda: 1)
        authority = recover.CoreStoreAuthority.__new__(recover.CoreStoreAuthority)
        authority.genesis_epoch = bytes(32)
        authority.epochs = {epoch: {
            "event": original, "epoch": epoch, "generation": 1, "parents": (parent,),
            "recipient": recipient, "verifier": verifier,
        }}
        authority.epoch_authorized = lambda event: event is original
        self.assertTrue(authority.accepts_epoch_keys(original))
        for tag, replacement in (
                (None, b""),
                (4, bytes_field(4, uint(1, 1) + bytes_field(2, bytes(24)) + bytes_field(3, bytes(91))))):
            wire = b"".join(replacement if field == tag else field_wire
                            for field, field_wire in fields.items())
            repair = SimpleNamespace(tag=32, value=recover.Message(wire), reference=lambda: 2)
            with self.subTest(tag=tag):
                self.assertFalse(authority.accepts_epoch_keys(repair))
        bad_length = b"".join(
            bytes_field(4, uint(1, 1) + bytes_field(2, bytes(24)) + bytes_field(3, bytes(91)))
            if field == 4 else field_wire
            for field, field_wire in fields.items())
        mutated = SimpleNamespace(tag=32, value=recover.Message(bad_length), reference=lambda: 1)
        authority.epoch_authorized = lambda event: True
        self.assertFalse(authority.accepts_epoch_keys(mutated))


class AdmissionBundleTests(unittest.TestCase):
    def test_profile_rejects_retired_and_duplicate_admission_bundle_fields(self):
        current = bytes_field(11, b"")
        for conflicting in (current, bytes_field(10, b"")):
            with self.subTest(conflicting=conflicting):
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile("MemberRecord", current + conflicting)

    def test_admission_bundle_public_count_tracks_causal_epochs(self):
        def bundled(size):
            if size is None:
                return recover.Message(b"")
            return recover.Message(bytes_field(11, bytes_field(2, bytes_field(3, bytes(size)))))

        zero, prior, future = (bytes([n]) * 32 for n in range(3))
        authority = recover.CoreStoreAuthority.__new__(recover.CoreStoreAuthority)
        authority.genesis_epoch = zero
        authority.epochs = {
            zero: {},
            prior: {"event": SimpleNamespace(tag=16, before=lambda _: True)},
            future: {"event": SimpleNamespace(before=lambda _: False)},
        }
        for size, accepted in ((None, False), (16, False), (90, True),
                               (91, False), (164, True), (238, False)):
            with self.subTest(ciphertext_length_bytes=size):
                event = SimpleNamespace(value=bundled(size))
                self.assertEqual(authority.valid_admission_bundle(event), accepted)


def typed(value, algorithm=1):
    return b"\x08" + varint(algorithm) + bytes_field(2, value)


def uint(tag, value):
    return varint(tag << 3) + varint(value)


def reference(source):
    return (bytes_field(1, source.device) + uint(2, source.seq)
            + bytes_field(3, typed(source.identity)))


def synthetic_source(device, seq, records, past=(), *, time_ms=None):
    body = b"".join(bytes_field(tag, value) for tag, value in records)
    commit_time = seq if time_ms is None else time_ms
    return SimpleNamespace(device=device, seq=seq, epoch=bytes(32),
        identity=recover.blake3_hash(device + bytes([seq]) + body),
        author_list=[(prior.device, prior.seq, prior.identity) for prior in past],
        record_commits=[commit_time for _ in records],
        records=[bytes_field(tag, value) for tag, value in records])


class SyntheticRecovery:
    """Recovery key material for authority-projection tests."""

    def __init__(self, seed):
        self.signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        self.verifier = self.signer.public_key().public_bytes_raw()
        self.recipient = recover.XWingPrivateKey(bytes([seed + 100]) * 32).public

    def epoch_body(self, epoch, parents, *, anchor=None, rotate=False, rotation_signer=None,
                   rotation_epoch=None, keys=None):
        recipient, verifier = (self.recipient, self.verifier) if keys is None else keys
        wire = (bytes_field(1, typed(epoch))
                + b"".join(bytes_field(2, typed(parent)) for parent in parents)
                + bytes_field(4, uint(1, 1) + bytes_field(2, bytes(24))
                              + bytes_field(3, bytes(16 + 74 * len(parents))))
                + bytes_field(16, typed(recipient, recover.PUBLIC_KEY_X_WING))
                + bytes_field(17, typed(verifier)))
        if rotate:
            message = recover.recovery_rotation_message(
                anchor, recipient, verifier, epoch if rotation_epoch is None else rotation_epoch)
            signature = (rotation_signer or self.signer).sign(message)
            wire += bytes_field(19, uint(1, 1) + bytes_field(2, signature))
        return wire


def synthetic_member(device, sponsor, recipient, epoch=bytes(32), recovery=False, access_role=3):
    value = (bytes_field(1, device) + bytes_field(2, sponsor)
             + bytes_field(3, typed(recipient, recover.PUBLIC_KEY_X_WING)) + uint(4, access_role)
             + uint(5, 1) + bytes_field(6, b"member") + bytes_field(7, b"owner")
             + uint(8, 1) + bytes_field(10, typed(epoch)))
    frame = uint(1, 1) + bytes_field(2, bytes(24)) + bytes_field(3, bytes(90))
    value += bytes_field(11, bytes_field(2, frame))
    return value + (bytes_field(16, b"verified upstream") if recovery else b"")


def synthetic_authority(originals, creator, genesis):
    # This is an authority-projection test: segment signatures and enrollment
    # proofs are exercised by the signed-store fixtures.
    store = SimpleNamespace(genesis=(bytes(16), creator, genesis.identity),
        genesis_epoch=genesis.epoch,
        accepted={(s.device, s.seq): s for s in originals},
        self_admission=lambda *_args, **_kwargs: True)
    return recover.CoreStoreAuthority(store)


class CancellationCutTests(unittest.TestCase):
    def test_cancellation_survives_only_inside_the_revocation_cut(self):
        creator, writer = (device_public_key(seed) for seed in (1, 2))
        key = SyntheticRecovery(5)
        genesis = synthetic_source(creator, 1, [
            (16, b""), (17, synthetic_member(creator, creator, key.recipient)),
            (17, synthetic_member(writer, creator, key.recipient, access_role=1))])
        setup_epoch = bytes([7]) * 32
        anchor = (bytes(16), creator, genesis.identity)
        setup = synthetic_source(creator, 2, [
            (32, key.epoch_body(setup_epoch, [bytes(32)], anchor=anchor, rotate=True))], [genesis])
        target = bytes([9]) * 32
        body = bytes_field(1, creator) + uint(2, 3) + bytes_field(3, typed(target))
        record = bytes_field(1, body)
        identity = recover.retirement_identity(recover.Message(record))
        proposal = synthetic_source(creator, 3, [(80, record)], [genesis, setup])
        cancel = synthetic_source(writer, 1, [(81, bytes_field(1, typed(identity)))], [proposal])
        proposed = recover.CoreAuthorityEvent(proposal, 0, 80, recover.Message(record))
        control = recover.CoreAuthorityEvent(cancel, 0, 81, recover.Message(cancel.records[0]).message(81))
        self.assertTrue(proposed.before(control))
        history = [dict(frontier=[proposed.reference()], finalized_epoch_ms=3)]
        for covered in (False, True):
            epoch = bytes([6]) * 32
            revoke = bytes_field(1, writer)
            source = synthetic_source(creator, 4, [
                (32, key.epoch_body(epoch, [setup_epoch])),
                (34, revoke)], [proposal, cancel] if covered else [proposal])
            originals = [genesis, setup, proposal, cancel, source]
            for delivery in (originals, originals[::-1]):
                authority = synthetic_authority(delivery, creator, genesis)
                self.assertEqual(authority.cutoffs[writer], int(covered))
                controls = [control] if authority.can_write_at(writer, 1) else []
                cut = ({target: None}, {}, [], {identity: (proposed, None, [target])}, controls)
                result = recover.anchor_retirement_selections(
                    None, dict(finalized_epoch_ms=3 + 30 * 86400000), {}, cut, history)
                self.assertEqual(result, set() if covered else {target})


class ClaimElectorateTests(unittest.TestCase):
    def test_manager_revoked_before_claim_cannot_veto_activation(self):
        creator, manager, claimant = (device_public_key(seed) for seed in (1, 2, 3))
        key = SyntheticRecovery(5)
        recipient = key.recipient
        setup_epoch = bytes([7]) * 32
        for revoked in (False, True):
            with self.subTest(revoked_before_claim=revoked):
                genesis = synthetic_source(creator, 1, [
                    (16, b""), (17, synthetic_member(creator, creator, recipient)),
                    (17, synthetic_member(manager, creator, recipient, access_role=1))])
                anchor = (bytes(16), creator, genesis.identity)
                setup = synthetic_source(creator, 2, [
                    (32, key.epoch_body(setup_epoch, [bytes(32)], anchor=anchor, rotate=True))], [genesis])
                admission = synthetic_source(claimant, 1, [(17, synthetic_member(
                    claimant, claimant, recipient, setup_epoch, True))], [genesis, setup])
                originals = [genesis, setup, admission]
                historical = [genesis, setup, admission]
                if revoked:
                    epoch = bytes([6]) * 32
                    revoke_body = bytes_field(1, manager)
                    revocation = synthetic_source(creator, 3, [
                        (32, key.epoch_body(epoch, [setup_epoch])),
                        (34, revoke_body)], [admission])
                    originals.append(revocation)
                    historical.append(revocation)
                claim = synthetic_source(claimant, 2, [(49, b"")], historical, time_ms=1)
                activation = synthetic_source(
                    claimant, 3, [(51, bytes_field(1, reference(claim)))],
                    [claim, *historical], time_ms=1 + 7 * 86_400_000)
                objection = synthetic_source(manager, 1, [(50, bytes_field(1, reference(claim)))],
                                             [claim, *historical], time_ms=2)
                originals.extend((claim, activation, objection))
                authority = synthetic_authority(originals, creator, genesis)
                state = authority.claims[(claim.device, claim.seq, claim.identity)]
                self.assertEqual(manager in state["electorate"], not revoked)
                self.assertEqual(state["objected"], not revoked)
                self.assertEqual(claimant in authority.activations, revoked)


class RecoveryBindingTests(unittest.TestCase):
    """A recovery key is bound only by its own signature over the vault identity (F11)."""

    def setUp(self):
        self.creator, self.writer = device_public_key(1), device_public_key(2)
        self.first, self.second = SyntheticRecovery(5), SyntheticRecovery(6)
        self.genesis = synthetic_source(self.creator, 1, [
            (16, b""), (17, synthetic_member(self.creator, self.creator, self.first.recipient)),
            (17, synthetic_member(self.writer, self.creator, self.first.recipient, access_role=1))])
        self.anchor = (bytes(16), self.creator, self.genesis.identity)

    def standing(self, originals, key):
        authority = synthetic_authority([self.genesis, *originals], self.creator, self.genesis)
        return authority, authority.recovery_key_standing(key.recipient, key.verifier)

    def setup(self, key, epoch, *, author=None, seq=2, past=None,
              parents=(bytes(32),), rotate=True, rotation_anchor=None,
              rotation_signer=None, rotation_epoch=None):
        author = author or self.creator
        body = key.epoch_body(
            epoch, list(parents),
            anchor=self.anchor if rotation_anchor is None else rotation_anchor,
            rotate=rotate, rotation_signer=rotation_signer, rotation_epoch=rotation_epoch)
        return synthetic_source(author, seq, [(32, body)], [self.genesis] if past is None else past)

    def test_unconfigured_vault_and_genesis_without_keys(self):
        authority, standing = self.standing([], self.first)
        self.assertIsNone(standing)
        self.assertIsNone(authority.epochs[bytes(32)]["recipient"])
        # Genesis is an open message in Format 1 (no fields defined); unknown fields are ignored
        # while duplicate/out-of-order wire encodings are rejected.
        recover.validate_protobuf_profile("Genesis", b"")
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("Genesis", bytes_field(2, b"a") + bytes_field(1, b"b"))

    def test_initial_setup_binds_the_key_and_ordinary_epochs_inherit_it(self):
        setup_epoch, ordinary, later = (bytes([n]) * 32 for n in (7, 8, 9))
        setup = self.setup(self.first, setup_epoch)
        first = synthetic_source(self.creator, 3, [(32, self.first.epoch_body(ordinary, [setup_epoch]))], [setup])
        second = synthetic_source(self.creator, 4, [(32, self.first.epoch_body(later, [ordinary]))], [first])
        authority, standing = self.standing([setup, first, second], self.first)
        self.assertEqual(standing, "current")
        self.assertEqual(set(authority.epochs), {bytes(32), setup_epoch, ordinary, later})

    def test_invalid_missing_or_foreign_signatures_bind_nothing(self):
        epoch = bytes([7]) * 32
        forged = SyntheticRecovery(9)
        foreign_anchor = (bytes(16), self.creator, bytes([3]) * 32)
        cases = {
            "missing rotation": dict(rotate=False),
            "signed by another key": dict(rotation_signer=forged.signer),
            "transplanted from another vault": dict(rotation_anchor=foreign_anchor),
            "signature for another epoch": dict(rotation_epoch=bytes([8]) * 32),
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                authority, standing = self.standing([self.setup(self.first, epoch, **kwargs)], self.first)
                self.assertIsNone(standing)
                self.assertNotIn(epoch, authority.epochs)

    def test_rotation_needs_management_authority(self):
        epoch = bytes([7]) * 32
        _, standing = self.standing([self.setup(self.first, epoch, author=self.writer, seq=1)], self.first)
        self.assertIsNone(standing)

    def test_rotation_separates_historical_and_current_keys(self):
        first_epoch, second_epoch = bytes([7]) * 32, bytes([8]) * 32
        setup = self.setup(self.first, first_epoch)
        rotation = self.setup(self.second, second_epoch, seq=3, past=[setup],
                              parents=(first_epoch,))
        _, before = self.standing([setup], self.first)
        self.assertEqual(before, "current")
        _, old = self.standing([setup, rotation], self.first)
        _, new = self.standing([setup, rotation], self.second)
        self.assertEqual((old, new), ("historical", "current"))

    def test_concurrent_rotations_select_one_by_epoch_rank(self):
        setup_epoch, left, right = (bytes([n]) * 32 for n in (7, 8, 9))
        setup = self.setup(self.first, setup_epoch)
        manager = device_public_key(3)
        grant = synthetic_source(self.creator, 3, [(17, synthetic_member(
            manager, self.creator, self.first.recipient))], [setup])
        from_creator = self.setup(self.second, left, seq=4, past=[grant],
                                  parents=(setup_epoch,))
        third = SyntheticRecovery(7)
        from_manager = self.setup(third, right, author=manager, seq=1, past=[grant],
                                  parents=(setup_epoch,))
        originals = [setup, grant, from_creator, from_manager]
        standings = {name: self.standing(originals, key)[1]
                     for name, key in (("second", self.second), ("third", third))}
        self.assertEqual(sorted(standings.values()), ["current", "historical"])


@unittest.skipUnless(os.environ.get("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"),
                     "requires the actual native authority fixtures")
class StoreAuthorityTests(unittest.TestCase):
    def test_signed_source_orders_match_native(self):
        import random

        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "authority-cycle"
        expected = json.loads((fixture / "orders.json").read_bytes())
        h = bytes.fromhex(json.loads((fixture / "expected.json").read_bytes())["h"])
        context = recover.Store.__new__(recover.Store)
        context.genesis = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        context.vault_id = context.genesis[0]

        def opened(path):
            wire = path.read_bytes()
            _, _, _, _, epoch, _, _ = recover.authenticate_segment_header(wire)
            return recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()})

        originals = {}
        for path in sorted(fixture.glob("*/*.cfs")):
            source = opened(path)
            previous = originals.setdefault((source.device, source.seq), source)
            self.assertEqual(previous.identity, source.identity)
        probes = [opened(path) for path in sorted((fixture / "versions").glob("*.wire"))]
        self.assertEqual(len(probes), 2)
        for case in ("ordinary", "cycle"):
            sources = [source for (author, seq), source in sorted(originals.items())
                       if case == "cycle" or author != h or seq < expected["rotation_seq"]]
            for number in range(10):
                order = sources.copy()
                if number == 1:
                    order.reverse()
                elif number > 1:
                    random.Random(number).shuffle(order)
                with self.subTest(case=case, order=number):
                    view = recover.CoreStoreAuthority(context, recover.store_authority_events(order))
                    members = {device.hex(): [view.cutoffs.get(device),
                                              view.is_admin(device) and view.can_rotate_epoch(device)]
                               for device in view.members}
                    eligible = [epoch for epoch in view.epochs.values()
                                if epoch["excluded"] == set(view.cutoffs)
                                and view.recovery_key_standing(epoch["recipient"], epoch["verifier"]) == "current"]
                    epoch = max(eligible, key=view.rank, default=None)
                    readable = []
                    for source in probes:
                        for ordinal, raw in enumerate(source.records):
                            record = recover.Message(raw)
                            if record.has(1):
                                value = record.message(1)
                                event = recover.CoreAuthorityEvent(source, ordinal, 1, value)
                                if view.record_authorized(event):
                                    readable.append(recover.derive_key(recover.VERSION_ID, value.original).hex())
                    self.assertEqual({"members": members, "epoch": epoch["epoch"].hex() if epoch else None,
                                      "readable": sorted(readable)}, expected[case])

    def test_revocation_above_segment_target(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "revocation-above-segment-target"
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        originals = []
        for path in (fixture / "writer").glob("*.cfs"):
            wire = path.read_bytes()
            _, _, _, _, epoch, _, _ = recover.authenticate_segment_header(wire)
            originals.append(recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()}))
        context = recover.Store.__new__(recover.Store)
        context.genesis = anchor
        context.vault_id = anchor[0]
        authority = recover.CoreStoreAuthority(context, recover.store_authority_events(originals))
        target = bytes.fromhex(json.loads((fixture / "expected.json").read_bytes())["target"])
        self.assertEqual(authority.cutoffs, {target: 0})

    def test_looping_branches_export_after_native_cold_join(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "authority-cycle-store"
        expected = json.loads((fixture / "expected.json").read_text())
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text().strip())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        store = recover.Store(str(fixture / "store"), key, anchor)
        self.assertNotIn(bytes.fromhex(expected["r"]), store.members)
        self.assertIn(bytes.fromhex(expected["g"]), store.members)
        self.assertIn(bytes.fromhex(expected["h"]), store.revoked)
        self.check_export("authority-cycle-store", readers=("recover.py", "recover_stream.py"))

    def test_looping_paired_branches_export_after_native_cold_join(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "paired-cycle-store"
        expected = json.loads((fixture / "expected.json").read_text())
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text().strip())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        store = recover.Store(str(fixture / "store"), key, anchor)
        p, s, q, z = (bytes.fromhex(expected[name]) for name in "psqz")
        # Z's paired admission is void, so P's revocation of S holds and S's
        # revocation of Q has no effect.
        self.assertNotIn(z, store.members)
        self.assertIn(p, store.members)
        self.assertIn(q, store.members)
        self.assertIn(s, store.revoked)
        self.assertNotIn(p, store.revoked)
        self.assertNotIn(q, store.revoked)
        self.check_export("paired-cycle-store", readers=("recover.py", "recover_stream.py"))

    def test_parallel_epoch_openings_merge_and_export_both_branches(self):
        self.check_export("epoch-merge")

    def test_concurrent_enrollment_recovers_old_and_new_epoch_files(self):
        self.check_export("concurrent-enrollment")

    def test_revoked_rotators_epochs_preserve_survivor_history(self):
        self.check_export("historical-epochs", store_directory="pre-anchor-store")
        self.check_export("historical-epochs", readers=("recover.py", "recover_stream.py"), require_anchor=True)

    def test_mutual_revocation_preserves_survivor_originals(self):
        self.check_export("mutual-revocation-history", readers=("recover.py", "recover_stream.py"), require_anchor=True)

    def test_ratified_manager_wins_with_or_without_losing_original(self):
        for case in ("ratified-mutual", "ratified-mutual-rotation",
                     "ratified-late", "ratified-late-rotation"):
            fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / case
            key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text().strip())
            anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
            for phase in ("before", "after"):
                with self.subTest(case=case, phase=phase):
                    control = recover.Store(str(fixture / (phase + "-without-loser")), key, anchor)
                    disputed = recover.Store(str(fixture / (phase + "-with-loser")), key, anchor)
                    self.assertEqual(disputed.members, control.members)
                    self.assertEqual(disputed.revoked, control.revoked)
                with self.subTest(case=case, phase=phase, direct_dependencies=True):
                    keys = {epoch: recover.derive_key(recover.INDEX_KEY, secret)
                            for epoch, secret in control.epoch_keys.items()}
                    clean = recover.open_core_segment(
                        (fixture / (phase + "-intro-without-loser.cfs")).read_bytes(), keys)
                    with_tail = recover.open_core_segment(
                        (fixture / (phase + "-intro-with-loser.cfs")).read_bytes(), keys)
                    self.assertEqual(clean.listed, with_tail.listed)
                    self.assertTrue(all(device in control.members
                                        and seq <= control.revoked.get(device, seq)
                                        for device, seq, _ in clean.listed))
                    self.assertEqual(clean.author_list, with_tail.author_list)
                    self.assertEqual(clean.authority_context, with_tail.authority_context)
                    if case == "ratified-mutual-rotation" and phase == "after":
                        late = recover.Store(str(fixture / "after-with-late-loser"), key, anchor)
                        self.assertEqual(late.members, control.members)
                        self.assertEqual(late.revoked, control.revoked)
                        late_intro = recover.open_core_segment(
                            (fixture / "after-intro-with-late-loser.cfs").read_bytes(), keys)
                        self.assertEqual(clean.listed, late_intro.listed)
                        self.check_export(case, store_directory="after-with-late-loser",
                                          require_anchor=True)
                with self.subTest(case=case, phase=phase, export=True):
                    self.check_export(case, store_directory=phase + "-with-loser",
                                      require_anchor=phase == "after")

    def test_signed_loop_voids_the_recovery_admission_in_core_authority(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "authority-cycle"
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        originals = {}
        for path in sorted(fixture.glob("*/*.cfs")):
            wire = path.read_bytes()
            _, _, device, seq, epoch, _, _ = recover.authenticate_segment_header(wire)
            source = recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()})
            previous = originals.setdefault((device, seq), source)
            self.assertEqual(previous.identity, source.identity)
        self.assertTrue(originals)
        context = recover.Store.__new__(recover.Store)
        context.genesis = anchor
        context.vault_id = anchor[0]
        expected = json.loads((fixture / "expected.json").read_bytes())
        r, g, h = (bytes.fromhex(expected[name]) for name in "rgh")
        authority = recover.CoreStoreAuthority(context, recover.store_authority_events(originals.values()))
        # The native reader resolves the same signed branches to the same view:
        # the looping recovery admission is void, so its revocation has no effect.
        self.assertNotIn(r, authority.members)
        self.assertIn(g, authority.members)
        self.assertNotIn(g, authority.cutoffs)
        self.assertIn(h, authority.members)
        self.assertEqual(authority.cutoffs, {h: expected["h_cutoff"]})
        # The rotation above H's cutoff does not replace the recovery verifier.
        # F11: genesis (epoch zero) has no recovery key; every opened epoch
        # carries the expected verifier.
        self.assertIsNone(authority.epochs[authority.genesis_epoch]["verifier"])
        self.assertEqual({epoch["verifier"] for identity, epoch in authority.epochs.items()
                          if identity != authority.genesis_epoch},
                         {bytes.fromhex(expected["recovery_verifier"])})

    def test_unratified_recovery_before_loop_remains_admitted(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "unapproved-before-cycle"
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        originals = {}
        for path in sorted(fixture.glob("*/*.cfs")):
            wire = path.read_bytes()
            _, _, device, seq, epoch, _, _ = recover.authenticate_segment_header(wire)
            source = recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()})
            previous = originals.setdefault((device, seq), source)
            self.assertEqual(previous.identity, source.identity)
        self.assertTrue(originals)
        context = recover.Store.__new__(recover.Store)
        context.genesis = anchor
        context.vault_id = anchor[0]
        expected = json.loads((fixture / "expected.json").read_bytes())
        u, r, g, h = (bytes.fromhex(expected[name]) for name in "urgh")
        authority = recover.CoreStoreAuthority(context, recover.store_authority_events(originals.values()))
        self.assertIn(u, authority.members)
        self.assertIsNone(authority.management_priority(u))
        self.assertNotIn(r, authority.members)
        self.assertIn(g, authority.members)
        self.assertNotIn(g, authority.cutoffs)
        self.assertIn(h, authority.members)
        self.assertEqual(authority.cutoffs, {h: expected["h_cutoff"]})
        # F11: genesis (epoch zero) has no recovery key; every opened epoch
        # carries the expected verifier.
        self.assertIsNone(authority.epochs[authority.genesis_epoch]["verifier"])
        self.assertEqual({epoch["verifier"] for identity, epoch in authority.epochs.items()
                          if identity != authority.genesis_epoch},
                         {bytes.fromhex(expected["recovery_verifier"])})

    def test_looping_revocations_void_the_paired_admission_they_cut(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "paired-cycle"
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        originals = {}
        for path in sorted(fixture.glob("*/*.cfs")):
            wire = path.read_bytes()
            _, _, device, seq, epoch, _, _ = recover.authenticate_segment_header(wire)
            source = recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()})
            previous = originals.setdefault((device, seq), source)
            self.assertEqual(previous.identity, source.identity)
        self.assertTrue(originals)
        context = recover.Store.__new__(recover.Store)
        context.genesis = anchor
        context.vault_id = anchor[0]
        expected = json.loads((fixture / "expected.json").read_bytes())
        z, p, s, q = (bytes.fromhex(expected[name]) for name in "zpsq")
        # No recovery admission takes part: Z's paired admission is the one
        # that the loop admits and removes.
        authority = recover.CoreStoreAuthority(context, recover.store_authority_events(originals.values()))
        self.assertNotIn(z, authority.members)
        for device in (p, s, q):
            self.assertIn(device, authority.members)
        self.assertEqual(authority.cutoffs, {s: expected["s_cutoff"]})

    def test_looping_ratification_with_unchanged_members_voids_the_latest_device(self):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / "ratified-cycle"
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        originals = {}
        for path in sorted(fixture.glob("*/*.cfs")):
            wire = path.read_bytes()
            _, _, device, seq, epoch, _, _ = recover.authenticate_segment_header(wire)
            source = recover.open_core_segment(wire, {epoch: path.with_suffix(".index-key").read_bytes()})
            previous = originals.setdefault((device, seq), source)
            self.assertEqual(previous.identity, source.identity)
        self.assertTrue(originals)
        context = recover.Store.__new__(recover.Store)
        context.genesis = anchor
        context.vault_id = anchor[0]
        expected = json.loads((fixture / "expected.json").read_bytes())
        z, p, s, q = (bytes.fromhex(expected[name]) for name in "zpsq")
        laps = []
        close_pass = recover.CoreStoreAuthority.close_authority_pass

        def recording(authority, *args):
            lap = close_pass(authority, *args)
            laps.append(lap)
            return lap

        with mock.patch.object(recover.CoreStoreAuthority, "close_authority_pass", recording):
            authority = recover.CoreStoreAuthority(context, recover.store_authority_events(originals.values()))
        # A loop whose states all have the same members voids the latest added
        # device, Z, so P's revocation holds and S's has no effect.
        self.assertIn(set(), laps)
        self.assertNotIn(z, authority.members)
        for device in (p, s, q):
            self.assertIn(device, authority.members)
        self.assertEqual(authority.cutoffs, {s: expected["s_cutoff"]})

    def test_activated_claim_admits_child_and_later_epoch_in_both_readers(self):
        self.check_export("claim-activation", readers=("recover.py", "recover_stream.py"))

    def test_later_objection_removes_claim_descendant_in_both_readers(self):
        self.check_export("claim-objection", readers=("recover.py", "recover_stream.py"))

    def test_revoked_introducer_descendant_bytes_are_not_exported(self):
        self.check_export("cascade")

    def test_provisional_management_is_not_retroactively_ratified(self):
        self.check_export("provisional")

    def test_ratification_and_rotation_preserve_only_eligible_bytes(self):
        self.check_export("ratified-rotation")

    def check_export(self, case, readers=("recover.py",), store_directory="store", require_anchor=False):
        fixture = Path(os.environ["CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH"]) / case
        with tempfile.TemporaryDirectory() as temporary:
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
                fixture / "recovery-key.txt").read_text().strip())
            expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                        for path in (fixture / "plaintext").rglob("*") if path.is_file()}
            if require_anchor:
                anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
                key = recover.parse_recovery_key(environment["CIPHERFS_RECOVERY_KEY_SECRET"])
                replay = recover.Store(str(fixture / store_directory), key, anchor)
                self.assertTrue(replay.admitted_anchors, "historical store must use an admitted anchor")

            for reader in readers:
                with self.subTest(reader=reader):
                    output = Path(temporary) / reader
                    completed = subprocess.run([
                        sys.executable, str(Path(__file__).with_name(reader)),
                        "export-store", str(fixture / store_directory), str(output),
                        "--trust-anchor", str(fixture / "init-info.json"),
                    ], env=environment, capture_output=True, text=True, check=False)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    actual = {path.relative_to(output): path.read_bytes()
                              for path in output.rglob("*") if path.is_file()}
                    self.assertEqual(actual, expected)


@unittest.skipUnless(os.environ.get("CIPHERFS_INELIGIBLE_CLAIM_FIXTURE_PATH"),
                     "requires the signed ineligible-objection fixture")
class IneligibleObjectionTests(unittest.TestCase):
    def test_later_member_objection_cannot_veto_claim_descendant(self):
        fixture = Path(os.environ["CIPHERFS_INELIGIBLE_CLAIM_FIXTURE_PATH"])
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                    for path in (fixture / "plaintext").rglob("*") if path.is_file()}
        for reader in ("recover.py", "recover_stream.py"):
            with self.subTest(reader=reader), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "out"
                completed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name(reader)), "export-store",
                    str(fixture / "store"), str(output), "--trust-anchor",
                    str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                actual = {path.relative_to(output): path.read_bytes()
                          for path in output.rglob("*") if path.is_file()}
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
