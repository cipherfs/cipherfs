#!/usr/bin/env python3
"""CipherFS reference decryptor for format 1 and metadata database schema 1.

This is the executable form of FORMAT.md; section numbers in comments refer
to that document. It only reads: it lists the current files of a vault
directory and exports their plaintext, given the password or the recovery
key. It never writes into the vault and never synchronizes.

Dependencies, pinned to the versions this script is tested with:

    cryptography==50.0.2  PyNaCl==1.6.2  argon2-cffi==25.1.0  blake3==1.0.11
    backports.zstd==1.9.0 before Python 3.14; 3.14 and later use compression.zstd

Usage:

    recover.py list VAULT [--recovery-key]
    recover.py export VAULT TARGET [--recovery-key]
    recover.py export-store STORE TARGET [--trust-anchor FILE] [--allow-pre-upgrade-snapshot]
    recover.py check-vectors DIRECTORY

The password is read from CIPHERFS_PASSWORD_SECRET and the recovery key from
CIPHERFS_RECOVERY_KEY_SECRET; without them the script prompts. TARGET must not exist.
check-vectors verifies every expectation in DIRECTORY/manifest.json against
the vector files next to it.
"""

import argparse
import base64
import contextlib
import copy
from bisect import bisect_left, bisect_right
import errno
from collections import deque
import getpass
import hashlib
import hmac
import json
import os
import re
import stat
import struct
import sys
import tempfile
import unicodedata
from functools import lru_cache

try:
    import blake3 as _blake3
    import nacl.bindings as _sodium
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    # 6.8: content scheme 2 decodes Zstandard frames.
    if sys.version_info >= (3, 14):
        from compression import zstd as _zstd
    else:
        from backports import zstd as _zstd
except ImportError as missing:  # pragma: no cover - depends on the environment
    sys.exit(
        "Missing dependency (%s). Install: cryptography==50.0.2 PyNaCl==1.6.2 "
        "argon2-cffi==25.1.0 blake3==1.0.11, and backports.zstd==1.9.0 before "
        "Python 3.14" % missing.name
    )

FORMAT = 1
ORIGINAL_FORMATS = frozenset({1})
DATABASE_SCHEMA = 1
LOCAL_ORIGINAL_INLINE_MAX_BYTES = 64 * 1024


class FormatError(Exception):
    """The input is not a valid format-1 vault, or authentication failed."""


class MissingManifestPage(FormatError):
    """The authorized page bytes needed by a version are unavailable."""

class MissingExportContent(Exception):
    """The verified view names a file whose contents cannot be read in full."""


class InvalidSymlinkTarget(Exception):
    """The content of a symbolic link is not a link target (7.1)."""


class MissingReclamationProof(FormatError):
    """An accepted plan needs original or archived proof pages."""


class UnsupportedVersion(FormatError):
    """The reader does not implement the object version."""


class UnsupportedSegment(UnsupportedVersion):
    """A signature-authenticated segment uses a newer payload format."""

    def __init__(self, format_id, aead_id, epoch_hash_id):
        self.format_id = format_id
        self.aead_id = aead_id
        self.epoch_hash_id = epoch_hash_id
        super().__init__("authenticated unsupported segment format %d (AEAD %d, epoch hash %d), upgrade the reader" %
                         (format_id, aead_id, epoch_hash_id))


class ResourceLimitError(FormatError):
    """An input exceeded a fixed reader budget."""


class RecoveryPartial(FormatError):
    """No trusted genesis view can be formed, but the store may be incomplete."""


class BatchFormatError(FormatError):
    """A signed batch carrier is malformed; isolate its author suffix."""


def require(condition, message):
    if not condition:
        raise FormatError(message)


def require_version(version, supported, label):
    if version > supported:
        raise UnsupportedVersion(f"unsupported {label} {version}")
    require(version == supported, f"invalid {label} {version}")


def require_wire_format(version, label):
    require(version > 0, f"invalid {label} {version}")
    if version > FORMAT or version not in ORIGINAL_FORMATS:
        raise UnsupportedVersion(f"unsupported {label} {version}, upgrade the reader")


def require_container_version(wire, label):
    require_version(struct.unpack_from(">I", wire, 8)[0], 1, label)


# ---------------------------------------------------------------- 2. Encodings

ID_TEXT_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
MAX_PROTOBUF_FIELD_NUMBER = (1 << 29) - 1
MAX_PROTOBUF_DEPTH = 64


def base32(data):
    """Lower-case Crockford base32, RFC 4648 bit order, no padding."""
    bits = len(data) * 8
    width = (bits + 4) // 5
    number = int.from_bytes(data, "big") << (width * 5 - bits)
    return "".join(ID_TEXT_ALPHABET[(number >> (5 * (width - 1 - index))) & 31] for index in range(width))


def received_unit_directory(rows, unit_hash):
    """The staging directory of a unit's received copies: the device-local
    lookup of the unit, never the unit itself."""
    require(len(unit_hash) == 32, "invalid received unit")
    return "received-" + base32(rows.lookup(LOOKUP_RECEIVED_UNIT, unit_hash))


def received_copy_name(scheme, epoch, subtree):
    """A received unit copy's file name: scheme code, key epoch, subtree."""
    require(len(epoch) == 32 and len(subtree) == 16, "invalid received copy encryption")
    return "%d-%s-%s" % (scheme, base32(epoch), base32(subtree))


def parse_received_copy_name(name):
    """(scheme, epoch, subtree) of a canonical copy name, else None."""
    parts = name.split("-")
    if len(parts) != 3 or not parts[0].isdigit():
        return None
    try:
        scheme, epoch, subtree = int(parts[0]), unbase32(parts[1], 32), unbase32(parts[2], 16)
    except FormatError:
        return None
    if received_copy_name(scheme, epoch, subtree) != name:
        return None
    return scheme, epoch, subtree


def unbase32(text, length):
    """Strict decoding: exact width, lower case only, zero unused bits."""
    width = (length * 8 + 4) // 5
    require(len(text) == width and all(c in ID_TEXT_ALPHABET for c in text), "invalid base32 text")
    number = 0
    for character in text:
        number = number * 32 + ID_TEXT_ALPHABET.index(character)
    unused = width * 5 - length * 8
    require(number & ((1 << unused) - 1) == 0, "noncanonical base32")
    return (number >> unused).to_bytes(length, "big")


class Message:
    """Protobuf wire-format fields of one message, by field number.

    Enforces shortest varints, valid non-reserved field numbers, wire types
    0/1/2/5 only (rejecting deprecated proto2 groups 3/4 and 6/7), and a
    maximum message nesting depth of 64."""

    def __init__(self, data, _depth=0):
        require(_depth <= MAX_PROTOBUF_DEPTH, "protobuf message nesting limit exceeded")
        self._depth = _depth
        self.original = data
        self.fields = {}
        position = 0
        while position < len(data):
            number, wire_type, position = _field_key(data, position)
            value, position = _field_value(data, position, number, wire_type, _depth)
            self.fields.setdefault(number, []).append((wire_type, value))

    def _values(self, number, wire_type):
        values = self.fields.get(number, [])
        require(all(kind == wire_type for kind, _ in values), "protobuf wire type mismatch")
        return [value for _, value in values]

    def _singular(self, number, wire_type):
        values = self._values(number, wire_type)
        require(len(values) <= 1, "repeated occurrence of singular protobuf field %d" % number)
        return values

    def uint(self, number):
        """Singular scalar varint; absent means 0."""
        values = self._singular(number, 0)
        return values[0] if values else 0

    def sint(self, number):
        """Zigzag-encoded signed varint (`sint64`); absent means 0."""
        value = self.uint(number)
        return (value >> 1) ^ -(value & 1)

    def fixed64(self, number):
        values = self._singular(number, 1)
        return struct.unpack("<Q", values[0])[0] if values else 0

    def has(self, number):
        return number in self.fields

    def bytes(self, number):
        values = self._singular(number, 2)
        return bytes(values[0]) if values else b""

    def text(self, number):
        try:
            values = self._singular(number, 2)
            return values[0].decode("utf-8") if values else ""
        except UnicodeDecodeError:
            raise FormatError("invalid UTF-8 in protobuf string")

    def message(self, number, required=True):
        """Singular embedded message; repeated fields use repeated_messages."""
        values = self._singular(number, 2)
        if not values:
            require(not required, "missing protobuf field %d" % number)
            return None
        return Message(bytes(values[0]), _depth=self._depth + 1)

    def repeated_bytes(self, number):
        return [bytes(value) for value in self._values(number, 2)]

    def repeated_messages(self, number):
        return [Message(value, _depth=self._depth + 1) for value in self.repeated_bytes(number)]

    def repeated_uints(self, number):
        """Repeated varint scalar in packed or unpacked encoding, in order."""
        values = []
        for wire_type, value in self.fields.get(number, []):
            require(wire_type in (0, 2), "protobuf wire type mismatch")
            if wire_type == 0:
                values.append(value)
                continue
            packed, position = bytes(value), 0
            while position < len(packed):
                scalar, position = _varint(packed, position)
                values.append(scalar)
        return values


# BEGIN GENERATED PROTOBUF PROFILES
_PROTOBUF_PROFILE_JSON = r'''{
"AeadCiphertext":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"AeadAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AnchorArchive":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AnchorCandidate","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AnchorVoteProof","packed":false,"enum_values":[],"enum_name":null}]},
"AnchorCandidate":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointManifestObject","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityRef","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CompactedGeneration","packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CompactedGeneration","packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AnchorPlanDecision","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AnchorPlanDecision":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"AnchorPlanVerdict"},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AnchorVote":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Signature","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AnchorVoteProof":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Signature","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Argon2idParameters":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Attribute":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AuditActor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8],"enum_name":"AuditIdentitySource"},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"AuditIdentityAssurance"},{"tag":7,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AuditEvent":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7],"enum_name":"AuditEventKind"},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"AuditOperationLayer"},{"tag":8,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AuditActor","packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29],"enum_name":"AuditOperation"},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"AuditPurpose"},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"AuditResult"},{"tag":19,"wire":0,"repeated":false,"optional":true,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8,9,10,11],"enum_name":"AuditErrorCode"},{"tag":20,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"AuditCommitState"},{"tag":21,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"AuditDeliveryState"},{"tag":22,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":23,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":24,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":25,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":26,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":27,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":28,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"AuditCountAccuracy"},{"tag":29,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":30,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":31,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AuditSegmentPayload":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuditEvent","packed":false,"enum_values":[],"enum_name":null}]},
"AuthorityEvent":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentAuthority","packed":false,"enum_values":[],"enum_name":null}]},
"AuthorityProof":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"AuthorityRef":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"BatchPart":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"BytesValue":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointAttestation":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointAttestationProof":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointAuthorCommitment":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointAuthorKindCount","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointAuthorKindCount":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"CheckpointContributionKind"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointAuthorRoot":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointCatalogueEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"CheckpointShardReference","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"CheckpointCatalogueReference","packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointCataloguePayload":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointCatalogueEntry","packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointCatalogueReference":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageReference","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"CheckpointContributionKind"},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"CheckpointContributionKind"},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointContribution":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointIndexSizeSummary":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointManifest":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityRef","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointCatalogueReference","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointAuthorRoot","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointIndexSizeSummary","packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointManifestObject":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointSegmentInput":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointShardPayload":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"CheckpointContribution","packed":false,"enum_values":[],"enum_name":null}]},
"CheckpointShardReference":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"CheckpointContributionKind"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageReference","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"ChildEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"CompactedGeneration":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null}]},
"ContentBody":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Attribute","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Empty","packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"UnitRef","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"ContentSchemeSet":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":true,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null}]},
"DatabaseSchema":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"DeviceKeyWrap":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SealedBox","packed":false,"enum_values":[],"enum_name":null}]},
"DeviceSequence":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Digest":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"HashAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"DirectoryBody":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Attribute","packed":false,"enum_values":[],"enum_name":null}]},
"DirectoryLocation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Empty":{"closed":true,"fields":[]},
"EnrollmentBundle":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"InitInfo","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityProof","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"EnrollmentRequest":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SignedBytes","packed":false,"enum_values":[],"enum_name":null}]},
"EnrollmentRequestBody":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"AccessRole"},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"StorageRole"},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ContentSchemeSet","packed":false,"enum_values":[],"enum_name":null}]},
"EpochKeyBundle":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"EpochKeyMaterial","packed":false,"enum_values":[],"enum_name":null}]},
"EpochKeyMaterial":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"EpochKeys":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AeadCiphertext","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"DeviceKeyWrap","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SealedBox","packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Signature","packed":false,"enum_values":[],"enum_name":null}]},
"EpochWrap":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"DeviceKeyWrap","packed":false,"enum_values":[],"enum_name":null}]},
"FormatBlock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"Genesis":{"closed":false,"fields":[]},
"IndexEvent":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"IndexRecord":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"IndexRecordBody":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"PackLocator","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"ManifestLeaf","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"ManifestRoot","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Genesis","packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"MemberRecord","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"MemberUpdate","packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"MemberDormant","packed":false,"enum_values":[],"enum_name":null},{"tag":20,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"MemberActive","packed":false,"enum_values":[],"enum_name":null},{"tag":32,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"EpochKeys","packed":false,"enum_values":[],"enum_name":null},{"tag":33,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"EpochWrap","packed":false,"enum_values":[],"enum_name":null},{"tag":34,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Revocation","packed":false,"enum_values":[],"enum_name":null},{"tag":48,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RecoveryRatification","packed":false,"enum_values":[],"enum_name":null},{"tag":49,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RecoveryClaim","packed":false,"enum_values":[],"enum_name":null},{"tag":50,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RecoveryObjection","packed":false,"enum_values":[],"enum_name":null},{"tag":51,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RecoveryClaimActivation","packed":false,"enum_values":[],"enum_name":null},{"tag":64,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"VaultPolicy","packed":false,"enum_values":[],"enum_name":null},{"tag":65,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RetentionPolicy","packed":false,"enum_values":[],"enum_name":null},{"tag":80,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":81,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"RetirementCancellation","packed":false,"enum_values":[],"enum_name":null},{"tag":96,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"SyncPosition","packed":false,"enum_values":[],"enum_name":null},{"tag":112,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"CheckpointAttestation","packed":false,"enum_values":[],"enum_name":null},{"tag":113,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"AnchorCandidate","packed":false,"enum_values":[],"enum_name":null},{"tag":114,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"AnchorVote","packed":false,"enum_values":[],"enum_name":null},{"tag":115,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"ReclamationPlan","packed":false,"enum_values":[],"enum_name":null},{"tag":116,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"ReclamationCompleted","packed":false,"enum_values":[],"enum_name":null}]},
"InitInfo":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"TrustAnchor","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"StoreConfig","packed":false,"enum_values":[],"enum_name":null}]},
"KdfParameters":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"KdfAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Argon2idParameters","packed":false,"enum_values":[],"enum_name":null}]},
"KemCiphertext":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"PublicKeyAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAnchorHead":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"LocalAnchorLock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAnchorPlan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAnchorRow":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityRef","packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditConfig":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalAuditMode","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditCursor":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditMode":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8,9,10,11,12],"enum_name":"LocalAuditEntryPoint"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalAuditModeValue"}]},
"LocalAuditPending":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":true,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditPrepared":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditQueryCoverage":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditQuerySnapshot":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalAuditQueryCoverage","packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditRetentionObservation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditRetentionScan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuditSpool":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalAuthorIndexCount":{"closed":true,"fields":[{"tag":1,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalBlake3State":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCacheVolumes":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCachedPack":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalCachedRange","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCachedRange":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointActivation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointWriterFence","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalCheckpointActivationPhase"},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointApproval":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointAttestationJob":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCheckpointAttestationPhase"},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointAttestationProof":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCandidateObservation":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueBatch":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueBuild":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueBuildCursor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointCatalogueBuildLevel","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueBuildLevel":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueCursor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointCatalogueFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueFrame":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointCatalogueJob":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointCatalogueBatch","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointChildCount":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointContribution":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointControlPreparation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointDiscovery":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointDiscoveryOptions","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointDiscoveryOptions":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointExecution":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalCheckpointExecutionPhase"},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointChildCount","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointVersionRetention","packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointOriginalInput","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointExport":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointExportConfirmation":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointExportReceipt":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointImportAuthor":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointImportCursor":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointImportProgress":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalCheckpointImportProgressPhase"},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointImportRegistration":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointStepBudget","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputAuthor":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputIdentity":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointInputOptions","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputOptions":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputOutput":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputPartition":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputProgress":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputRegistration":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointInputRetirement":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalCheckpointInputRetirementPhase"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointImportProgress","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointMaintenance":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointManifestCandidate":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointManifestIntent":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointManifestPublisher":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointMembers":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalCheckpointMembersPhase"},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointMergeProgress":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8],"enum_name":"LocalCheckpointMergePhase"},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointMergedOriginal":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointOriginalInput":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCheckpointOriginalInputPhase"},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointOwnActivation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalOwnInput","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPackInstallation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalCheckpointPackInstallationPhase"},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPackPreflight":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6],"enum_name":"LocalCheckpointPackPreflightPhase"},{"tag":5,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalBlake3State","packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPackPublication":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPackUnit":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalUnitEncryption","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPreparedObject":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalCheckpointPreparedObjectKind"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointProjectionCursor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointPublication":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointReferenceReset":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalCheckpointReferenceResetPhase"},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointScheduleNode":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":1,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointScheduleProgress":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalCheckpointSchedulePhase"},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointShadowProgress":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23],"enum_name":"LocalCheckpointShadowProgressPhase"},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointShadowRegistration":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointWriterFence","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCheckpointStepBudget","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCheckpointRetirementPhase"},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointSourceScan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointSourceStamp":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentContext","packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointStagedInput":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalCheckpointContributionKind"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointStagedSource":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointStepBudget":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointVersionRetention":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalCheckpointVersionRetentionPhase"},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueReplacement","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointViewClear":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueDeleteCursor","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":true,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":true,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCheckpointWriterFence":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalChild":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalEntryKind"}]},
"LocalChildInput":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalChildInputPhase"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCompactionJournal":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"LocalCompactionKind"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCompactionPhase"},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalContentPolicy":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalControlCancellation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalDigest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCounter":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCredentialReference":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCurrentEntry":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCurrentEntryKind"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionInput","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalCurrentScan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":true,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalCurrentEntryKind"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalUtf8Scan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalDeviceIdentity":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"TrustAnchor","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"LocalEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalEntryKind"},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalFrontierEntry":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalIndexEventReference":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalNamespaceEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalEntryKind"}]},
"LocalOnlyPatterns":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalOpenStagingPack":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalOpenStagingUnit":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalUnitEncryption","packed":false,"enum_values":[],"enum_name":null}]},
"LocalOriginalOccurrence":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalOriginalReferences":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalOriginalReferencesPhase"},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalOriginalOccurrence","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalOwnInput":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null}]},
"LocalPackIdentity":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPackInternRef":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPackSlot":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalPackSlotState"},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPasswordUnlock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"KdfParameters","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AeadCiphertext","packed":false,"enum_values":[],"enum_name":null}]},
"LocalPathRef":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPendingPublication":{"closed":true,"fields":[{"tag":1,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":1,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPendingRecord":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPolicyCandidateFile":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalPolicyCandidateSweep":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalProposalDigest":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalProposalMetadata":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"openenum","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalProposalScan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalProposalScanPhase"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalMetadata","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalDigest","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalDigest","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalDigest","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":true,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalProposalRequestKind"},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":20,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalProtectionCount":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalProtobufFrame":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5,6,7,8,9],"enum_name":"LocalProtobufFrameKind"},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalReclaimTask":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalReclamationCompletion":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ReclamationCompleted","packed":false,"enum_values":[],"enum_name":null}]},
"LocalReclamationPlan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ReclamationPlan","packed":false,"enum_values":[],"enum_name":null}]},
"LocalRecoveryClaim":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalRecoveryClaimDecision"},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null}]},
"LocalRecoveryUnlock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SealedBox","packed":false,"enum_values":[],"enum_name":null}]},
"LocalReferenceScan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalOriginalReferences","packed":false,"enum_values":[],"enum_name":null}]},
"LocalReferenceSourceGeneration":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRelatedCurrent":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalRelatedCurrentPhase"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetentionPolicyOrder":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetentionPolicyWinner":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetirementControlScan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalRetirementControlScanPhase"},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalRetirementControlKind"},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalControlCancellation","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalProposalDigest","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetirementEvaluation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalRetirementProtection","packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionScan","packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalRelatedCurrent","packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetirementProtection":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalRetirementProtectionPhase"},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalRetirementUnpublishedScan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalReferenceScan","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalChildInput","packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetirementTarget":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalRetirementUnpublishedScan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalOwnInput","packed":false,"enum_values":[],"enum_name":null}]},
"LocalReturnJournalEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalServerCachePolicy":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalSourceClock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentAuthority","packed":false,"enum_values":[],"enum_name":null}]},
"LocalStoreCheckpointBootstrap":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalStoreConfig":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"StoreConfig","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"LocalVolumeStore","packed":false,"enum_values":[],"enum_name":null}]},
"LocalStoreConfigList":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalStoreConfig","packed":false,"enum_values":[],"enum_name":null}]},
"LocalSymmetricUnlock":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AeadCiphertext","packed":false,"enum_values":[],"enum_name":null}]},
"LocalTableGeneration":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalTableGenerationPhase"},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalTableGenerationAction"},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnitEncryption":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnitIndex":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnitReference":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalUnitReferenceKind"}]},
"LocalUnlockPolicy":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnlockSecrets":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnlockSource":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"LocalPasswordUnlock","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"LocalRecoveryUnlock","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"LocalSymmetricUnlock","packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnpublishedSourceState":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUnpublishedVersion":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionInput","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalUtf8Scan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalValueDeleteCursor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalValueManifest":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalValueReplacement":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalValueReplacementPhase"},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueScan","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueManifest","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalValueScan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalValueSpan":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVersionComparison":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVersionInput":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVersionLocation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionComparison","packed":false,"enum_values":[],"enum_name":null}]},
"LocalVersionScan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4,5],"enum_name":"LocalVersionScanPhase"},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalBlake3State","packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalVersionSemantics","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalCurrentScan","packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":0,"repeated":false,"optional":true,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":20,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":21,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVersionSemantics":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"LocalVersionSemanticsPhase"},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalProtobufFrame","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalUtf8Scan","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3,4],"enum_name":"LocalVersionKind"},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":12,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":13,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":14,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":15,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":20,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":21,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":22,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":23,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":24,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":25,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":26,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":27,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"NamespaceKind"},{"tag":28,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":29,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":30,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":31,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":32,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalValueSpan","packed":false,"enum_values":[],"enum_name":null},{"tag":33,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":34,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":35,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVolumeConfig":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"LocalVolumeForgetIntent":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalStoreConfig","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"LocalStoreConfig","packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"LocalVolumeForgetPhase"}]},
"LocalVolumeStore":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"ObjectNameEncoding"},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"LocalVolumeConfig","packed":false,"enum_values":[],"enum_name":null}]},
"ManifestLeaf":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"UnitRef","packed":false,"enum_values":[],"enum_name":null}]},
"ManifestRoot":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"MemberActive":{"closed":false,"fields":[]},
"MemberDormant":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"MemberRecord":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"AccessRole"},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"StorageRole"},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ContentSchemeSet","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":11,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SealedBox","packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SignedBytes","packed":false,"enum_values":[],"enum_name":null}]},
"MemberState":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"StorageRole"},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ContentSchemeSet","packed":false,"enum_values":[],"enum_name":null}]},
"MemberUpdate":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"StorageRole"},{"tag":3,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ContentSchemeSet","packed":false,"enum_values":[],"enum_name":null}]},
"NodeAddress":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SocketAddress","packed":false,"enum_values":[],"enum_name":null}]},
"OriginalSegmentPayload":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"IndexRecord","packed":false,"enum_values":[],"enum_name":null}]},
"PackLocator":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"PackUnitGroup","packed":false,"enum_values":[],"enum_name":null}]},
"PackLocatorValue":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PackUnit":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PackUnitGroup":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"openenum","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"PackUnit","packed":false,"enum_values":[],"enum_name":null}]},
"PageList":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageReference","packed":false,"enum_values":[],"enum_name":null}]},
"PageReference":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PairAck":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PairApproval":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"EnrollmentBundle","packed":false,"enum_values":[],"enum_name":null}]},
"PairChallenge":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"PairChallengeBody":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PairFrame":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"PairChallenge","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"PairResponse","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"PairApproval","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"PairAck","packed":false,"enum_values":[],"enum_name":null}]},
"PairResponse":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"PairTicket":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"NodeAddress","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PairTranscriptBody":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"EnrollmentRequest","packed":false,"enum_values":[],"enum_name":null}]},
"PolicyPublication":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"RetentionPolicy","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"PositionList":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"DeviceSequence","packed":false,"enum_values":[],"enum_name":null}]},
"PublicKey":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"PublicKeyAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"ReclamationCompleted":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"ReclamationPlan":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PageList","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryAuthorityBody":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityEvent","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryClaim":{"closed":false,"fields":[]},
"RecoveryClaimActivation":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryEnrollmentBody":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2,3],"enum_name":"AccessRole"},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"StorageRole"},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"ContentSchemeSet","packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryEnvelopeCache":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryObjection":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryPayload":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"TrustAnchor","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SealedBox","packed":false,"enum_values":[],"enum_name":null}]},
"RecoveryRatification":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null}]},
"RetentionPolicy":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RetiredVersion":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RetirementBody":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"openenum","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RetirementCancellation":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"RetirementCancellationEntry":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"RetirementCancellationList":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"RetirementCancellationEntry","packed":false,"enum_values":[],"enum_name":null}]},
"RetirementStateRow":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"openenum","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":9,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":10,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Revocation":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"S3Location":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":true,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SealedBox":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"KemCiphertext","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AeadCiphertext","packed":false,"enum_values":[],"enum_name":null}]},
"SegmentAuthority":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityRef","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"AuthorityRef","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"bool","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SegmentContext":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"BatchPart","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SegmentAuthority","packed":false,"enum_values":[],"enum_name":null}]},
"SegmentMeta":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"SegmentRef","packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"BatchPart","packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SegmentPayload":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"IndexRecord","packed":false,"enum_values":[],"enum_name":null}]},
"SegmentRef":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"Signature":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"SignatureAlgorithm"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SignedBytes":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Signature","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PublicKey","packed":false,"enum_values":[],"enum_name":null}]},
"SocketAddress":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":true,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"StoreConfig":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"StoreLocation","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1],"enum_name":"ObjectNameEncoding"}]},
"StoreGcObservation":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"StoreLocation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"DirectoryLocation","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"S3Location","packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"WebDavLocation","packed":false,"enum_values":[],"enum_name":null}]},
"StorePosition":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PositionList","packed":false,"enum_values":[],"enum_name":null}]},
"StoredSyncPosition":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"SyncPosition","packed":false,"enum_values":[],"enum_name":null}]},
"StoredVersion":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":6,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":7,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":8,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"StringValue":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SyncPeers":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"SyncPosition":{"closed":false,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"PositionList","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"StorePosition","packed":false,"enum_values":[],"enum_name":null}]},
"TrashRow":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"TrustAnchor":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"Uint32Value":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"Uint64Value":{"closed":true,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"UnitRef":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint32","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"VaultPolicy":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":2,"wire":0,"repeated":false,"optional":false,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":0,"repeated":false,"optional":true,"kind":"uint64","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":5,"wire":2,"repeated":true,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]},
"VersionBody":{"closed":false,"fields":[{"tag":1,"wire":0,"repeated":false,"optional":false,"kind":"enum","oneof":0,"nested":null,"packed":false,"enum_values":[0,1,2],"enum_name":"NamespaceKind"},{"tag":2,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":3,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null},{"tag":4,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null},{"tag":16,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"ContentBody","packed":false,"enum_values":[],"enum_name":null},{"tag":17,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"DirectoryBody","packed":false,"enum_values":[],"enum_name":null},{"tag":18,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Empty","packed":false,"enum_values":[],"enum_name":null},{"tag":19,"wire":2,"repeated":false,"optional":false,"kind":"none","oneof":1,"nested":"Empty","packed":false,"enum_values":[],"enum_name":null}]},
"VersionIdList":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":true,"optional":false,"kind":"none","oneof":0,"nested":"Digest","packed":false,"enum_values":[],"enum_name":null}]},
"WebDavLocation":{"closed":true,"fields":[{"tag":1,"wire":2,"repeated":false,"optional":false,"kind":"str","oneof":0,"nested":null,"packed":false,"enum_values":[],"enum_name":null}]}
}'''
# END GENERATED PROTOBUF PROFILES


@lru_cache(maxsize=1)
def _protobuf_profiles():
    return json.loads(_PROTOBUF_PROFILE_JSON)


def _minimal_varint(data, position):
    """Decode a shortest-form base-128 protobuf varint (<= 10 bytes, no overlong zero)."""
    result = shift = 0
    for index in range(10):
        require(position < len(data), "truncated protobuf varint")
        byte = data[position]
        position += 1
        require(index != 9 or byte <= 1, "protobuf varint overflow")
        require(index == 0 or byte != 0, "non-minimal protobuf varint")
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, position
        shift += 7
    raise FormatError("protobuf varint overflow")


def _minimal_field_key(data, position):
    raw, position = _minimal_varint(data, position)
    require(raw <= 0xffffffff, "protobuf field tag exceeds u32")
    number, wire_type = raw >> 3, raw & 7
    require(0 < number <= MAX_PROTOBUF_FIELD_NUMBER and not (19000 <= number <= 19999),
            "invalid protobuf field number")
    require(wire_type in (0, 1, 2, 5), "unsupported protobuf wire type")
    return number, wire_type, position


def _skip_unknown_profile_field(data, position, wire_type):
    if wire_type == 0:
        _, position = _minimal_varint(data, position)
        return position
    if wire_type == 1:
        require(position + 8 <= len(data), "truncated unknown fixed64 field")
        return position + 8
    if wire_type == 2:
        length, position = _minimal_varint(data, position)
        require(position + length <= len(data), "truncated unknown bytes field")
        return position + length
    if wire_type == 5:
        require(position + 4 <= len(data), "truncated unknown fixed32 field")
        return position + 4
    raise FormatError("unsupported protobuf wire type")


def validate_protobuf_profile(name, raw, depth=0):
    """Validate a generated message against the unified Format-1 protobuf wire profile."""
    require(depth <= 64, "protobuf message nesting limit exceeded")
    profile = _protobuf_profiles().get(name)
    require(profile is not None, "missing protobuf wire profile for " + name)
    closed = profile["closed"]
    fields = {field["tag"]: field for field in profile["fields"]}
    position = 0
    last_number = 0
    seen = set()
    seen_oneofs = set()
    while position < len(raw):
        tag, wire_type, position = _minimal_field_key(raw, position)
        require(tag >= last_number, "out-of-order protobuf field %d in %s" % (tag, name))
        last_number = tag
        field = fields.get(tag)
        if field is None:
            require(not closed, "unknown protobuf field %d in closed %s" % (tag, name))
            position = _skip_unknown_profile_field(raw, position, wire_type)
            continue
        repeated = field["repeated"]
        if not repeated:
            require(tag not in seen, "repeated singular protobuf field %d" % tag)
            seen.add(tag)
        if field["oneof"]:
            require(field["oneof"] not in seen_oneofs, "multiple protobuf oneof branches")
            seen_oneofs.add(field["oneof"])
        if repeated and field["packed"] and field["wire"] != 2:
            require(wire_type == 2, "unpacked repeated scalar protobuf field %d" % tag)
            require(tag not in seen, "split packed repeated protobuf field %d" % tag)
            seen.add(tag)
            packed_len, position = _minimal_varint(raw, position)
            require(packed_len > 0 and position + packed_len <= len(raw), "invalid packed protobuf scalar")
            packed = raw[position:position + packed_len]
            position += packed_len
            if field["wire"] in (1, 5):
                width = 8 if field["wire"] == 1 else 4
                require(len(packed) % width == 0, "invalid packed protobuf scalar")
            else:
                sub = 0
                while sub < len(packed):
                    scalar, sub = _minimal_varint(packed, sub)
                    _validate_profile_scalar(field["kind"], scalar, field.get("enum_values", ()),
                                             field.get("enum_name"))
            continue
        require(wire_type == field["wire"], "protobuf wire type mismatch for field %d" % tag)
        omit_default = not repeated and not field["optional"] and not field["oneof"]
        if wire_type == 0:
            value, position = _minimal_varint(raw, position)
            require(not (omit_default and value == 0), "noncanonical zero protobuf field %d in %s" % (tag, name))
            if field["kind"] != "none":
                _validate_profile_scalar(field["kind"], value, field.get("enum_values", ()),
                                         field.get("enum_name"))
        elif wire_type == 1:
            require(position + 8 <= len(raw), "truncated protobuf fixed64 field")
            value = raw[position:position + 8]
            position += 8
            require(not (omit_default and value == bytes(8)), "noncanonical zero fixed64 field %d in %s" % (tag, name))
        elif wire_type == 5:
            require(position + 4 <= len(raw), "truncated protobuf fixed32 field")
            value = raw[position:position + 4]
            position += 4
            require(not (omit_default and value == bytes(4)), "noncanonical zero fixed32 field %d in %s" % (tag, name))
        else:
            length, position = _minimal_varint(raw, position)
            require(position + length <= len(raw), "truncated protobuf length-delimited field")
            value = raw[position:position + length]
            position += length
            if field["nested"] is None and omit_default:
                require(length > 0, "noncanonical empty protobuf field %d in %s" % (tag, name))
            if field["kind"] == "str":
                try:
                    value.decode("utf-8")
                except UnicodeDecodeError:
                    raise FormatError("invalid UTF-8 in protobuf string")
            if field["nested"] is not None:
                validate_protobuf_profile(field["nested"], value, depth + 1)
    message = Message(raw)
    initial_phase_tags = {"LocalCheckpointMembers": 2, "LocalCheckpointPackInstallation": 3,
                          "LocalCheckpointScheduleProgress": 1, "LocalCheckpointReferenceReset": 1,
                          "LocalCheckpointAttestationJob": 3, "LocalCheckpointShadowRegistration": 10,
                          "LocalCheckpointActivation": 4, "LocalCheckpointShadowProgress": 5,
                          "LocalCheckpointImportProgress": 2, "LocalCheckpointInputRetirement": 1,
                          "LocalVersionScan": 2, "LocalVersionSemantics": 1,
                          "LocalRelatedCurrent": 1, "LocalChildInput": 1,
                          "LocalCheckpointPackPreflight": 4, "LocalCheckpointExecution": 3,
                          "LocalCheckpointOriginalInput": 3,
                          "LocalCheckpointVersionRetention": 4, "LocalValueReplacement": 5,
                          "LocalProposalScan": 1, "LocalRetirementControlScan": 1,
                          "LocalProtobufFrame": 1, "LocalOriginalReferences": 1}
    if name == "PackLocator":
        check_pack_size_limit(message.uint(3))
    if name in initial_phase_tags:
        require(message.uint(initial_phase_tags[name]) != 0, "unspecified checkpoint installation phase")
    optional_local_enums = {"LocalCurrentScan": 1, "LocalProposalScan": 11, "LocalRetirementControlScan": 2}
    if name in optional_local_enums and message.has(optional_local_enums[name]):
        require(message.uint(optional_local_enums[name]) != 0, "unspecified optional local enum")
    if name == "LocalVersionSemantics":
        require(message.uint(9) != 0, "unspecified version kind")
    if name == "LocalCheckpointMergeProgress":
        require(message.uint(1) != 0, "unspecified checkpoint merge phase")
    if name == "LocalRecoveryClaim":
        require(message.uint(2) != 0, "unspecified local recovery decision")
    cursor_lengths = {
        "LocalCheckpointPackPreflight": {5: (44,), 8: (80,), 10: (88, 112)},
        "LocalCheckpointPackInstallation": {4: (80,), 7: (32,)},
        "LocalCheckpointMergeProgress": {2: (8, 12, 32, 40, 44)},
        "LocalCheckpointScheduleProgress": {2: (40,), 5: (80,)},
        "LocalCheckpointReferenceReset": {2: (32, 69)},
    }.get(name, {})
    for tag, lengths in cursor_lengths.items():
        require(not message.has(tag) or len(message.bytes(tag)) in lengths,
                "invalid optional checkpoint cursor")
    cursor_bounds = {
        "LocalCheckpointImportProgress": {10: 164},
        "LocalCheckpointImportCursor": {3: 164},
        "LocalCheckpointInputRetirement": {6: 162},
    }.get(name, {})
    for tag, maximum in cursor_bounds.items():
        require(not message.has(tag) or 0 < len(message.bytes(tag)) <= maximum,
                "invalid optional checkpoint import cursor")
    return message


def _validate_profile_scalar(kind, value, enum_values=(), enum_name=None):
    if kind == "uint32":
        require(0 <= value <= 0xffffffff, "protobuf uint32 exceeds its wire width")
    elif kind == "enum":
        if enum_name and enum_name.startswith("Local"):
            require(value != 0, "unspecified local enum")
        message = {
            "AeadAlgorithm": "unknown AEAD algorithm",
            "StorageRole": "unknown storage role",
            "AccessRole": "unknown access role",
            "NamespaceKind": "unknown namespace kind",
        }.get(enum_name, "protobuf enum is outside its declared values")
        require(0 <= value <= 0x7fffffff and value in enum_values,
                message)
    elif kind == "openenum":
        # 2.1: an open enum keeps every positive 31-bit number, known or not.
        require(1 <= value <= 0x7fffffff, "protobuf open enum is outside 1 to 2^31-1")
    elif kind == "int32":
        require(value <= 0x7fffffff or value >= 0xffffffff80000000,
                "protobuf int32 or enum exceeds its wire width")
    elif kind == "bool":
        require(value in (0, 1), "protobuf boolean is not zero or one")


def _varint(data, position):
    return _minimal_varint(data, position)


def _field_key(data, position):
    return _minimal_field_key(data, position)


def _field_value(data, position, number, wire_type, depth):
    require(depth <= MAX_PROTOBUF_DEPTH, "protobuf message nesting limit exceeded")
    if wire_type == 0:
        return _varint(data, position)
    if wire_type == 1:
        length = 8
    elif wire_type == 2:
        length, position = _varint(data, position)
    elif wire_type == 5:
        length = 4
    else:
        raise FormatError("unsupported protobuf wire type")
    require(position + length <= len(data), "truncated protobuf")
    return data[position : position + length], position + length


# Typed values (cipherfs.proto Digest, PublicKey, Signature, AeadCiphertext, SealedBox).

def digest(message):
    """A BLAKE3 Digest (algorithm 1, 32 bytes)."""
    validate_protobuf_profile("Digest", message.original)
    require(message.uint(1) == 1 and len(message.bytes(2)) == 32, "unsupported digest")
    return message.bytes(2)


def anchor_identity(value):
    """An anchor identity Digest (non-zero 32-byte BLAKE3 digest) or raw 32 bytes."""
    raw = digest(value) if isinstance(value, Message) else value
    require(len(raw) == 32 and raw != bytes(32), "invalid anchor identity")
    return raw


def device_id_bytes(raw):
    """A permanent 32-byte DeviceId (Ed25519 public key in Format 1)."""
    require(len(raw) == 32, "invalid device identity")
    ed25519_admit_point(raw)
    return raw


def retirement_identity(body_bytes):
    if isinstance(body_bytes, Message):
        body_bytes = body_bytes.original
    require(body_bytes, "retirement body is missing")
    return derive_key("cipherfs retirement id v1", body_bytes)


def ed25519_key(message):
    validate_protobuf_profile("PublicKey", message.original)
    require(message.uint(1) == 1 and len(message.bytes(2)) == 32, "unsupported public key")
    key = message.bytes(2)
    ed25519_admit_point(key)
    return key


def validate_x25519_public_key(key):
    require(len(key) == 32 and int.from_bytes(key, "little") < (1 << 255) - 19,
            "noncanonical X25519 public key")
    return key


def recipient_key(message):
    validate_protobuf_profile("PublicKey", message.original)
    require(message.uint(1) == PUBLIC_KEY_X_WING, "unsupported recipient key")
    key = message.bytes(2)
    require(len(key) == X_WING_PUBLIC_BYTES, "invalid X-Wing recipient key length")
    x25519(X25519PrivateKey.from_private_bytes(b"\x42" * 32), key[ML_KEM_PUBLIC_BYTES:])
    for a, b, c in zip(key[:1152:3], key[1:1152:3], key[2:1152:3]):
        require(a + ((b & 15) << 8) < 3329 and (b >> 4) + (c << 4) < 3329,
                "noncanonical ML-KEM public coefficient")
    return key


def optional_recovery_authority(message, recipient_tag, verifier_tag):
    require(message.has(recipient_tag) == message.has(verifier_tag),
            "incomplete recovery authority")
    if not message.has(recipient_tag):
        return None, None
    return recipient_key(message.message(recipient_tag)), ed25519_key(message.message(verifier_tag))


def recovery_rotation_message(anchor, recipient, verifier, epoch):
    """Fixed-width message a recovery key signs over its rotation (FORMAT.md §6.3)."""
    vault_id, genesis_device, genesis_hash = anchor
    require(len(vault_id) == 16 and len(genesis_device) == 32 and len(genesis_hash) == 32
            and len(recipient) == X_WING_PUBLIC_BYTES and len(verifier) == 32 and len(epoch) == 32,
            "invalid recovery rotation context")
    return (RECOVERY_ROTATION.encode() + b"\x00" + vault_id
            + struct.pack(">I", 1) + genesis_device + struct.pack(">I", 1) + genesis_hash
            + struct.pack(">I", PUBLIC_KEY_X_WING) + recipient
            + struct.pack(">I", 1) + verifier + struct.pack(">I", 1) + epoch)


def recovery_rotation_signed(anchor, epoch_keys_value):
    """Whether an EpochKeys message carries a valid recovery_rotation self-signature (tag 19)."""
    try:
        if not epoch_keys_value.has(19):
            return False
        recipient, verifier = optional_recovery_authority(epoch_keys_value, 16, 17)
        epoch = digest(epoch_keys_value.message(1))
        signature = epoch_keys_value.message(19)
        require(recipient is not None and signature.uint(1) == 1,
                "incomplete recovery rotation")
        ed25519_verify(verifier, signature.bytes(2),
                       recovery_rotation_message(anchor, recipient, verifier, epoch))
        return True
    except FormatError:
        return False


def aead_ciphertext(message):
    validate_protobuf_profile("AeadCiphertext", message.original)
    algorithm = message.uint(1)
    nonce, ciphertext = message.bytes(2), message.bytes(3)
    require(algorithm in AEAD_NONCE_BYTES, "unknown AEAD algorithm")
    require(len(nonce) == AEAD_NONCE_BYTES[algorithm] and len(ciphertext) >= 16, "invalid AEAD framing")
    return algorithm, nonce, ciphertext


# ------------------------------------------------- 3. Algorithms and key labels

AEAD_XCHACHA20POLY1305 = 1
# Unified frame of every unsigned encrypted `k/` page (FORMAT.md §6.4).
PAGE_MAGIC = b"CFSPAGE\n"
PAGE_MAX_BYTES = 8 * 1024 * 1024
PAGE_PREFIX_BYTES = 32
PAGE_HEADER_BYTES = 44
PAGE_AAD_PREFIX_BYTES = PAGE_PREFIX_BYTES + PAGE_HEADER_BYTES
PAGE_OVERHEAD_BYTES = PAGE_AAD_PREFIX_BYTES + 24 + 16
PAGE_REFERENCE_BYTES = 40
PAGE_KIND_SHARD = 1
PAGE_KIND_CATALOGUE = 2
PAGE_KIND_PAGE_LIST_BRANCH = 16
PAGE_KIND_COMPACTED_DATA = 33
PAGE_KIND_HEAD_BITMAP = 34
PAGE_KIND_RETIRED_BITMAP = 35
PAGE_KIND_RELEASED_BITMAP = 36
PAGE_KIND_COMPACTED_PACK_DATA = 37
PAGE_KIND_AUTHORITY_ARCHIVE = 48
PAGE_KIND_ANCHOR_ARCHIVE = 49
PAGE_KIND_DEAD_PACKS = 64
PAGE_KIND_REPACKED_PACKS = 65
PAGE_KIND_SUPERSEDED_OBJECTS = 66
KNOWN_PAGE_KINDS = frozenset((
    PAGE_KIND_SHARD, PAGE_KIND_CATALOGUE, PAGE_KIND_PAGE_LIST_BRANCH,
    PAGE_KIND_COMPACTED_DATA,
    PAGE_KIND_HEAD_BITMAP, PAGE_KIND_RETIRED_BITMAP, PAGE_KIND_RELEASED_BITMAP,
    PAGE_KIND_COMPACTED_PACK_DATA,
    PAGE_KIND_AUTHORITY_ARCHIVE, PAGE_KIND_ANCHOR_ARCHIVE,
    PAGE_KIND_DEAD_PACKS, PAGE_KIND_REPACKED_PACKS, PAGE_KIND_SUPERSEDED_OBJECTS,
))
AEAD_NONCE_BYTES = {AEAD_XCHACHA20POLY1305: 24}
PUBLIC_KEY_X_WING = 2
SUPPORTED_ALGORITHMS = {
    "hash": frozenset((1,)),
    "aead": frozenset((AEAD_XCHACHA20POLY1305,)),
    "signature": frozenset((1,)),
    "public-key": frozenset((1, PUBLIC_KEY_X_WING)),
    "signer-id-type": frozenset((1,)),
    "object-name-encoding": frozenset((1,)),
}


def require_algorithm(family, value, label=None):
    """Per-family Format-1 algorithm check: 0 -> FormatError, unknown positive -> UnsupportedVersion."""
    name = label or family
    require(type(value) is int and value > 0, f"zero or invalid {name} algorithm {value}")
    if value not in SUPPORTED_ALGORITHMS[family]:
        raise UnsupportedVersion(f"unsupported {name} algorithm {value}")
    return value
ML_KEM_PUBLIC_BYTES = 1184
ML_KEM_CIPHERTEXT_BYTES = 1088
X_WING_PUBLIC_BYTES = ML_KEM_PUBLIC_BYTES + 32
X_WING_CIPHERTEXT_BYTES = ML_KEM_CIPHERTEXT_BYTES + 32
X_WING_LABEL = bytes.fromhex("5c2e2f2f5e5c")

LOCAL_SEAL = "cipherfs local row key v1"
LOCAL_ROW = "cipherfs local row v1"
LOCAL_LOOKUP = "cipherfs local lookup v1"
INDEX_KEY = "cipherfs index v1"
LOCAL_POLICY_AUTHORITY = "cipherfs local policy authority sources v1"
LOCAL_TABLE_GENERATION = "cipherfs local table generation v1"
LOCAL_CHECKPOINT_SHADOW_LAYOUT = "cipherfs local checkpoint shadow layout v1"
AUDIT_KEY = "cipherfs audit v1"
UNIT_IDENTITY = "cipherfs unit identity v1"
UNIT_SUBTREE = "cipherfs unit subtree v1"
EPOCH_SUBTREE = "cipherfs epoch subtree v1"
UNIT_KEY = "cipherfs unit key v1"
EPOCH_IDENTITY = "cipherfs epoch identity v1"
OBJECT_IDENTITY = "cipherfs object identity v1"
FILE_ID = "cipherfs file id v1"
DEVICE_KX = "cipherfs device x-wing seed v1"
RECOVERY_KX = "cipherfs recovery x-wing seed v1"
SEAL_KEY = "cipherfs x-wing sealed box v1"
RECOVERY_CHECKSUM = "cipherfs recovery key checksum v1"
RECOVERY_ENROLLMENT = "cipherfs recovery enrollment v1"
RECOVERY_SIGNING_KEY = "cipherfs recovery signing key v1"
RECOVERY_ROTATION = "cipherfs recovery rotation v1"
VERSION_ID = "cipherfs version id v1"
ANCHOR_CANDIDATE = "cipherfs anchor candidate v1"
ANCHOR_VOTE = "cipherfs anchor vote v1"
ANCHOR_CONFIGURATION = "cipherfs anchor configuration v1"
RECLAMATION_PLAN = "cipherfs reclamation plan v1"
PAGE_NONCE = "cipherfs page nonce v1"
CONTRIBUTION = "cipherfs contribution v1"
CHECKPOINT_AUTHOR_ROOT = "cipherfs checkpoint author root v1"
LOCAL_SECRETS_AAD = b"cipherfs local secrets v1"
EPOCH_CHAIN = "cipherfs epoch chain v1"
EPOCH_CHAIN_KEY = "cipherfs epoch chain key v1"
EPOCH_MEMBER_WRAP_AAD = b"cipherfs epoch member wrap v1"
MEMBER_ADMISSION_BUNDLE_AAD = b"cipherfs member admission bundle v1"
EPOCH_RECOVERY_WRAP_AAD = b"cipherfs epoch recovery wrap v1"
RECOVERY_BUNDLE_AAD = b"cipherfs recovery bundle v1"
UNIT_AAD = b"cipherfs unit data v1"
LOOKUP_PATH = "cipherfs path lookup v1"
LOOKUP_DIRECTORY = "cipherfs dir lookup v1"
LOOKUP_CHILD = "cipherfs child lookup v1"
LOOKUP_RECEIVED_UNIT = "cipherfs received unit lookup v1"
LOCAL_UNLOCK_SOURCE = "cipherfs local unlock source v1"
LOCAL_ENTRY_VERSION = "cipherfs local entry version v1"
LOCAL_UNIT_IDENTITY = "cipherfs local unit identity v1"
AUDIT_PUBLIC_SUBJECT = "cipherfs audit public subject v1"
P2P_STORE_ID = "cipherfs p2p store id v1"
LOCAL_VALUE_SCAN_SOURCE = "cipherfs local value scan source v1"
LOCAL_VALUE_REPLACEMENT_SOURCE = "cipherfs local value replacement source v1"
LOCAL_VALUE_OWNER = "cipherfs local value owner v1"
LOCAL_VALUE_GENERATION = "cipherfs local value generation v1"
RETENTION_ORDER_WINNER = "cipherfs retention policy order winner v1"
RETENTION_AUTHORITY_SOURCE = "cipherfs retention policy authority source v1"
CHECKPOINT_INPUT_ITEM = "cipherfs checkpoint input item v1"
CHECKPOINT_INPUT_STATE = "cipherfs checkpoint input state v1"
CHECKPOINT_INPUT_PARTITION = "cipherfs checkpoint input partition v1"
CHECKPOINT_IMPORT_SCRATCH = "cipherfs checkpoint import scratch v1"
LOCAL_STORES_SETTING = "local-stores/v1"
LOCAL_CONTENT_POLICY_SETTING = "local-content-policy/v1"
LOCAL_ONLY_PATTERNS_SETTING = "local-only-patterns/v1"
LOCAL_SYNC_PEERS_SETTING = "local-sync-peers/v1"
RETIREMENT_OBSERVED_SETTING = "retirement-observed-epoch-ms/v1"
ACCESS_AUDIT_SETTING = "access-audit-policy/v1"
SERVER_CACHE_SETTING = "server-cache-policy/v1"
WIRE_FORMAT_BLOCK_PREFIX = "wire-format-block/v1/"
UNLOCK_POLICY_SETTING = "unlock-policy/v1"
MIN_ARGON2_SALT_CHARS = 4
MAX_ARGON2_SALT_CHARS = 64


def derive_key(context, material):
    """BLAKE3 in key-derivation mode (context string, 32-byte output)."""
    return _blake3.blake3(material, derive_key_context=context).digest()


def epoch_context(vault_id, epoch):
    """Typed epoch AAD context: VaultId16 || u32be(1) || epoch32 (52 bytes)."""
    require(len(vault_id) == 16 and len(epoch) == 32, "invalid epoch AAD context")
    return vault_id + struct.pack(">I", 1) + epoch


def object_file_id(master_key, namespace_kind, entry_kind, raw_key):
    """Stable identity of namespace, entry kind (1=file, 2=dir) and exact raw key bytes."""
    require(len(master_key) == 32 and namespace_kind in (1, 2) and entry_kind in (1, 2)
            and not (namespace_kind == 2 and entry_kind == 2)
            and 1 <= len(raw_key) <= 1024, "invalid object identity key input")
    identity_key = derive_key(OBJECT_IDENTITY, master_key)
    return keyed_hash(identity_key,
                      FILE_ID.encode() + bytes([0, namespace_kind, entry_kind]) + raw_key)[:16]


def keyed_hash(key, data):
    return _blake3.blake3(data, key=key).digest()


def blake3_hash(data):
    return _blake3.blake3(data).digest()


def aead_open(algorithm, key, nonce, ciphertext, aad):
    require_algorithm("aead", algorithm, "AEAD")
    try:
        if algorithm == AEAD_XCHACHA20POLY1305:
            return _sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)
    except _sodium_error():
        raise FormatError("authentication failed")
    raise UnsupportedVersion("unsupported AEAD algorithm %d" % algorithm)


MAX_EPOCH_CHAIN_KEYS = 16_384
DAY_MS = 86_400_000
# Longest shared policy or retention duration: one hundred years of 365 days.
MAX_POLICY_DURATION_MS = 100 * 365 * DAY_MS


def declared_epoch_chain(value, epoch, genesis_epoch=None):
    parents = tuple(digest(parent) for parent in value.repeated_messages(2))
    history = tuple(digest(item) for item in value.repeated_messages(3))
    parent_ids = set(parents)
    require(parents and len(parent_ids) == len(parents)
            and len(parents) + len(history) <= MAX_EPOCH_CHAIN_KEYS
            and all(left < right for left, right in zip(history, history[1:]))
            and all(item not in parent_ids and item != epoch
                    and (genesis_epoch is None or item != genesis_epoch) for item in history),
            "invalid epoch chain identities")
    return parents, history


def valid_epoch_chain(value, epoch, genesis_epoch=None):
    try:
        parents, history = declared_epoch_chain(value, epoch, genesis_epoch)
        frame = value.message(4)
        return len(frame.bytes(3)) == 16 + 74 * (len(parents) + len(history))
    except FormatError:
        return False


def open_epoch_chain(value, vault_id, epoch, key, genesis_epoch=None):
    parents, history = declared_epoch_chain(value, epoch, genesis_epoch)
    expected = set(parents + history)
    algorithm, nonce, ciphertext = aead_ciphertext(value.message(4))
    require(len(ciphertext) == 16 + 74 * len(expected), "invalid epoch chain ciphertext length")
    aad = EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", algorithm) + epoch_context(vault_id, epoch)
    plain = aead_open(algorithm, derive_key(EPOCH_CHAIN_KEY, key), nonce, ciphertext, aad)
    bundle = validate_protobuf_profile("EpochKeyBundle", plain)
    result = {}
    canonical = bytearray()
    previous = None
    for material in bundle.repeated_messages(1):
        identity, parent_key = digest(material.message(1)), material.bytes(2)
        require(previous is None or previous < identity, "epoch parents are not sorted and unique")
        require(len(parent_key) == 32 and derive_key(EPOCH_IDENTITY, parent_key) == identity,
                "invalid epoch parent key")
        canonical += b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + identity + b"\x12\x20" + parent_key
        previous = identity
        result[identity] = parent_key
    require(result.keys() == expected and plain == canonical, "epoch chain bundle differs from declared identities")
    return result


def _sodium_error():
    from nacl.exceptions import CryptoError

    return CryptoError


def x25519(private_key, public):
    peer = X25519PublicKey.from_public_bytes(validate_x25519_public_key(public))
    try:
        shared = private_key.exchange(peer)
    except ValueError as error:
        raise FormatError("non-contributory X25519 coordinate") from error
    require(shared != bytes(32), "non-contributory X25519 coordinate")
    return shared


def validate_kem_ciphertext(ciphertext):
    require(len(ciphertext) == X_WING_CIPHERTEXT_BYTES, "invalid X-Wing ciphertext length")
    coordinate = validate_x25519_public_key(ciphertext[ML_KEM_CIPHERTEXT_BYTES:])
    x25519(X25519PrivateKey.from_private_bytes(b"\x42" * 32), coordinate)
    return coordinate


class XWingPrivateKey:
    """Raw X-Wing revision 11 over the library's ML-KEM and X25519 primitives."""

    def __init__(self, seed):
        require(len(seed) == 32, "invalid X-Wing seed length")
        expanded = hashlib.shake_256(seed).digest(96)
        self._ml_kem = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self._x25519 = X25519PrivateKey.from_private_bytes(expanded[64:])
        self.public = (self._ml_kem.public_key().public_bytes_raw()
                       + self._x25519.public_key().public_bytes_raw())

    def decapsulate(self, ciphertext):
        coordinate = validate_kem_ciphertext(ciphertext)
        shared_x = x25519(self._x25519, coordinate)
        shared_m = self._ml_kem.decapsulate(ciphertext[:ML_KEM_CIPHERTEXT_BYTES])
        return hashlib.sha3_256(shared_m + shared_x + coordinate
                                + self.public[ML_KEM_PUBLIC_BYTES:] + X_WING_LABEL).digest()


_ED25519_P = 2**255 - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_L = 2**252 + 27742317777372353535851937790883648493


def _ed25519_point(encoded):
    require(len(encoded) == 32, "invalid Ed25519 point length")
    integer = int.from_bytes(encoded, "little")
    y, sign = integer & ((1 << 255) - 1), integer >> 255
    require(y < _ED25519_P, "noncanonical Ed25519 point")
    numerator = (y * y - 1) % _ED25519_P
    denominator = (_ED25519_D * y * y + 1) % _ED25519_P
    require(denominator != 0, "invalid Ed25519 point")
    x2 = numerator * pow(denominator, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if x * x % _ED25519_P != x2:
        x = x * pow(2, (_ED25519_P - 1) // 4, _ED25519_P) % _ED25519_P
    require(x * x % _ED25519_P == x2, "invalid Ed25519 point")
    if x & 1 != sign:
        x = (-x) % _ED25519_P
    require(not (x == 0 and sign), "noncanonical Ed25519 point")
    return x, y


def _ed25519_double(point):
    x, y = point
    x2, y2 = x*x % _ED25519_P, y*y % _ED25519_P
    xy2 = 2*x*y % _ED25519_P
    factor = _ED25519_D*x2*y2 % _ED25519_P
    return (xy2 * pow((1+factor) % _ED25519_P, _ED25519_P-2, _ED25519_P) % _ED25519_P,
            (y2+x2) * pow((1-factor) % _ED25519_P, _ED25519_P-2, _ED25519_P) % _ED25519_P)


def ed25519_admit_point(encoded):
    point = _ed25519_point(encoded)
    for _ in range(3):
        point = _ed25519_double(point)
    require(point != (0, 1), "small-order Ed25519 point")


def ed25519_verify(public, signature, message):
    require(len(signature) == 64, "invalid Ed25519 signature length")
    ed25519_admit_point(public)
    ed25519_admit_point(signature[:32])
    require(int.from_bytes(signature[32:], "little") < _ED25519_L,
            "noncanonical Ed25519 signature scalar")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        raise FormatError("invalid Ed25519 signature")


def argon2id(password, salt, memory_kib, iterations, parallelism):
    from argon2.low_level import Type as _Argon2Type
    from argon2.low_level import hash_secret_raw as _argon2_raw
    return _argon2_raw(
        password, salt, time_cost=iterations, memory_cost=memory_kib,
        parallelism=parallelism, hash_len=32, type=_Argon2Type.ID, version=0x13,
    )


def phc_salt(text):
    """PHC "B64": standard base64 alphabet without padding."""
    import base64

    require(MIN_ARGON2_SALT_CHARS <= len(text) <= MAX_ARGON2_SALT_CHARS
            and len(text) % 4 != 1, "invalid salt")
    try:
        salt = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError:
        raise FormatError("invalid salt")
    require(len(salt) >= 8, "Argon2 salt is shorter than 8 bytes")
    return salt


def sealed_box_fields(box):
    validate_protobuf_profile("SealedBox", box.original)
    kem = box.message(1)
    require(kem.uint(1) == PUBLIC_KEY_X_WING, "unsupported sealed-box KEM")
    encapsulation = kem.bytes(2)
    validate_kem_ciphertext(encapsulation)
    algorithm, nonce, ciphertext = aead_ciphertext(box.message(2))
    require(algorithm == AEAD_XCHACHA20POLY1305, "sealed boxes use XChaCha20-Poly1305")
    return encapsulation, algorithm, nonce, ciphertext


def open_sealed_box(recipient, sealed, label, context_fields):
    """Open the FORMAT.md 6.3 X-Wing sealed box."""
    encapsulation, algorithm, nonce, ciphertext = sealed_box_fields(Message(sealed))
    shared = recipient.decapsulate(encapsulation)
    binding = struct.pack(">I", PUBLIC_KEY_X_WING) + encapsulation + recipient.public
    key = derive_key(SEAL_KEY, shared + binding)
    aad = label + b"\0" + struct.pack(">I", algorithm) + binding + context_fields
    try:
        return aead_open(algorithm, key, nonce, ciphertext, aad)
    except FormatError as error:
        raise FormatError("sealed-box authentication failed") from error


RECOVERY_MAGIC = b"CFSRCVR\n"


def recovery_bundle_context(epoch):
    """FORMAT.md §6.3: key-epoch context appended to the 80 B CFSRCVR\\n prefix."""
    return struct.pack(">I", 1) + epoch


def parse_recovery_envelope(wire, max_wire_bytes=32 * 1024 * 1024, max_entries_count=1048576,
                            *, expected_vault_id=None):
    """Authenticate a Format-1 CFSRCVR\\n recovery object (FORMAT.md §6.3)."""
    if not (0 < max_wire_bytes <= 512 * 1024 * 1024 and max_entries_count > 0):
        raise ResourceLimitError("recovery artifact exceeds local budget")
    if len(wire) > 32 * 1024 * 1024:
        raise ResourceLimitError("recovery envelope exceeds the format size limit")
    if len(wire) > max_wire_bytes:
        raise ResourceLimitError("recovery envelope exceeds local budget")
    require(len(wire) >= 80 and wire[:8] == RECOVERY_MAGIC, "invalid recovery object framing")
    form = struct.unpack_from(">I", wire, 8)[0]
    prefix_vault_id = wire[12:28]
    signer_id_type = struct.unpack_from(">I", wire, 28)[0]
    publisher = wire[32:64]
    generation = struct.unpack_from(">Q", wire, 64)[0]
    signature_alg, rest_len = struct.unpack_from(">II", wire, 72)
    require(form != 0 and signer_id_type != 0 and generation != 0 and signature_alg != 0,
            "zero field in recovery object prefix")
    require(expected_vault_id is None or prefix_vault_id == expected_vault_id,
            "recovery object vault identity differs")
    if form > FORMAT:
        raise UnsupportedVersion("unsupported recovery object format %d" % form)
    if signer_id_type > 1:
        raise UnsupportedVersion("unsupported recovery signer id type %d" % signer_id_type)
    if signature_alg > 1:
        raise UnsupportedVersion("unsupported recovery signature algorithm %d" % signature_alg)
    require(rest_len == 0 and len(wire) >= 144, "invalid recovery object header or length")
    ed25519_verify(publisher, wire[-64:], wire[:-64])
    payload_bytes = wire[80:-64]
    payload = validate_protobuf_profile("RecoveryPayload", payload_bytes)
    anchor = payload.message(1)
    vault_id = anchor.bytes(1)
    require(len(vault_id) == 16 and prefix_vault_id == vault_id, "invalid recovery vault identity")
    genesis = (vault_id, device_id_bytes(anchor.bytes(2)), digest(anchor.message(3)))
    epoch = digest(payload.message(2))
    recipient = recipient_key(payload.message(3))
    sealed = payload.message(4)
    sealed_box_fields(sealed)
    return {"prefix": wire[:80], "body": payload_bytes, "anchor": genesis, "publisher": publisher,
            "epoch": epoch, "generation": generation, "recipient": recipient,
            "sealed_keys": sealed.original}


# ------------------------------------------------ 4. The local database (redb)

REDB_MAGIC = b"redb\x1a\x0a\xa9\x0d\x0a"
REDB_LEAF, REDB_BRANCH = 1, 2


class RedbFile:
    """Read committed redb format3 pages without materializing a database/table.

    Values used for vault recovery have independent authentication. This reader
    does not verify redb checksums and never modifies the database file.
    """

    def __init__(self, path, use_secondary=False):
        self._handle = open(path, "rb", buffering=0)
        self._length = os.fstat(self._handle.fileno()).st_size
        data = self._handle.read(320)
        require(len(data) >= 320 and data[:9] == REDB_MAGIC, "not a redb database")
        god = data[9]
        self.page_size, self.region_header_pages, self.region_data_pages = struct.unpack_from("<III", data, 12)
        require(self.page_size > 0, "invalid redb page size")
        primary = god & 1
        slot = primary ^ 1 if use_secondary else primary
        base = 64 + 128 * slot
        version = data[base]
        require(version == 3, "unsupported redb file format %d" % version)
        self.tables = {}
        if data[base + 1]:
            root = struct.unpack_from("<Q", data, base + 8)[0]
            for name, definition in self._entries(root):
                self.tables[name.decode("utf-8")] = definition

    def close(self):
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()
            self._handle = None

    def __del__(self):
        self.close()

    def _page(self, number):
        order = number >> 59
        index = number & (0xFFFFF >> order)
        region = (number >> 20) & 0xFFFFF
        region_bytes = (self.region_header_pages + self.region_data_pages) * self.page_size
        start = (self.page_size + region * region_bytes + self.region_header_pages * self.page_size
                 + index * (self.page_size << order))
        length = self.page_size << order
        require(start + length <= self._length, "redb page outside the file")
        self._handle.seek(start)
        page = self._handle.read(length)
        require(len(page) == length, "truncated redb page")
        return page

    def _entries(self, root, prefix=None):
        """Yield variable-key/value rows in native B-tree order, one page at a time."""
        stack = [root]
        remaining = self._length // self.page_size + 1
        while stack:
            require(remaining > 0, "redb tree has too many page references")
            remaining -= 1
            page = self._page(stack.pop())
            kind, count = page[0], struct.unpack_from("<H", page, 2)[0]
            if kind == REDB_LEAF:
                require(4 + 8 * count <= len(page), "invalid redb leaf header")
                key_ends = struct.unpack_from("<%dI" % count, page, 4)
                value_ends = struct.unpack_from("<%dI" % count, page, 4 + 4 * count)
                start = 4 + 8 * count
                keys = []
                for end in key_ends:
                    require(start <= end <= len(page), "invalid redb key range")
                    keys.append(page[start:end])
                    start = end
                for key, end in zip(keys, value_ends):
                    require(start <= end <= len(page), "invalid redb value range")
                    if prefix is None or key.startswith(prefix):
                        yield key, page[start:end]
                    start = end
            elif kind == REDB_BRANCH:
                require(8 + 24 * (count + 1) + 4 * count <= len(page), "invalid redb branch header")
                children = struct.unpack_from("<%dQ" % (count + 1), page, 8 + 16 * (count + 1))
                if prefix is not None:
                    offset = 8 + 24 * (count + 1)
                    ends = struct.unpack_from("<%dI" % count, page, offset)
                    start = offset + 4 * count
                    separators = []
                    for end in ends:
                        require(start <= end <= len(page), "invalid redb branch key range")
                        separators.append(page[start:min(end, start + len(prefix))])
                        start = end
                    children = children[bisect_left(separators, prefix):bisect_right(separators, prefix) + 1]
                stack.extend(reversed(children))
            else:
                raise FormatError("invalid redb page type")

    def _root(self, name):
        definition = self.tables.get(name)
        require(definition is not None, "missing database table %s" % name)
        require(len(definition) >= 10 and definition[9] in (0, 1), "invalid table definition")
        if not definition[9]:
            return None
        require(len(definition) >= 18, "truncated table definition")
        return struct.unpack_from("<Q", definition, 10)[0]

    def table(self, name, prefix=None):
        """Iterate a byte-slice table in key order, optionally limited by prefix."""
        root = self._root(name)
        return iter(()) if root is None else self._entries(root, prefix)

    def get(self, name, key):
        found = self._seek(name, key, preceding=False)
        return None if found is None else found[1]

    def predecessor(self, name, key):
        return self._seek(name, key, preceding=True)

    def _seek(self, name, key, preceding):
        root = self._root(name)
        if root is None:
            return None
        fallback = None
        for _ in range(128 if preceding else 64):
            page = self._page(root)
            kind, count = page[0], struct.unpack_from("<H", page, 2)[0]
            if kind == REDB_LEAF:
                header = 4 + 8 * count
                require(header <= len(page), "invalid redb leaf header")
                key_ends = struct.unpack_from("<%dI" % count, page, 4)
                value_ends = struct.unpack_from("<%dI" % count, page, 4 + 4 * count)
                low, high = 0, count
                while low < high:
                    middle = (low + high) // 2
                    start = header if middle == 0 else key_ends[middle - 1]
                    end = key_ends[middle]
                    require(header <= start <= end <= len(page), "invalid redb key range")
                    if page[start:end] < key:
                        low = middle + 1
                    else:
                        high = middle
                start = header if low == 0 else key_ends[low - 1]
                if low == count or page[start:key_ends[low]] != key:
                    if not preceding:
                        return None
                    low -= 1
                    if low < 0:
                        if fallback is None:
                            return None
                        root, fallback = fallback, None
                        continue
                start = header if low == 0 else key_ends[low - 1]
                found_key = page[start:key_ends[low]]
                start = key_ends[-1] if low == 0 else value_ends[low - 1]
                end = value_ends[low]
                require(key_ends[-1] <= start <= end <= len(page), "invalid redb value range")
                return found_key, page[start:end]
            require(kind == REDB_BRANCH, "invalid redb page type")
            offset = 8 + 24 * (count + 1)
            header = offset + 4 * count
            require(header <= len(page), "invalid redb branch header")
            ends = struct.unpack_from("<%dI" % count, page, offset)
            low, high = 0, count
            while low < high:
                middle = (low + high) // 2
                start = header if middle == 0 else ends[middle - 1]
                end = ends[middle]
                require(header <= start <= end <= len(page), "invalid redb branch key range")
                if page[start:end] < key:
                    low = middle + 1
                else:
                    high = middle
            children_offset = 8 + 16 * (count + 1)
            if preceding and low:
                fallback = struct.unpack_from("<Q", page, children_offset + 8 * (low - 1))[0]
            root = struct.unpack_from("<Q", page, children_offset + 8 * low)[0]
        raise FormatError("redb tree exceeds the page-address height bound")


def open_database(path):
    """Open a redb file; fall back to the other commit slot only if needed."""
    try:
        return RedbFile(path)
    except (FormatError, struct.error):
        return RedbFile(path, use_secondary=True)


def require_schema(database, expected):
    value = database.get("settings", b"schema")
    require(value is not None, "database schema is missing")
    schema = Message(value)
    require(schema.has(1) and schema.uint(1) != 0, "database schema is corrupt")
    require(schema.uint(1) == expected, "unsupported database schema")


# ------------------------------------------------------------- 5. Unlocking

RECOVERY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def parse_recovery_key(text):
    """55 symbols of 5 bits: 32 key bytes, 2 checksum bytes, 3 zero bits.
    Only ASCII spaces/tabs/newlines/hyphens are ignored and only ASCII a-z is folded."""
    bits = []
    for character in text:
        if character in "- \t\r\n":
            continue
        code = ord(character)
        if 97 <= code <= 122:
            character = chr(code - 32)
        character = {"I": "1", "L": "1", "O": "0"}.get(character, character)
        require(character in RECOVERY_ALPHABET, "invalid recovery key")
        value = RECOVERY_ALPHABET.index(character)
        bits.extend((value >> shift) & 1 for shift in range(4, -1, -1))
    require(len(bits) == 275 and not any(bits[272:]), "invalid recovery key")
    data = bytes(int("".join(map(str, bits[i : i + 8])), 2) for i in range(0, 272, 8))
    key, checksum = data[:32], data[32:]
    require(derive_key(RECOVERY_CHECKSUM, key)[:2] == checksum, "invalid recovery key")
    return key


def recovery_key_text(key):
    data = key + derive_key(RECOVERY_CHECKSUM, key)[:2]
    bits = "".join(format(byte, "08b") for byte in data) + "000"
    symbols = [RECOVERY_ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, 275, 5)]
    return "-".join("".join(symbols[i : i + 5]) for i in range(0, 55, 5))


def local_secrets(body):
    validate_protobuf_profile("LocalUnlockSecrets", body)
    secrets = Message(body)
    seed, local_key = secrets.bytes(1), secrets.bytes(2)
    require(len(seed) == 32 and len(local_key) == 32, "invalid local secrets")
    return seed, local_key


def unlock_with_password(config_bytes, password):
    """6.1: Argon2id KEK and typed password source wrap."""
    config = validate_protobuf_profile("LocalPasswordUnlock", config_bytes)
    algorithm, nonce, ciphertext = aead_ciphertext(config.message(2))
    kdf = config.message(1)
    parameters = kdf.message(3)
    memory_kib = parameters.uint(1)
    require(
        algorithm == AEAD_XCHACHA20POLY1305 and kdf.uint(1) == 1 and parameters.uint(4) == 32
        and parameters.uint(5) == 0x13,
        "unsupported password configuration",
    )
    salt = kdf.bytes(2)
    require(8 <= len(salt) <= 48, "invalid salt length")
    iterations, parallelism = parameters.uint(2), parameters.uint(3)
    require(memory_kib <= 256 * 1024 and 1 <= iterations <= 10 and 1 <= parallelism <= 16,
            "Argon2 parameters exceed supported limits")
    kek = argon2id(password.encode("utf-8"), salt, memory_kib, iterations, parallelism)
    aad = LOCAL_SECRETS_AAD + b"\0" + struct.pack(">I", algorithm)
    try:
        return local_secrets(aead_open(algorithm, kek, nonce, ciphertext, aad))
    except FormatError:
        raise FormatError("wrong password")


def unlock_with_recovery_key(wrap, recipient_public, recovery_key):
    """6.2: the recovery source is a sealed box to the recovery key."""
    recipient = XWingPrivateKey(derive_key(RECOVERY_KX, recovery_key))
    require(recipient_public == recipient.public, "wrong recovery key")
    return local_secrets(open_sealed_box(recipient, wrap, LOCAL_SECRETS_AAD, b""))


CHECKPOINT_ORIGINAL_POOL = "checkpoint_original_pool"
CHECKPOINT_POOL_PREFIXES = {"checkpoint_contributions": b"\x01", "checkpoint_merged_originals": b"\x02"}
CHECKPOINT_POOL_GROUP = b"\0CFSPGRP"
CHECKPOINT_POOL_MEMBER = b"\0CFSPMBR"
ADMITTED_CURRENT_BODY = b"\0CFSADMR"
MERGED_CURRENT_BODY = b"\0CFSCREF"
STANDALONE_MERGED_CURRENT_BODY = b"\0current-original/v1"
MERGED_ADMISSION = b"\0CFSMADM"
CHECKPOINT_POOL_GROUP_MAX_BYTES = 944


class LocalRows:
    """5.4: sealed database values and keyed lookups."""

    def __init__(self, database, local_key):
        self.database = database
        self.seal_key = derive_key(LOCAL_SEAL, local_key)
        self.lookup_key = derive_key(LOCAL_LOOKUP, local_key)
        # Index keys by epoch, set once the vault has opened its epoch keys; a
        # retained proof descriptor derives its fields from a segment opened with them.
        self.epoch_index_keys = {}

    def current_input(self, entry):
        value = entry.message(2)
        handle = value.bytes(2)
        if len(handle) == 16:
            require(not value.bytes(1) and value.uint(3) == 0, "mixed current entry source encodings")
            sealed = self.database.get("entry_sources", handle)
            require(sealed is not None and len(sealed) <= 144, "invalid current entry source receipt")
            receipt = self._open_inline("entry_sources", handle, sealed)
            require(len(receipt) == 88
                    and self.database.get("segment_hashes", receipt[:40]) == handle + receipt[40:56],
                    "current entry source differs from permanent hash")
            value.fields[1] = [(2, receipt[56:])]
            value.fields[2] = [(2, receipt[:32])]
            value.fields[3] = [(0, struct.unpack(">Q", receipt[32:40])[0])]
        return value

    def lookup(self, domain, identity):
        domain = domain.encode("utf-8")
        return keyed_hash(self.lookup_key, struct.pack(">I", len(domain)) + domain + identity)

    def open(self, table, key, sealed):
        if table == "unit_refs":
            require(len(key) == 69 and key[32] in (1, 2) and sealed == b""
                    and (key[32] == 1 or key[49:65] == bytes(16)),
                    "invalid key-only content occurrence")
            return bytes((8, key[32]))
        if (table in ("local_unit_refs", "retirement_due", "unpublished_protection")
                or (table == "compaction_journal" and key == b"checkpoint-local-compaction/v1")):
            require(sealed == b"", "nonempty key-only marker")
            return b""
        page_bytes = 1024 * 1024
        maximum = 8 * page_bytes + 4096 if table == "checkpoint_contributions" else page_bytes + 128
        require(len(sealed) <= maximum, "local value root exceeds its physical limit")
        prefix = b"\0CFSVPAG"
        if not sealed.startswith(prefix):
            return self._open_inline(table, key, sealed)
        manifest = Message(self._open_inline(table + "/paged-value", key, sealed[len(prefix):]))
        length, content_hash, hashes = manifest.uint(1), manifest.bytes(2), manifest.repeated_bytes(3)
        count = (length + page_bytes - 1) // page_bytes
        single_source = bool(manifest.uint(4))
        require((LOCAL_ORIGINAL_INLINE_MAX_BYTES < length <= page_bytes if single_source else length > page_bytes)
                and (not single_source or table in ("entries", "versions", "unpublished_versions", "retirements", "retirement_cancellations", "retirement_rejected", "checkpoint_merged_originals"))
                and len(content_hash) == 32 and count == len(hashes)
                and count <= (page_bytes - 256) // 34 and all(len(item) == 32 for item in hashes),
                "invalid local value manifest")
        owner = self.lookup(LOCAL_VALUE_OWNER, table.encode() + b"\0" + key)
        generation = self.lookup(LOCAL_VALUE_GENERATION, content_hash)
        output = bytearray()
        for ordinal, expected in enumerate(hashes):
            page_key = owner + generation + struct.pack(">I", ordinal)
            ciphertext = self.database.get("local_value_pages", page_key)
            require(ciphertext is not None, "local value page is missing")
            require(len(ciphertext) <= page_bytes + 128, "local value page exceeds its physical limit")
            plain = self._open_inline("local_value_pages", page_key, ciphertext)
            require(len(plain) == min(page_bytes, length - ordinal * page_bytes)
                    and _blake3.blake3(plain).digest() == expected, "local value page digest or length mismatch")
            output += plain
        require(len(output) == length and _blake3.blake3(output).digest() == content_hash,
                "local value content digest mismatch")
        return bytes(output)

    def _open_inline(self, table, key, sealed):
        algorithm, nonce, ciphertext = aead_ciphertext(Message(sealed))
        require(algorithm == AEAD_XCHACHA20POLY1305, "local values use XChaCha20-Poly1305")
        table_bytes = table.encode("utf-8")
        aad = (LOCAL_ROW.encode() + b"\0" + struct.pack(">II", algorithm, len(table_bytes))
               + table_bytes + struct.pack(">I", len(key)) + key)
        return aead_open(algorithm, self.seal_key, nonce, ciphertext, aad)

    def plaintext(self, table, key):
        if table == "unit_refs" and len(key) == 69 and key[32] == 1:
            unit = self.database.get("unit_index", key[:32])
            if unit is not None and unit_index_row(unit).bytes(5) == key[33:]:
                require(self.database.get(table, key) is None, "duplicate inline shared occurrence")
                return b"\x08\x01"
        if table == "version_locations" and key:
            require(len(key) == 32, "invalid version location identity")
            found = self.database.predecessor(table, key)
            if found is None or found[0] == b"":
                return None
            first, sealed = found
            if sealed.startswith(b"\0"):
                return next((value for member, value in self._location_members(first, sealed)
                             if member == key), None)
            require(len(first) == 32 and len(sealed) <= 256, "invalid version location row")
            return self._open_inline(table, key, sealed) if first == key else None
        scope = CHECKPOINT_POOL_PREFIXES.get(table)
        if scope is None:
            sealed = self.database.get(table, key)
            return None if sealed is None else self._row_plaintext(table, key, sealed)
        first, sealed = self._pool_row(scope, key)
        if sealed is not None and sealed.startswith(CHECKPOINT_POOL_GROUP):
            for position, value in self._pool_members(table, first, sealed):
                if position == key:
                    return value
            return None
        require(sealed is None or not sealed.startswith(CHECKPOINT_POOL_MEMBER),
                "stored original pool member envelope")
        return None if sealed is None else self._row_plaintext(table, key, sealed)

    def _location_members(self, first, sealed):
        require(len(first) == 32 and len(sealed) <= 256, "invalid version location group root")
        body = self._open_inline("version_locations/group", first, sealed[1:])
        require(28 <= len(body) <= 208 and (len(body) - 28) % 60 == 0,
                "invalid version location group length")
        key, offset, members = first, 0, []
        while True:
            owner, flags = body[offset:offset + 16], body[offset + 16]
            members.append((key, checkpoint_field(1, owner)
                            + checkpoint_uint(2, flags & 1)
                            + checkpoint_uint(3, (flags >> 1) & 1)
                            + checkpoint_uint(4, (flags >> 2) & 1)
                            + checkpoint_uint(6, (flags >> 4) & 1)
                            + checkpoint_uint(7, (flags >> 3) & 1)))
            offset += 28
            if offset == len(body):
                return members
            member = body[offset:offset + 32]
            require(key < member, "invalid version location group order")
            key, offset = member, offset + 32

    def _pool_row(self, scope, key):
        sealed = self.database.get(CHECKPOINT_ORIGINAL_POOL, scope + key)
        if sealed is None and len(key) >= 40:
            predecessor = None
            for stored, candidate in self.database.table(CHECKPOINT_ORIGINAL_POOL, scope + key[:40]):
                if stored > scope + key:
                    break
                predecessor = stored[len(scope):], candidate
            if predecessor is not None and predecessor[1].startswith(CHECKPOINT_POOL_GROUP):
                return predecessor
        return key, sealed

    def _pool_members(self, table, first, framed):
        require(len(framed) <= len(CHECKPOINT_POOL_GROUP) + CHECKPOINT_POOL_GROUP_MAX_BYTES + 64,
                "original pool group exceeds its physical limit")
        plaintext = self._open_inline(table + "/group", first, framed[len(CHECKPOINT_POOL_GROUP):])
        require(0 < len(plaintext) <= CHECKPOINT_POOL_GROUP_MAX_BYTES, "invalid original pool group size")
        source, first_suffix = first[:40], first[40:]
        suffix_bytes = 5 if table == "checkpoint_contributions" else 4
        require(len(first_suffix) == suffix_bytes, "invalid original pool group key")
        position, previous, result = 0, None, []
        while position < len(plaintext):
            require(len(plaintext) - position >= 3, "truncated original pool member header")
            key_bytes, value_bytes = struct.unpack_from(">BH", plaintext, position)
            position += 3
            end = position + key_bytes + value_bytes
            require(key_bytes == suffix_bytes and end <= len(plaintext), "invalid original pool member")
            suffix = plaintext[position:position + key_bytes]
            require(suffix == first_suffix if previous is None else suffix > previous,
                    "invalid original pool member order")
            value = plaintext[position + key_bytes:end]
            require(not value.startswith((b"\0retained-body/v1", STANDALONE_MERGED_CURRENT_BODY)),
                    "original pool group contains a standalone reference")
            result.append((source + suffix, value))
            previous, position = suffix, end
        require(len(result) >= 2, "original pool group has too few members")
        reference_limits = ((ADMITTED_CURRENT_BODY, 3), (MERGED_CURRENT_BODY, 6), (MERGED_ADMISSION, 128))
        for marker, limit in reference_limits:
            matched = sum(value.startswith(marker) for _, value in result)
            require(matched == 0 or matched == len(result) <= limit,
                    "invalid original pool reference group")
        return result

    def _row_plaintext(self, table, key, sealed):
        if table == "unpublished_versions" and len(key) == 12:
            return unpublished_version_input(self, key, sealed)
        plain = self.open(table, key, sealed)
        marker = b"\0history-pool/v1"
        if table == "versions" and len(key) == 48 and plain.startswith(marker):
            return pooled_version_input(self, plain[len(marker):])
        return plain

    def get(self, table, key):
        value = self.plaintext(table, key)
        return None if value is None else Message(value)

    def rows(self, table):
        return self.rows_with_prefix(table, b"")

    def rows_with_prefix(self, table, prefix):
        scope = CHECKPOINT_POOL_PREFIXES.get(table, b"")
        physical = CHECKPOINT_ORIGINAL_POOL if scope else table
        prior_group_end = None
        entries = (self.database.table(physical, scope + prefix[:40])
                   if scope else self.database.table(physical))
        for stored, sealed in entries:
            if not stored.startswith(scope):
                continue
            key = stored[len(scope):]
            require(prior_group_end is None or prior_group_end < key, "original pool groups overlap")
            if scope and sealed.startswith(CHECKPOINT_POOL_GROUP):
                members = self._pool_members(table, key, sealed)
                prior_group_end = members[-1][0]
                for position, plaintext in members:
                    if position.startswith(prefix):
                        yield position, (read_pool_contribution(self, position)
                                         if table == "checkpoint_contributions" else Message(plaintext))
            elif key.startswith(prefix):
                require(not scope or not sealed.startswith(CHECKPOINT_POOL_MEMBER),
                        "stored original pool member envelope")
                yield key, (read_pool_contribution(self, key) if table == "checkpoint_contributions"
                            else Message(self._row_plaintext(table, key, sealed)))

    def rejected_versions(self, proposal):
        """Canonical aggregate unioned with mandatory exact target-slot flags."""
        require(len(proposal) == 32, "invalid retirement proposal identity")
        base = self.get("retirement_rejected", proposal)
        targets = [] if base is None else [digest(item) for item in base.repeated_messages(1)]
        require(all(left < right for left, right in zip(targets, targets[1:])),
                "unordered or duplicate retirement rejection aggregate")
        result = set(targets)
        source = self.get("retirements", proposal)
        if source is not None:
            require(digest(source.message(1)) == proposal, "retirement outcome proposal identity mismatch")
            original_targets = [digest(item) for item in source.repeated_messages(2)]
            require(all(left < right for left, right in zip(original_targets, original_targets[1:])),
                    "unordered or duplicate retirement proposal targets")
            for target in original_targets:
                if target in result:
                    continue
                key = target + proposal
                sealed = self.database.get("retirement_targets", key)
                require(sealed is not None and len(sealed) <= 128, "missing or oversized retirement target slot")
                if Message(self._open_inline("retirement_targets", key, sealed)).uint(1):
                    result.add(target)
        return result


# ------------------------------------------------------------ 6. The vault


def unit_index_row(encoded):
    require(0 < len(encoded) <= 640, "invalid local unit row size")
    row = validate_protobuf_profile("LocalUnitIndex", encoded)
    count, cached, pack = (row.uint(field) for field in (1, 2, 3))
    sealed, first = row.bytes(4), row.bytes(5)
    require((count or cached or pack or sealed)
            and (not first or (len(first) == 36 and count))
            and (pack == 0) == (sealed == b"")
            and len(sealed) <= 512, "invalid local unit row")
    return row


def check_cache_markers(database):
    for table in ("retired_units", "cache_discard"):
        for key, value in database.table(table):
            require(len(key) == 32 and value == b"", "invalid cache release marker")
    referenced = 0
    for key, value in database.table("unit_index"):
        require(len(key) == 32, "invalid local unit identity")
        referenced += bool(unit_index_row(value).uint(1))
    stats = database.get("settings", b"unit-index-stats/v1")
    if stats is None:
        require(referenced == 0, "missing unit index accounting")
    else:
        require(len(stats) == 16 and int.from_bytes(stats[:8], "big") == referenced
                and int.from_bytes(stats[8:], "big") > 0, "invalid unit index accounting")
    for key, value in database.table("settings"):
        if key in (b"cache-discard-after-hash/v1", b"missing-reconcile-after-hash/v1"):
            require(len(value) == 32, "invalid cache scan cursor")


# Shared format-1 pack limit. Rust's MAX_OBJECT_SIZE_BYTES independently
# bounds transport I/O with the same numeric value.
MAX_PACK_OBJECT_BYTES = 32 * 1024 * 1024


def validate_pack_identity(slot, length_bytes):
    require(slot > 0 and length_bytes > 0, "invalid slot pack number or length")
    check_pack_size_limit(length_bytes)


def check_pack_size_limit(length_bytes):
    require(length_bytes <= MAX_PACK_OBJECT_BYTES,
            f"Pack ciphertext exceeds the {MAX_PACK_OBJECT_BYTES} byte format limit")


def pack_identity(value):
    """Parse canonical 80-byte PackId80: owner32 || u64be(slot) || u32be(hash_alg) || hash32 || u32be(len)."""
    require(len(value) == 80, "invalid slot pack identity length")
    slot = int.from_bytes(value[32:40], "big")
    hash_alg = int.from_bytes(value[40:44], "big")
    require(hash_alg != 0, "zero pack hash algorithm")
    if hash_alg > 1:
        raise UnsupportedVersion("unsupported pack hash algorithm %d" % hash_alg)
    length_bytes = int.from_bytes(value[76:80], "big")
    validate_pack_identity(slot, length_bytes)
    return value[:32], slot, value[44:76], length_bytes


def pack_locator_identity(locator, owner):
    """Derive canonical 80-byte PackId80 from a Format-1 PackLocator and its carrying segment author."""
    validate_protobuf_profile("PackLocator", locator.original)
    owner = device_id_bytes(owner)
    slot, hash_value, length_bytes = locator.uint(1), digest(locator.message(2)), locator.uint(3)
    validate_pack_identity(slot, length_bytes)
    return owner + struct.pack(">QI", slot, 1) + hash_value + struct.pack(">I", length_bytes)


def check_pack_slot(value):
    state = value.uint(1)
    intern = value.uint(2) if value.has(2) else None
    prepared = intern is not None
    require(state in (1, 2, 3) and (not prepared or intern > 0)
            and len(value.bytes(3)) == (32 if prepared else 0)
            and len(value.bytes(4)) == (80 if prepared else 0)
            and (state != 2 or prepared) and (not value.uint(8) or state == 2),
            "invalid pack slot state")
    if prepared:
        pack_identity(value.bytes(4))
    if state in (1, 3):
        require(value.uint(5) == 0 and value.uint(6) == 0 and not value.bytes(7),
                "open or abandoned slot has a terminal proof")
    else:
        require(value.uint(5) > 0 and value.uint(6) < 512 and len(value.bytes(7)) == 32,
                "terminal slot proof is incomplete")
    return intern


def inline_local_row(rows, table, key, maximum_length_bytes=512):
    sealed = rows.database.get(table, key)
    require(sealed is not None and len(sealed) <= maximum_length_bytes,
            "missing or oversized local %s row" % table)
    return Message(rows._open_inline(table, key, sealed))


def check_pack_registry(rows):
    counter_wire = rows.database.get("settings", b"pack-intern-last-allocated/v1")
    last_intern = (Message(rows._open_inline("settings", b"pack-intern-last-allocated/v1", counter_wire)).uint(1)
                   if counter_wire is not None else 0)
    require(counter_wire is None or last_intern > 0, "invalid pack intern allocation boundary")
    for key, _ in rows.database.table("pack_slots"):
        require(len(key) == 40 and int.from_bytes(key[32:], "big") > 0, "invalid pack slot key")
        value = inline_local_row(rows, "pack_slots", key)
        intern = check_pack_slot(value)
        if value.uint(1) == 2:
            require(rows.database.get("segment_hashes", key[:32] + struct.pack(">Q", value.uint(5))) == value.bytes(7),
                    "pack terminal proof hash differs")
        counter = inline_local_row(rows, "settings", b"pack-slot-last-allocated/v1/" + key[:32]).uint(1)
        require(counter >= int.from_bytes(key[32:], "big"), "pack slot allocation boundary differs")
        if intern is not None:
            identity = inline_local_row(rows, "packs", intern.to_bytes(8, "big")).bytes(1)
            owner, slot, _, _ = pack_identity(identity)
            reverse = rows.database.get("pack_ids", identity)
            require(owner + slot.to_bytes(8, "big") == key and value.bytes(4) == identity and reverse is not None
                    and len(reverse) <= 16 and Message(reverse).uint(1) == intern,
                    "prepared pack identity or reverse reference differs")
    count = 0
    for key, _ in rows.database.table("packs"):
        require(len(key) == 8 and 0 < int.from_bytes(key, "big") <= last_intern, "invalid pack intern key")
        intern = int.from_bytes(key, "big")
        identity = inline_local_row(rows, "packs", key).bytes(1)
        owner, slot, _, _ = pack_identity(identity)
        value = inline_local_row(rows, "pack_slots", owner + slot.to_bytes(8, "big"))
        require(check_pack_slot(value) == intern and value.bytes(4) == identity, "pack registry has no matching slot")
        count += 1
    require(sum(1 for _ in rows.database.table("pack_ids")) == count,
            "pack registry inverse cardinality differs")


def check_reference_repair_journal(value):
    phase, after, pending = value.uint(2), value.bytes(4), value.bytes(5)
    copying, after_unit = value.uint(11), value.bytes(12)
    reference_count, protection_count = value.uint(6), value.uint(7)
    require(value.uint(1) == 1 and phase in (1, 2, 3)
            and (not value.has(4) or len(after) == 69) and len(pending) in (0, 32)
            and protection_count <= reference_count <= 0xffffffff
            and (not pending) == (reference_count == 0)
            and (phase == 1 or not pending)
            and value.uint(9) <= min(value.uint(8), value.uint(13))
            and copying in (0, 1)
            and (not value.has(12) or (copying and len(after_unit) == 32))
            and (not copying or not pending)
            and (phase == 1 or copying)
            and (not after) == (value.uint(8) == 0)
            and (not after or after[32] in (1, 2))
            and (not pending or after[:32] == pending),
            "invalid reference repair checkpoint")


REFERENCE_TABLE_GENERATION_NAMES = (
    ("unit_index", "reference_repair_counts", "reference_retired_counts"),
    ("protect_count", "reference_repair_protection", "reference_retired_protection"),
)

CHECKPOINT_TABLE_NAMES = """
identity epoch_keys entries local_value_pages unit_index pending packs pack_ids pack_encryptions
pack_slots namespace directories versions trash segments segment_meta segment_hashes entry_sources
seen_frontier members unpublished unpublished_versions unpublished_protection store_marks settings
pack_locators store_packs sync_positions content_marks segment_versions content_stores retirements retirement_due
retirement_targets retirement_work retirement_evaluation retirement_cancellations retired_versions retention_policies
retention_policy_order store_gc index_events authority_inputs author_index retirement_rejected version_locations
version_children unit_refs local_unit_refs directory_paths bootstrap_sources authority_segments authority_map
recovery_claims unlock_sources store_credentials local_entries local_paths local_children
protect_count retired_units cache_discard reference_repair_counts reference_repair_protection
checkpoint_original_pool
""".split()
CHECKPOINT_TABLE_GENERATION_NAMES = tuple((name, "checkpoint_stage_" + name, "checkpoint_retired_" + name)
                                        for name in CHECKPOINT_TABLE_NAMES)
_CONTENT_TABLE_START = CHECKPOINT_TABLE_NAMES.index("protect_count")
# The native baseline also copies the local manifest page table, which sits
# after pack_encryptions in the native table order.
_BASELINE_TABLE_NAMES = (CHECKPOINT_TABLE_NAMES[:CHECKPOINT_TABLE_NAMES.index("pack_encryptions") + 1]
                         + ["manifest_pages"]
                         + CHECKPOINT_TABLE_NAMES[CHECKPOINT_TABLE_NAMES.index("pack_encryptions") + 1:])
_BASELINE_CONTENT_START = _BASELINE_TABLE_NAMES.index("protect_count")
CHECKPOINT_BASELINE_LEGACY_NAMES = (_BASELINE_TABLE_NAMES[:_BASELINE_CONTENT_START] + [CHECKPOINT_ORIGINAL_POOL]
                                    + _BASELINE_TABLE_NAMES[_BASELINE_CONTENT_START:-1])
CHECKPOINT_BASELINE_NAMES = (_BASELINE_TABLE_NAMES[:_BASELINE_CONTENT_START] + [CHECKPOINT_ORIGINAL_POOL]
                             + ["anchors", "anchor_head", "anchor_locks", "fences"]
                             + _BASELINE_TABLE_NAMES[_BASELINE_CONTENT_START:-1])
CHECKPOINT_PRIVATE_SETTINGS = (
    b"checkpoint-shadow-identity/v1", b"checkpoint-shadow-progress/v1", b"checkpoint-merge-progress/v1",
    b"checkpoint-schedule-progress/v1", b"checkpoint-reference-reset/v1", b"checkpoint-view-clear/v1",
    b"checkpoint-control-preparation/v1", b"checkpoint-pack-preflight/v1", b"checkpoint-pack-installation/v1",
    b"checkpoint-members/v1", b"checkpoint-execution/v1", b"checkpoint-execution-own/v1",
)


def _packed_uints(wire):
    result, position = [], 0
    while position < len(wire):
        value, after = _varint(wire, position)
        require(wire[position:after] == _audit_varint(value), "noncanonical packed integer")
        result.append(value)
        position = after
    return result


def checkpoint_shadow_layout(activation=False, legacy=False):
    if activation:
        material = b"checkpoint activation registry/v1\0"
        names = [name.encode() for triple in CHECKPOINT_TABLE_GENERATION_NAMES for name in triple]
        names += list(CHECKPOINT_PRIVATE_SETTINGS)
    else:
        names = [name.encode() for name in (CHECKPOINT_BASELINE_LEGACY_NAMES if legacy else CHECKPOINT_BASELINE_NAMES)]
        material = struct.pack(">I", len(names))
    return derive_key(LOCAL_CHECKPOINT_SHADOW_LAYOUT,
                      material + b"".join(struct.pack(">I", len(name)) + name for name in names))


def parse_checkpoint_fence(wire):
    require(len(wire) <= 256, "checkpoint fence exceeds limit")
    value = _audit_closed(wire, {1: True, 2: False, 3: False}, fixed64={2})
    require(len(value.bytes(1)) == 32 and value.fixed64(2) > 0 and value.uint(3) > 0,
            "invalid checkpoint writer fence")
    return value


def parse_checkpoint_execution_progress(wire, baseline_count=None):
    require(len(wire) <= 8192, "checkpoint execution receipt exceeds limit")
    value = _audit_closed(wire, {tag: tag in (2, 9, 14) for tag in range(1, 20)}, optional={2})
    phase, copied = value.uint(5), value.uint(4)
    counts = _packed_uints(value.bytes(14))
    choices = (baseline_count,) if baseline_count is not None else (len(CHECKPOINT_BASELINE_LEGACY_NAMES), len(CHECKPOINT_BASELINE_NAMES))
    require(any(value.uint(1) <= count and bool(copied) == (value.uint(1) == count) == (phase > 1)
                and (phase == 1 or len(counts) == count) for count in choices)
            and 1 <= phase <= 23 and copied <= 1
            and len(value.bytes(2)) <= 4096 and (not value.has(9) or 0 < len(value.bytes(9)) <= 164)
            and (not copied or not value.has(2))
            and (phase != 1 or not any((counts, value.uint(10), value.uint(11), value.uint(12), value.uint(13))))
            and (phase == 1 or value.uint(7) > 0),
            "invalid checkpoint execution receipt")
    return value


def check_checkpoint_generation_receipt(key, wire, activation):
    limit = 24 * 1024 if activation else 16 * 1024
    require(len(wire) <= limit, "checkpoint generation receipt exceeds limit")
    fields = {tag: tag in ((1, 2, 3, 6, 7, 8, 9, 10) if activation else (1, 2, 3, 4, 5, 9))
              for tag in range(1, 11 if activation else 12)}
    value = _audit_closed(wire, fields, optional={6} if activation else set())
    name = value.text(1)
    require(name.startswith("c/"), "checkpoint generation has the wrong object kind")
    identity = parse_object_name(name)[1][2][0]
    prefix = b"checkpoint-activation/v1/" if activation else b"checkpoint-shadow/v1/"
    fence = parse_checkpoint_fence(value.bytes(2))
    require(key == prefix + identity and fence.bytes(1) == identity,
            "checkpoint generation identity or fence differs")
    if activation:
        arrays = [_packed_uints(value.bytes(tag)) for tag in (7, 8, 9)]
        phase, count = value.uint(4), len(CHECKPOINT_TABLE_NAMES)
        require(value.bytes(3) == checkpoint_shadow_layout(True) and 1 <= phase <= 4 and value.uint(5) <= count
                and all(len(array) == count for array in arrays) and len(value.bytes(6)) <= 4096
                and (phase < 3 or value.uint(5) == count and not value.has(6)), "invalid activation registry or cursor")
        for source, copied, verified in zip(*arrays):
            require(verified <= copied <= source and (phase < 2 or copied == source)
                    and (phase < 3 or verified == source), "checkpoint activation prefix coverage differs")
        require(parse_checkpoint_execution_progress(value.bytes(10)).uint(5) == 23,
                "activation has incomplete original effects")
    else:
        options = _audit_closed(value.bytes(3), {1: False, 2: False, 3: False})
        require(1 <= options.uint(1) <= 4096 and 65536 <= options.uint(2) <= 40 * 1024 * 1024
                and 1024 * 1024 <= options.uint(3) <= 64 * 1024 * 1024,
                "invalid checkpoint shadow resource bounds")
        baseline_count = {checkpoint_shadow_layout(): len(CHECKPOINT_BASELINE_NAMES),
                          checkpoint_shadow_layout(legacy=True): len(CHECKPOINT_BASELINE_LEGACY_NAMES)}.get(value.bytes(5))
        require(baseline_count is not None and len(_packed_uints(value.bytes(4))) == baseline_count
                and all(value.uint(tag) <= 1 for tag in (6, 7, 8))
                and 1 <= value.uint(10) <= 3 and value.uint(11) < fence.uint(3)
                and (value.uint(10) == 1 or value.uint(7) or value.uint(8)), "invalid checkpoint shadow registry or retirement")
        if value.uint(8):
            require(value.uint(6) and not value.uint(7)
                    and parse_checkpoint_execution_progress(value.bytes(9), baseline_count).uint(5) == 23,
                    "published checkpoint shadow lacks complete original effects")
        else:
            require(not value.bytes(9), "inactive shadow has published progress")
    return fence


def reference_table_generation_layout():
    return table_generation_layout(REFERENCE_TABLE_GENERATION_NAMES)


def table_generation_layout(registry):
    material = bytearray()
    for triple in registry:
        for name in triple:
            raw = name.encode("ascii")
            material.extend(len(raw).to_bytes(4, "big"))
            material.extend(raw)
    return derive_key(LOCAL_TABLE_GENERATION, bytes(material))


def check_reference_table_generation(value, remaining_counts):
    return check_table_generation(value, remaining_counts, REFERENCE_TABLE_GENERATION_NAMES)


def check_table_generation(value, remaining_counts, registry):
    require(set(value.fields) <= set(range(1, 8))
            and all(len(values) == 1 for values in value.fields.values()),
            "unknown or duplicate table generation field")
    generation, layout = value.uint(1), value.bytes(2)
    phase, action, index = value.uint(3), value.uint(4), value.uint(5)
    total, removed = value.uint(6), value.uint(7)
    require(0 < generation <= (1 << 64) - 1 and layout == table_generation_layout(registry)
            and phase in (1, 2) and action in (1, 2)
            and 0 <= index <= len(registry) and len(remaining_counts) == len(registry)
            and 0 <= removed <= total <= (1 << 64) - 1
            and all(count >= 0 for count in remaining_counts)
            and sum(remaining_counts) == total - removed
            and all(count == 0 for count in remaining_counts[:index])
            and ((phase == 1 and index < len(registry))
                 or (phase == 2 and index == len(registry) and removed == total)),
            "invalid table generation registry, cursor or cardinality")


def check_checkpoint_maintenance(key, wire):
    require(len(wire) <= 1024, "checkpoint maintenance receipt exceeds limit")
    value = _audit_closed(wire, {1: True, 2: False, 3: False, 4: False, 5: True, 6: True})
    name = value.text(1)
    require(name.startswith("c/"), "maintenance receipt does not name a checkpoint")
    _, checkpoint = parse_object_name(name)
    require(key == b"checkpoint-maintenance/v1/" + checkpoint[2][0] and value.uint(2) > 0
            and value.uint(3) <= 1 and len(value.bytes(6)) == 32,
            "checkpoint maintenance identity or generation differs")
    source = parse_author_list_messages([Message(value.bytes(5))]) if value.bytes(5) else []
    require(not source or source[0][0] == value.bytes(6), "invalid checkpoint maintenance source")
    return value


def check_reference_repair_tasks(rows):
    generation = rows.get("settings", b"reference-source-generation/v1")
    if generation is not None:
        require(generation.uint(1) > 0, "invalid reference source generation")
    journals = {}
    for key, value in rows.rows("compaction_journal"):
        if key == b"content-expiry-revision/v1":
            require(len(_audit_closed(value.original, {1: True}).bytes(1)) == 16,
                    "invalid content expiry revision")
            continue
        if key == b"checkpoint-local-compaction/v1":
            continue
        if key == b"checkpoint-materialization-last-fence/v1":
            require(_audit_closed(value.original, {1: False}).uint(1) > 0,
                    "invalid checkpoint fence allocation counter")
            continue
        if key == b"checkpoint-materialization-fence/v1":
            parse_checkpoint_fence(value.original)
            continue
        if key.startswith((b"checkpoint-shadow/v1/", b"checkpoint-activation/v1/")):
            check_checkpoint_generation_receipt(key, value.original, key.startswith(b"checkpoint-activation/v1/"))
            continue
        if key == b"checkpoint-activation-tables/v1":
            remaining = []
            for active, staged, retired in CHECKPOINT_TABLE_GENERATION_NAMES:
                require(all(name in rows.database.tables for name in (active, staged, retired)),
                        "checkpoint generation tree is missing")
                remaining.append(sum(1 for _ in rows.database.table(retired)))
            check_table_generation(value, remaining, CHECKPOINT_TABLE_GENERATION_NAMES)
            continue
        if key.startswith(b"checkpoint-maintenance/v1/"):
            check_checkpoint_maintenance(key, value.original)
            continue
        if key.startswith(b"checkpoint-input-build-retirement/v1/"):
            prefix = b"checkpoint-input-build-retirement/v1/"
            require(len(key) == len(prefix) + 40 and int.from_bytes(key[-8:], "big") > 0
                    and _audit_closed(value.original, {1: False}).uint(1) in (1, 2),
                    "invalid checkpoint input build retirement receipt")
            continue
        if key.startswith(b"checkpoint-input-retirement/v1/"):
            require(len(key) == len(b"checkpoint-input-retirement/v1/") + 32
                    and len(value.original) <= 16 * 1024,
                    "invalid checkpoint input retirement receipt")
            receipt = _audit_closed(value.original, {tag: tag in (3, 6) for tag in range(1, 8)})
            progress = _audit_closed(receipt.bytes(3),
                                     {tag: tag in (3, 4, 6, 7, 10) for tag in range(1, 19)},
                                     optional={4, 6, 10})
            require(1 <= receipt.uint(1) <= 4 and receipt.uint(2) > 0
                    and (not receipt.has(6) or 0 < len(receipt.bytes(6)) <= 162)
                    and (receipt.uint(1) == 2 or not receipt.has(6))
                    and progress.uint(1) > 0 and progress.uint(2) == 5
                    and progress.uint(9) == 1 and not progress.bytes(3)
                    and not progress.has(4) and progress.uint(5) == 0
                    and not progress.has(6) and not progress.bytes(7)
                    and progress.uint(8) == 0 and not progress.has(10)
                    and receipt.uint(7) <= progress.uint(12),
                    "invalid checkpoint input retirement progress")
            continue
        if key.startswith(b"checkpoint-input-author/v1/"):
            require(len(key) == len(b"checkpoint-input-author/v1/") + 64
                    and len(value.original) <= 16 * 1024,
                    "invalid checkpoint input author receipt")
            wrapped = _audit_closed(value.original, {1: True})
            author = _audit_closed(wrapped.bytes(1), {1: False, 2: True, 3: False})
            require(len(author.bytes(2)) == 32, "invalid checkpoint input author root")
            continue
        require(key in (b"reference-counts/v1", b"reference-table-generation/v1") and key not in journals,
                "invalid or duplicate metadata repair job identity")
        journals[key] = value
    source = journals.get(b"reference-counts/v1")
    retirement = journals.get(b"reference-table-generation/v1")
    require((source is None) == (retirement is None), "reference copy and table generation presence differs")
    if source is not None:
        check_reference_repair_journal(source)
    remaining = []
    for _, _, name in REFERENCE_TABLE_GENERATION_NAMES:
        exists = name in getattr(rows.database, "tables", {})
        require(retirement is None or exists, "journaled retired generation table is missing")
        remaining.append(sum(1 for _ in rows.database.table(name)) if exists else 0)
    if retirement is not None:
        check_reference_table_generation(retirement, remaining)
    else:
        require(not any(remaining), "retired rows lack a generation journal")
    staged_count = referenced_count = 0
    for key, encoded in rows.database.table("reference_repair_counts"):
        require(len(key) == 32, "invalid staged unit identity")
        staged_count += 1
        referenced_count += bool(unit_index_row(encoded).uint(1))
    for key, encoded in rows.database.table("reference_repair_protection"):
        staged_source = rows.database.get("reference_repair_counts", key)
        require(len(key) == 32 and staged_source is not None
                and 0 < Message(encoded).uint(1) <= unit_index_row(staged_source).uint(1),
                "invalid staged protection count")
    active = source is not None and source.uint(2) != 3
    expected = (source.uint(13), source.uint(9)) if active else (0, 0)
    require((staged_count, referenced_count) == expected, "reference repair staging cardinality differs")


def check_volume_forget_intents(rows):
    """Validate direct local volume-forget messages without a byte wrapper."""
    prefix = b"volume-forget/v1/"
    for key, sealed in rows.database.table("settings"):
        if key.startswith(prefix):
            require(len(key) == len(prefix) + 16, "invalid volume forget identity")
            wire = rows._open_inline("settings", key, sealed)
            require(0 < len(wire) <= 1024 * 1024, "invalid volume forget intent size")
            value = validate_protobuf_profile("LocalVolumeForgetIntent", wire)
            require(value.bytes(2) == key[len(prefix):], "volume forget store identity differs")


def check_policy_candidate_tasks(rows):
    """Stream local scheduler cursors; these hints confer no shared retirement authority."""
    file_prefix = b"policy-candidate-file/v1/"
    version_prefix = b"policy-candidate-version/v1/"
    due_prefix = b"policy-candidate-due/v1/"
    for key, sealed in rows.database.table("settings"):
        if key.startswith(file_prefix):
            require(len(key) == len(file_prefix) + 16 and len(sealed) <= 512,
                    "invalid policy candidate file shape")
            file = key[len(file_prefix):]
            value = Message(rows._open_inline("settings", key, sealed))
            cursor = value.bytes(3)
            require(not cursor or (len(cursor) == len(version_prefix) + 56
                                   and cursor.startswith(version_prefix + file)),
                    "invalid policy candidate file cursor")
            for field in (1, 2, 4, 5, 6):
                require(value.uint(field) <= 0xffffffffffffffff, "policy candidate scalar exceeds uint64")
            if value.has(2):
                require(value.uint(6) > 0, "missing policy candidate queue position")
                due = due_prefix + struct.pack(">QQ", value.uint(2), value.uint(6)) + file
                queued = rows.database.get("settings", due)
                require(queued == b"", "missing or invalid policy candidate deadline")
        elif key.startswith(due_prefix):
            require(len(key) == len(due_prefix) + 32 and len(sealed) <= 64,
                    "invalid policy candidate deadline shape")
            deadline, position = struct.unpack(">QQ", key[len(due_prefix):len(due_prefix) + 16])
            file = key[-16:]
            value = rows.get("settings", file_prefix + file)
            require(value is not None, "missing policy candidate file")
            require(value.has(2) and value.uint(2) == deadline and value.uint(6) == position,
                    "policy candidate deadline differs from file")
            require(sealed == b"", "invalid policy candidate deadline value")
        elif key.startswith(version_prefix):
            require(len(key) == len(version_prefix) + 56 and len(sealed) <= 64,
                    "invalid policy candidate version shape")
            require(sealed == b"", "invalid policy candidate version value")
        elif key == b"policy-candidate-sweep/v1":
            value = Message(rows._open_inline("settings", key, sealed))
            require(not value.has(1) or len(value.bytes(1)) == 16, "invalid policy candidate sweep cursor")
        elif key == b"policy-candidate-queue-position/v1":
            value = Message(rows._open_inline("settings", key, sealed))
            require(value.uint(1) <= 0xffffffffffffffff, "policy candidate queue position exceeds uint64")


def retention_policy_order_key(publication):
    policy = publication.message(1)
    require(policy.uint(3) <= 0xffffffff, "retention policy count exceeds uint32")
    require(all(policy.uint(field) <= MAX_POLICY_DURATION_MS for field in (1, 2, 4, 5, 6)),
            "retention duration exceeds its limit")
    author = device_id_bytes(publication.bytes(2))
    raw = struct.pack(">Q", publication.uint(4)) + author + struct.pack(">Q", publication.uint(3))
    return bytes(value ^ 255 for value in raw)


def check_retention_policy_order(rows, authority_fingerprint=None):
    """Full independent validation; current native lookup only reads the first slot/source."""
    source_count = sum(1 for _ in rows.database.table("retention_policies"))
    order_count = 0
    selected_key, selected, selected_hash = None, None, bytes(32)
    for order, sealed in rows.database.table("retention_policy_order"):
        require(len(order) == 48 and len(sealed) <= 128, "invalid retention policy order slot shape")
        slot = Message(rows._open_inline("retention_policy_order", order, sealed))
        source_key = bytes(value ^ 255 for value in order[8:])
        source = rows.database.get("retention_policies", source_key)
        require(source is not None and len(source) <= 512, "missing or oversized retention policy publication")
        plain = rows._open_inline("retention_policies", source_key, source)
        publication = Message(plain)
        require(retention_policy_order_key(publication) == order, "retention policy order stamp mismatch")
        require(slot.bytes(1) == blake3_hash(plain), "retention policy order publication digest mismatch")
        order_count += 1
        if selected_key is None or order < selected_key:
            selected_key, selected, selected_hash = order, publication.message(1), blake3_hash(plain)
    require(order_count == source_count, "retention policy order slots are incomplete")
    original_count = (
        sum(1 for _ in rows.database.table("index_events"))
        + sum(1 for _ in rows.database.table("authority_inputs"))
    )
    check_retention_policy_winner(rows, rows.database.get("settings", b"retention-policy-winner/v1"), source_count, selected_key, authority_fingerprint, original_count, selected_hash)
    return selected


def check_retention_policy_winner(rows, encoded, count, selected_key, authority_fingerprint, original_count, publication_hash):
    if count == 0 and original_count == 0 and encoded is None:
        require(selected_key is None, "unexpected empty-policy ordering key")
        return
    require(encoded is not None and len(encoded) <= 256, "missing or oversized policy winner certificate")
    winner = Message(encoded)
    require(winner.uint(1) == count and len(winner.bytes(2)) == (48 if count else 0)
            and winner.bytes(2) == (selected_key or b"") and len(winner.bytes(3)) == 32,
            "policy winner count or key differs")
    require(authority_fingerprint is not None and len(authority_fingerprint) == 32
            and winner.bytes(4) == authority_fingerprint, "policy winner authority sources differ")
    require(winner.uint(5) == original_count, "policy winner original input generation differs")
    payload = struct.pack(">Q", count) + (selected_key or b"") + authority_fingerprint + struct.pack(">Q", original_count) + publication_hash
    require(hmac.compare_digest(winner.bytes(3), rows.lookup(RETENTION_ORDER_WINNER, payload)),
            "policy winner authentication failed")


def policy_authority_commitment(sources, finality_head=None):
    """Canonical verified source positions and complete carrying-segment hashes."""
    payload = bytearray(struct.pack(">I", len(sources)))
    for position, source_hash in sorted(sources.items()):
        require(len(position) == 44 and len(source_hash) == 32, "invalid policy authority source")
        payload.extend(position)
        payload.extend(source_hash)
    if finality_head is not None:
        require(len(finality_head) == 32, "invalid policy authority finality head")
        payload.append(1)
        payload.extend(finality_head)
    return derive_key(LOCAL_POLICY_AUTHORITY, bytes(payload))


def retirement_input(rows, owner, location, archived=False):
    require(location is not None, "retirement input location is missing")
    file_id = location.bytes(1)
    if location.uint(3):
        entry = rows.get("entries", file_id)
        require(entry is not None, "retirement current input is missing")
        original = rows.current_input(entry)
    else:
        original = rows.get("versions", file_id + owner)
        require(original is not None, "retirement historical input is missing")
    if archived and location.uint(4):
        source = rows.get("versions", file_id + owner + b"\x01")
        require(source is not None, "retirement archival input slot is missing")
        if not source.bytes(5):
            source.fields[5] = original.fields.get(5, [])
        original = source
    version = StoredVersion(original, owner, file_id=file_id)
    require(version.file_id == file_id, "retirement input owner mismatch")
    return version


def check_retirement_input(rows, owner, location, scan, archived=False):
    parents, units, complete = scan.uint(1), scan.uint(2), scan.uint(3)
    require(complete in (0, 1), "invalid retirement input completion")
    if location is None or (not archived and not location.uint(2)):
        require(not parents and not units and complete, "inactive retirement input cursor")
        return
    version = retirement_input(rows, owner, location, archived)
    body_units = version.content.units if version.content is not None else []
    require(parents <= len(version.parents) and units <= len(body_units)
            and (not units or parents == len(version.parents))
            and (not complete or (parents == len(version.parents) and units == len(body_units))),
            "retirement input cursor out of range")
    for parent in version.parents[:parents]:
        require(rows.get("version_children", parent + owner) is not None,
                "retirement input parent cursor is missing")
    for ordinal, unit in enumerate(body_units[:units]):
        row = rows.get("unit_refs", unit.id + b"\x01" + owner + struct.pack(">I", ordinal))
        expected = bool(location.uint(7)) or (location.has(9) and ordinal >= location.uint(9))
        require((row is not None) == expected and (row is None or row.uint(1) == 1),
                "retirement input occurrence cursor mismatch")


def check_retirement_protection(rows, target, device, value):
    location = rows.get("version_locations", target)
    phase, count = value.uint(1), value.uint(3)
    last, current = value.bytes(4), value.bytes(5)
    require(phase in (1, 2, 3) and value.uint(7) in (0, 1)
            and len(last) in (0, 32) and len(current) in (0, 32)
            and bool(count) == bool(last)
            and value.has(2) == (location is not None)
            and (location is None or value.uint(2) == location.uint(5))
            and (not value.has(2) or count <= value.uint(2)), "invalid retirement protection cursor")
    require((phase != 1 or (value.has(6) and not current and not value.has(8) and count == 0 and not value.uint(7)))
            and (phase != 2 or (bool(current) == value.has(8) and (current or not value.has(6))
                               and (not current or bool(value.message(8).uint(3)) == value.has(6))))
            and (phase != 3 or (not current and not value.has(6) and not value.has(8)))
            and (not current or ((not last or last < current) and (not value.has(2) or count < value.uint(2))))
            and (phase != 3 or value.uint(7) or not value.has(2) or count == value.uint(2)),
            "retirement protection phase mismatch")
    if last:
        require(rows.get("version_children", target + last) is not None, "retirement protection child cursor is missing")
    owner, owner_location = target, location
    if current:
        require(rows.get("version_children", target + current) is not None, "retirement protection current child is missing")
        owner, owner_location = current, rows.get("version_locations", current)
        require(owner_location is not None, "retirement protection child input is missing")
        check_retirement_input(rows, current, owner_location, value.message(8), archived=True)
        require(target in retirement_input(rows, current, owner_location, archived=True).parents,
                "retirement protection child parents mismatch")
    if value.has(6):
        scan = value.message(6)
        expected, processed, after = scan.uint(1), scan.uint(2), scan.bytes(3)
        require(owner_location is not None and owner_location.uint(2) == 1
                and expected == owner_location.uint(6) and processed <= expected
                and len(after) in (0, 12) and bool(processed) == bool(after),
                "invalid retirement unpublished cursor")
        if after:
            sequence, ordinal = int.from_bytes(after[:8], "big"), int.from_bytes(after[8:], "big")
            require(sequence > 0 and ordinal < (31 * 1024 * 1024) // 16
                    and rows.get("unpublished_protection", owner + after) is not None,
                    "retirement unpublished cursor source is missing")
            source = rows.get("unpublished_versions", after)
            require(source is not None and source.uint(2) == 1, "retirement unpublished original is missing")
            original = StoredVersion(source.message(1), owner, file_id=owner_location.bytes(1))
            header = rows.get("unpublished_versions", after[:8])
            require(original.device == device and original.seq == sequence and original.ordinal == ordinal
                    and header is not None and 1 <= header.uint(1) <= 512
                    and rows.database.get("unpublished", after[:8]) is not None,
                    "retirement unpublished original position mismatch")
    return phase == 3, bool(value.uint(7))


def check_retirement_evaluation(rows, target, value):
    work_key = value.bytes(1)
    require(len(target) == 32 and len(work_key) in (41, 73)
            and len(value.bytes(3)) == 32 and len(value.bytes(7)) in (0, 32)
            and bool(value.uint(6)) == bool(value.bytes(7))
            and value.uint(8) in (0, 1), "invalid retirement evaluation")
    require(value.has(10), "retirement protection state is missing")
    complete, protected = check_retirement_protection(rows, target, value.bytes(3), value.message(10))
    require((complete and bool(value.uint(8)) == protected)
            or (not complete and not value.uint(6) and not value.has(9) and not value.uint(8)),
            "retirement evaluation protection phase mismatch")
    work = rows.get("retirement_work", work_key)
    location = rows.get("version_locations", target)
    require(value.has(11) and value.uint(12) in (0, 1), "retirement input state is missing")
    check_retirement_input(rows, target, location, value.message(11))
    require((value.message(11).uint(3) or (not value.uint(6) and not value.has(9) and not value.uint(12)))
            and (not value.uint(12) or (complete and value.uint(5) == value.uint(6))),
            "retirement input/source phase mismatch")
    require(work is not None and work.uint(1) == value.uint(2), "retirement evaluation work mismatch")
    proposal = rows.get("retirements", work_key[8:40])
    require(proposal is not None and digest(proposal.message(1)) == work_key[8:40],
            "retirement evaluation proposal is missing")
    targets = [digest(item) for item in proposal.repeated_messages(2)]
    phase = work_key[40]
    require((len(work_key) == 73 and phase == 2 and work_key[41:] == target
             and value.uint(2) == 0 and target in targets)
            or (len(work_key) == 41 and phase in (0, 1) and value.uint(2) < len(targets)
                and targets[value.uint(2)] == target), "retirement evaluation target mismatch")
    timing = proposal.message(9) if proposal.has(9) else None
    effect = min((1 << 64) - 1, proposal.uint(4) + (timing.uint(3) if timing else proposal.uint(5)))
    local_drop = min((1 << 64) - 1, effect + (timing.uint(4) if timing else DAY_MS))
    due = 0 if phase == 2 else (effect if phase == 0 else local_drop)
    require(int.from_bytes(work_key[:8], "big") == due and due <= value.uint(4),
            "retirement evaluation deadline mismatch")
    observation = rows.get("settings", RETIREMENT_OBSERVED_SETTING.encode())
    require(value.uint(4) <= (observation.uint(1) if observation is not None else 0),
            "retirement evaluation observation mismatch")
    require(value.has(5) == (location is not None)
            and (location is None or value.uint(5) == location.uint(8))
            and (not value.has(5) or value.uint(6) <= value.uint(5)), "retirement evaluation source mismatch")
    if value.bytes(7):
        require(rows.get("retirement_targets", target + value.bytes(7)) is not None,
                "retirement evaluation cursor edge is missing")
    if value.has(9):
        candidate = Message(value.bytes(9))
        require(not value.uint(8) and candidate.uint(1) <= value.uint(4)
                and candidate.uint(1) <= candidate.uint(2) <= candidate.uint(3),
                "invalid retirement evaluation candidate")


def check_release_owner(rows, target, location):
    value = rows.get("retirement_evaluation", target)
    require(value is not None, "retired suffix evaluation is missing")
    check_retirement_evaluation(rows, target, value)
    retired = rows.get("retired_versions", target)
    require(value.uint(12) == 1 and not value.uint(8) and value.has(9)
            and retired is not None, "retired suffix source fence is incomplete")
    candidate = Message(value.bytes(9))
    require(value.uint(4) >= candidate.uint(2)
            and all(candidate.uint(n) == retired.uint(n) for n in (1, 2, 3)),
            "retired suffix projection mismatch")


def register_local_manifest_pages(rows):
    """Pages this vault keeps: a kind byte, whether a segment carries it (0
    only for local rows, 1 published) and the canonical page. A version read from a segment resolves only through
    published pages; unpublished ones serve local rows alone."""
    for key, sealed in rows.database.table("manifest_pages"):
        value = rows.open("manifest_pages", key, sealed)
        require(len(value) > 2 and value[0] in (1, 2) and value[1] in (0, 1),
                "invalid local manifest page")
        origin = "local" if value[1] == 0 else "published"
        require(register_manifest_page(2 + value[0], value[2:], origin) == key,
                "local manifest page key differs from its digest")


def pending_body_content_bytes(body):
    record = Message(body)
    if record.has(2):
        return record.message(2).uint(3)
    if not record.has(1):
        return 0
    version = Message(record.bytes(1))
    if not version.has(16):
        return 0
    # The charge is an upper bound of each unit's stored copy: its plaintext
    # plus a 24-byte nonce and a 16-byte tag, whatever scheme the copy uses.
    # A content root resolves through pages queued earlier or held locally.
    units = ContentBody(version.message(16)).units
    return sum(unit.plain_length + UNIT_NONCE_TAG_BYTES for unit in units)


def pending_index_record_length(body_length, commit_epoch_ms):
    """Size of one Format-1 IndexRecord{body=1, committed_epoch_ms=2} including its repeated-field framing."""
    length = 1 + len(_audit_varint(body_length)) + body_length
    if commit_epoch_ms:
        length += 1 + len(_audit_varint(commit_epoch_ms))
    return 1 + len(_audit_varint(length)) + length


def check_pending_publication(rows, own_device):
    resume_key = b"pending-publication-resume/v1"
    sealed_resume = rows.database.get("settings", resume_key)
    resume_id = 0
    if sealed_resume is not None:
        resume = rows.open("settings", resume_key, sealed_resume)
        require(len(resume) == 8, "invalid pending scheduling hint")
        resume_id = struct.unpack(">Q", resume)[0]
    if rows.database.get("settings", b"pending-publication/v1") is None:
        require(next(iter(rows.database.table("pending")), None) is None,
                "pending originals have no tail state")
        require(resume_id == 0, "pending scheduling hint has no tail state")
        return None
    state = inline_local_row(rows, "settings", b"pending-publication/v1")
    count = state.uint(5) if state is not None else 0
    require(count <= (31 * 1024 * 1024) // 16, "pending tail exceeds its byte-derived record limit")
    require(resume_id == (state.fixed64(1) if count else 0),
            "pending scheduling hint differs from its tail")
    if count:
        first, last, sequence = state.fixed64(1), state.fixed64(2), state.uint(3)
        require(first > 0 and last - first + 1 == count and sequence > 0
                and len(state.bytes(4)) == 32 and 0 < state.uint(6) <= 31 * 1024 * 1024
                and state.uint(7) <= state.uint(8), "invalid pending tail state")
        frontier = rows.database.get("seen_frontier", own_device)
        require(sequence == (Message(frontier).uint(1) if frontier is not None else 0) + 1,
                "pending tail does not follow the local frontier")
    elif state is not None:
        require(state.fixed64(1) == 0 and state.uint(3) == 0 and not state.bytes(4)
                and all(state.uint(n) == 0 for n in (6, 7, 8, 9)), "invalid empty pending tail")
    scanned, payload_length, oldest, latest, referenced_content = 0, 0, None, 0, 0
    for key, sealed in rows.database.table("pending"):
        require(scanned < count and key == struct.pack(">Q", state.fixed64(1) + scanned),
                "pending identity or cardinality differs")
        row = Message(rows.open("pending", key, sealed))
        body = row.bytes(1)
        require(body and len(body) <= 8 * 1024 * 1024
                and set(Message(body).fields) in ({1}, {96}, {2}, {3}, {4}),
                "invalid pending original")
        for tag in set(Message(body).fields) & {3, 4}:
            register_manifest_page(tag, Message(body).bytes(tag))
        referenced_content += pending_body_content_bytes(body)
        instant = row.uint(2)
        payload_length += pending_index_record_length(len(body), instant)
        oldest = instant if oldest is None else min(oldest, instant)
        latest = max(latest, instant)
        scanned += 1
    require(scanned == count, "pending originals are incomplete")
    if count:
        require(payload_length == state.uint(6) and oldest == state.uint(7) and latest == state.uint(8)
                and referenced_content == state.uint(9),
                "pending payload length or commit times differ")
    return state


class Vault:
    def __init__(self, path, password=None, recovery_key=None, source_id=None, unlock_key=None):
        global ACCEPTED_SEGMENTS
        ACCEPTED_SEGMENTS = None
        self.path = path
        self.database = open_database(os.path.join(path, "metadata.redb"))
        require_schema(self.database, DATABASE_SCHEMA)
        require(all(name in self.database.tables for name in ("local_value_pages", "segment_hashes", "entry_sources", "author_index", "authority_inputs", "retirement_due", "retirement_targets", "retirement_work", "retirement_evaluation", "version_children", "unpublished_versions", "unpublished_protection", "retired_units", "cache_discard", "unit_index", "compaction_journal", "packs", "pack_ids", "pack_slots", "reference_repair_counts", "reference_repair_protection", "retention_policy_order", "bootstrap_sources", "authority_segments", "authority_map")), "required source/deadline/work/parent/publication/fence/cache index table is missing")
        policy = self.database.get("settings", UNLOCK_POLICY_SETTING.encode("ascii"))
        if policy is not None:
            require(len(policy) <= 1024, "unlock policy exceeds its size limit")
            validate_protobuf_profile("LocalUnlockPolicy", policy)
        check_cache_markers(self.database)
        source_name = source_id.encode("ascii") if source_id is not None else (b"recovery" if recovery_key is not None else b"password")
        wrapped = self.database.get("unlock_sources", source_name)
        require(wrapped is not None, "requested unlock source is missing")
        require(len(wrapped) <= 64 * 1024, "unlock wrap exceeds its size limit")
        wrapped = validate_protobuf_profile("LocalUnlockSource", wrapped)
        if source_id is not None:
            require(wrapped.has(3) and not wrapped.has(1) and not wrapped.has(2), "invalid symmetric unlock source")
            symmetric = wrapped.message(3)
            algorithm, nonce, ciphertext = aead_ciphertext(symmetric.message(1))
            require(len(unlock_key) == 32 and unlock_key != bytes(32), "invalid unlock key")
            require(algorithm == AEAD_XCHACHA20POLY1305 and 16 <= len(ciphertext) <= 4096, "invalid symmetric wrap framing")
            aad = LOCAL_UNLOCK_SOURCE.encode() + b"\0" + struct.pack(">II", 1, len(source_name)) + source_name
            seed, local_key = local_secrets(aead_open(algorithm, unlock_key, nonce, ciphertext, aad))
        elif recovery_key is not None:
            require(wrapped.has(2) and not wrapped.has(1) and not wrapped.has(3), "invalid recovery source")
            recovery = wrapped.message(2)
            recipient = recovery.message(1)
            wrap = recovery.message(2)
            seed, local_key = unlock_with_recovery_key(wrap.original, recipient_key(recipient), recovery_key)
        else:
            require(wrapped.has(1) and not wrapped.has(2) and not wrapped.has(3), "invalid password source")
            seed, local_key = unlock_with_password(wrapped.message(1).original, password)
        self.rows = LocalRows(self.database, local_key)
        # 6.8: local-only units are named with a key derived from this one.
        self.local_key = local_key
        require("pending" in self.database.tables, "required pending table is missing")
        for device, encoded in self.database.table("seen_frontier"):
            frontier = Message(encoded)
            sequence = frontier.uint(1)
            require(len(device) == 32 and len(frontier.bytes(2)) == 32
                    and frontier.uint(3) <= sequence
                    and self.database.get("segment_hashes", device + struct.pack(">Q", sequence)) == frontier.bytes(2),
                    "local frontier identity mismatch")
        for target, value in self.rows.rows("retirement_evaluation"):
            check_retirement_evaluation(self.rows, target, value)
        identity = self.rows.get("identity", b"device")
        require(identity is not None and identity.bytes(3) == seed, "local identity mismatch")
        self.vault_id = identity.bytes(1)
        self.genesis_epoch = digest(identity.message(5))
        self.own_device = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        register_local_manifest_pages(self.rows)
        self.pending = check_pending_publication(self.rows, self.own_device)
        # 5.2 Epoch keys: every epoch key, including genesis K_0, is bound by derivation.
        self.epoch_keys = {}
        for epoch, row in self.rows.rows("epoch_keys"):
            key = row.bytes(2)
            require(len(key) == 32 and digest(row.message(1)) == epoch, "invalid epoch key row")
            require(derive_key(EPOCH_IDENTITY, key) == epoch, "epoch key mismatch")
            self.epoch_keys[epoch] = key
        require(self.genesis_epoch in self.epoch_keys, "the genesis epoch key is missing")
        self.rows.epoch_index_keys = self.index_keys()
        check_retention_policy_order(self.rows, self.policy_authority_fingerprint())
        check_volume_forget_intents(self.rows)
        check_policy_candidate_tasks(self.rows)
        check_reference_repair_tasks(self.rows)
        check_pack_registry(self.rows)
        self.check_source_clocks()
        self.check_authority_archive()
        self.cas = Cas(path, self.rows, self.own_device)

    def master_key(self):
        key = self.epoch_keys.get(self.genesis_epoch)
        require(key is not None, "the genesis epoch key is missing")
        return key

    def check_source_clocks(self):
        """Compare causal and permission clocks with signed originals and exact parents."""
        prefix, tip_prefix = b"source-clock/v1/", b"proof-source-tip/v1/"
        keys = self.index_keys()
        anchor = self.rows.get("identity", b"device").message(2)
        genesis_device, genesis_hash = device_id_bytes(anchor.bytes(2)), digest(anchor.message(3))

        def cached(device, seq, expected_hash):
            position = device + struct.pack(">Q", seq)
            value = self.rows.get("settings", prefix + position)
            require(value is not None and value.bytes(1) == expected_hash, "source clock identity is missing or differs")
            permanent = self.database.get("segment_hashes", position)
            proof = self.database.get("bootstrap_sources", position) if permanent is None else None
            require(permanent == expected_hash or (permanent is None and proof is not None
                    and blake3_hash(proof) == expected_hash), "source clock original position differs")
            base = digest(value.message(2)) if value.has(2) else b""
            verify_source_base_position(base, device, seq, expected_hash, genesis_device, genesis_hash)
            frontier = parse_author_list_messages(value.repeated_messages(3), MAX_VAULT_AUTHORS)
            require(value.has(4), "source authority context is missing")
            context, carries = parse_authority_context(value.bytes(4))
            validate_authority_context((device, seq, expected_hash), context, carries, frontier)
            return frontier, context, carries, base

        proof_tips = {}
        for table in ("segments", "bootstrap_sources", "authority_segments"):
            for position, encoded in self.database.table(table):
                wire = encoded
                source = open_segment(wire, keys)
                verify_source_base(source, wire, self.vault_id, genesis_device, genesis_hash)
                identity = blake3_hash(wire)
                require(position == source.device + struct.pack(">Q", source.seq), "source clock carrier position differs")
                parents = list(source.listed)
                if source.seq > 1:
                    parents.append((source.device, source.seq - 1, source.prev))
                parents_present = all(
                    self.database.get("segment_hashes", p[0] + struct.pack(">Q", p[1])) is not None
                    or self.database.get("bootstrap_sources", p[0] + struct.pack(">Q", p[1])) is not None
                    for p in parents
                )
                if table == "segments" or parents_present:
                    complete = {author: (seq, hash_value) for author, seq, hash_value in source.author_list}
                    _, own_previous, dependencies = source.authority_context
                    covering = {tip[0]: tip for tip in dependencies}
                    if own_previous is not None:
                        covering[source.device] = own_previous
                    for parent in parents:
                        past, context, carries, _ = cached(*parent)
                        for author, seq, hash_value in [parent] + past:
                            at = complete.get(author)
                            require(at is not None and (at[0] > seq or at == (seq, hash_value)),
                                    "source clock does not cover a parent's complete past")
                        for tip in authority_after(parent, context, carries):
                            at = covering.get(tip[0])
                            require(at is not None and (at[1] > tip[1] and at[2] > tip[2] or at == tip),
                                    "source authority context does not cover a parent's tips")
                own_clock = cached(source.device, source.seq, identity)
                require(source.author_list == own_clock[0],
                        "source clock does not equal its complete signed parent union")
                require(source.authority_context == own_clock[1]
                        and source.carries_authority == own_clock[2], "source authority context differs from its authenticated parents")
                require(source.base_anchor == own_clock[3], "source base differs from its authenticated clock")
                if table == "bootstrap_sources":
                    previous = proof_tips.get(source.device)
                    if previous is None or previous[0] < source.seq:
                        proof_tips[source.device] = source.seq, identity
        observed = {}
        for key, value in self.rows.rows_with_prefix("settings", tip_prefix):
            author = device_id_bytes(value.bytes(1))
            require(key == tip_prefix + author and value.uint(2) > 0, "proof source tip key differs")
            observed[author] = value.uint(2), digest(value.message(3))
        require(observed == proof_tips, "proof source tip directory differs from its archive")

    def check_authority_archive(self):
        keys, originals, expected = self.index_keys(), {}, {}
        for position, encoded in self.database.table("authority_segments"):
            wire = encoded
            source = open_segment(wire, keys)
            require(source.vault_id == self.vault_id and position == source.device + struct.pack(">Q", source.seq), "permanent permission original position differs")
            originals[position] = wire
            if source.carries_authority:
                key = source.device + struct.pack(">Q", source.authority_context[0])
                require(key not in expected, "permanent permission counter fork")
                expected[key] = source, wire
        mappings = set()
        for key, sealed in self.database.table("authority_map"):
            require(key in expected, "permission counter has no original")
            source, wire = expected[key]
            verify_authority_mapping(key, self.rows.open("authority_map", key, sealed), source, wire)
            mappings.add(key)
        require(mappings == set(expected), "permanent permission counter mapping is incomplete")
        for table in ("segments", "bootstrap_sources"):
            for position, encoded in self.database.table(table):
                wire = encoded
                source = open_segment(wire, keys)
                frontier = self.database.get("seen_frontier", source.device)
                applied = frontier is not None and Message(frontier).uint(3) >= source.seq
                if source.carries_authority and (table == "bootstrap_sources" or applied):
                    require(originals.get(position) == wire, "verified permission source is absent from permanent archive")
        anchor = self.rows.get("identity", b"device").message(2)
        verify_sparse_authority(list(originals.values()), keys, self.vault_id, device_id_bytes(anchor.bytes(2)),
                                digest(anchor.message(3)), self.master_key())

    def policy_authority_fingerprint(self):
        """Reconstruct the expected source set independently of policy projections."""
        sources, bootstrap = {}, {}
        keys = self.index_keys()
        authority_variants = {16, 17, 19, 20, 32, 33, 34, 48, 49, 50, 51, 64}

        def carrier(wire):
            segment = open_segment(wire, keys)
            require(segment.vault_id == self.vault_id, "policy authority vault mismatch")
            return segment, blake3_hash(wire)

        for _, encoded in self.database.table("authority_segments"):
            wire = encoded
            segment, source_hash = carrier(wire)
            position = segment.device + struct.pack(">Q", segment.seq)
            require(position not in bootstrap or bootstrap[position] == wire, "policy authority fork")
            bootstrap[position] = wire
            for ordinal, record in enumerate(segment.records):
                if set(Message(record).fields) & authority_variants:
                    sources[position + struct.pack(">I", ordinal)] = source_hash
        for position, event in self.rows.rows("authority_inputs"):
            device, sequence, ordinal = device_id_bytes(event.bytes(2)), event.uint(3), event.uint(5)
            require(position == device + struct.pack(">QI", sequence, ordinal), "policy authority input position mismatch")
            body = event.bytes(1)
            variants = set(Message(body).fields) & KNOWN_RECORD_KINDS
            require(len(variants) == 1 and variants <= authority_variants | {18, 65},
                    f"invalid policy authority input: {sorted(variants)}")
            if variants <= {18, 65}:
                continue
            frontier = self.database.get("seen_frontier", device)
            require(frontier is not None, "policy authority frontier missing")
            if sequence > Message(frontier).uint(3):
                continue
            native = self.database.get("segments", position[:40]) or self.database.get("authority_segments", position[:40])
            wire = native if native is not None else bootstrap.get(position[:40])
            require(wire is not None, "policy authority carrier missing")
            segment, source_hash = carrier(wire)
            require(segment.device == device and segment.seq == sequence
                    and ordinal < len(segment.records) and segment.records[ordinal] == body
                    and segment.record_commits[ordinal] == event.uint(4), "policy authority original differs")
            encoded_meta = self.database.get("segment_meta", position[:40])
            require(encoded_meta is not None, "policy authority metadata missing")
            meta = Message(encoded_meta)
            require(meta.uint(8) in ORIGINAL_FORMATS and digest(meta.message(3)) == source_hash
                    and self.database.get("segment_hashes", position[:40]) == source_hash,
                    "policy authority carrying hash differs")
            sources[position] = source_hash
        finality_head = None
        if "anchor_head" in self.database.tables:
            head_row = self.rows.get("anchor_head", b"head")
            if head_row is not None:
                finality_head = digest(head_row.message(2))
        return self.rows.lookup(RETENTION_AUTHORITY_SOURCE, policy_authority_commitment(sources, finality_head))

    # 7. Current files, selected inline; only noncurrent inputs are in history.
    def version(self, version_id):
        location = self.rows.get("version_locations", version_id)
        require(location is not None and location.uint(2) == 1, "an active version is missing")
        file_id = location.bytes(1)
        require(len(file_id) == 16, "invalid version owner")
        if location.uint(3):
            entry = self.rows.get("entries", file_id)
            require(entry is not None, "a current entry is missing")
            row = self.rows.current_input(entry)
        else:
            row = self.rows.get("versions", file_id + version_id)
            require(row is not None, "a historical input is missing")
        version = self._check_source(StoredVersion(row, version_id, master_key=self.master_key(), file_id=file_id))
        require(version.file_id == file_id, "version owner mismatch")
        return self._check_shared(version, location)

    def _check_shared(self, version, location):
        require(location is not None and location.uint(2) == 1
                and location.bytes(1) == version.file_id, "shared owner location mismatch")
        held = location.uint(7)
        require(held in (0, 1) and (version.content is not None or not held), "invalid shared held flag")
        if location.has(9):
            require(not held and not location.uint(3) and version.content is not None
                    and location.uint(9) < len(version.content.units), "invalid retired occurrence suffix")
            check_release_owner(self.rows, version.id, location)
        self._check_retirement_sources(version, location)
        if location.has(10):
            self._check_comparison_source(version, location.message(10))
        if version.content is not None:
            for ordinal, unit in enumerate(version.content.units):
                key = unit.id + b"\x01" + version.id + struct.pack(">I", ordinal)
                row = self.rows.get("unit_refs", key)
                expected = bool(held) or (location.has(9) and ordinal >= location.uint(9))
                require((row is not None) == expected, "shared held occurrences are incomplete")
                if row is not None:
                    require(row.uint(1) == 1, "invalid shared occurrence kind")
        return version

    def _check_comparison_source(self, version, value):
        """Check a comparison hint without changing the retained replay witness."""
        epoch, device = value.bytes(1), value.bytes(2)
        seq, time_ms, ordinal = value.uint(3), value.uint(4), value.uint(5)
        require(len(epoch) == len(device) == 32 and 0 < seq <= 0xffffffffffffffff
                and ordinal <= 0xffffffff, "invalid comparison source")
        comparison = time_ms, device, seq, ordinal
        require(comparison < (version.time_ms, version.device, version.seq, version.ordinal),
                "nonminimal comparison source")
        position = device + struct.pack(">Q", seq)
        contribution = position + struct.pack(">I", ordinal) + b"\x01" + version.file_id + version.id
        hint = self.database.get("author_index", contribution)
        require(hint in (None, b""), "comparison contribution is malformed")
        if (self.pending is not None and self.pending.uint(5) and device == self.own_device
                and seq == self.pending.uint(3)):
            require(ordinal < self.pending.uint(5), "comparison pending position differs")
            row = self.rows.get("pending", struct.pack(">Q", self.pending.fixed64(1) + ordinal))
            require(row is not None and row.uint(2) == time_ms and epoch == self.pending.bytes(4),
                    "comparison pending facts differ")
            original = row.bytes(1)
        else:
            wire = next((self.database.get(table, position) for table in
                         ("segments", "bootstrap_sources", "authority_segments")
                         if self.database.get(table, position) is not None), None)
            if wire is None:
                wire = self.cas.archived_original(device, seq)
            if wire is not None:
                source = open_segment(wire, self.index_keys())
                require(source.device == device and source.seq == seq and source.epoch == epoch
                        and ordinal < len(source.records) and source.record_commits[ordinal] == time_ms,
                        "comparison signed facts differ")
                original = source.records[ordinal]
            else:
                _, saved_epoch, original, saved_time, _ = checkpoint_carrier(
                    self.rows, position, ordinal)
                require(saved_epoch == epoch and saved_time == time_ms,
                        "comparison retained facts differ")
        witness = StoredVersion.__new__(StoredVersion)
        witness.epoch, witness.device, witness.seq = epoch, device, seq
        witness.time_ms, witness.ordinal, witness.original_record = time_ms, ordinal, original
        witness.parse_record(version.id, master_key=self.master_key(), file_id=version.file_id)
        if hint is None:
            self._require_pool_version_hint(witness)
        require(witness.original_body == version.original_body, "comparison version body differs")
        self.verify_carrier(witness)
        version.comparison_source = comparison

    def _check_retirement_sources(self, version, location):
        count = 0
        for key, _ in self.rows.rows_with_prefix("retirement_targets", version.id):
            require(len(key) == 64, "invalid retirement target edge")
            proposal_id = key[32:]
            proposal = self.rows.get("retirements", proposal_id)
            require(proposal is not None and digest(proposal.message(1)) == proposal_id
                    and any(digest(target) == version.id for target in proposal.repeated_messages(2)),
                    "retirement target edge disagrees with its proposal")
            count += 1
        require(count == location.uint(8), "retirement target sources are incomplete")

    def _require_pool_version_hint(self, version):
        position = version.device + struct.pack(">Q", version.seq)
        source_hash, epoch, body, time, eligible = checkpoint_carrier(self.rows, position, version.ordinal)
        require(eligible and source_hash == self.database.get("segment_hashes", position)
                and (epoch, body, time) == (version.epoch, version.original_record, version.time_ms),
                "version source contribution differs from its pooled original")

    def _check_source(self, version):
        position = version.device + struct.pack(">Q", version.seq)
        contribution = position + struct.pack(">I", version.ordinal) + b"\x01" + version.file_id + version.id
        hint = self.database.get("author_index", contribution)
        require(hint in (None, b""), "version source contribution is malformed")
        if hint is None:
            self._require_pool_version_hint(version)
        if not self._pending_source(version):
            require(len(self.database.get("segment_hashes", position) or b"") == 32, "version source hash is missing or malformed")
        for parent in version.parents:
            require(self.rows.get("version_children", parent + version.id) is not None, "version parent edge is missing")
        return version

    def namespace(self, kind):
        """Group individual authenticated contenders after verifying both lookup keys."""
        groups = {}
        for key, row in self.rows.rows("namespace"):
            require(len(key) == 80 and row.uint(2) in (1, 2), "invalid namespace contender")
            name = row.text(1)
            require(name and "/" not in name and name not in (".", ".."), "invalid namespace name")
            if key[:32] == self.rows.lookup(LOOKUP_DIRECTORY, b""):
                parent = ""
            else:
                parent_row = self.rows.get("directory_paths", key[:32])
                require(parent_row is not None, "namespace parent is missing")
                parent = parent_row.text(1)
                require(self.rows.lookup(LOOKUP_DIRECTORY, parent.encode()) == key[:32], "parent lookup mismatch")
            require(self.rows.lookup(LOOKUP_CHILD, parent.encode() + b"\0" + name.encode()) == key[32:64],
                    "namespace child lookup mismatch")
            path = parent + "/" + name if parent else name
            entry = self.rows.get("entries", key[64:])
            require(entry is not None and entry.uint(1) == row.uint(2), "namespace entry mismatch")
            version = self._check_source(StoredVersion(self.rows.current_input(entry), master_key=self.master_key()))
            check_current_entry_kind(entry, version)
            self._check_shared(version, self.rows.get("version_locations", version.id))
            materialized = entry.text(4) if entry.has(4) else version.path
            require(version.file_id == key[64:] and materialized == path and not version.is_tombstone,
                    "namespace projection mismatch")
            require(version.is_directory == (row.uint(2) == 2), "namespace kind mismatch")
            if row.uint(2) == kind:
                groups.setdefault(path, []).append(version)
        return groups

    def local_entries(self):
        entries = []
        for key, row in self.rows.rows("local_entries"):
            entry = LocalStored(row)
            require(key == entry.file_id, "local entry identity differs from its row key")
            check_export_layout([entry.path], [])
            path_key = self.rows.lookup(LOOKUP_PATH, entry.path.encode("utf-8"))
            reference = self.rows.get("local_paths", path_key)
            require(reference is not None and reference.bytes(1) == entry.file_id,
                    "local path index differs from its entry")
            entries.append(entry)
        require(len({entry.path for entry in entries}) == len(entries), "duplicate local path")
        return entries

    def current_files(self):
        """(path, shown version, number of path contenders), sorted by path."""
        shared = [(path, select_current(versions, self.happened_before, self.version_index_expired), len(versions))
                  for path, versions in sorted(self.namespace(1).items())]
        return sorted(shared + [(entry.path, entry, 1) for entry in self.local_entries() if entry.kind == 1],
                      key=lambda item: item[0])

    def current_objects(self):
        """Authenticated current OBJECT entries, in FileId order."""
        objects = []
        for file_id, entry in self.rows.rows("entries"):
            require(entry.uint(1) in (1, 2, 3), "invalid current entry kind")
            if entry.uint(1) != 3:
                continue
            version = self._check_source(StoredVersion(self.rows.current_input(entry), master_key=self.master_key()))
            check_current_entry_kind(entry, version)
            self._check_shared(version, self.rows.get("version_locations", version.id))
            require(version.file_id == file_id and version.namespace_kind == 2
                    and not version.is_directory and not entry.text(4), "object entry projection mismatch")
            if not version.is_tombstone:
                objects.append(version)
        return sorted(objects, key=lambda version: version.file_id)

    def current_directories(self):
        """8: (path, shown directory version) of each explicit directory entry."""
        shared = [(path, select_current(versions, self.happened_before, self.version_index_expired))
                  for path, versions in sorted(self.namespace(2).items())]
        return sorted(shared + [(entry.path, entry) for entry in self.local_entries() if entry.kind == 2],
                      key=lambda item: item[0])

    def version_expired(self, version):
        """A local vault database holds no verified anchor chain to judge by."""
        return False

    def version_index_expired(self, version):
        """Deterministic signed-index expiration for head selection (local vault has no anchor chain)."""
        return False

    def happened_before(self, earlier, later):
        """7.2: same device by sequence, else a dependency of the later segment."""
        earlier = comparison_position(earlier)
        later = comparison_position(later)
        if earlier[0] == later[0]:
            return earlier[1:] < later[1:]
        meta = self.database.get("segment_meta", later[0] + struct.pack(">Q", later[1]))
        if meta is None:
            return False
        for dependency in Message(meta).repeated_messages(6):
            if device_id_bytes(dependency.bytes(1)) == earlier[0] and dependency.uint(2) >= earlier[1]:
                return True
        return False

    # 8. The carrying segment.
    def _pending_source(self, version):
        if (self.pending is not None and self.pending.uint(5)
                and version.device == self.own_device and version.seq == self.pending.uint(3)):
            require(version.ordinal < self.pending.uint(5) and version.epoch == self.pending.bytes(4),
                    "pending version position differs")
            key = struct.pack(">Q", self.pending.fixed64(1) + version.ordinal)
            row = self.rows.get("pending", key)
            require(row is not None and row.bytes(1) == version.original_record
                    and row.uint(2) == version.time_ms, "pending version original differs")
            return True
        return False

    def verify_carrier(self, version):
        if isinstance(version, LocalStored):
            return
        require(object_file_id(self.master_key(), version.namespace_kind, version.entry_kind,
                               version.object_key) == version.file_id,
                "object key and FileId differ")
        if self._pending_source(version):
            return
        position = version.device + struct.pack(">Q", version.seq)
        wire = next((self.database.get(table, position) for table in
                     ("segments", "bootstrap_sources", "authority_segments")
                     if self.database.get(table, position) is not None), None)
        if wire is None:
            wire = self.cas.archived_original(version.device, version.seq)
        if wire is None:
            verify_checkpoint_version(self.rows, version, self.vault_id)
            return
        segment = open_segment(wire, self.index_keys())
        require(segment.device == version.device and segment.seq == version.seq, "segment position mismatch")
        require(segment.vault_id == self.vault_id, "segment vault mismatch")
        require(version.ordinal < len(segment.records)
                and version.original_record == segment.records[version.ordinal],
                "version is not at its signed record position")
        require(version.time_ms == segment.record_commits[version.ordinal],
                "version commit time differs from its signed record")

    def index_keys(self):
        return {epoch: derive_key(INDEX_KEY, key) for epoch, key in self.epoch_keys.items()}

    # 9. Content.
    def read_unit(self, body, unit):
        """9.2: the plaintext of one unit from the first candidate that opens as
        it. Every candidate is tried in turn, whatever its length; one of
        another subtree, an unknown scheme or an epoch not held, that does not
        decrypt, or whose plaintext is not the unit, moves on to the next."""
        master = self.master_key()
        names = [unit_names(master, body.subtree)]
        local_key = getattr(self, "local_key", None)
        if local_key is not None:
            names.append(local_unit_names(local_key, body.subtree))
        return self.cas.get(
            unit.id,
            lambda packed, encryption=None: open_unit(
                unit, packed, self.epoch_keys, self.vault_id, body.subtree, names, encryption))

    def iter_content(self, version):
        """Yield verified plaintext units without retaining prior plaintext."""
        if self.version_expired(version):
            raise MissingExportContent("content expired")
        try:
            body = version.content
            length = 0
            for unit in body.units:
                plaintext = self.read_unit(body, unit)
                if plaintext is None:
                    raise MissingExportContent()
                length += len(plaintext)
                yield plaintext
            require(length == body.size, "content size mismatch")
        except MissingManifestPage:
            raise MissingExportContent() from None

    def read(self, version):
        try:
            return b"".join(self.iter_content(version))
        except MissingExportContent:
            return None


def validate_version_record_wire(raw):
    """Apply the shared singular, oneof and scalar profile before projection."""
    return validate_protobuf_profile("VersionBody", raw)


def parse_version_identity(version):
    namespace_kind, raw_key = version.uint(1), version.bytes(2)
    require(namespace_kind in (1, 2) and 1 <= len(raw_key) <= 1024,
            "invalid version namespace or immutable key")
    variants = [tag for tag in (16, 17, 18, 19) if version.has(tag)]
    require(len(variants) == 1, "version body must carry exactly one version variant")
    entry_kind = 2 if variants[0] in (17, 19) else 1
    if namespace_kind == 1:
        require(len(raw_key) == 16, "invalid immutable path creation token")
        check_export_layout([version.text(4)], [])
    else:
        require(not version.text(4) and entry_kind == 1,
                "object versions require empty path and file content or file tombstone")
    return namespace_kind, entry_kind, raw_key


COMPACTED_ENTRY_CLASS_PATH_FILE = 1
COMPACTED_ENTRY_CLASS_PATH_DIR = 2
COMPACTED_ENTRY_CLASS_OBJECT_FILE = 3
COMPACTED_ENTRY_CLASSES = frozenset((
    COMPACTED_ENTRY_CLASS_PATH_FILE,
    COMPACTED_ENTRY_CLASS_PATH_DIR,
    COMPACTED_ENTRY_CLASS_OBJECT_FILE,
))


def version_entry_class(version):
    """Format-1 PageKind 33 entry_class: 1=PATH file, 2=PATH directory, 3=OBJECT file."""
    if version.namespace_kind == 1 and version.entry_kind == 1:
        return COMPACTED_ENTRY_CLASS_PATH_FILE
    if version.namespace_kind == 1 and version.entry_kind == 2:
        return COMPACTED_ENTRY_CLASS_PATH_DIR
    if version.namespace_kind == 2 and version.entry_kind == 1:
        return COMPACTED_ENTRY_CLASS_OBJECT_FILE
    raise FormatError("invalid version namespace/entry class")


def check_current_entry_kind(entry, version):
    kind = entry.uint(1)
    require(kind in (1, 2, 3) and version.namespace_kind == (2 if kind == 3 else 1)
            and version.is_directory == (kind == 2),
            "current entry kind differs from authenticated namespace")
    if kind == 3:
        require(not version.path and not entry.text(4), "object entry has a path")


class StoredVersion:
    """A LocalVersionInput: the original record bytes and author position (7.1)."""

    def __init__(self, row, version_id=None, *, master_key=None, file_id=None):
        self.epoch = row.bytes(1)
        self.device = row.bytes(2)
        require(len(self.epoch) == 32 and len(self.device) == 32, "invalid version source")
        self.seq = row.uint(3)
        self.time_ms = row.uint(4)
        self.ordinal = row.uint(6)
        require(self.ordinal <= 0xffffffff, "invalid source ordinal")
        self.original_record = row.bytes(5)
        register_local_units(packed_units(row.bytes(7)))
        self.parse_record(version_id, master_key=master_key, file_id=file_id)

    @classmethod
    def from_record(cls, segment, ordinal, master_key, *, page_scope=None):
        version = cls.__new__(cls)
        version.epoch, version.device, version.seq = segment.epoch, segment.device, segment.seq
        version.ordinal = ordinal
        version.time_ms = segment.record_commits[ordinal]
        version.original_record = segment.records[ordinal]
        version.parse_record(master_key=master_key, page_scope=page_scope)
        return version

    def parse_record(self, version_id=None, *, master_key=None, file_id=None, page_scope=None):
        body = Message(self.original_record).bytes(1)
        require(body, "version record body is missing")
        self.original_body = body
        self.id = derive_key(VERSION_ID, body)
        require(version_id is None or self.id == version_id, "version identity mismatch")
        version = validate_version_record_wire(body)
        self.namespace_kind, self.entry_kind, self.object_key = parse_version_identity(version)
        require(master_key is not None or file_id is not None, "version has no object identity context")
        self.file_id = (object_file_id(master_key, self.namespace_kind, self.entry_kind, self.object_key)
                        if master_key is not None else file_id)
        require(len(self.file_id) == 16 and (file_id is None or self.file_id == file_id),
                "version file identity differs from its source")
        self.parents = [digest(parent) for parent in version.repeated_messages(3)]
        require(len(self.parents) <= MAX_VERSION_PARENTS, "version names more than 16384 parents")
        self.path = version.text(4)
        self.is_tombstone = version.has(18) or version.has(19)
        self.is_directory = self.entry_kind == 2
        reader = (("segment", self.device, self.seq, self.ordinal)
                  if getattr(self, "ordinal", None) is not None else None)
        self.content = (ContentBody(version.message(16), reader, page_scope, self.namespace_kind)
                        if version.has(16) else None)
        self.attributes = (parse_attributes(version.message(17).repeated_messages(1)) if version.has(17)
                           else self.content.attributes if self.content is not None else [])
        require((version.has(16) + version.has(17) + version.has(18) + version.has(19)) == 1,
                "invalid version kind")


class LocalStored:
    """A sealed device-local entry, outside the signed shared index."""

    def __init__(self, row):
        validate_protobuf_profile("LocalEntry", row.original)
        self.path = row.text(1)
        self.kind = row.uint(2)
        self.file_id = row.bytes(3)
        require(self.kind in (1, 2) and len(self.file_id) == 16 and row.uint(5) > 0,
                "invalid local entry")
        if self.kind == 1:
            content_wire = row.bytes(4)
            validate_protobuf_profile("ContentBody", content_wire)
            register_local_units(packed_units(row.bytes(7)))
            self.content = ContentBody(Message(content_wire))
        else:
            self.content = None
        require(self.kind == 1 or not row.bytes(4), "local directory has content")
        self.attributes = []
        self.id = derive_key(LOCAL_ENTRY_VERSION, self.file_id + struct.pack(">Q", row.uint(5)))


MAX_UNIT_PLAINTEXT_BYTES = 16 * 1024 * 1024


# 6.8: content scheme 1 is XChaCha20-Poly1305 with a 24-byte nonce prefix
# and a 16-byte tag around the plaintext; scheme 2 puts one Zstandard frame
# of the plaintext in its place. Unit identities are keyed BLAKE3
# (identifier 1) of the plaintext under either scheme.
CONTENT_SCHEME_V1 = 1
CONTENT_SCHEME_ZSTD_V1 = 2
# 6.8, 9.2: a locator may name any scheme from 1 to 2^31-1. This reader opens
# only these; a copy under another number is kept unread, never guessed.
OPENED_CONTENT_SCHEMES = (CONTENT_SCHEME_V1, CONTENT_SCHEME_ZSTD_V1)
MAX_CONTENT_SCHEME = 0x7fffffff
UNIT_ID_ALGORITHM = 1
UNIT_NONCE_TAG_BYTES = 40


def unit_names(master_key, subtree):
    """6.8: K_unit(S) from the master key; it never rotates with key epochs."""
    return derive_key(UNIT_SUBTREE, derive_key(UNIT_IDENTITY, master_key) + subtree)


def local_unit_names(local_key, subtree):
    """6.8: the device-local key that names local-only units."""
    return derive_key(LOCAL_UNIT_IDENTITY, local_key + subtree)


def epoch_subtree_key(epoch_key, subtree):
    return derive_key(EPOCH_SUBTREE, epoch_key + subtree)


def unit_key(epoch_key, subtree, unit_id, scheme=CONTENT_SCHEME_V1):
    sub = epoch_subtree_key(epoch_key, subtree)
    return derive_key(UNIT_KEY, sub + struct.pack(">II", scheme, UNIT_ID_ALGORITHM) + unit_id)


def unit_aad(vault_id, subtree, epoch, unit_id, scheme=CONTENT_SCHEME_V1):
    return (UNIT_AAD + b"\0" + struct.pack(">I", scheme) + vault_id + subtree
            + struct.pack(">I", 1) + epoch
            + struct.pack(">I", UNIT_ID_ALGORITHM) + unit_id)


# 6.8: a scheme-2 frame is checked before any output is allocated.
ZSTD_FRAME_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_MAX_WINDOW_LOG = 24


def zstd_frame_header(frame):
    """6.8: (content size, window) of a frame header. Each field is checked
    against the input that remains before it is read; the content size is
    bounded as a Python integer, never narrowed."""
    require(frame[:4] == ZSTD_FRAME_MAGIC, "compressed unit is not a Zstandard frame")
    require(len(frame) > 4, "truncated compressed unit frame header")
    descriptor = frame[4]
    require(descriptor & 0x1f == 0,
            "compressed unit frame sets a dictionary, checksum, reserved or unused bit")
    flag, single = descriptor >> 6, bool(descriptor & 0x20)
    position = 5
    window_byte = None
    if not single:
        require(len(frame) > position, "truncated compressed unit window descriptor")
        window_byte = frame[position]
        position += 1
    require(flag != 0 or single, "compressed unit frame does not declare its content size")
    width = (1, 2, 4, 8)[flag]
    require(len(frame) >= position + width, "truncated compressed unit content size")
    content_size = int.from_bytes(frame[position:position + width], "little")
    if flag == 1:
        content_size += 256
    if window_byte is None:
        window = content_size
    else:
        base = 1 << (10 + (window_byte >> 3))
        window = base + (base >> 3) * (window_byte & 7)
    require(window <= MAX_UNIT_PLAINTEXT_BYTES, "compressed unit frame window exceeds 16 MiB")
    require(content_size <= MAX_UNIT_PLAINTEXT_BYTES, "compressed unit content size exceeds 16 MiB")
    return content_size, window


def check_zstd_frame(frame, plain_length=None):
    """6.8: every check made before output is allocated. The declared size is
    1 B to 16 MiB, equals the reference when there is one, and the frame is
    strictly shorter than it. Returns the declared size."""
    content_size, _ = zstd_frame_header(frame)
    require(content_size >= 1, "compressed unit declares no content")
    require(plain_length is None or content_size == plain_length,
            "compressed unit content size differs from the unit")
    require(len(frame) < content_size, "compressed unit frame is not shorter than its content")
    return content_size


def decode_zstd_unit(frame, plain_length=None):
    """6.8: the plaintext of one scheme-2 frame. One bounded call must end the
    first frame, consume the whole input and give exactly the declared size;
    FormatError otherwise."""
    content_size = check_zstd_frame(frame, plain_length)
    decoder = _zstd.ZstdDecompressor(
        options={_zstd.DecompressionParameter.window_log_max: ZSTD_MAX_WINDOW_LOG})
    try:
        plaintext = decoder.decompress(frame, max_length=content_size)
    except _zstd.ZstdError as error:
        raise FormatError("compressed unit frame does not decode: %s" % error) from None
    require(decoder.eof and not decoder.unused_data and len(plaintext) == content_size,
            "compressed unit is not exactly one frame of its content size")
    return plaintext


def open_unit(unit, packed, epoch_keys, vault_id, subtree, names, encryption=None):
    """6.8, 9.2: open one candidate copy for a reader of `subtree` and accept
    only plaintext that is the named unit under one of `names`. A copy whose
    location states its (scheme, epoch, subtree) opens only under exactly that,
    and only when the subtree is the reader's, the scheme is known and the
    epoch key is held; a copy that states none is tried under every held epoch
    and every scheme this reader opens. None when the copy is not the unit."""
    if encryption is not None:
        scheme, epoch, stated_subtree = encryption
        if (scheme not in OPENED_CONTENT_SCHEMES or stated_subtree != subtree
                or epoch not in epoch_keys):
            return None
        candidates = [(scheme, epoch, epoch_keys[epoch])]
    else:
        candidates = [(scheme, epoch, epoch_key) for epoch, epoch_key in epoch_keys.items()
                      for scheme in OPENED_CONTENT_SCHEMES]
    if len(packed) <= UNIT_NONCE_TAG_BYTES:
        return None
    for scheme, epoch, epoch_key in candidates:
        # Scheme 1 stores the plaintext itself, so its copy is exactly the
        # plaintext plus nonce and tag; a frame has its own length.
        if scheme == CONTENT_SCHEME_V1 and len(packed) != unit.plain_length + UNIT_NONCE_TAG_BYTES:
            continue
        try:
            encoded = aead_open(AEAD_XCHACHA20POLY1305, unit_key(epoch_key, subtree, unit.id, scheme),
                                packed[:24], packed[24:],
                                unit_aad(vault_id, subtree, epoch, unit.id, scheme))
            plaintext = encoded if scheme == CONTENT_SCHEME_V1 else decode_zstd_unit(encoded, unit.plain_length)
        except FormatError:
            continue
        if (1 <= len(plaintext) <= MAX_UNIT_PLAINTEXT_BYTES and len(plaintext) == unit.plain_length
                and any(keyed_hash(name, plaintext) == unit.id for name in names)):
            return plaintext
    return None


class Unit:
    def __init__(self, message):
        self.id = digest(message.message(1))
        self.plain_length = message.uint(2)
        require(0 < self.plain_length <= MAX_UNIT_PLAINTEXT_BYTES, "invalid content unit")


# A3: two-level content manifests. A leaf page lists 1 to N units; a root lists
# 2 to M leaf digests, every leaf but the last holding exactly N units.
MANIFEST_LEAF = "cipherfs manifest leaf v1"
MANIFEST_ROOT = "cipherfs manifest root v1"
MANIFEST_LEAF_MAX_UNITS = 4096
# A pack holds at most this many units, in at most this many encryption
# groups, and the original record carrying its locator is at most 3 MiB.
MAX_PACK_UNITS = 32768
MAX_PACK_ENCRYPTION_GROUPS = MAX_PACK_UNITS
MAX_PACK_LOCATOR_RECORD_BYTES = 3 * 1024 * 1024
# Most devices a vault admits over its lifetime, revoked and dormant ones included.
MAX_VAULT_AUTHORS = 98304
# Most authors one signed list names: only authors past its base cut.
MAX_LISTED_AUTHORS = 16384
# Most parents one version names.
MAX_VERSION_PARENTS = 16384
# Most plan verdicts one anchor candidate lists.
CANDIDATE_MAX_PLANS = 512
MANIFEST_ROOT_MAX_LEAVES = 65536
# Pages seen in any read segment or local row, keyed by digest. A version
# resolves its content root here when its units are first needed.
MANIFEST_PAGES = {}
# 6.8: where each page came from. "published" is a page a checkpoint, a
# retained-state root or a published local row carries; ("segment", device,
# seq, ordinal) a page record; "local" a page a device keeps only for its own
# rows. A version read from a segment resolves only through pages earlier in
# the same segment, pages of other accepted segments and published pages. A
# later accepted segment of the same author counts too: an author re-sends a
# page an anchor may have removed, after a version that named it.
PAGE_ORIGINS = {}
# Positions (device, seq) of accepted segments, or None while all count.
ACCEPTED_SEGMENTS = None


def _pb_varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _pb_bytes(tag, payload):
    return _pb_varint(tag << 3 | 2) + _pb_varint(len(payload)) + payload


def _digest_wire(value):
    return b"\x08\x01" + _pb_bytes(2, value)


def _unit_wire(unit):
    return _pb_bytes(1, _digest_wire(unit.id)) + _pb_varint(2 << 3) + _pb_varint(unit.plain_length)


def register_manifest_page(tag, wire, origin="published"):
    """Record 3 (ManifestLeaf) or 4 (ManifestRoot), accepted only in canonical encoding."""
    message = Message(wire)
    if tag == 3:
        validate_protobuf_profile("ManifestLeaf", wire)
        units = [Unit(entry) for entry in message.repeated_messages(1)]
        require(1 <= len(units) <= MANIFEST_LEAF_MAX_UNITS, "invalid manifest leaf size")
        canonical = b"".join(_pb_bytes(1, _unit_wire(unit)) for unit in units)
        page, domain = ("leaf", units), MANIFEST_LEAF
    else:
        validate_protobuf_profile("ManifestRoot", wire)
        leaves = [digest(entry) for entry in message.repeated_messages(1)]
        require(2 <= len(leaves) <= MANIFEST_ROOT_MAX_LEAVES, "invalid manifest root size")
        canonical = b"".join(_pb_bytes(1, _digest_wire(leaf)) for leaf in leaves)
        page, domain = ("root", leaves), MANIFEST_ROOT
    require(canonical == wire, "noncanonical manifest page")
    identity = derive_key(domain, wire)
    MANIFEST_PAGES[identity] = page
    PAGE_ORIGINS.setdefault(identity, set()).add(origin)
    return identity


def page_serves(identity, reader, page_scope=None):
    """6.8: whether a page may resolve a version read at `reader`: None for a
    trusted local or checkpoint view, else ("segment", device, seq, ordinal)."""
    origins = PAGE_ORIGINS.get(identity, set())
    if reader is None:
        return True
    if page_scope is not None:
        return page_scope.retains(identity, reader) or any(
            page_scope.allows(origin, reader) for origin in origins
            if origin not in ("local", "published"))
    if "published" in origins:
        return True
    _, device, seq, ordinal = reader
    for origin in origins:
        if origin == "local":
            continue
        _, page_device, page_seq, page_ordinal = origin[:4]
        if (page_device, page_seq) == (device, seq):
            if page_ordinal < ordinal:
                return True
        elif ACCEPTED_SEGMENTS is None or (page_device, page_seq) in ACCEPTED_SEGMENTS:
            return True
    return False


def manifest_pages_of(root):
    """The page digests a content root reaches: the root and, for a root page, its leaves."""
    page = MANIFEST_PAGES.get(root)
    require(page is not None, "manifest page is not held")
    return [root] + (list(page[1]) if page[0] == "root" else [])


def packed_units(packed):
    """A local row's unit copy: 36-byte entries of identity and u32be plaintext length."""
    require(len(packed) % 36 == 0, "invalid local unit list")
    units = []
    for start in range(0, len(packed), 36):
        unit = Unit.__new__(Unit)
        unit.id = packed[start:start + 32]
        unit.plain_length = struct.unpack(">I", packed[start + 32:start + 36])[0]
        require(0 < unit.plain_length <= MAX_UNIT_PLAINTEXT_BYTES, "invalid content unit")
        units.append(unit)
    return units


def register_local_units(units):
    """A local row's copy of a multi-unit list: register its single legal
    manifest, for local rows only."""
    if len(units) < 2:
        return
    leaves = []
    for start in range(0, len(units), MANIFEST_LEAF_MAX_UNITS):
        wire = b"".join(_pb_bytes(1, _unit_wire(unit))
                        for unit in units[start:start + MANIFEST_LEAF_MAX_UNITS])
        register_manifest_page(3, wire, "local")
        leaves.append(derive_key(MANIFEST_LEAF, wire))
    if len(leaves) > 1:
        register_manifest_page(4, b"".join(_pb_bytes(1, _digest_wire(leaf)) for leaf in leaves),
                               "local")


class ManifestUnits:
    """A repeatable view with one reference per leaf, including repeated leaves."""

    def __init__(self, leaves, size):
        self.leaves = leaves
        self.size = size

    def __len__(self):
        return (len(self.leaves) - 1) * MANIFEST_LEAF_MAX_UNITS + len(self.leaves[-1])

    def __iter__(self):
        for leaf in self.leaves:
            yield from leaf

    def __getitem__(self, index):
        if isinstance(index, slice):
            return (self[i] for i in range(*index.indices(len(self))))
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        page, offset = divmod(index, MANIFEST_LEAF_MAX_UNITS)
        return self.leaves[page][offset]


def resolve_manifest(root, reader=None, page_scope=None):
    """Validate visibility and shape eagerly, then stream units in leaf order."""
    def lookup(identity):
        page = MANIFEST_PAGES.get(identity) if page_serves(identity, reader, page_scope) else None
        if page is None:
            raise MissingManifestPage("manifest page is not held: " + identity.hex())
        return page

    kind, entries = lookup(root)
    if kind == "leaf":
        require(len(entries) >= 2, "a single unit must be inline")
        return ManifestUnits([entries], sum(unit.plain_length for unit in entries))
    seen, leaves, total = {}, [], 0
    for index, identity in enumerate(entries):
        if identity not in seen:
            kind, units = lookup(identity)
            require(kind == "leaf", "a manifest root lists a root page")
            seen[identity] = units, sum(unit.plain_length for unit in units)
        units, length = seen[identity]
        require(index == len(entries) - 1 or len(units) == MANIFEST_LEAF_MAX_UNITS,
                "a manifest page before the last is not full")
        leaves.append(units)
        total += length
        require(total <= (1 << 64) - 1, "content size overflow")
    return ManifestUnits(leaves, total)


class ContentBody:
    def __init__(self, message, reader=None, page_scope=None, namespace_kind=1):
        self._reader = reader
        self._page_scope = page_scope
        self.mtime_ns = message.sint(1)
        self.executable = bool(message.uint(2))
        self.subtree = message.bytes(3) if message.has(3) else bytes(16)
        require(not message.has(3) or self.subtree != bytes(16),
                "the root subtree is written by omission")
        require(len(self.subtree) == 16, "invalid content body")
        self.is_symlink = bool(message.uint(6)) if message.has(6) else False
        branches = [tag for tag in (16, 17, 18) if message.has(tag)]
        require(len(branches) == 1, "content body needs exactly one content reference")
        self._units = None
        self._root = None
        if branches[0] == 16:
            self._units = []
        elif branches[0] == 17:
            self._units = [Unit(message.message(17))]
        else:
            self._root = digest(message.message(18))
        if self.is_symlink:
            require(namespace_kind == 1, "symlink only permitted in PATH namespace")
            require(not message.has(4), "symlink ContentBody must not set content_type")
            require(branches[0] == 17 and 1 <= self._units[0].plain_length <= 12288,
                    "symlink ContentBody requires a single inline unit of 1..=12,288 bytes")
        self.content_type = message.text(4) if message.has(4) else "application/octet-stream"
        require_content_type(self.content_type)
        self.attributes = parse_attributes(message.repeated_messages(5))

    @property
    def units(self):
        if self._units is None:
            self._units = resolve_manifest(self._root, self._reader, self._page_scope)
        return self._units

    @property
    def size(self):
        if self._root is not None:
            return self.units.size
        return sum(unit.plain_length for unit in self.units)

    def preview(self):
        """8: (offset, length, content type) of `cipherfs.preview`, or None when absent, malformed or beyond the content."""
        value = dict(self.attributes).get("cipherfs.preview")
        if value is None:
            return None
        try:
            offset, length, content_type = value.decode("utf-8").split(",", 2)
            require_content_type(content_type)
            numbers = [int(offset), int(length)]
        except (UnicodeDecodeError, ValueError, FormatError):
            return None
        canonical = [str(number) == text for number, text in zip(numbers, (offset, length))]
        if not all(canonical) or numbers[1] < 1 or numbers[0] + numbers[1] > self.size:
            return None
        return numbers[0], numbers[1], content_type


CONTENT_TYPE_PART = re.compile(r"[a-z0-9][a-z0-9!#$&\-^_.+]*\Z")
MAX_ATTRIBUTES_BYTES = 65536


def require_content_type(text):
    """8: lowercase type/subtype, no parameters, at most 255 bytes."""
    kind, slash, subtype = text.partition("/")
    require(len(text.encode()) <= 255 and slash == "/" and CONTENT_TYPE_PART.match(kind)
            and CONTENT_TYPE_PART.match(subtype), "invalid content type")


def parse_attributes(messages):
    """8: keys of 1..255 bytes with a dot, strictly sorted by key bytes, at most 65,536 bytes in all."""
    attributes, total, previous = [], 0, None
    for message in messages:
        key = message.text(1)
        encoded = key.encode("utf-8")
        require(1 <= len(encoded) <= 255 and "." in key, "invalid attribute key")
        require(previous is None or previous < encoded, "attributes are not sorted by unique key")
        previous = encoded
        value = message.bytes(2)
        total += len(encoded) + len(value)
        attributes.append((key, value))
    require(total <= MAX_ATTRIBUTES_BYTES, "attributes exceed 65536 bytes")
    return attributes


def format_attributes(attributes):
    """Printable form of an attribute list: text when it is, else hex."""
    parts = []
    for key, value in attributes:
        try:
            text = value.decode("utf-8")
            shown = text if text.isprintable() else None
        except UnicodeDecodeError:
            shown = None
        parts.append("%s=%s" % (key, shown if shown is not None else "0x" + value.hex()))
    return parts


def comparison_position(version):
    return getattr(version, "comparison_source", (version.time_ms, version.device, version.seq, version.ordinal))[1:]


def comparison_time(version):
    return getattr(version, "comparison_source", (version.time_ms,))[0]


def precedes(earlier, later, frontier):
    """FORMAT.md §7.1 step (2): the same author by position, else by the complete
    past of the later segment, which `frontier` gives as (author, seq, ...)."""
    if earlier.device == later.device:
        return (earlier.seq, earlier.ordinal) < (later.seq, later.ordinal)
    return any(entry[0] == earlier.device and entry[1] >= earlier.seq for entry in frontier())


def select_current(candidates, happened_before, expired=None):
    """7.2: causally latest, then content over deletion, then (time, VersionId).

    A candidate for which `expired` holds is never preferred over a readable
    one, whatever their causal order; among expired candidates only the usual
    rule decides."""
    pool = candidates
    if expired is not None:
        readable = [c for c in candidates if not expired(c)]
        pool = readable or candidates
    maximal = [c for c in pool
               if not any(o.id != c.id and happened_before(c, o) for o in pool)] or pool
    return max(maximal, key=lambda c: (not c.is_tombstone, comparison_time(c), c.id))


def content_key(version):
    """FORMAT.md §7.1: the closed list of values that make two contents equal.
    The content reference is compared as signed, so no manifest page is needed."""
    content, attributes = version.content, [tuple(entry) for entry in version.attributes]
    if version.is_tombstone or content is None:
        return version.is_directory, version.is_tombstone, attributes
    reference = (content._root if content._root is not None
                 else [(unit.id, unit.plain_length) for unit in content._units])
    return (content.mtime_ns, content.executable, content.subtree, content.content_type,
            content.is_symlink, attributes, reference)


def present_heads(heads, happened_before, expired, ancestor):
    """FORMAT.md §7.1: what a file with these heads shows, as (selected version,
    merge base or None, content version, path).

    `ancestor` maps a VersionId to its version, or to None where ancestry ends:
    at a version of another file and at one the admitted anchor compacted."""
    if len(heads) == 1:
        return heads[0], None, heads[0], heads[0].path
    gone = {head.id for head in heads if expired(head)}
    winner = select_current(heads, happened_before, lambda head: head.id in gone)
    members = [head for head in heads if not head.is_tombstone
               and (head.id not in gone or len(gone) == len(heads))]
    if winner.is_tombstone or len(members) < 2:
        return winner, None, winner, winner.path
    graph, common = {}, None
    for head in members:
        found, pending = {head.id}, list(head.parents)
        while pending:
            identity = pending.pop()
            if identity in found:
                continue
            if identity not in graph:
                graph[identity] = ancestor(identity)
            if graph[identity] is not None:
                found.add(identity)
                pending.extend(graph[identity].parents)
        common = found if common is None else common & found
    if not common:
        return winner, None, winner, winner.path
    cited = {parent for identity in common for parent in graph[identity].parents}
    bases = [graph[identity] for identity in common - cited]
    require(bases, "common version ancestry contains a cycle")
    base = max(bases, key=lambda version: (comparison_time(version), version.id))
    edited = [head for head in members if content_key(head) != content_key(base)]
    moved = [head for head in members if head.path != base.path]
    # The members have all expired or none has, so only steps (2) to (5) decide.
    shown = select_current(edited, happened_before) if edited else winner
    path = select_current(moved, happened_before).path if moved else shown.path
    return winner, base, shown, path


class Cas:
    """9.2: local ciphertext ranges of a unit, accepted when they open as it."""

    def __init__(self, root, rows, owner):
        self.rows, self.owner = rows, owner
        self.database = rows.database
        self.staging = os.path.join(root, "staging")
        self.caches = []
        # These settings store encoded configuration inside a local BytesValue.
        cache_config = rows.get("settings", b"cache-volumes/v1")
        cache_paths = (Message(cache_config.bytes(1)).repeated_bytes(1) if cache_config is not None
                       else [os.fsencode(os.path.join(root, "cache"))])
        vault_id = rows.get("identity", b"device").bytes(1)
        for path in dict.fromkeys(os.fsdecode(path) for path in cache_paths):
            try:
                with open(os.path.join(path, "cipherfs-cache.json"), "rb") as handle:
                    descriptor = parse_cache_descriptor(handle.read(65537))
            except FileNotFoundError:
                continue
            require(descriptor["vault_id"] == base32(vault_id)
                    and descriptor["device_id"] == base32(owner),
                    "cache descriptor belongs to another vault or device")
            self.caches.append(path)
        self.full = []
        config = rows.get("settings", b"full-storage/v1")
        if config is not None:
            config = Message(config.bytes(1))
            require(config.has(4), "full storage configuration is not a volume group")
            paths = [os.path.join(root, "storage")]
            paths.extend(volume.text(1) for volume in config.message(4).repeated_messages(4))
            for volume in dict.fromkeys(paths):
                try:
                    with open(os.path.join(volume, "cipherfs-store.json"), "rb") as handle:
                        layout = parse_store_descriptor(handle.read(65537))
                except FileNotFoundError:
                    continue
                self.full.append((volume, layout["sequence_shard_chars"]))

    def archived_original(self, device, seq):
        """Read an exact immutable ordinary original retained on a Full volume."""
        accepted = self.database.get("segment_hashes", device + struct.pack(">Q", seq))
        if accepted is None:
            return None
        sequence = f"{seq:016x}"
        author = base32(device)
        for volume, digits in self.full:
            parent = os.path.join("i", author, sequence[:digits])
            try:
                entries = os.listdir(os.path.join(volume, parent))
            except FileNotFoundError:
                continue
            for name in entries:
                if not name.startswith(f"{sequence}-{sequence}-"):
                    continue
                relative = os.path.join(parent, name)
                try:
                    kind, identity = parse_object_name(relative.replace(os.sep, "/"), digits)
                    if kind != "segment-container" or identity[:3] != (device, seq, seq):
                        continue
                    filename = os.path.join(volume, relative)
                    require(not os.path.islink(filename), "volume must not contain symbolic links")
                    with open(filename, "rb") as handle:
                        wire = handle.read(CONTAINER_MAX_BYTES + 1)
                    expected_hash, length = identity[-1]
                    if len(wire) != length or blake3_hash(wire) != expected_hash:
                        continue
                    for member, position, original in container_segments(wire, sealed=True):
                        if (member, position) == (device, seq) and blake3_hash(original) == accepted:
                            return original
                except (FormatError, FileNotFoundError):
                    continue
        return None

    @staticmethod
    def _read_extent(path, offset, length, pack_length=None):
        try:
            with open(path, "rb") as handle:
                if pack_length is not None and os.fstat(handle.fileno()).st_size != pack_length:
                    return None
                handle.seek(offset)
                data = handle.read(length)
        except FileNotFoundError:
            return None
        return data if len(data) == length else None

    def _range_rows(self, table, prefix):
        for key, sealed in self.database.table(table, prefix):
            yield key, Message(self.rows.open(table, key, sealed))

    def _staging_extents(self, unit_hash):
        # One received copy per encryption, each named by its encryption and
        # read whole.
        received = os.path.join(self.staging, received_unit_directory(self.rows, unit_hash))
        try:
            names = sorted(os.listdir(received))
        except (FileNotFoundError, NotADirectoryError):
            names = []
        for name in names:
            encryption = parse_received_copy_name(name)
            if encryption is None:
                continue
            path = os.path.join(received, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if 0 < size <= MAX_UNIT_PLAINTEXT_BYTES + UNIT_NONCE_TAG_BYTES:
                yield path, 0, size, None, encryption
        if "open_staging_units" not in self.database.tables:
            return
        for key, unit in self._range_rows("open_staging_units", unit_hash):
            name = key[32:]
            require(re.fullmatch(rb"open-[0-9a-f]{32}\.pack", name), "invalid open staging filename")
            pack = self.rows.get("open_staging_packs", name)
            size = unit.uint(2)
            require(pack is not None and size > 0
                    and unit.uint(1) + size <= pack.uint(1), "invalid committed staging range")
            name = name.decode("ascii")
            yield os.path.join(self.staging, name), unit.uint(1), size, None, None
            if not os.path.exists(os.path.join(self.staging, name)):
                try:
                    candidates = os.listdir(self.staging)
                except FileNotFoundError:
                    continue
                for candidate in candidates:
                    if re.fullmatch(r"sealing-[0-9a-f]{16}-" + re.escape(name), candidate):
                        yield os.path.join(self.staging, candidate), unit.uint(1), size, None, None

    def _pack_ranges(self, unit_hash):
        row = self.database.get("unit_index", unit_hash)
        inline = 0
        if row is not None:
            row = unit_index_row(row)
            inline = row.uint(3)
            if inline:
                key = unit_hash + struct.pack(">Q", inline)
                value = self.rows._open_inline("pack_locators", key, row.bytes(4))
                yield key, validate_protobuf_profile("PackLocatorValue", value)
        for key, sealed in self.database.table("pack_locators", unit_hash):
            require(len(key) == 40 and 0 < inline < int.from_bytes(key[32:], "big"),
                    "invalid pack locator overflow key")
            require(len(sealed) <= 512, "invalid pack locator overflow size")
            value = self.rows._open_inline("pack_locators", key, sealed)
            yield key, validate_protobuf_profile("PackLocatorValue", value)

    def _pack_extents(self, unit_hash):
        locations = []
        for key, unit in self._pack_ranges(unit_hash):
            identity = inline_local_row(self.rows, "packs", key[32:]).bytes(1)
            owner, slot, _, pack_length = pack_identity(identity)
            proof = inline_local_row(self.rows, "pack_slots", identity[:40])
            if proof.uint(1) != 1 and not (proof.uint(1) == 2 and proof.uint(8)):
                continue
            path = pack_id_object_path(identity, 13)
            release_key = b"released-pack/v1/" + path.encode("ascii") + b"\0"
            if next(self.database.table("settings", release_key), None) is not None:
                continue
            offset, size = unit.uint(1), unit.uint(2)
            require(size > 0 and offset + size <= pack_length, "invalid located pack range")
            if owner == self.owner:
                yield os.path.join(self.staging, "%016x.pack" % slot), offset, size, pack_length, None
            locations.append((identity, path, offset, size, pack_length))
        for identity, path, offset, size, pack_length in locations:
            for cache in self.caches:
                yield os.path.join(cache, path), offset, size, pack_length, None
            for volume, width in self.full:
                yield (os.path.join(volume, pack_id_object_path(identity, width)), offset, size,
                       pack_length, None)

    def get(self, unit_hash, opener):
        """9.2: the first held candidate that `opener` accepts, opened. Each
        candidate is read at its own length; a received copy states its
        encryption, a local range is opened under every held epoch."""
        for extents in (self._staging_extents, self._pack_extents):
            for path, offset, size, pack_length, encryption in extents(unit_hash):
                data = self._read_extent(path, offset, size, pack_length)
                opened = opener(data, encryption) if data is not None else None
                if opened is not None:
                    return opened
        return None


# ------------------------------------------------------ 10. Segments (CFSSEGM\n)

SEGMENT_MAGIC = b"CFSSEGM\n"
# 6.1: every signed object (segment, checkpoint manifest, audit segment, stop
# notice, recovery object) starts with the 80 B prefix:
# magic8 ‖ u32be(format) ‖ VaultId16 ‖ u32be(public-key algorithm) ‖ signer32
# ‖ u64be(sequence) ‖ u32be(signature algorithm) ‖ u32be(h); in format 1 the
# epoch-encrypted rest is u32be(epoch hash algorithm) ‖ epoch32 ‖ u32be(aead),
# h = 40, followed by the 24 B nonce. The AAD is wire[:120].
SIGNED_PREFIX_BYTES = 80
SIGNED_REST_BYTES = 40
SIGNED_AAD_BYTES = 120
SEGMENT_HEADER_BYTES = 144
MIN_SIGNED_OBJECT_BYTES = SEGMENT_HEADER_BYTES + 16 + 64


def signed_header_rest(wire, form):
    """Require format 1's 40-byte rest; another format is reported unsupported."""
    if form == 1:
        require(struct.unpack_from(">I", wire, 76)[0] == SIGNED_REST_BYTES, "invalid signed header length")


class Segment:
    """One signed source. `listed` and `authority_listed` are its signed lists.
    `author_list` and `authority_context` are the complete forms, joined
    from the base anchor's cut, the lists and the own predecessor; reading them
    waits (MissingAnchorBase) while the base candidate chain is unavailable."""
    _past = None
    _authority = None
    check_attestations = False

    @property
    def author_list(self):
        if self._past is None:
            complete_segment_past(self)
        return self._past

    @author_list.setter
    def author_list(self, value):
        self._past = value

    @property
    def authority_context(self):
        if self._authority is None:
            complete_segment_past(self)
        return self._authority

    @authority_context.setter
    def authority_context(self, value):
        self._authority = value


def authenticate_segment_header(wire, expected_vault_id=None):
    """Verify stable outer framing before classifying a future payload barrier."""
    if len(wire) > MAX_SEGMENT_BYTES:
        raise ResourceLimitError("segment exceeds its byte limit")
    require(len(wire) >= SIGNED_PREFIX_BYTES and wire[:8] == SEGMENT_MAGIC, "invalid segment framing")
    form = struct.unpack_from(">I", wire, 8)[0]
    vault_id = wire[12:28]
    signer_id_type = struct.unpack_from(">I", wire, 28)[0]
    device = wire[32:64]
    seq = struct.unpack_from(">Q", wire, 64)[0]
    signature_algorithm, rest_len = struct.unpack_from(">II", wire, 72)
    require(form != 0 and signer_id_type != 0 and seq != 0 and signature_algorithm != 0,
            "zero field in segment header")
    require(expected_vault_id is None or vault_id == expected_vault_id,
            "segment belongs to another vault")
    if signer_id_type > 1:
        raise UnsupportedVersion("unsupported segment signer id type %d" % signer_id_type)
    if signature_algorithm > 1:
        raise UnsupportedVersion("unsupported segment signature algorithm %d" % signature_algorithm)
    require(len(wire) >= SIGNED_PREFIX_BYTES + rest_len + 64, "truncated signed segment")
    ed25519_verify(device, wire[-64:], wire[:-64])
    if form > FORMAT or form not in ORIGINAL_FORMATS:
        aead = struct.unpack_from(">I", wire, 116)[0] if len(wire) >= 120 else 0
        epoch_hash = struct.unpack_from(">I", wire, 80)[0] if len(wire) >= 84 else 0
        raise UnsupportedSegment(form, aead, epoch_hash)
    require(rest_len == SIGNED_REST_BYTES and len(wire) >= MIN_SIGNED_OBJECT_BYTES,
            "invalid format-1 segment header length")
    epoch_hash_algorithm = struct.unpack_from(">I", wire, 80)[0]
    epoch = wire[84:116]
    aead = struct.unpack_from(">I", wire, 116)[0]
    require(epoch_hash_algorithm != 0 and aead != 0, "zero epoch hash or AEAD algorithm")
    if epoch_hash_algorithm > 1:
        raise UnsupportedVersion("unsupported segment epoch hash algorithm %d" % epoch_hash_algorithm)
    if aead > 1:
        raise UnsupportedVersion("unsupported segment AEAD algorithm %d" % aead)
    return form, vault_id, device, seq, epoch, aead, epoch_hash_algorithm


def retained_checkpoint_descriptor_value(rows, position):
    """The descriptor's canonical shared value from its one physical row, unwrapping
    its optional admission wrapper."""
    value = rows.plaintext("checkpoint_contributions", position + b"\3")
    if value is None:
        return None
    marker = b"\0descriptor-admission/v1"
    if value.startswith(marker):
        wrapper = _audit_closed(value[len(marker):], {1: True, 2: False, 3: False, 4: True}, fixed64={2})
        require(wrapper.fixed64(2) > 0 and wrapper.bytes(1).startswith(b"c/"),
                "invalid retained descriptor admission")
        value = wrapper.bytes(4)
    return value


def retained_checkpoint_descriptor(rows, position):
    """Open the descriptor's one physical row and derive its complete value."""
    value = retained_checkpoint_descriptor_value(rows, position)
    if value is None:
        return None
    return expand_checkpoint_descriptor(value, rows.epoch_index_keys, position)


def retained_checkpoint_record(rows, position, ordinal, carrier, kind=1):
    """Open the exact original version row and check any reference to its merged body."""
    key = position + bytes((kind,)) + struct.pack(">I", ordinal)
    value = rows.plaintext("checkpoint_contributions", key)
    require(value is not None, "retained checkpoint contribution is missing")
    if value.startswith(ADMITTED_CURRENT_BODY):
        reference = value[len(ADMITTED_CURRENT_BODY):]
        require(kind == 1 and len(reference) == 48, "invalid admitted current-body reference")
        source, epoch, body, time_ms = current_checkpoint_body(
            rows, position, ordinal, reference[:16], reference[16:48], False)
        descriptor = retained_checkpoint_descriptor(rows, position)
        require(descriptor is not None and digest(descriptor.message(1)) == source
                and digest(descriptor.message(2)) == epoch,
                "admitted current body differs from its authenticated descriptor")
        return Message(checkpoint_field(1, body) + checkpoint_uint(2, time_ms)), None
    marker = b"\0retained-body/v1"
    referenced = None
    if value.startswith(marker):
        value = value[len(marker):]
        require(kind == 1 and len(value) >= 32 and carrier.has(3) and not carrier.has(6),
                "retained checkpoint body has no inline carrier")
        referenced_hash, value = value[:32], value[32:]
        referenced = carrier.bytes(3)
        require(blake3_hash(referenced) == referenced_hash, "retained checkpoint body reference differs")
    record = _audit_closed(value, {1: True, 2: False}, optional={1, 2})
    require(record.has(1) == (referenced is None), "retained checkpoint record has ambiguous body")
    return record, referenced

def checkpoint_field(tag, data):
    return _audit_varint(tag * 8 + 2) + _audit_varint(len(data)) + data


def checkpoint_uint(tag, value):
    return _audit_varint(tag * 8) + _audit_varint(value) if value else b""


def retained_checkpoint_stamp(rows, position, record):
    fields = {1: True, 2: True, 3: False, 4: True, 5: False, 6: True,
              7: True, 9: True, 10: True, 11: True, 12: True}
    stamp = _audit_closed(record.bytes(2), fields, optional=set(fields))
    if stamp.has(2):
        return _audit_closed(stamp.original, fields, optional={7, 10, 12}), None
    descriptor = retained_checkpoint_descriptor(rows, position)
    require(descriptor is not None, "checkpoint original has no backing segment descriptor")
    require(not any(stamp.has(tag) for tag in (1, 2, 5, 7, 9, 10, 11, 12)),
            "local original repeats its segment descriptor")
    return expand_checkpoint_stamp(stamp, descriptor, stamp.bytes(6)), descriptor


def expand_checkpoint_stamp(stamp, descriptor, vault_id):
    reference = descriptor.message(1)
    fields = [
        checkpoint_field(1, reference.bytes(3)),
        checkpoint_field(2, descriptor.bytes(3)),
        checkpoint_uint(3, stamp.uint(3)),
        checkpoint_field(4, stamp.bytes(4)),
        checkpoint_uint(5, descriptor.uint(5)),
        checkpoint_field(6, vault_id),
    ]
    for tag, source_tag in ((7, 8), (9, 9), (10, 6), (11, 10), (12, 2)):
        fields.extend(checkpoint_field(tag, value) for value in descriptor._values(source_tag, 2))
    return Message(b"".join(fields))


def current_checkpoint_body(rows, position, ordinal, file_id, expected, eligible):
    entry = rows.get("entries", file_id)
    require(entry is not None, "current projection carrier is missing")
    current = StoredVersion(rows.current_input(entry), file_id=file_id)
    require(current.device + struct.pack(">QI", current.seq, current.ordinal)
            == position + struct.pack(">I", ordinal), "current projection position differs")
    source_hash = rows.database.get("segment_hashes", position)
    require(source_hash is not None and len(source_hash) == 32, "current projection source hash is missing")
    body = current.original_record
    full = (checkpoint_field(1, source_hash) + checkpoint_field(2, current.epoch)
            + checkpoint_field(3, body) + checkpoint_uint(4, current.time_ms)
            + checkpoint_uint(5, eligible))
    require(blake3_hash(full) == expected, "current projection carrier differs")
    return source_hash, current.epoch, body, current.time_ms


def checkpoint_carrier(rows, position, ordinal):
    """Open the merged carrier under its physical key and verify its exact referenced bytes."""
    key = position + struct.pack(">I", ordinal)
    wire = rows.plaintext("checkpoint_merged_originals", key)
    require(wire is not None, "checkpoint original carrier is missing")
    for marker in (MERGED_CURRENT_BODY, STANDALONE_MERGED_CURRENT_BODY):
        if wire.startswith(marker):
            reference = wire[len(marker):]
            require(len(reference) == 48, "invalid current projection reference")
            return (*current_checkpoint_body(rows, position, ordinal, reference[:16], reference[16:], True), True)
    if wire.startswith(MERGED_ADMISSION):
        flags = wire[len(MERGED_ADMISSION):]
        require(flags in (b"\x00", b"\x01"), "invalid merged admission eligibility")
        record, referenced = retained_checkpoint_record(rows, position, ordinal, Message(b""))
        require(referenced is None, "merged admission forms a body reference cycle")
        descriptor = retained_checkpoint_descriptor(rows, position)
        require(descriptor is not None, "checkpoint original has no backing segment descriptor")
        return digest(descriptor.message(1)), digest(descriptor.message(2)), record.bytes(1), record.uint(2), flags == b"\x01"
    carrier = _audit_closed(wire, {1: True, 2: True, 3: True, 4: False, 5: False, 6: True},
                            optional={1, 2, 3, 4, 5, 6})
    if carrier.has(6):
        require(not any(carrier.has(tag) for tag in (1, 2, 3, 4)), "invalid merged original reference")
        record, referenced = retained_checkpoint_record(rows, position, ordinal, carrier)
        require(referenced is None, "checkpoint originals form a body reference cycle")
        descriptor = retained_checkpoint_descriptor(rows, position)
        require(descriptor is not None, "checkpoint original has no backing segment descriptor")
        body = record.bytes(1)
        full = checkpoint_field(1, body) + checkpoint_uint(2, record.uint(2))
        require(carrier.bytes(6) == blake3_hash(full), "checkpoint original contribution reference differs")
        return digest(descriptor.message(1)), digest(descriptor.message(2)), body, record.uint(2), carrier.uint(5) == 1
    return carrier.bytes(1), carrier.bytes(2), carrier.bytes(3), carrier.uint(4), carrier.uint(5) == 1


def pooled_version_input(rows, address):
    require(len(address) == 44, "invalid pooled version position")
    position, ordinal = address[:40], int.from_bytes(address[40:], "big")
    source_hash, epoch, body, time, _ = checkpoint_carrier(rows, position, ordinal)
    require(source_hash == rows.database.get("segment_hashes", position),
            "pooled version permanent hash differs")
    return (checkpoint_field(1, epoch) + checkpoint_field(2, address[:32])
            + checkpoint_uint(3, int.from_bytes(address[32:40], "big"))
            + checkpoint_uint(4, time) + checkpoint_field(5, body) + checkpoint_uint(6, ordinal))


def unpublished_version_input(rows, key, sealed):
    table, source_key = "unpublished_versions", key
    marker = b"\0own-pool/v1"
    if sealed.startswith(marker):
        require(len(sealed) <= 128, "oversized unpublished pool reference")
        source_key = rows._open_inline("unpublished-pool-reference/v1", key, sealed[len(marker):])
        require(len(source_key) == 44 and source_key[32:] == key, "unpublished pool position differs")
        table = "checkpoint_merged_originals"
        first, root = rows._pool_row(CHECKPOINT_POOL_PREFIXES[table], source_key)
        require(root is not None, "unpublished pool root is missing")
        page_marker = b"\0CFSVPAG"
        paged = root.startswith(page_marker)
        scope = table + "/paged-value" if paged else table
        if root.startswith(CHECKPOINT_POOL_GROUP):
            plain = next((value for position, value in rows._pool_members(table, first, root)
                          if position == source_key), None)
            require(plain is not None, "unpublished pool group member is missing")
        else:
            plain = rows._open_inline(scope, source_key, root[len(page_marker):] if paged else root)
        suffix = bytes((int(paged),)) + plain
        domain = LOCAL_VALUE_REPLACEMENT_SOURCE
        original = Message(pooled_version_input(rows, source_key))
    else:
        suffix, domain = sealed, LOCAL_VALUE_SCAN_SOURCE
        original = Message(rows.open(table, key, sealed)).message(1)
    fingerprint = rows.lookup(domain, table.encode() + b"\0" + struct.pack(">I", len(source_key))
                              + source_key + suffix)
    state = rows.get("settings", b"own-source-state/v1/" + key)
    version_body = Message(original.bytes(5)).bytes(1)
    require(state is not None and state.bytes(3) == fingerprint and state.uint(2) in (0, 1)
            and state.bytes(1) == derive_key(VERSION_ID, version_body),
            "unpublished source state differs from its immutable original")
    protected = rows.get("unpublished_protection", state.bytes(1) + key) is not None
    require(protected == bool(state.uint(2)), "unpublished source protection differs")
    return checkpoint_field(1, original.original) + checkpoint_uint(2, state.uint(2))


def read_pool_contribution(rows, key):
    require(len(key) in (41, 45), "invalid retained contribution position")
    kind = key[40]
    if kind == 3:
        require(len(key) == 41, "invalid retained descriptor position")
        # The contribution is the canonical shared value; deriving it checks a proof form.
        value = retained_checkpoint_descriptor_value(rows, key[:40])
        if value is None:
            return None
        retained_checkpoint_descriptor(rows, key[:40])
        return Message(value)
    require(1 <= kind <= 7 and len(key) == 45, "invalid retained original position")
    ordinal = int.from_bytes(key[41:], "big")
    wire = rows.plaintext("checkpoint_contributions", key)
    carrier = Message(b"")
    if wire.startswith(b"\0retained-body/v1"):
        body = checkpoint_carrier(rows, key[:40], ordinal)[2]
        carrier = Message(checkpoint_field(3, body))
    record, referenced = retained_checkpoint_record(rows, key[:40], ordinal, carrier, kind)
    body = record.bytes(1) if referenced is None else referenced
    return Message(checkpoint_field(1, body) + checkpoint_uint(2, record.uint(2)))


def verify_checkpoint_version(rows, version, vault_id):
    """Bind native retained originals to their authenticated contribution and permanent source facts."""
    position = version.device + struct.pack(">Q", version.seq)
    source_hash = rows.database.get("segment_hashes", position)
    clock = rows.get("settings", b"source-clock/v1/" + position)
    require(source_hash is not None and len(source_hash) == 32 and clock is not None
            and clock.bytes(1) == source_hash, "checkpoint original source hash or clock differs")
    saved_hash, epoch, body, time_ms, eligible = checkpoint_carrier(rows, position, version.ordinal)
    require((saved_hash, epoch, body, time_ms, eligible)
            == (source_hash, version.epoch, version.original_record, version.time_ms, True),
            "checkpoint original carrier differs or is ineligible")
    record, referenced = retained_checkpoint_record(rows, position, version.ordinal, Message(checkpoint_field(3, body)))
    require((record.bytes(1) if referenced is None else referenced) == body, "checkpoint original body differs")
    descriptor = retained_checkpoint_descriptor(rows, position)
    require(descriptor is not None, "checkpoint original has no backing segment descriptor")
    require(digest(descriptor.message(1)) == source_hash and digest(descriptor.message(2)) == version.epoch
            and descriptor.uint(3) in ORIGINAL_FORMATS and descriptor.uint(5) > version.ordinal
            and MIN_SIGNED_OBJECT_BYTES <= descriptor.uint(6) <= MAX_SEGMENT_BYTES,
            "checkpoint original source descriptor differs")
    ctx = parse_segment_context(descriptor.bytes(4), version.device, version.seq)
    clock_base = digest(clock.message(2)) if clock.has(2) else b""
    require(ctx["base_anchor"] == clock_base, "retained checkpoint source base differs")
    past, authority = join_source(
        version.device, version.seq, ctx["prev"], ctx["base_anchor"],
        ctx["listed"], ctx["authority_listed"])
    clock_past = parse_author_list_messages(clock.repeated_messages(3), MAX_VAULT_AUTHORS)
    clock_authority, _ = parse_authority_context(clock.bytes(4))
    require(past == clock_past and authority == clock_authority,
            "retained checkpoint source context differs from its complete clock")


ADMISSION_HEADROOM_BYTES = 4036
CHECKPOINT_SHARD_FIXED_OVERHEAD_BYTES = PAGE_OVERHEAD_BYTES
CHECKPOINT_MEMBERSHIP_RECORD_TAGS = frozenset({16, 17, 18, 19, 20, 32, 33, 34, 48, 49, 50, 51, 64, 65})
CHECKPOINT_PROOF_RECORD_TAGS = (112, 113, 114, 115, 116)
CHECKPOINT_PROOF_RECORD_TAG_SET = frozenset(CHECKPOINT_PROOF_RECORD_TAGS)


def segment_record_class(tag):
    """FORMAT.md §6.1: three disjoint record classes — ordinary, authority, proof."""
    if 16 <= tag <= 79:
        return "authority"
    if 112 <= tag <= 127:
        return "proof"
    return "ordinary"


def checkpoint_contribution_admission_max(shard_bytes=8 * 1024 * 1024, headroom_bytes=ADMISSION_HEADROOM_BYTES):
    """Largest n with PAGE_OVERHEAD_BYTES + headroom + 1 + varint_len(n) + n <= shard (8,384,451 B)."""
    room = shard_bytes - CHECKPOINT_SHARD_FIXED_OVERHEAD_BYTES - headroom_bytes
    require(room >= 2, "checkpoint shard leaves no room for a contribution")
    size = room - 2
    while 1 + len(_pb_varint(size)) + size > room:
        size -= 1
    return size


CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES = checkpoint_contribution_admission_max()
CONTRIBUTION_ADMISSION_MAX_BYTES = CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES


def checkpoint_field_size(size):
    """Encoded length of one length-delimited field with a one-byte tag."""
    return 1 + len(_audit_varint(size)) + size


def checkpoint_contribution_size(key_bytes, value_bytes):
    """Encoded CheckpointContribution{1: key, 2: value} length, without outer framing."""
    return checkpoint_field_size(key_bytes) + checkpoint_field_size(value_bytes)


def checkpoint_record_value(record_wire, commit_time_ms):
    """Canonical Format-1 IndexRecord{1: body, 2: committed_epoch_ms}."""
    return checkpoint_field(1, record_wire) + checkpoint_uint(2, commit_time_ms)


def checkpoint_record_contribution_size(tag, record_wire, commit_time_ms):
    """Encoded record contribution of one original, or None for authority/proof/manifest history."""
    if tag in CHECKPOINT_MEMBERSHIP_RECORD_TAGS or tag in CHECKPOINT_PROOF_RECORD_TAGS or tag in (3, 4):
        return None
    key_size = 44
    value_size = len(checkpoint_record_value(record_wire, commit_time_ms))
    return checkpoint_contribution_size(key_size, value_size)


def check_checkpoint_original_size(tag, record_wire, commit_time_ms):
    if tag == 2:
        require(len(record_wire) <= MAX_PACK_LOCATOR_RECORD_BYTES, "a locator record exceeds its byte bound")
    size = checkpoint_record_contribution_size(tag, record_wire, commit_time_ms)
    require(size is None or size <= CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES,
            "original checkpoint contribution exceeds its byte bound")


def _checkpoint_segment_ref(author, sequence, identity):
    return checkpoint_field(1, author) + checkpoint_uint(2, sequence) + checkpoint_field(3, _digest_wire(identity))


def checkpoint_segment_holds_proof(records):
    """Whether a segment's original records include a checkpoint proof record (tags 112..=116)."""
    return any(Message(body).has(tag) for body in records for tag in CHECKPOINT_PROOF_RECORD_TAGS)


def check_segment_record_classes(payload, batch, carries_authority):
    """FORMAT.md §6.1: strict 3-class segment isolation.
    - Ordinary (1..=15 | 80..=111), Authority (16..=79), Proof (112..=127).
    - Empty segment is ordinary.
    - Non-empty records in a segment must all belong to the same class.
    - carries_authority == True iff segment is authority class.
    - Proof-class segments must not carry BatchPart."""
    bodies = [record.bytes(1) for record in payload.repeated_messages(2)]
    if not bodies:
        require(not carries_authority, "empty segment cannot set carries_authority")
        return "ordinary"
    classes = set()
    for body in bodies:
        require(bool(body), "empty record body in segment")
        tag = _field_key(body, 0)[0]
        classes.add(segment_record_class(tag))
    require(len(classes) == 1, "segment mixes ordinary, authority, and proof record classes")
    seg_class = next(iter(classes))
    require(carries_authority == (seg_class == "authority"),
            "SegmentAuthority.carries_authority disagrees with segment record class")
    if seg_class == "proof":
        require(batch is None, "A segment with a proof record must not be part of a batch")
    return seg_class


def checkpoint_segment_input(wire, payload, device, seq, epoch):
    """Canonical Format-1 CheckpointSegmentInput (kind 3 value) of one exact signed segment.

    A segment that holds a proof record (tags 112..=116) shares ONLY proof_source (field 16);
    any other segment shares fields 1..=6."""
    records = [record.bytes(1) for record in payload.repeated_messages(2)]
    if checkpoint_segment_holds_proof(records):
        return checkpoint_field(16, wire)
    return checkpoint_segment_full_input(wire, payload, epoch, include_proof=False)


def checkpoint_segment_full_input(wire, payload, epoch, *, include_proof=True):
    """Complete CheckpointSegmentInput fields 1..=6 (plus optional 16 for proof segments)."""
    records = [record.bytes(1) for record in payload.repeated_messages(2)]
    value = checkpoint_field(1, _digest_wire(blake3_hash(wire)))
    value += checkpoint_field(2, _digest_wire(epoch))
    value += checkpoint_uint(3, struct.unpack(">I", wire[8:12])[0])
    value += checkpoint_field(4, payload.bytes(1))
    value += checkpoint_uint(5, len(records))
    value += checkpoint_uint(6, len(wire))
    if include_proof and checkpoint_segment_holds_proof(records):
        value += checkpoint_field(16, wire)
    return value


def parse_checkpoint_descriptor(value):
    """Closed canonical Format-1 CheckpointSegmentInput, without deriving a proof form."""
    return validate_protobuf_profile("CheckpointSegmentInput", value)


def checkpoint_index_keys(store, cut_epochs=None):
    """Limit held keys to the admitted epochs when the checkpoint cut is known."""
    return {epoch: derive_key(INDEX_KEY, key) for epoch, key in store.epoch_keys.items()
            if cut_epochs is None or epoch in cut_epochs}


def expand_checkpoint_descriptor(value, index_keys, key):
    """Complete CheckpointSegmentInput of one kind-3 contribution under `key`.

    A descriptor without field 16 is already complete (fields 1..=6). A proof descriptor
    carries ONLY field 16 (proof_source): fields 1..=6 are derived after opening the signed segment."""
    descriptor = parse_checkpoint_descriptor(value)
    if not descriptor.has(16):
        require(descriptor.has(1) and descriptor.has(2) and descriptor.has(3) and descriptor.has(6),
                "incomplete non-proof checkpoint segment descriptor")
        return descriptor
    require(set(descriptor.fields) == {16},
            "checkpoint proof descriptor repeats a field derived from its signed segment")
    wire = descriptor.bytes(16)
    segment = open_segment(wire, index_keys or {}, anchor_evidence_only=True)
    require(checkpoint_segment_holds_proof(segment.records),
            "checkpoint proof descriptor carries a segment without proof records")
    require(key == segment.device + struct.pack(">Q", segment.seq),
            "checkpoint proof descriptor key differs from its segment position")
    full = checkpoint_segment_full_input(wire, segment.payload, segment.epoch, include_proof=True)
    return Message(full)


def check_checkpoint_descriptor_size(wire, payload, device, seq, epoch):
    """Charge the canonical shared descriptor: for a proof segment, key and field 16 only."""
    value = checkpoint_segment_input(wire, payload, device, seq, epoch)
    require(checkpoint_contribution_size(40, len(value)) <= CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES,
            "checkpoint segment descriptor contribution exceeds its byte bound")
    return value


def parse_segment_context(context_wire, device, seq):
    """Parse Format-1 open SegmentContext bytes."""
    ctx = validate_protobuf_profile("SegmentContext", context_wire)
    require(seq > 0 and ctx.has(1) == (seq > 1), "source predecessor shape differs")
    prev = digest(ctx.message(1)) if ctx.has(1) else None
    time_ms = ctx.uint(2)
    batch = None
    if ctx.has(3):
        try:
            batch_msg = ctx.message(3)
            part, count = batch_msg.uint(1), batch_msg.uint(2)
            require(2 <= count <= 0xffffffff and 1 <= part <= count and part <= seq
                    and seq + count - part <= 0xffffffffffffffff,
                    "invalid signed batch position")
            batch = (part, count)
        except FormatError as error:
            raise BatchFormatError(str(error)) from error
    base_anchor = anchor_identity(ctx.message(4)) if ctx.has(4) else b""
    listed = parse_author_list_messages(ctx.repeated_messages(5), MAX_LISTED_AUTHORS)
    require(all(author != device for author, _, _ in listed), "author list names its own author")
    authority_listed, carries_authority = parse_authority_context(
        ctx.bytes(6) if ctx.has(6) else b""
    )
    return {
        "prev": prev, "time_ms": time_ms, "batch": batch, "base_anchor": base_anchor,
        "listed": listed, "authority_listed": authority_listed,
        "carries_authority": carries_authority, "context_wire": context_wire,
    }


def open_segment(wire, index_keys, *, check_dormancy_time=True, anchor_evidence_only=False):
    """Verify the outer signature, then decrypt with the header bytes as AAD."""
    form, vault_id, device, seq, epoch, aead, _ = authenticate_segment_header(wire)
    nonce = wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES]
    key = index_keys.get(epoch)
    require(key is not None, "segment uses an unknown key epoch")
    plaintext = aead_open(aead, key, nonce, wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES])
    payload = validate_protobuf_profile("SegmentPayload", plaintext)
    segment = Segment()
    segment.identity = blake3_hash(wire)
    segment.vault_id = vault_id
    require(len(segment.vault_id) == 16, "invalid segment vault identity")
    segment.device, segment.seq, segment.epoch = device, seq, epoch
    ctx = parse_segment_context(payload.bytes(1), device, seq)
    check_segment_record_classes(payload, ctx["batch"], ctx["carries_authority"])
    segment.context_wire = ctx["context_wire"]
    segment.prev = ctx["prev"]
    segment.time_ms = ctx["time_ms"]
    segment.batch = ctx["batch"]
    segment.base_anchor = ctx["base_anchor"]
    segment.listed = ctx["listed"]
    segment.authority_listed = ctx["authority_listed"]
    segment.check_attestations = True
    envelopes = payload.repeated_messages(2)
    segment.record_commits = []
    segment.records = []
    epoch_keys_count = 0
    for record in envelopes:
        commit_time_ms = record.uint(2)
        require(commit_time_ms <= segment.time_ms, "record commit time exceeds publication time")
        segment.record_commits.append(commit_time_ms)
        record_wire = record.bytes(1)
        segment.records.append(record_wire)
        body = validate_protobuf_profile("IndexRecordBody", record_wire)
        require(len(body.fields) == 1 and all(tag in KNOWN_RECORD_KINDS
                and len(values) == 1 and values[0][0] == 2 for tag, values in body.fields.items()),
                "record must have exactly one known variant")
        tag = next(iter(body.fields))
        if tag == 32:
            epoch_keys_count += 1
            require(epoch_keys_count <= 1, "segment carries multiple EpochKeys records")
        if tag in (49, 50, 51):
            require(segment.batch is None, "recovery notice record cannot appear in a multi-segment batch")
        check_checkpoint_original_size(tag, record_wire, commit_time_ms)
        if tag in (3, 4):
            register_manifest_page(tag, body.bytes(tag),
                                   ("segment", device, seq, len(segment.records) - 1, segment.identity))
        elif tag == 2:
            validate_pack_locator(body.message(tag), device, 13, record_wire=record_wire)
        elif tag == 96:
            parse_sync_position(body.message(tag))
        elif tag == 112:
            parse_checkpoint_attestation(record_wire, device)
        elif tag == 115:
            parse_reclamation_plan(body.bytes(tag))
        elif tag == 116:
            completed = validate_protobuf_profile("ReclamationCompleted", body.bytes(tag))
            digest(completed.message(1))
        elif tag in (1, 80):
            check_core_record(tag, body.bytes(tag), device, segment.vault_id,
                              anchor_evidence_only)
        elif tag in CORE_RECORD_KINDS or tag == 81:
            check_core_record(tag, body.message(tag), device, segment.vault_id,
                              anchor_evidence_only)
    segment.payload = payload
    segment.wire = wire
    check_checkpoint_descriptor_size(wire, payload, device, seq, epoch)
    genesis_records = [ordinal for ordinal, body in enumerate(segment.records) if Message(body).has(16)]
    is_genesis = genesis_records == [0]
    require(not genesis_records or is_genesis, "genesis must be the unique first source record")
    require((segment.base_anchor == b"") == is_genesis, "source base marker differs from genesis role")
    if is_genesis:
        require(seq == 1 and not segment.listed,
                "genesis source has a predecessor or foreign past")
        check_genesis_member([Message(body) for body in segment.records], device, epoch)
        register_genesis_anchor(segment.identity, device)
    computed_carries = any(set(Message(body).fields) & CHECKPOINT_MEMBERSHIP_RECORD_TAGS
                           for body in segment.records)
    require(ctx["carries_authority"] == computed_carries,
            "SegmentAuthority.carries_authority differs from segment records")
    segment.carries_authority = computed_carries
    try_complete_segment_past(segment)
    return segment


def verify_source_base_position(base, author, seq, identity, genesis_device, genesis_hash):
    require(len(genesis_hash) == 32 and genesis_hash != bytes(32), "source has no independent genesis anchor")
    register_genesis_anchor(genesis_hash)
    if base == b"":
        require((author, seq, identity) == (genesis_device, 1, genesis_hash), "source genesis marker is not independently pinned")
    else:
        require(base == genesis_hash and (author, seq) != (genesis_device, 1), "source base is not an admitted anchor")


def verify_source_base(source, wire, vault_id, genesis_device, genesis_hash):
    require(source.vault_id == vault_id, "source base belongs to another vault")
    verify_source_base_position(source.base_anchor, source.device, source.seq, blake3_hash(wire), genesis_device, genesis_hash)


def complete_segment_past(segment):
    """Join a segment's signed lists with its base cut and own predecessor, then
    run the checks that need its complete past."""
    cut = anchor_cut(segment.base_anchor)[0]
    past, authority = join_source(segment.device, segment.seq, segment.prev, segment.base_anchor,
                                  segment.listed, segment.authority_listed)
    position = (segment.device, segment.seq, segment.identity)
    for raw in segment.records:
        check_dormancy_reference(raw, segment.device, segment.seq, segment.prev, past)
        if segment.check_attestations and Message(raw).has(112):
            parse_checkpoint_attestation(raw, segment.device)
    validate_authority_context(position, authority, segment.carries_authority, past)
    segment._past, segment._authority = past, authority


def join_source(device, seq, prev, base, listed, authority_listed):
    """Complete past and permission context of one signed source from its base
    anchor, its signed lists and its own predecessor."""
    cut, tips = anchor_cut(base)
    require(seq > 0 and (seq == 1) == (prev is None), "causal author predecessor is malformed")
    own = next((point for point in cut if point[0] == device), None)
    require(own is None or own[1] < seq - 1 or own[1] == seq - 1 and own[2] == prev,
            "base cut places the author past its predecessor")
    predecessor = [(device, seq - 1, prev)] if seq > 1 else []
    past = merge_past(restore_past(cut, listed, device), predecessor)
    require(len(past) <= MAX_VAULT_AUTHORS, "complete past names more authors than a vault admits")
    count, previous, dependencies = authority_listed
    own_tip = next((tip for tip in tips if tip[0] == device), None)
    require(own_tip is None or previous is not None and (previous[1] > own_tip[1] or previous == own_tip),
            "base anchor tips place the author past its own permission predecessor")
    names = {author: (point, identity) for author, point, identity in listed}
    require(all(tip[0] in names and (names[tip[0]][0] > tip[2] or names[tip[0]] == (tip[2], tip[3]))
                for tip in dependencies), "authority list names a tip outside the signed author list")
    complete = restore_tips([tip for tip in tips if tip[0] != device], dependencies, device)
    return past, (count, previous, tuple(complete))


def try_complete_segment_past(segment):
    """Complete the past now when the base is known; otherwise wait for it."""
    try:
        complete_segment_past(segment)
    except MissingAnchorBase:
        pass


def base_authority_tips(segment):
    """The base anchor's authority tips by author, the start of a permission union."""
    return {tip[0]: tip for tip in anchor_cut(segment.base_anchor)[1]}


def check_dormancy_reference(original, author, seq, previous, author_list):
    """A declaration must name an authenticated position in its source past."""
    record = Message(original)
    if not record.has(19):
        return
    value = record.message(19)
    position = value.message(1)
    device = device_id_bytes(position.bytes(1))
    reference = (device, position.uint(2), digest(position.message(3)))
    past = next((point for point in author_list if point[0] == device), None)
    require(past is not None and (past[1] > reference[1] or past == reference),
            "dormancy position is outside its authenticated source past")
    if author == device:
        require(seq > 1 and reference[1] + 1 == seq and reference[2] == previous,
                "self dormancy does not name its carrier predecessor")


def check_revocation_reference(original, author_list):
    """Format-1 Revocation carries only device_id; cutoff is derived from complete past."""
    record = Message(original)
    if not record.has(34):
        return
    device_id_bytes(record.message(34).bytes(1))


# 11. Independent audit: closed, canonical protobuf, separate key and sequence.
def _audit_varint(number):
    output = bytearray()
    while number >= 128:
        output.append((number & 127) | 128)
        number >>= 7
    output.append(number)
    return bytes(output)


def _audit_closed(wire, bytes_fields, optional=(), repeated=(), fixed64=()):
    """Canonical prost schema-one encoding; optional scalar zero stays present."""
    message = Message(wire)
    encoded = bytearray()
    for number, values in sorted(message.fields.items()):
        require(number in bytes_fields, "unknown audit field")
        require(number in repeated or len(values) == 1, "duplicate audit field")
        kind = 1 if number in fixed64 else (2 if bytes_fields[number] else 0)
        for actual_kind, value in values:
            require(actual_kind == kind, "audit field wire type mismatch")
            encoded.extend(_audit_varint(number * 8 + kind))
            if kind == 2:
                require(value or number in optional or number in repeated, "noncanonical empty audit field")
                encoded.extend(_audit_varint(len(value)))
                encoded.extend(value)
            elif kind == 1:
                require(value != bytes(8) or number in optional, "noncanonical zero fixed64 field")
                encoded.extend(value)
            else:
                require(0 <= value <= (1 << 64) - 1, "audit integer overflow")
                require(value != 0 or number in optional, "noncanonical zero audit field")
                encoded.extend(_audit_varint(value))
    require(bytes(encoded) == wire, "noncanonical audit protobuf")
    return message



def _anchor_closed(name, wire, depth=0, *, message=None):
    """Require the exact closed Format-1 protobuf encoding."""
    return validate_protobuf_profile(name, wire, depth)


def parse_anchor_candidate(wire):
    """Parse a candidate and join its signed lists with its predecessor's
    complete cut. This alone does not admit its claims. A candidate whose
    predecessor chain is not available raises MissingAnchorBase: wait."""
    candidate = parse_signed_candidate(wire)
    if candidate["height"] == 1:
        previous_frontier, previous_tips = [], []
    else:
        previous_frontier, previous_tips = anchor_cut(candidate["previous_anchor"])
    candidate["frontier"] = restore_past(previous_frontier, candidate["listed_frontier"])
    candidate["authority_tips"] = restore_tips(previous_tips, candidate["listed_authority_tips"])
    require(candidate["frontier"], "empty anchor frontier")
    ANCHOR_CUTS[candidate["identity"]] = (candidate["frontier"], candidate["authority_tips"])
    return candidate


def resolved_candidate(wire):
    """A candidate with its complete cut, or None while its predecessor chain
    is unavailable: such a candidate waits and is never read against an empty cut."""
    try:
        return parse_anchor_candidate(wire)
    except MissingAnchorBase:
        parse_signed_candidate(wire)
        return None


def _peek_candidate_format(wire):
    """Peek protobuf field 1 (`format`, wire type 0) before enforcing Format-1's
    3 MiB size limit or closed-message profile validation."""
    position = 0
    scan_limit = min(len(wire), 3 * 1024 * 1024)
    while position < scan_limit:
        try:
            tag, wire_type, next_pos = _minimal_field_key(wire, position)
        except FormatError:
            return None
        if tag == 1:
            if wire_type != 0:
                return None
            try:
                version, _ = _minimal_varint(wire, next_pos)
            except FormatError:
                return None
            return version
        try:
            position = _skip_unknown_profile_field(wire, next_pos, wire_type)
        except FormatError:
            return None
    return None


def parse_signed_candidate(wire):
    """Parse Format-1 AnchorCandidate and remember it for later resolution."""
    peeked = _peek_candidate_format(wire)
    if peeked is not None:
        require(peeked <= 0xffffffff, "invalid anchor candidate format width")
        require_version(peeked, 1, "anchor candidate format")
    require(len(wire) <= 3 * 1024 * 1024, "anchor candidate exceeds 3 MiB")
    value = Message(wire)
    version = value.uint(1)
    require(version <= 0xffffffff, "invalid anchor candidate format width")
    require_version(version, 1, "anchor candidate format")
    validate_protobuf_profile("AnchorCandidate", wire)
    vault_id, height = value.bytes(2), value.uint(4)
    previous = anchor_identity(value.message(3))
    require(len(vault_id) == 16 and height > 0, "invalid anchor candidate context")
    manifest_obj = value.message(5)
    device_id_bytes(manifest_obj.bytes(1))
    digest(manifest_obj.message(3))
    require(manifest_obj.uint(2) > 0 and manifest_obj.uint(4) > 0, "invalid anchor manifest object")
    configuration = digest(value.message(8))
    frontier = []
    for item in value.repeated_messages(6):
        author = device_id_bytes(item.bytes(1))
        sequence = item.uint(2)
        identity = digest(item.message(3))
        require(sequence > 0 and (not frontier or frontier[-1][0] < author), "anchor frontier is unordered")
        frontier.append((author, sequence, identity))
    require(len(frontier) <= MAX_LISTED_AUTHORS, "anchor candidate lists more than 16384 authors")
    tips = [parse_authority_reference(raw) for raw in value.repeated_bytes(7)]
    require(all(a[0] < b[0] for a, b in zip(tips, tips[1:])), "anchor authority tips are unordered")
    require(len(tips) <= MAX_LISTED_AUTHORS, "anchor candidate lists more than 16384 authority tips")
    compacted_pages = decode_compacted_generations(value.repeated_bytes(10))
    head_bitmap_pages = decode_page_list(value.bytes(11) if value.has(11) else None)
    retired_bitmap_pages = decode_page_list(value.bytes(12) if value.has(12) else None)
    released_bitmap_pages = decode_page_list(value.bytes(13) if value.has(13) else None)
    compacted_packs_pages = decode_compacted_generations(value.repeated_bytes(14))
    plans = []
    for decision in value.repeated_messages(15):
        identity, verdict = digest(decision.message(1)), decision.uint(2)
        author = device_id_bytes(decision.bytes(3))
        require(verdict in (1, 2), "invalid anchor plan verdict")
        require(not plans or plans[-1][0] < identity, "anchor plans are not strictly ordered by identity")
        plans.append((identity, verdict, author))
    require(len(plans) <= CANDIDATE_MAX_PLANS, "anchor candidate lists more than 512 plans")
    upgrade_to_format = value.uint(16)
    require(upgrade_to_format == 0 or upgrade_to_format >= 2, "invalid anchor upgrade_to_format")
    identity = derive_key(ANCHOR_CANDIDATE, wire)
    ANCHOR_CANDIDATE_WIRES[identity] = wire
    return {"identity": identity, "vault_id": vault_id,
            "previous_anchor": previous, "height": height, "configuration_digest": configuration,
            "finalized_epoch_ms": value.uint(9), "listed_frontier": frontier,
            "listed_authority_tips": tips,
            "checkpoint": manifest_obj.original,
            "compacted_pages": compacted_pages,
            "head_bitmap_pages": head_bitmap_pages,
            "retired_bitmap_pages": retired_bitmap_pages,
            "released_bitmap_pages": released_bitmap_pages,
            "compacted_packs_pages": compacted_packs_pages,
            "plans": plans,
            "upgrade_to_format": upgrade_to_format}


def decode_page_list(raw):
    """FORMAT.md §6.4: a `PageList` message; ``None`` is the empty list."""
    if raw is None:
        return {"depth": 0, "count": 0, "top": None}
    value = validate_protobuf_profile("PageList", raw)
    count = value.uint(1)
    require(count > 0 and value.has(2), "invalid page list")
    _, _, top = _checkpoint_data_reference(value.bytes(2))
    return {"depth": page_list_depth(count), "count": count, "top": top}


def decode_compacted_generations(raws):
    """FORMAT.md §6.4: repeated CompactedGeneration{1: end_height, 2: pages}."""
    require(len(raws) <= COMPACTED_MAX_GENERATIONS, "too many compacted generations")
    generations = []
    for raw in raws:
        msg = validate_protobuf_profile("CompactedGeneration", raw)
        end_height = msg.uint(1)
        require(end_height > 0 and msg.has(2), "invalid compacted generation")
        generations.append((end_height, decode_page_list(msg.bytes(2))))
    return generations


def page_nonce(index_key, aad, plaintext):
    """Writer's deterministic nonce for a Format-1 CFSPAGE\\n object."""
    return keyed_hash(index_key, PAGE_NONCE.encode() + b"\x00" + aad + plaintext)[:24]


def peek_cfspage_header(wire):
    """Inspect unauthenticated 76-byte CFSPAGE\\n header before decryption (FORMAT.md §6.4).

    Magic and version are checked BEFORE version-1 length/header_len bounds so higher
    versions always report UnsupportedVersion rather than FormatError."""
    require(len(wire) >= 12 and wire[:8] == PAGE_MAGIC, "invalid CFSPAGE frame")
    version = struct.unpack_from(">I", wire, 8)[0]
    require_version(version, 1, "page")
    require(PAGE_OVERHEAD_BYTES <= len(wire) <= PAGE_MAX_BYTES, "invalid CFSPAGE frame length")
    vault_id = wire[12:28]
    header_len = struct.unpack_from(">I", wire, 28)[0]
    require(header_len == PAGE_HEADER_BYTES, "invalid CFSPAGE header length")
    epoch_hash_alg = struct.unpack_from(">I", wire, 32)[0]
    require(epoch_hash_alg != 0, "zero CFSPAGE epoch hash algorithm")
    if epoch_hash_alg > 1:
        raise UnsupportedVersion("unsupported CFSPAGE epoch hash algorithm %d" % epoch_hash_alg)
    epoch = wire[36:68]
    aead_alg = struct.unpack_from(">I", wire, 68)[0]
    require(aead_alg != 0, "zero CFSPAGE AEAD algorithm")
    if aead_alg > 1:
        raise UnsupportedVersion("unsupported CFSPAGE AEAD algorithm %d" % aead_alg)
    kind = struct.unpack_from(">I", wire, 72)[0]
    require(kind != 0, "zero CFSPAGE kind")
    if kind not in KNOWN_PAGE_KINDS:
        raise UnsupportedVersion("unsupported CFSPAGE kind %d" % kind)
    return vault_id, epoch, kind


def open_cfspage(wire, vault_id, expected_kind, index_key_for, expected_epoch=None):
    """Authenticate and decrypt one unified CFSPAGE\\n object (AAD = wire[:76])."""
    require(len(vault_id) == 16, "invalid CFSPAGE vault id")
    header_vault_id, epoch, kind = peek_cfspage_header(wire)
    require(header_vault_id == vault_id, "CFSPAGE vault id differs")
    require(kind == expected_kind, "unexpected CFSPAGE kind %d (expected %d)" % (kind, expected_kind))
    require(expected_epoch is None or epoch == expected_epoch, "CFSPAGE epoch differs")
    key = index_key_for(epoch) if callable(index_key_for) else index_key_for
    require(key is not None, "CFSPAGE index key is unavailable")
    plaintext = aead_open(AEAD_XCHACHA20POLY1305, key,
                          wire[PAGE_AAD_PREFIX_BYTES:PAGE_AAD_PREFIX_BYTES + 24],
                          wire[PAGE_AAD_PREFIX_BYTES + 24:],
                          wire[:PAGE_AAD_PREFIX_BYTES])
    return epoch, plaintext


def authenticated_cfspages(names, data, vault_id, expected_kind, index_key_for, shard_chars,
                           *, expected_epoch=None, released=()):
    """Fetch each canonical k/ page and authenticate it as expected_kind."""
    for name in names:
        kind, (identity, length) = parse_object_name(name)
        require(kind == "checkpoint-data" and PAGE_OVERHEAD_BYTES <= length <= PAGE_MAX_BYTES,
                "invalid CFSPAGE child name")
        physical = _checkpoint_data_name(identity, length, shard_chars)
        require(physical not in released, "CFSPAGE child was released")
        wire = data.get(physical)
        require(wire is not None, "CFSPAGE child is missing")
        require(len(wire) == length and blake3_hash(wire) == identity,
                "CFSPAGE child does not match its name")
        _, plain = open_cfspage(wire, vault_id, expected_kind, index_key_for, expected_epoch)
        yield plain


PAGE_LIST_BRANCH_MAX = 8192
PAGE_LIST_MAX_DEPTH = 3
COMPACTED_VERSION_ENTRY_BYTES = 49
COMPACTED_PAGE_MAX_IDS = 21399
COMPACTED_PACK_PAGE_MAX_IDS = 13107
COMPACTED_MAX_GENERATIONS = 64


def page_list_depth(count):
    """The only valid depth of a Format-1 PageList of ``count`` leaves."""
    if count <= 1:
        return 0
    for depth in range(1, PAGE_LIST_MAX_DEPTH + 1):
        if count <= PAGE_LIST_BRANCH_MAX ** depth:
            return depth
    raise FormatError("too many pages in page list")


def decode_page_list_branch(plaintext):
    """Decode PageKind = 16 (PageListBranch): u8(level: 1..=3) || u32be(count: 1..=8192) || count * PageRef40."""
    require(5 <= len(plaintext) <= 1024 * 1024, "invalid page-list branch length")
    level = plaintext[0]
    count = struct.unpack_from(">I", plaintext, 1)[0]
    require(1 <= level <= PAGE_LIST_MAX_DEPTH and 0 < count <= PAGE_LIST_BRANCH_MAX,
            "invalid page-list branch header")
    children, rest = page_references(plaintext[5:], count)
    require(not rest, "page-list branch trailing bytes")
    return level, children


def cfspage_list(page_list, data, vault_id, index_key_for, shard_chars, *, expected_epoch=None, released=()):
    """Walk a Format-1 PageList: returns (all_names, leaf_names)."""
    if page_list["top"] is None:
        return [], []
    names, leaves = [], []
    stack = [(page_list["top"], page_list["depth"], True)]
    while stack:
        name, level, last = stack.pop()
        names.append(name)
        if level == 0:
            leaves.append(name)
            continue
        plaintext = next(authenticated_cfspages(
            [name], data, vault_id, PAGE_KIND_PAGE_LIST_BRANCH, index_key_for,
            shard_chars, expected_epoch=expected_epoch, released=released))
        found, children = decode_page_list_branch(plaintext)
        require(found == level and (last or len(children) == PAGE_LIST_BRANCH_MAX),
                "invalid page-list branch")
        for index in reversed(range(len(children))):
            stack.append((children[index], level - 1, last and index == len(children) - 1))
    require(len(leaves) == page_list["count"], "page-list leaf count differs")
    return names, leaves


def decode_compacted_version_page(plaintext):
    """Decode PageKind = 33 (CompactedData):
    u32be(hash_alg = 1) || u32be(count: 1..=21399) || count * (VersionId32 || FileId16 || u8(entry_class)).

    Returns list of (version_id32, file_id16, entry_class) sorted strictly ascending by version_id32."""
    require(8 <= len(plaintext) <= 1024 * 1024, "invalid compacted data page length")
    hash_alg, count = struct.unpack_from(">II", plaintext, 0)
    require_algorithm("hash", hash_alg, "compacted page hash")
    require(0 < count <= COMPACTED_PAGE_MAX_IDS
            and len(plaintext) == 8 + count * COMPACTED_VERSION_ENTRY_BYTES,
            "invalid compacted data page count")
    entries = []
    prev_id = None
    for offset in range(8, len(plaintext), COMPACTED_VERSION_ENTRY_BYTES):
        vid = plaintext[offset:offset + 32]
        fid = plaintext[offset + 32:offset + 48]
        entry_class = plaintext[offset + 48]
        require(entry_class in COMPACTED_ENTRY_CLASSES,
                "invalid compacted version entry class %d" % entry_class)
        require(prev_id is None or prev_id < vid, "unordered compacted version identities")
        prev_id = vid
        entries.append((vid, fid, entry_class))
    return entries


def compacted_generations(generations, data, vault_id, index_key_for, shard_chars, height,
                          *, expected_epoch=None, released=(), collect=None):
    """Read Fenwick binary-carry generations (repeated CompactedGeneration + PageKind 33).

    Returns dict mapping VersionId32 -> (FileId16, entry_class)."""
    require(len(generations) <= COMPACTED_MAX_GENERATIONS, "too many compacted generations")
    seen = {}
    last_end = 0
    for end, page_list in generations:
        require(last_end < end <= height and height - end < (end & -end) and page_list["count"] > 0,
                "invalid compacted generation boundary")
        last_end = end
        gen_epoch = expected_epoch if end == height else None
        all_names, leaves = cfspage_list(
            page_list, data, vault_id, index_key_for, shard_chars,
            expected_epoch=gen_epoch, released=released)
        if collect is not None:
            for name in all_names:
                _, (digest_value, length) = parse_object_name(name)
                collect.add(_checkpoint_data_name(digest_value, length, shard_chars))
        last_id = None
        for leaf_offset, leaf_name in enumerate(leaves):
            data_plain = next(authenticated_cfspages(
                [leaf_name], data, vault_id, PAGE_KIND_COMPACTED_DATA,
                index_key_for, shard_chars, expected_epoch=gen_epoch, released=released))
            entries = decode_compacted_version_page(data_plain)
            if leaf_offset + 1 < len(leaves):
                require(len(entries) == COMPACTED_PAGE_MAX_IDS, "nonfinal compacted data leaf is not full")
            require(last_id is None or last_id < entries[0][0], "unordered compacted generation leaves")
            last_id = entries[-1][0]
            for vid, fid, entry_class in entries:
                require(vid not in seen, "duplicate compacted identity across generations")
                seen[vid] = (fid, entry_class)
    return seen


def decode_compacted_pack_page(plaintext):
    """Decode PageKind = 37 (CompactedPackData): u32be(count: 1..=13107) || count * PackId80."""
    require(4 <= len(plaintext) <= 1024 * 1024, "invalid compacted pack data page length")
    count = struct.unpack_from(">I", plaintext, 0)[0]
    require(0 < count <= COMPACTED_PACK_PAGE_MAX_IDS and len(plaintext) == 4 + count * 80,
            "invalid compacted pack data page count")
    packs = [plaintext[i:i + 80] for i in range(4, len(plaintext), 80)]
    for pack in packs:
        pack_identity(pack)
    require(all(a < b for a, b in zip(packs, packs[1:])), "unordered compacted pack identities")
    return packs


def compacted_pack_generations(generations, data, vault_id, index_key_for, shard_chars, height,
                               *, expected_epoch=None, released=(), collect=None):
    """Read Fenwick binary-carry dead-pack generations (repeated CompactedGeneration + PageKind 37)."""
    require(len(generations) <= COMPACTED_MAX_GENERATIONS, "too many compacted pack generations")
    seen = set()
    seen_slots = set()
    last_end = 0
    for end, page_list in generations:
        require(last_end < end <= height and height - end < (end & -end) and page_list["count"] > 0,
                "invalid compacted pack generation boundary")
        last_end = end
        gen_epoch = expected_epoch if end == height else None
        all_names, leaves = cfspage_list(
            page_list, data, vault_id, index_key_for, shard_chars,
            expected_epoch=gen_epoch, released=released)
        if collect is not None:
            for name in all_names:
                _, (digest_value, length) = parse_object_name(name)
                collect.add(_checkpoint_data_name(digest_value, length, shard_chars))
        last_pack = None
        for leaf_offset, leaf_name in enumerate(leaves):
            data_plain = next(authenticated_cfspages(
                [leaf_name], data, vault_id, PAGE_KIND_COMPACTED_PACK_DATA,
                index_key_for, shard_chars, expected_epoch=gen_epoch, released=released))
            packs = decode_compacted_pack_page(data_plain)
            if leaf_offset + 1 < len(leaves):
                require(len(packs) == COMPACTED_PACK_PAGE_MAX_IDS,
                        "nonfinal compacted pack data leaf is not full")
            require(last_pack is None or last_pack < packs[0],
                    "unordered compacted pack generation leaves")
            last_pack = packs[-1]
            for pack in packs:
                slot_key = pack[:40]
                require(pack not in seen and slot_key not in seen_slots,
                        "duplicate compacted pack identity or author slot across generations")
                seen.add(pack)
                seen_slots.add(slot_key)
    return seen


def decode_bitmap_pages(pages, count):
    """Reassemble raw high-bit-first bitmap chunks (PageKind 34/35/36) over `count` items."""
    size = (count + 7) // 8
    capacity = 1024 * 1024
    bits = bytearray()
    for page in pages:
        expected = min(capacity, size - len(bits))
        require(expected > 0 and len(page) == expected, "invalid bitmap page length")
        bits.extend(page)
    require(len(bits) == size, "truncated bitmap")
    unused = (8 - count % 8) % 8
    require(not bits or not (bits[-1] & ((1 << unused) - 1)), "nonzero bitmap padding")
    return bits


def decode_archive_records(pages, maximum):
    """Reassemble length-prefixed records from PageKind = 48/49 archive chunks (1 MiB each)."""
    limit = 1024 * 1024
    buffer = bytearray()
    entry_size = None
    previous_size = limit
    for page in pages:
        require(previous_size == limit, "short interior archive record page")
        require(0 < len(page) <= limit, "invalid archive record page length")
        previous_size = len(page)
        buffer.extend(page)
        consumed = 0
        while True:
            if entry_size is None:
                if len(buffer) - consumed < 4:
                    break
                entry_size = struct.unpack_from(">I", buffer, consumed)[0]
                consumed += 4
                require(0 < entry_size <= maximum, "invalid archive record length")
            if len(buffer) - consumed < entry_size:
                break
            yield bytes(buffer[consumed:consumed + entry_size])
            consumed += entry_size
            entry_size = None
        del buffer[:consumed]
    require(entry_size is None and not buffer, "truncated archive record stream")


def archive_page_list(manifest, tag):
    return decode_page_list(manifest.bytes(tag) if manifest.has(tag) else None)


def archive_tree(store, manifest, tag, data, keys_for, used):
    names, leaves = cfspage_list(archive_page_list(manifest, tag), data, store.vault_id,
                                 keys_for, store.hash_shard_chars, expected_epoch=manifest.key_epoch)
    sizes = {}
    for name in names:
        _, (identity, length) = parse_object_name(name)
        canonical = _checkpoint_data_name(identity, length, store.hash_shard_chars)
        used.add(canonical)
        sizes[canonical] = length
    return sizes, leaves


def checkpoint_archive_records(store, manifest, data, keys_for, used, tag, page_kind, maximum):
    _, names = archive_tree(store, manifest, tag, data, keys_for, used)

    def pages():
        # Only full interior leaves may survive an epoch rotation.
        for index, name in enumerate(names):
            epoch = manifest.key_epoch if index + 1 == len(names) else None
            yield from authenticated_cfspages(
                (name,), data, store.vault_id, page_kind, keys_for,
                store.hash_shard_chars, expected_epoch=epoch)

    return decode_archive_records(pages(), maximum)


def decode_checkpoint_authority_archive(store, manifest, data, keys, used):
    """Open signed originals from authority_archive_pages (manifest tag 6, PageKind = 48)."""
    frontier = {device_id_bytes(item.bytes(1)): (item.uint(2), digest(item.message(3)))
                for item in manifest.repeated_messages(2)}
    claimed_tips = [parse_authority_reference(raw) for raw in manifest._values(3, 2)]
    pending = {(author, seq): identity for author, _, seq, identity in claimed_tips}
    previous_position = None
    archived = {}
    observations = []
    for wire in checkpoint_archive_records(store, manifest, data, keys.get, used,
                                           6, PAGE_KIND_AUTHORITY_ARCHIVE, MAX_SEGMENT_BYTES):
        source = open_core_segment(wire, keys, anchor_evidence_only=True)
        position = (source.device, source.seq)
        limit, tip = frontier.get(source.device, (0, None))
        require(source.vault_id == store.vault_id
                and (previous_position is None or previous_position < position)
                and source.seq <= limit and (source.seq < limit or source.identity == tip),
                "checkpoint authority original differs from its cut")
        require(pending.pop(position, source.identity) == source.identity,
                "checkpoint authority tip differs from its original")
        archived[position] = source
        for raw in source.records:
            record = Message(raw)
            if record.has(19):
                declaration = record.message(19)
                ref = declaration.message(1)
                position_key = (device_id_bytes(ref.bytes(1)), ref.uint(2))
                observations.append((position_key, (digest(ref.message(3)), declaration.uint(2))))
        previous_position = position
    dormancy_positions = set()
    for position, expected in observations:
        observed = archived.get(position)
        require(observed is not None and (observed.identity, observed.time_ms) == expected,
                "checkpoint authority archive omits an exact dormancy observation")
        dormancy_positions.add(position)
    archive_tips = {}
    for source in archived.values():
        if source.carries_authority:
            verify_checkpoint_authority_context(source, archived)
            verify_checkpoint_permission_group(source, archived)
            merge_authority(archive_tips, (source.device, source.authority_context[0],
                                           source.seq, source.identity))
    for position, source in archived.items():
        if source.carries_authority:
            continue
        require(position in dormancy_positions,
                "checkpoint authority archive carries an unreferenced ordinary segment")
    require(not pending and [tip for _, tip in sorted(archive_tips.items())] == claimed_tips,
            "checkpoint authority archive tips differ from the manifest")
    return archived, frontier


def authenticate_store_genesis(segment, vault_id, epoch_keys, trust_anchor):
    """Bind an original Format-1 genesis segment (non-special epoch_0, empty Genesis {})."""
    records = [Message(raw) for raw in segment.records]
    genesis_ordinals = [ordinal for ordinal, record in enumerate(records) if record.has(16)]
    require(genesis_ordinals == [0] and segment.seq == 1 and segment.vault_id == vault_id
            and not segment.listed, "invalid genesis source")
    genesis_key = epoch_keys.get(segment.epoch)
    require(genesis_key is not None and derive_key(EPOCH_IDENTITY, genesis_key) == segment.epoch,
            "genesis key epoch is unavailable or invalid")
    check_genesis_member(records, segment.device, segment.epoch)
    identity = (vault_id, segment.device, segment.identity)
    require(trust_anchor is None or identity == trust_anchor, "store differs from trust anchor")
    register_genesis_anchor(segment.identity, segment.device)
    genesis = records[0].message(16)
    validate_protobuf_profile("Genesis", genesis.original)
    return identity, genesis


def check_genesis_member(records, device, genesis_epoch):
    members = [record.message(17) for record in records if record.has(17)
               and device_id_bytes(record.message(17).bytes(1)) == device]
    require(len(members) == 1, "genesis requires one member record for its author")
    member = members[0]
    require(device_id_bytes(member.bytes(2)) == device
            and digest(member.message(10)) == genesis_epoch
            and len(member._values(11, 2)) == 1
            and len(member.message(11).message(2).bytes(3)) == 90,
            "genesis member must carry exactly one sealed epoch key for the genesis epoch")


def remember_archived_candidates(store, manifest, data):
    """Remember the signed candidates of a manifest's anchor archive stream (tag 7, PageKind = 49)."""
    if not manifest.has(7):
        return
    keys = checkpoint_index_keys(store)
    for wire in checkpoint_archive_records(store, manifest, data, keys.get, set(),
                                           7, PAGE_KIND_ANCHOR_ARCHIVE, 32 * 1024 * 1024):
        archive = validate_protobuf_profile("AnchorArchive", wire)
        parse_signed_candidate(archive.bytes(1))


def _decode_vote_proofs(archive, candidate):
    """Extract (author_device_id, signature_bytes, survivors_verified) from AnchorArchive.votes."""
    votes = []
    for proof in archive.repeated_messages(2):
        author = device_id_bytes(proof.bytes(1))
        sig_msg = proof.message(2)
        require(sig_msg.uint(1) == 1 and len(sig_msg.bytes(2)) == 64, "invalid anchor vote proof signature")
        declared = proof.uint(3)
        require(declared in (0, 1), "invalid anchor vote proof declaration")
        votes.append((author, (sig_msg.bytes(2), bool(declared))))
    return votes


def verify_checkpoint_archives(store, manifest, data, *, head=None, chain=None):
    """Verify authority_archive_pages (6) and anchor_archive_pages (7)."""
    remember_archived_candidates(store, manifest, data)
    keys = checkpoint_index_keys(store)
    used = set()
    archived, frontier = decode_checkpoint_authority_archive(store, manifest, data, keys, used)
    for position, source in archived.items():
        original = store.accepted.get(position)
        require(original is None or original.identity == source.identity,
                "checkpoint authority original conflicts with the accepted source")
    previous = store.genesis[2]
    signers = [store.genesis[1]]
    members = {store.genesis[1]: (True, True)}
    previous_frontier = [(store.genesis[1], 1, store.genesis[2])]
    genesis_original = archived.get((store.genesis[1], 1))
    if archived:
        require(genesis_original is not None, "checkpoint archive omits its anchored genesis")
        authenticate_store_genesis(genesis_original, store.vault_id, store.epoch_keys, store.genesis)
        store.genesis_epoch = genesis_original.epoch
    previous_time = 0 if genesis_original is None else genesis_original.record_commits[0]
    previous_upgrade = 0
    records = checkpoint_archive_records(store, manifest, data, keys.get, used,
                                         7, PAGE_KIND_ANCHOR_ARCHIVE, 32 * 1024 * 1024)
    verified_chain = []
    height = 0
    for height, wire in enumerate(records, 1):
        archive = validate_protobuf_profile("AnchorArchive", wire)
        candidate = parse_anchor_candidate(archive.bytes(1))
        require(candidate["height"] == height and candidate["previous_anchor"] == previous,
                "checkpoint anchor archive does not extend its chain")
        votes = _decode_vote_proofs(archive, candidate)
        next_members, latest, authority = anchor_archived_cut_facts(store, candidate, archived)
        required, signers = anchor_required_signers(signers, members, next_members)
        active_max_formats = anchor_active_max_formats(authority, next_members)
        verify_anchor_link(candidate, votes, required, signers, previous,
                           height - 1, previous_frontier, previous_time, latest,
                           previous_upgrade_to_format=previous_upgrade,
                           cut_active_max_formats=active_max_formats,
                           has_active_recovery=authority.has_active_recovery())
        if getattr(store, "stop_notices", ()):
            store.notice_voters[candidate["identity"]] = frozenset(required)
            store.notice_upgrades[candidate["identity"]] = candidate.get("upgrade_to_format", 0)
        verified_chain.append(dict(candidate, required_voters=frozenset(required),
                                   revokers=authority.revokers, revoked_voters=frozenset(authority.cutoffs)))
        members, previous = next_members, candidate["identity"]
        previous_frontier = candidate["frontier"]
        previous_time = candidate["finalized_epoch_ms"]
        previous_upgrade = candidate.get("upgrade_to_format", 0)
    require(previous == anchor_identity(manifest.message(1)), "checkpoint anchor archive does not reach its base")
    if previous != store.genesis[2]:
        require_frontier_extends(previous_frontier, frontier)
    if head is not None:
        candidate, votes, candidate_carriers, wire = head
        checked = verify_anchor_checkpoint_claim(candidate, wire, keys)
        require(checked.original == manifest.original, "anchor checkpoint differs")
        next_members, latest, authority = anchor_archived_cut_facts(
            store, candidate, archived, publisher=wire[32:64])
        required, next_signers = anchor_required_signers(signers, members, next_members)
        active_max_formats = anchor_active_max_formats(authority, next_members)
        require(any(author in required and authority.can_rotate_epoch(author, sequence)
                    for author, sequence in candidate_carriers),
                "anchor candidate lacks authorized carrier")
        verify_anchor_link(candidate, votes, required, next_signers, previous,
                           height, previous_frontier, previous_time, latest,
                           previous_upgrade_to_format=previous_upgrade,
                           cut_active_max_formats=active_max_formats,
                           has_active_recovery=authority.has_active_recovery())
        if getattr(store, "stop_notices", ()):
            store.notice_voters[candidate["identity"]] = frozenset(required)
            store.notice_upgrades[candidate["identity"]] = candidate.get("upgrade_to_format", 0)
        verified_chain.append(dict(candidate, required_voters=frozenset(required),
                                   revokers=authority.revokers, revoked_voters=frozenset(authority.cutoffs)))
    # Archive pages supply the authority events needed to establish the cut.
    # A later recovery envelope may have opened additional, ineligible epochs.
    if head is None and archived:
        authority = CoreStoreAuthority(store, store_authority_events(archived.values()))
    if archived or head is not None:
        cut_epochs = set(authority.epochs) | authority.historical_key_epochs()
    else:
        cut_epochs = {store.genesis_epoch}
    require(manifest.key_epoch in cut_epochs and
            all(peek_cfspage_header(data[name])[1] in cut_epochs for name in used),
            "checkpoint page epoch is outside the cut")
    manifest.cut_epochs = cut_epochs
    if chain is not None:
        chain.extend(verified_chain)
    return used


def parse_reclamation_plan(plan_wire):
    """Parse canonical inner ReclamationPlan bytes; identity hashes inner ReclamationPlan."""
    plan = validate_protobuf_profile("ReclamationPlan", plan_wire)
    previous = anchor_identity(plan.message(1))
    store = plan.bytes(2)
    require(len(store) == 16 and store != bytes(16), "reclamation plan names no store")
    dead_packs = decode_page_list(plan.bytes(3) if plan.has(3) else None)
    repacked_packs = decode_page_list(plan.bytes(4) if plan.has(4) else None)
    superseded_objects = decode_page_list(plan.bytes(5) if plan.has(5) else None)
    require(dead_packs["count"] or repacked_packs["count"] or superseded_objects["count"],
            "reclamation plan lists no page lists")
    delete_count = plan.uint(6)
    require(delete_count > 0, "reclamation plan lists no object")
    return {"identity": derive_key(RECLAMATION_PLAN, plan_wire),
            "previous_anchor": previous, "store": store,
            "dead_packs": dead_packs, "repacked_packs": repacked_packs,
            "superseded_objects": superseded_objects,
            "delete_count": delete_count, "delete_bytes": plan.uint(7),
            "not_before_epoch_ms": plan.uint(8)}


def _decode_superseded_object_ref(rest):
    """Decode one binary SupersededObjectRef from PageKind = 66 leaf (FORMAT.md §6.4)."""
    require(len(rest) >= 1, "truncated superseded object reference")
    tag = rest[0]
    require(tag != 0, "zero superseded object tag")
    if tag == 1:
        require(len(rest) >= 81, "truncated superseded manifest reference")
        publisher = rest[1:33]
        pub_seq = struct.unpack_from(">Q", rest, 33)[0]
        hash_alg = struct.unpack_from(">I", rest, 41)[0]
        require(hash_alg != 0, "zero superseded hash algorithm")
        if hash_alg > 1:
            raise UnsupportedVersion("unsupported superseded hash algorithm %d" % hash_alg)
        h = rest[45:77]
        length = struct.unpack_from(">I", rest, 77)[0]
        require(pub_seq > 0 and 0 < length <= CONTAINER_MAX_BYTES, "invalid superseded manifest reference")
        return rest[:81], ("checkpoint", (publisher, pub_seq, h, length)), rest[81:]
    if tag in (2, 3):
        require(len(rest) >= 41, "truncated superseded object reference")
        hash_alg = struct.unpack_from(">I", rest, 1)[0]
        require(hash_alg != 0, "zero superseded hash algorithm")
        if hash_alg > 1:
            raise UnsupportedVersion("unsupported superseded hash algorithm %d" % hash_alg)
        h = rest[5:37]
        length = struct.unpack_from(">I", rest, 37)[0]
        if tag == 2:
            require(PAGE_OVERHEAD_BYTES <= length <= PAGE_MAX_BYTES, "invalid superseded page length")
            return rest[:41], ("checkpoint-data", (h, length)), rest[41:]
        require(0 < length <= CONTAINER_MAX_BYTES, "invalid superseded recovery length")
        return rest[:41], ("recovery", (h, length)), rest[41:]
    raise UnsupportedVersion("unsupported superseded object tag %d" % tag)


def verify_reclamation_pages(plan, vault_id, data, index_key_for, hash_shard_chars=1,
                             used=None, superseded=None, survivors=None):
    """Verify dead_packs (64), repacked_packs (65), and superseded_objects (66) PageLists.

    A missing page raises KeyError; any other defect raises FormatError or UnsupportedVersion."""
    pages_seen = set()

    def walk_section(page_list, expected_kind):
        if page_list["top"] is None:
            return []
        try:
            all_names, leaf_names = cfspage_list(page_list, data, vault_id, index_key_for, hash_shard_chars)
        except FormatError as error:
            if "is missing" in str(error):
                raise KeyError(str(error)) from error
            raise
        for name in all_names:
            _, (identity, length) = parse_object_name(name)
            physical = _checkpoint_data_name(identity, length, hash_shard_chars)
            pages_seen.add(physical)
            if used is not None:
                used.add(physical)
        plains = []
        for leaf in leaf_names:
            _, (identity, length) = parse_object_name(leaf)
            physical = _checkpoint_data_name(identity, length, hash_shard_chars)
            wire = data.get(physical)
            if wire is None:
                raise KeyError(physical)
            require(len(wire) == length and blake3_hash(wire) == identity,
                    "plan page differs from its name")
            _, plain = open_cfspage(wire, vault_id, expected_kind, index_key_for)
            require(len(plain) >= 20, "truncated plan leaf")
            require(plain[:16] == plan["store"], "plan leaf belongs to another store")
            plains.append(plain)
        return plains

    dead_packs = []
    for plain in walk_section(plan["dead_packs"], PAGE_KIND_DEAD_PACKS):
        count = struct.unpack_from(">I", plain, 16)[0]
        rest = plain[20:]
        require(count > 0 and len(rest) == count * 80, "invalid dead-packs leaf count")
        for offset in range(0, len(rest), 80):
            pack = rest[offset:offset + 80]
            pack_identity(pack)
            require(not dead_packs or dead_packs[-1] < pack, "dead packs are unsorted or repeated")
            dead_packs.append(pack)

    repacked_packs = []
    survivor_packs = set()
    for plain in walk_section(plan["repacked_packs"], PAGE_KIND_REPACKED_PACKS):
        count = struct.unpack_from(">I", plain, 16)[0]
        rest = plain[20:]
        require(count > 0, "empty repacked-packs leaf")
        for _ in range(count):
            require(len(rest) >= 84, "truncated repacked pack entry")
            pack = rest[:80]
            unit_count = struct.unpack_from(">I", rest, 80)[0]
            rest = rest[84:]
            pack_identity(pack)
            require(0 < unit_count <= 32768 and len(rest) >= unit_count * 116,
                    "invalid repacked pack unit count")
            prev_unit = None
            for _ in range(unit_count):
                hash_alg = struct.unpack_from(">I", rest, 0)[0]
                require_algorithm("hash", hash_alg, "survivor unit hash")
                unit_hash = rest[4:36]
                require(prev_unit is None or prev_unit < unit_hash, "repacked units unsorted or repeated")
                prev_unit = unit_hash
                survivor_pack = rest[36:116]
                pack_identity(survivor_pack)
                survivor_packs.add(survivor_pack)
                rest = rest[116:]
            require(not repacked_packs or repacked_packs[-1] < pack,
                    "repacked packs are unsorted or repeated")
            repacked_packs.append(pack)
        require(not rest, "trailing bytes in repacked-packs leaf")

    superseded_refs = []
    prev_raw = None
    for plain in walk_section(plan["superseded_objects"], PAGE_KIND_SUPERSEDED_OBJECTS):
        count = struct.unpack_from(">I", plain, 16)[0]
        rest = plain[20:]
        require(count > 0, "empty superseded-objects leaf")
        for _ in range(count):
            raw_entry, parsed_ref, rest = _decode_superseded_object_ref(rest)
            require(prev_raw is None or prev_raw < raw_entry, "superseded objects unsorted or repeated")
            prev_raw = raw_entry
            superseded_refs.append(parsed_ref)
        require(not rest, "trailing bytes in superseded-objects leaf")

    require(set(dead_packs).isdisjoint(repacked_packs), "pack appears in more than one plan section")
    for kind, ref in superseded_refs:
        if kind == "checkpoint-data":
            physical = _checkpoint_data_name(ref[0], ref[1], hash_shard_chars)
            require(physical not in pages_seen, "plan supersedes a page of its own proof")
    all_packs = dead_packs + repacked_packs
    require(set(all_packs).isdisjoint(survivor_packs),
            "reclamation plan deletes one of its own survivor packs")
    total_bytes = sum(struct.unpack(">I", pack[76:80])[0] for pack in all_packs) + sum(
        ref[-1] for _, ref in superseded_refs)
    require(len(all_packs) + len(superseded_refs) == plan["delete_count"]
            and total_bytes == plan["delete_bytes"],
            "plan totals differ from verified pages")
    if superseded is not None:
        superseded.extend(superseded_refs)
    if survivors is not None:
        if isinstance(survivors, set):
            survivors.update(survivor_packs)
        else:
            survivors.extend(sorted(survivor_packs))
    return all_packs


def evaluate_reclamation_plans(plans_in_eval_order):
    """Evaluate reclamation plans in deterministic order with vault-wide
    `all_deletes ∩ all_survivors == ∅` and per-store delete disjointness.

    Each item is `(plan_id, store_id, deletes_iterable, survivors_iterable)`.
    Returns list of `(plan_id, verdict)` where `1 = ACCEPTED`, `2 = REJECTED`."""
    store_deletes = {}
    all_deletes = set()
    all_survivors = set()
    decisions = []
    for plan_id, store_id, deletes, survivors in plans_in_eval_order:
        del_set = set(deletes)
        surv_set = set(survivors)
        per_store = store_deletes.setdefault(store_id, set())
        if (not del_set.isdisjoint(surv_set)
                or not del_set.isdisjoint(per_store)
                or not del_set.isdisjoint(all_survivors)
                or not surv_set.isdisjoint(all_deletes)):
            decisions.append((plan_id, 2))
            continue
        per_store.update(del_set)
        all_deletes.update(del_set)
        all_survivors.update(surv_set)
        decisions.append((plan_id, 1))
    return decisions


def pack_id_object_path(pack, sequence_shard_digits):
    """The store path of an 80-byte PackId80: owner, slot, ciphertext hash and length."""
    owner, slot, identity, length = pack_identity(pack)
    return sharded_object_name("p", owner, slot, identity, length, sequence_shard_digits)


def _anchor_vote_preimage(vault_id, previous, identity, declared):
    return (ANCHOR_VOTE.encode() + b"\x00" + vault_id
            + struct.pack(">I", 1) + previous
            + struct.pack(">I", 1) + identity
            + bytes([int(bool(declared))]))


def authenticate_anchor_vote(wire, vault_id, author):
    """Authenticate a Format-1 AnchorVote against the vault and its signed carrier author."""
    require(len(wire) <= 1024, "anchor vote exceeds its bound")
    require(len(vault_id) == 16 and len(author) == 32, "invalid anchor vote carrier context")
    vote = validate_protobuf_profile("AnchorVote", wire)
    identity, previous = digest(vote.message(1)), anchor_identity(vote.message(2))
    signature = vote.message(3)
    declared = vote.uint(4)
    require(declared in (0, 1), "invalid anchor vote declaration")
    require(signature.uint(1) == 1, "unsupported anchor vote signature algorithm")
    ed25519_verify(author, signature.bytes(2),
                   _anchor_vote_preimage(vault_id, previous, identity, declared))
    return identity, previous


def anchor_vote_declares_survivors(wire):
    """Whether an authenticated vote (raw AnchorVote bytes or (sig, bool) proof) declares survivors verified."""
    if isinstance(wire, tuple):
        return bool(wire[1])
    return validate_protobuf_profile("AnchorVote", wire).uint(4) == 1


def verify_anchor_vote(wire, candidate, author):
    """Check an independent vote (AnchorVote bytes or (sig, declared) AnchorVoteProof)."""
    if isinstance(wire, tuple):
        signature, declared = wire
        ed25519_verify(author, signature,
                       _anchor_vote_preimage(candidate["vault_id"], candidate["previous_anchor"],
                                             candidate["identity"], declared))
        return True
    identity, previous = authenticate_anchor_vote(wire, candidate["vault_id"], author)
    require(identity == candidate["identity"] and previous == candidate["previous_anchor"],
            "anchor vote identifies another candidate")
    return True


def verify_anchor_checkpoint_claim(candidate, wire, index_keys):
    """Bind a candidate to its signed manifest; shard and state checks remain separate."""
    require(len(wire) >= MIN_SIGNED_OBJECT_BYTES, "truncated anchor checkpoint manifest")
    key = index_keys.get(wire[84:116])
    require(key is not None, "anchor checkpoint epoch key is unavailable")
    manifest = open_checkpoint_manifest(wire, key, candidate["vault_id"])
    named = Message(candidate["checkpoint"])
    require(device_id_bytes(named.bytes(1)) == wire[32:64]
            and named.uint(2) == manifest.publication_sequence
            and digest(named.message(3)) == blake3_hash(wire)
            and named.uint(4) == len(wire), "anchor checkpoint object identity differs")
    frontier = [(device_id_bytes(item.bytes(1)), item.uint(2), digest(item.message(3)))
                for item in manifest.repeated_messages(2)]
    tips = [parse_authority_reference(raw) for raw in manifest.repeated_bytes(3)]
    require(candidate["frontier"] == frontier and candidate["authority_tips"] == tips,
            "anchor checkpoint cut or authority tips differ")
    return manifest


def verify_anchor_vote_set(candidate, required_signers, votes):
    """Verify the exact independently reconstructed set of carrier authors."""
    required_signers = list(required_signers)
    votes = list(votes)
    require(required_signers and all(isinstance(author, bytes) and len(author) == 32 for author in required_signers)
            and all(a < b for a, b in zip(required_signers, required_signers[1:])),
            "anchor required signers are empty or unordered")
    require(len(votes) == len(required_signers), "anchor vote set is incomplete")
    for expected, (author, wire) in zip(required_signers, votes):
        require(author == expected, "anchor vote author differs from required signer")
        verify_anchor_vote(wire, candidate, author)
    declared = {author for author, wire in votes if anchor_vote_declares_survivors(wire)}
    for _, verdict, plan_author in candidate["plans"]:
        if verdict != 1:
            continue
        alone = all(signer == plan_author for signer in required_signers)
        require(any(alone or author != plan_author for author in declared),
                "anchor accepts a plan without a vote declaring its survivors verified")
    return True


def anchor_configuration_digest(vault_id, signers):
    """Commit to a nonempty, strictly ordered signer configuration."""
    signers = list(signers)
    require(isinstance(vault_id, bytes) and len(vault_id) == 16 and signers
            and all(isinstance(author, bytes) and len(author) == 32 for author in signers)
            and all(a < b for a, b in zip(signers, signers[1:])), "invalid anchor configuration")
    return derive_key(ANCHOR_CONFIGURATION, vault_id + struct.pack(">I", len(signers)) + b"".join(signers))


def anchor_required_signers(previous_signers, previous_members, cut_members):
    """Derive R and the next configuration from independently verified member facts."""
    previous_signers = list(previous_signers)
    for members in (previous_members, cut_members):
        require(all(isinstance(identity, bytes) and len(identity) == 32 and isinstance(state, tuple) and len(state) == 2
                    and all(type(value) is bool for value in state)
                    for identity, state in members.items()), "invalid anchor membership facts")
    old_writers = sorted(identity for identity, (active, writer) in previous_members.items() if active and writer)
    require(previous_signers and previous_signers == old_writers,
            "previous signer configuration differs from its verified cut")
    next_signers = sorted(identity for identity, (active, writer) in cut_members.items() if active and writer)
    required = {identity for identity in previous_signers if cut_members.get(identity, (False, False))[0]}
    required.update(identity for identity in next_signers
                    if not previous_members.get(identity, (False, False))[0])
    require(required and next_signers, "anchor signer configuration is empty")
    return sorted(required), next_signers


def anchor_dormant_positions(authority, frontier, *, validate=None, originals=None):
    """Evaluate authenticated dormancy declarations at one exact cut."""
    if originals is None:
        originals = authority.store.accepted
    positions = {author: (author, seq, identity) for author, seq, identity in frontier}
    declarations = {}
    original_events = {}
    for event in authority.order:
        if event.tag == 20:
            closed = declarations.get(event.device)
            if closed is not None and event.seq == closed[1] + 1 and event.source.prev == closed[2]:
                del declarations[event.device]
            continue
        if event.tag != 19:
            continue
        value = event.value
        ref = value.message(1)
        device = device_id_bytes(ref.bytes(1))
        last = (device, ref.uint(2), digest(ref.message(3)))
        if (device not in authority.members or not authority.authorized(event.device, event.seq)
                or event.device != device and not authority.management_at(event)):
            continue
        policies = [policy for policy in authority.order if policy.tag == 64
                    and policy.before(event) and authority.management_at(policy)]
        maxima = [policy for policy in policies if not any(policy.before(other) for other in policies)]
        winner = max(maxima, key=lambda policy: (policy.time_ms,
                     blake3_hash(policy.source.records[policy.ordinal])), default=None)
        limit_ms = (winner.value.uint(3) if winner.value.has(3) else 90 * DAY_MS) if winner else 90 * DAY_MS
        if value.uint(4) != limit_ms:
            continue
        source = originals.get((device, last[1]))
        require(source is not None and source.identity == last[2] and source.time_ms == value.uint(2),
                "dormancy original position or time differs")
        declarations[device] = event.reference() if event.device == device else last
        original_events[device] = event
    exact = {device: closed for device, closed in declarations.items()
             if positions.get(device) == closed}
    if validate is not None:
        for device, closed in exact.items():
            validate(original_events[device], closed)
    return exact


def anchor_membership_facts(authority, frontier=None, *, originals=None):
    """Project a verified core authority view into active/writer signer facts."""
    dormant = (anchor_dormant_positions(authority, frontier, originals=originals)
               if frontier is not None else {})
    facts = {}
    for identity, member in authority.members.items():
        role = member.uint(4)
        require(role in (1, 2, 3), "invalid anchor member access role")
        facts[identity] = (identity not in authority.cutoffs and identity not in dormant, role in (1, 3))
    return facts


def anchor_active_max_formats(authority, cut_members):
    """Cut-projected `max_format` for every active member at the cut (including read-only)."""
    return {
        identity: authority.max_format(identity)
        for identity, (active, _writer) in cut_members.items()
        if active
    }


def verify_anchor_link(candidate, votes, required_signers, next_signers, previous_id,
                       previous_height, previous_frontier, previous_finalized_epoch_ms,
                       latest_commit_epoch_ms, *, previous_upgrade_to_format=0,
                       cut_active_max_formats=None, has_active_recovery=None):
    """Verify link and votes after the caller independently reconstructs cut facts."""
    upgrade_to_format = candidate.get("upgrade_to_format", 0)
    require(upgrade_to_format == 0 or upgrade_to_format >= 2, "invalid anchor upgrade_to_format")
    require(previous_upgrade_to_format == 0,
            "format-1 anchor cannot follow an anchor that authorized a format upgrade")
    if upgrade_to_format >= 2:
        if has_active_recovery is not None:
            require(has_active_recovery,
                    "upgrade anchor requires active recovery authority in the cut")
        if cut_active_max_formats is not None:
            require(cut_active_max_formats and all(
                max_fmt >= upgrade_to_format for max_fmt in cut_active_max_formats.values()),
                "upgrade anchor requires every active member to support upgrade_to_format")
    require(candidate["previous_anchor"] == previous_id
            and candidate["height"] == previous_height + 1, "anchor predecessor or height differs")
    require(candidate["configuration_digest"] == anchor_configuration_digest(candidate["vault_id"], next_signers),
            "anchor successor configuration differs")
    require(candidate["finalized_epoch_ms"] >= max(previous_finalized_epoch_ms, latest_commit_epoch_ms),
            "anchor finalization precedes the verified history")
    current = {author: (sequence, identity) for author, sequence, identity in candidate["frontier"]}
    require_frontier_extends(previous_frontier, current)
    return verify_anchor_vote_set(candidate, required_signers, votes)


def require_frontier_extends(previous, current):
    for author, sequence, identity in previous:
        tip = current.get(author)
        require(tip is not None and (tip[0] > sequence or tip == (sequence, identity)),
                "anchor cut does not extend its predecessor")


def verify_checkpoint_authority_context(segment, originals):
    """Check the signed permission-parent union using only authority originals."""
    author = segment.device
    tips = base_authority_tips(segment)
    _, previous, dependencies = segment.authority_listed
    for parent in (() if previous is None else (previous,)) + dependencies:
        original = originals.get((parent[0], parent[2]))
        require(original is not None and original.identity == parent[3]
                and original.carries_authority and original.authority_context[0] == parent[1],
                "anchor authority parent is missing or differs")
        for tip in authority_after((parent[0], parent[2], parent[3]), original.authority_context, True):
            merge_authority(tips, tip)
    own = tips.pop(author, None)
    require(((0 if own is None else own[1]) + int(segment.carries_authority), own,
             tuple(value for _, value in sorted(tips.items()))) == segment.authority_context,
            "anchor authority parent union differs")


def verify_checkpoint_permission_group(source, originals):
    if source.batch is None:
        return
    part, count = source.batch
    require(0 < part <= count <= len(originals) and part <= source.seq,
            "checkpoint permission batch is incomplete")
    first = source.seq - part + 1
    previous = None
    for offset in range(count):
        member = originals.get((source.device, first + offset))
        require(member is not None and member.batch == (offset + 1, count)
                and member.carries_authority == source.carries_authority
                and (previous is None or member.prev == previous),
                "checkpoint permission batch is incomplete or forks")
        previous = member.identity


def anchor_archived_cut_facts(store, candidate, originals, *, publisher=None):
    """Reconstruct membership at an archived anchor's permission cut."""
    require(candidate["vault_id"] == store.vault_id, "archived anchor belongs to another vault")
    frontier = candidate["frontier"]
    limits = {author: (seq, identity) for author, seq, identity in frontier}
    selected = {}
    for position, source in originals.items():
        limit, tip = limits.get(source.device, (0, None))
        if source.seq <= limit:
            require(source.seq < limit or source.identity == tip,
                    "archived authority conflicts with an anchor frontier tip")
            selected[position] = source
    events, tips, latest = [], {}, 0
    for source in selected.values():
        for commit in source.record_commits:
            latest = max(latest, commit)
        if not source.carries_authority:
            continue
        verify_checkpoint_authority_context(source, selected)
        verify_checkpoint_permission_group(source, selected)
        merge_authority(tips, (source.device, source.authority_context[0],
                               source.seq, source.identity))
        for ordinal, raw in enumerate(source.records):
            record = Message(raw)
            tag = next(iter(record.fields))
            if tag in CORE_RECORD_KINDS and tag not in (1, 2):
                events.append(CoreAuthorityEvent(source, ordinal, tag, record.message(tag)))
    require([tip for _, tip in sorted(tips.items())] == candidate["authority_tips"],
            "archived authority tips differ from the anchor cut")
    authority = CoreStoreAuthority(store, events)
    if publisher is not None:
        require(publisher in limits and authority.authorized(publisher, limits[publisher][0])
                and authority.is_full_member(publisher),
                "anchor checkpoint publisher is not an authorized full member")
    return anchor_membership_facts(authority, frontier, originals=selected), latest, authority


def anchor_cut_facts(store, candidate, *, include_dormancy=False, validate_dormancy=None,
                     include_authority=False):
    """Rebuild membership and latest commit time from an authenticated log cut."""
    require(candidate["vault_id"] == store.vault_id, "anchor cut belongs to another vault")
    frontier = candidate["frontier"]
    require(frontier and all(a[0] < b[0] for a, b in zip(frontier, frontier[1:])),
            "anchor cut frontier is empty or unordered")
    limits = {author: (sequence, identity) for author, sequence, identity in frontier}
    selected, by_author = {}, {}
    for (author, sequence), segment in store.accepted.items():
        limit = limits.get(author)
        if limit is not None and sequence <= limit[0]:
            require(segment.device == author and segment.seq == sequence,
                    "anchor cut source position differs")
            selected[(author, sequence)] = segment
            by_author.setdefault(author, []).append(sequence)
    for author, sequence, identity in frontier:
        require(sequence > 0, "invalid anchor cut position")
        positions = sorted(by_author.get(author, ()))
        require(len(positions) == sequence and all(seq == index for index, seq in enumerate(positions, 1)),
                "anchor cut source history is incomplete")
        tip = selected[(author, sequence)]
        require(tip.identity == identity, "anchor cut source identity differs")
        require(tip.batch is None or tip.batch[0] == tip.batch[1],
                "anchor cut splits an atomic batch")
    require(store.genesis is not None and (store.genesis[1], 1) in selected
            and selected[(store.genesis[1], 1)].identity == store.genesis[2],
            "anchor cut does not contain its genesis")
    events, latest, authority_tips = [], 0, {}
    for (author, sequence), segment in sorted(selected.items()):
        references = list(segment.author_list)
        if sequence > 1:
            references.append((author, sequence - 1, segment.prev))
        for device, seq, identity in references:
            source = selected.get((device, seq))
            require(source is not None and source.identity == identity,
                    "anchor cut is not dependency closed")
        verify_checkpoint_authority_context(segment, selected)
        if segment.carries_authority:
            merge_authority(authority_tips, (author, segment.authority_context[0], sequence, segment.identity))
        require(len(segment.records) == len(segment.record_commits),
                "anchor cut record commit facts differ")
        for ordinal, raw in enumerate(segment.records):
            latest = max(latest, segment.record_commits[ordinal])
            record = Message(raw)
            require(len(record.fields) == 1, "anchor cut record variant differs")
            tag = next(iter(record.fields))
            if tag in CORE_RECORD_KINDS and tag not in (1, 2):
                events.append(CoreAuthorityEvent(segment, ordinal, tag, record.message(tag)))
    require(list(value for _, value in sorted(authority_tips.items())) == candidate["authority_tips"],
            "anchor authority tips differ from source cut")
    authority = CoreStoreAuthority(store, events)
    dormant = anchor_dormant_positions(authority, frontier, validate=validate_dormancy)
    facts = anchor_membership_facts(authority, frontier)
    if include_authority:
        return (facts, latest, dormant, authority) if include_dormancy else (facts, latest, authority)
    return (facts, latest, dormant) if include_dormancy else (facts, latest)


def anchor_retirement_cut(store, candidate, locations=None):
    """Replay authenticated versions and retirement controls at one cut."""
    anchor_cut_facts(store, candidate)
    limits = {author: seq for author, seq, _ in candidate["frontier"]}
    sources = {position: source for position, source in store.accepted.items()
               if position[0] in limits and position[1] <= limits[position[0]]}
    events = []
    for source in sources.values():
        for ordinal, raw in enumerate(source.records):
            record = Message(raw)
            tag = next(iter(record.fields))
            if tag in CORE_RECORD_KINDS and tag not in (1, 2):
                events.append(CoreAuthorityEvent(source, ordinal, tag, record.message(tag)))
    authority = CoreStoreAuthority(store, events)
    active, heads, file_kinds, identities, ordered, through = {}, {}, {}, {}, [], {}
    pending = dict(sources)
    while pending:
        ready = [(position, source) for position, source in pending.items()
                 if source.seq == through.get(source.device, 0) + 1
                 and all(through.get(device, 0) >= seq for device, seq, _ in source.author_list)]
        require(ready, "retirement cut source order is incomplete")
        position, source = min(ready, key=lambda pair: (pair[1].time_ms, pair[0][0], pair[0][1]))
        del pending[position]
        through[source.device] = source.seq
        if not authority.authorized(source.device, source.seq):
            continue
        for ordinal, raw in enumerate(source.records):
            record = Message(raw)
            tag = next(iter(record.fields))
            event = CoreAuthorityEvent(source, ordinal, tag, record.message(tag))
            if tag == 65:
                if authority.management_at(event):
                    ordered.append(event)
                continue
            if not authority.can_write_at(source.device, source.seq):
                continue
            if tag in (80, 81):
                ordered.append(event)
            if tag == 2 and locations is not None:
                for path, _, _, unit, _, _ in validate_pack_locator(
                        record.message(2), source.device, store.sequence_shard_digits,
                        record_wire=record.original):
                    locations.setdefault(unit, set()).add(path)
            if tag != 1:
                continue
            version = StoredVersion.from_record(source, ordinal, store.master_key())
            if version.id in active:
                require(active[version.id].original_body == version.original_body, "conflicting cut version identity")
                prev_v = active[version.id]
                if (version.time_ms, version.device, version.seq, version.ordinal) < (
                        prev_v.time_ms, prev_v.device, prev_v.seq, prev_v.ordinal):
                    active[version.id] = version
                continue
            require(object_file_id(store.master_key(), version.namespace_kind, version.entry_kind,
                                   version.object_key) == version.file_id, "cut file identity differs")
            identity = (version.namespace_kind, version.entry_kind, version.object_key)
            if version.file_id in identities and identities[version.file_id] != identity:
                continue
            directory = version.is_directory
            conflict = any(parent in active and
                (active[parent].namespace_kind != version.namespace_kind
                 or active[parent].entry_kind != version.entry_kind
                 or (version.namespace_kind == 2 and (active[parent].file_id != version.file_id
                     or active[parent].object_key != version.object_key))) for parent in version.parents)
            conflict |= version.file_id in file_kinds and file_kinds[version.file_id] != directory
            if conflict:
                continue
            active[version.id] = version
            file_kinds.setdefault(version.file_id, directory)
            identities.setdefault(version.file_id, identity)
            def ancestor(child, wanted):
                pending_ids, seen = [child], set()
                while pending_ids:
                    current = pending_ids.pop()
                    if current == wanted:
                        return True
                    if current in seen:
                        continue
                    seen.add(current)
                    if current in active:
                        pending_ids.extend(active[current].parents)
                return False
            current_heads, next_heads, superseded = heads.get(version.file_id, []), [], False
            for head in current_heads:
                if ancestor(version.id, head):
                    continue
                superseded |= ancestor(head, version.id)
                next_heads.append(head)
            if not superseded:
                next_heads.append(version.id)
            require(next_heads, "empty retirement cut heads")
            heads[version.file_id] = sorted(set(next_heads))
    policies, proposals, controls = [], {}, []
    for event in ordered:
        if event.tag == 65:
            policy = validate_protobuf_profile("RetentionPolicy", event.value.original)
            require(all(policy.uint(i) <= MAX_POLICY_DURATION_MS for i in (1, 2, 4, 5, 6)), "invalid retention policy")
            policies.append((event, policy))
        elif event.tag == 80:
            raw_body = event.value.original if isinstance(event.value, Message) else event.value
            body = validate_protobuf_profile("RetirementBody", raw_body)
            identity = retirement_identity(raw_body)
            require(device_id_bytes(body.bytes(1)) == event.device, "retirement author differs")
            require(1 <= body.uint(4) <= 0x7fffffff, "invalid retirement reason")
            if body.uint(2) != event.time_ms:
                continue
            targets = sorted(set(digest(item) for item in body.repeated_messages(3)))
            existing = proposals.setdefault(identity, [])
            for prior_event, prior_body, _ in existing:
                require(prior_event.device == event.device and prior_body.original == body.original,
                        "conflicting retirement originals")
            if not any((e.seq, e.ordinal) == (event.seq, event.ordinal) for e, _, _ in existing):
                existing.append((event, body, targets))
                existing.sort(key=lambda item: (item[0].seq, item[0].ordinal))
        else:
            validate_protobuf_profile("RetirementCancellation", event.value.original)
            controls.append(event)
    return active, heads, policies, proposals, controls


def _causal_retention_policy(policies):
    """FORMAT.md §7.7: causal-latest RetentionPolicy winner (maximal causally, then time, body hash)."""
    if not policies:
        return None
    maximal = [(e, p) for e, p in policies
               if not any(other is not e and e.before(other) for other, _ in policies)]
    return max(maximal, key=lambda pair: (pair[0].time_ms,
               blake3_hash(pair[0].source.records[getattr(pair[0], "ordinal", 0)])))[1]


def _anchor_proposal_confirmation_and_deadline(proposal, policies, ancestors):
    first_idx = next((idx for idx, anchor in enumerate(ancestors) if any(
        device == proposal.device and seq >= proposal.seq for device, seq, _ in anchor["frontier"])), None)
    if first_idx is None:
        return None, None
    previous = [(event, policy) for event, policy in policies if event.before(proposal)]
    winner = _causal_retention_policy(previous)
    grace = winner.uint(4) if winner is not None else 30 * DAY_MS
    deadline = min((1 << 64) - 1, ancestors[first_idx]["finalized_epoch_ms"] + grace)
    return first_idx, deadline


def anchor_proposal_deadline(proposal, policies, ancestors):
    _, deadline = _anchor_proposal_confirmation_and_deadline(proposal, policies, ancestors)
    return deadline


def anchor_retirement_selections(store, candidate, prior_compacted, cut=None, ancestors=()):
    """Stateless single-shot retirement judgment (FORMAT.md §7.5 / §7.7):
    A proposal confirmed at anchor height g with D = sat_add(finalized(g), grace_ms)
    is judged at height h iff:
        h > g and finalized(h) >= D and (h - 1 == g or finalized(h - 1) < D).
    If a settled proposal was pruned before base_anchor, a later re-submission of the
    identical RetirementBody at a new (author, seq) starts a fresh grace period and
    ignores cancellations not causally after the new (author, seq)."""
    active, heads, policies, proposals, controls = (
        anchor_retirement_cut(store, candidate) if cut is None else cut)
    protected = {head for values in heads.values() for head in values}
    # FORMAT.md §7.5: unresolved multi-head conflicts (>= 2 live non-tombstone heads)
    # protect all uncompacted same-FileId ancestors so three-way merge presentation remains stable.
    for file_id, file_heads in heads.items():
        live_non_tombstone = [h for h in file_heads if active.get(h) is not None and not active[h].is_tombstone]
        if len(live_non_tombstone) >= 2:
            stack = [p for h in live_non_tombstone for p in active[h].parents]
            visited = set()
            while stack:
                pid = stack.pop()
                if pid in visited or pid in prior_compacted:
                    continue
                visited.add(pid)
                parent_v = active.get(pid)
                if parent_v is not None and parent_v.file_id == file_id:
                    protected.add(pid)
                    stack.extend(parent_v.parents)
    newly_retired = set()
    for identity, raw_entry in sorted(proposals.items()):
        submissions = list(raw_entry) if isinstance(raw_entry, list) else [raw_entry]
        if not submissions:
            continue
        submissions.sort(key=lambda item: (item[0].seq, getattr(item[0], "ordinal", 0)))
        # Walk submissions to model post-pruning re-submission cleanly on full-log replay:
        # duplicates within the same unsettled window collapse to the earliest position,
        # while a submission strictly after an earlier submission settled starts fresh.
        idx = 0
        while idx < len(submissions):
            proposal, body, targets = submissions[idx]
            first_idx, deadline = _anchor_proposal_confirmation_and_deadline(proposal, policies, ancestors)
            if first_idx is None:
                break
            # Find the first ancestor strictly after g (first_idx) that reached deadline (settling anchor).
            settled_idx = next(
                (a_idx for a_idx in range(first_idx + 1, len(ancestors))
                 if ancestors[a_idx]["finalized_epoch_ms"] >= deadline),
                None,
            )
            if settled_idx is None:
                break
            # Proposal at submissions[idx] already settled at ancestors[settled_idx] (<= base_anchor).
            settled_cut = {dev: seq for dev, seq, _ in ancestors[settled_idx]["frontier"]}
            next_idx = next(
                (j for j in range(idx + 1, len(submissions))
                 if submissions[j][0].seq > settled_cut.get(submissions[j][0].device, 0)),
                None,
            )
            if next_idx is None:
                # Already settled at or before h - 1; never reconsider!
                first_idx, deadline = None, None
                break
            idx = next_idx
        if first_idx is None:
            continue
        proposal, _, targets = submissions[idx]
        # Exact stateless single-shot condition:
        # h > g (first_idx is not None since ancestors = [A_1..A_{h-1}]),
        # finalized(h) >= D, and (h - 1 == g or finalized(h - 1) < D).
        if candidate["finalized_epoch_ms"] < deadline:
            continue
        if first_idx < len(ancestors) - 1 and ancestors[-1]["finalized_epoch_ms"] >= deadline:
            continue
        cancelled = any(event.tag == 81 and digest(event.value.message(1)) == identity
                        and proposal.before(event) for event in controls)
        if cancelled:
            continue
        for target in targets:
            if target in active and target not in protected and target not in prior_compacted:
                newly_retired.add(target)
    return newly_retired


def _pack_locator_unit_ids(locator):
    """All unit identities referenced by one validated PackLocator."""
    unit_ids = set()
    for group in locator.repeated_messages(4):
        for unit in group.repeated_messages(4):
            unit_ids.add(digest(unit.message(1)))
    return unit_ids


def verify_retained_compaction(store, candidate, cut, prior_compacted, data, keys_for,
                               released_before, released_inclusive, locations, checkpoint, ancestors,
                               *, expected_epoch, prior_compacted_packs=frozenset()):
    """Verify Format-1 inline compacted_pages, head_bitmap_pages, retired_bitmap_pages,
    released_bitmap_pages, and compacted_packs_pages."""
    active, heads = cut[:2]
    newly_retired = anchor_retirement_selections(store, candidate, prior_compacted, cut, ancestors)
    compacted = dict(prior_compacted) if isinstance(prior_compacted, dict) else {}
    for vid in newly_retired:
        version = active[vid]
        compacted[vid] = (version.file_id, version_entry_class(version))
    expected_heads = {head_id for ids in heads.values() for head_id in ids}

    children = set()

    def collect_list(page_list):
        all_names, leaves = cfspage_list(page_list, data, store.vault_id, keys_for,
                                       store.hash_shard_chars, expected_epoch=expected_epoch)
        for name in all_names:
            _, (digest_value, length) = parse_object_name(name)
            children.add(_checkpoint_data_name(digest_value, length, store.hash_shard_chars))
        return leaves

    # 1. compacted_pages (repeated CompactedGeneration + PageKind 33)
    actual_compacted = compacted_generations(
        candidate["compacted_pages"], data, store.vault_id, keys_for, store.hash_shard_chars,
        candidate["height"], expected_epoch=expected_epoch, collect=children)
    require(actual_compacted == compacted, "compacted version set differs")

    # 2. head_bitmap_pages (PageKind 34) & retired_bitmap_pages (PageKind 35) over Entries
    entry_rows = [(key, body, time) for kind, rows in checkpoint if kind == 1 for key, body, time in rows]
    head_leaves = collect_list(candidate["head_bitmap_pages"])
    head_bits = decode_bitmap_pages(
        authenticated_cfspages(head_leaves, data, store.vault_id, PAGE_KIND_HEAD_BITMAP,
                               keys_for, store.hash_shard_chars, expected_epoch=expected_epoch),
        len(entry_rows))
    retired_leaves = collect_list(candidate["retired_bitmap_pages"])
    retired_bits = decode_bitmap_pages(
        authenticated_cfspages(retired_leaves, data, store.vault_id, PAGE_KIND_RETIRED_BITMAP,
                               keys_for, store.hash_shard_chars, expected_epoch=expected_epoch),
        len(entry_rows))
    checked_heads = set()
    live_unit_ids = set()
    for index, (key, body, time) in enumerate(entry_rows):
        entry = validate_protobuf_profile("IndexRecord", body)
        original_record = entry.bytes(1)
        version_id = derive_key(VERSION_ID, Message(original_record).bytes(1))
        is_head = bool(head_bits[index // 8] & (128 >> (index % 8)))
        is_retired = bool(retired_bits[index // 8] & (128 >> (index % 8)))
        require(is_retired == (version_id in compacted), "retired bitmap disagrees with compacted set")
        if not is_retired:
            version = StoredVersion.__new__(StoredVersion)
            version.device = key[:32]
            version.seq, version.ordinal = struct.unpack(">QI", key[32:44])
            version.time_ms = time
            version.original_record = original_record
            version.parse_record(master_key=store.master_key())
            if version.content is not None:
                live_unit_ids.update(unit.id for unit in version.content.units)
            if is_head:
                require(version_id in expected_heads, "head bitmap marks a non-head version")
                expected = active[version_id]
                require((version.id, version.device, version.seq, version.ordinal,
                         version.time_ms, version.original_record)
                        == (expected.id, expected.device, expected.seq, expected.ordinal,
                            expected.time_ms, expected.original_record),
                        "head bitmap entry differs from canonical head version")
                require(version_id not in checked_heads, "duplicate head bitmap entry for version")
                checked_heads.add(version_id)
        else:
            require(not is_head, "head bitmap marks a retired entry")
    require(checked_heads == expected_heads, "head bitmap omits an unreplaced head version")

    # 3. released_bitmap_pages (PageKind 36) & compacted_packs_pages (repeated CompactedGeneration + PageKind 37) over Locators
    locator_rows = [(key, body) for kind, rows in checkpoint if kind == 2 for key, body, _ in rows]
    released_leaves = collect_list(candidate["released_bitmap_pages"])
    released_bits = decode_bitmap_pages(
        authenticated_cfspages(released_leaves, data, store.vault_id, PAGE_KIND_RELEASED_BITMAP,
                               keys_for, store.hash_shard_chars, expected_epoch=expected_epoch),
        len(locator_rows))
    prior_pack_slots = {pack[:40]: pack for pack in prior_compacted_packs}
    live_pack_slots = {}
    newly_compacted_packs = set()
    for index, (key, body) in enumerate(locator_rows):
        entry = validate_protobuf_profile("IndexRecord", body)
        locator = Message(entry.bytes(1)).message(2)
        pack = pack_locator_identity(locator, key[:32])
        slot_key = pack[:40]
        require(slot_key not in live_pack_slots and slot_key not in prior_pack_slots,
                "duplicate pack author slot across surviving locators and compacted packs")
        live_pack_slots[slot_key] = pack
        path = pack_id_object_path(pack, store.sequence_shard_digits)
        is_released = bool(released_bits[index // 8] & (128 >> (index % 8)))
        require(is_released == (path in released_inclusive),
                "released bitmap disagrees with released packs")
        if is_released and _pack_locator_unit_ids(locator).isdisjoint(live_unit_ids):
            newly_compacted_packs.add(pack)

    expected_compacted_packs = set(prior_compacted_packs) | newly_compacted_packs
    actual_compacted_packs = compacted_pack_generations(
        candidate["compacted_packs_pages"], data, store.vault_id, keys_for, store.hash_shard_chars,
        candidate["height"], expected_epoch=expected_epoch, collect=children)
    require(actual_compacted_packs == expected_compacted_packs, "compacted packs set differs")

    return children, {file: list(ids) for file, ids in heads.items()}, compacted, actual_compacted_packs


def verify_anchor_chain_links(vault_id, genesis_author, genesis_hash, genesis_epoch_ms, links):
    """Verify ordered links using caller-supplied independently verified cut facts."""
    require(isinstance(vault_id, bytes) and len(vault_id) == 16
            and isinstance(genesis_author, bytes) and len(genesis_author) == 32
            and isinstance(genesis_hash, bytes) and len(genesis_hash) == 32
            and genesis_hash != bytes(32), "invalid anchor genesis")
    previous_id, previous_height = genesis_hash, 0
    previous_frontier = [(genesis_author, 1, genesis_hash)]
    previous_finalized_epoch_ms = genesis_epoch_ms
    previous_members = {genesis_author: (True, True)}
    previous_signers = [genesis_author]
    previous_upgrade = 0
    for link in links:
        if len(link) == 5:
            candidate, votes, cut_members, latest_commit_epoch_ms, active_max_formats = link
        else:
            candidate, votes, cut_members, latest_commit_epoch_ms = link
            active_max_formats = None
        require(candidate["vault_id"] == vault_id, "anchor vault differs from genesis")
        required, next_signers = anchor_required_signers(previous_signers, previous_members, cut_members)
        verify_anchor_link(candidate, votes, required, next_signers, previous_id, previous_height,
                           previous_frontier, previous_finalized_epoch_ms, latest_commit_epoch_ms,
                           previous_upgrade_to_format=previous_upgrade,
                           cut_active_max_formats=active_max_formats)
        previous_id, previous_height = candidate["identity"], candidate["height"]
        previous_frontier, previous_finalized_epoch_ms = candidate["frontier"], candidate["finalized_epoch_ms"]
        previous_members, previous_signers = dict(cut_members), next_signers
        previous_upgrade = candidate.get("upgrade_to_format", 0)
    return previous_id, previous_height, previous_frontier, previous_signers


def verify_store_anchor_links(store, identities, *, verified_votes=None):
    """Verify selected chain links against authenticated store log carriers."""
    require(store.genesis is not None and store.genesis[0] == store.vault_id,
            "anchor store genesis is missing")
    vault_id, genesis_author, genesis_hash = store.genesis
    genesis = store.accepted.get((genesis_author, 1))
    require(genesis is not None and genesis.identity == genesis_hash
            and genesis.records and genesis.record_commits
            and Message(genesis.records[0]).has(16), "anchor genesis original is missing")
    candidates, votes = {}, {}
    for (author, sequence), source in store.accepted.items():
        require(source.device == author and source.seq == sequence, "anchor carrier position differs")
        for raw in source.records:
            record = Message(raw)
            if record.has(113):
                candidate = resolved_candidate(record.message(113).original)
                if candidate is None:
                    continue
                require(candidate["vault_id"] == vault_id, "anchor candidate vault differs")
                candidates.setdefault(candidate["identity"], (candidate, source))
            elif record.has(114):
                wire = record.message(114).original
                identity, previous = authenticate_anchor_vote(wire, vault_id, author)
                votes.setdefault((identity, previous), {}).setdefault(author, (wire, source))
    checked_sources = set()

    def require_carrier_closure(source):
        pending = [source]
        while pending:
            current = pending.pop()
            position = (current.device, current.seq)
            if position in checked_sources:
                continue
            require(store.accepted.get(position) is current, "anchor carrier source differs")
            checked_sources.add(position)
            base = getattr(current, "base_anchor", genesis_hash)
            if base not in (b"", genesis_hash):
                require(base in identities[:chain_index], "anchor carrier base is not admitted")
                base_cut = candidates[base][0]["frontier"]
                past = {author: (seq, identity) for author, seq, identity in current.author_list}
                require(all(author in past and (past[author][0] > seq or past[author] == (seq, identity))
                            for author, seq, identity in base_cut), "anchor carrier omits base history")
            references = list(current.author_list)
            if current.seq > 1:
                references.append((current.device, current.seq - 1, current.prev))
            for author, seq, identity in references:
                prior = store.accepted.get((author, seq))
                require(prior is not None and prior.identity == identity,
                        "anchor carrier dependency is missing or differs")
                pending.append(prior)
            if current.batch is not None:
                part, count = current.batch
                first = current.seq - part + 1
                group = [item for (author, seq), item in store.accepted.items()
                         if author == current.device and first <= seq < first + count]
                require(len(group) == count, "anchor carrier atomic batch is incomplete")
                for item in group:
                    require(item.batch == (item.seq - first + 1, count),
                            "anchor carrier atomic batch differs")
                    pending.append(item)

    previous_id, previous_height = genesis_hash, 0
    previous_frontier = [(genesis_author, 1, genesis_hash)]
    previous_time = genesis.record_commits[0]
    previous_members = {genesis_author: (True, True)}
    previous_signers = [genesis_author]
    previous_upgrade = 0
    closed_positions = {}
    closed_heights = {}
    closure_history = {}
    for chain_index, identity in enumerate(identities):
        offered = candidates.get(identity)
        require(offered is not None, "anchor candidate carrier is missing")
        candidate, source = offered
        require_carrier_closure(source)
        for position in checked_sources:
            carried = store.accepted[position]
            if not carried.records or not Message(carried.records[0]).has(20):
                continue
            base = carried.base_anchor
            require(base in identities[:chain_index]
                    and any(carried.seq == closed[1] + 1 and carried.prev == closed[2]
                            and identities.index(base) >= height
                            for height, closed in closure_history.get(carried.device, [])),
                    "anchor carrier depends on an unverified member return")
        previous_limits = {author: seq for author, seq, _ in previous_frontier}
        current_limits = {author: seq for author, seq, _ in candidate["frontier"]}
        for (author, seq), segment in store.accepted.items():
            if not (previous_limits.get(author, 0) < seq <= current_limits.get(author, 0)):
                continue
            for ordinal, raw in enumerate(segment.records):
                if not Message(raw).has(20):
                    continue
                closed = closed_positions.get(author)
                require(ordinal == 0 and closed is not None and seq == closed[1] + 1
                        and segment.prev == closed[2], "MemberActive has no preceding closure")
        for author, sequence, identity_hash in candidate["frontier"]:
            closed = closed_positions.get(author)
            if closed is None:
                continue
            if sequence <= closed[1]:
                require(sequence < closed[1] or identity_hash == closed[2],
                        "anchor cut differs from a closed member position")
                continue
            returned = store.accepted.get((author, closed[1] + 1))
            require(returned is not None and returned.prev == closed[2] and returned.records
                    and Message(returned.records[0]).has(20),
                    "anchor cut exceeds a closed member position without return")
            base = returned.base_anchor
            require(base in identities[:chain_index]
                    and identities.index(base) >= closed_heights[author],
                    "return base does not include its closure")
            base_cut = candidates[base][0]["frontier"]
            past = {device: (seq, digest_value) for device, seq, digest_value in returned.author_list}
            require(all(device in past and (past[device][0] > seq or past[device] == (seq, digest_value))
                        for device, seq, digest_value in base_cut),
                    "return omits its anchor's causal past")

        def validate_dormancy(event, closed):
            if event.device == closed[0] or event.seq <= previous_limits.get(event.device, 0):
                return
            value = event.value
            deadline = value.uint(2) + value.uint(4)
            if value.uint(3) < deadline:
                require(store.blocked_dormancy_source(closed, closed_positions),
                        "early dormancy store evidence is unavailable")

        cut_members, latest, dormant, authority = anchor_cut_facts(
            store, candidate, include_dormancy=True, validate_dormancy=validate_dormancy,
            include_authority=True)
        required, next_signers = anchor_required_signers(previous_signers, previous_members, cut_members)
        active_max_formats = anchor_active_max_formats(authority, cut_members)
        available = votes.get((identity, previous_id), {})
        selected = []
        for author in required:
            vote = available.get(author)
            require(vote is not None, "anchor vote carrier is missing")
            wire, source = vote
            require_carrier_closure(source)
            selected.append((author, wire))
        verify_anchor_link(candidate, selected, required, next_signers, previous_id, previous_height,
                           previous_frontier, previous_time, latest,
                           previous_upgrade_to_format=previous_upgrade,
                           cut_active_max_formats=active_max_formats,
                           has_active_recovery=authority.has_active_recovery())
        if verified_votes is not None:
            verified_votes.update((identity, previous_id, author) for author in required)
        if getattr(store, "stop_notices", ()):
            store.notice_voters[candidate["identity"]] = frozenset(required)
            store.notice_upgrades[candidate["identity"]] = candidate.get("upgrade_to_format", 0)
        previous_id, previous_height = identity, candidate["height"]
        previous_frontier, previous_time = candidate["frontier"], candidate["finalized_epoch_ms"]
        previous_members, previous_signers = cut_members, next_signers
        previous_upgrade = candidate.get("upgrade_to_format", 0)
        for author, position in dormant.items():
            old = closed_positions.get(author)
            require(old is None or old == position or position[1] > old[1],
                    "closed member position regressed")
            if old != position:
                closed_heights[author] = chain_index
                closure_history.setdefault(author, []).append((chain_index, position))
            closed_positions[author] = position
    return previous_id, previous_height, previous_frontier, previous_signers


def checkpoint_record_metrics(input_body):
    """Return the exact opaque record size and its content unit occurrence count."""
    original = validate_protobuf_profile("IndexRecord", input_body).bytes(1)
    record = validate_protobuf_profile("IndexRecordBody", original)
    unit_count = 0
    if record.has(1):
        body = validate_version_record_wire(record.bytes(1))
        if body.has(16) and body.message(16).has(17):
            unit_count = 1
    return len(original), unit_count


CHECKPOINT_MANIFEST_PAGES = 6


def checkpoint_manifest_pages(inputs):
    """Register kind-6 pages: digest keys, a kind byte (1=leaf, 2=root) and the canonical page."""
    unit_count = 0
    identities = []
    for key, body, time in inputs:
        require(len(key) == 32 and time == 0 and body[:1] in (b"\1", b"\2"),
                "invalid checkpoint manifest page")
        require(register_manifest_page(3 if body[0] == 1 else 4, body[1:]) == key,
                "checkpoint manifest page key differs from its digest")
        if body[0] == 1:
            unit_count += len(MANIFEST_PAGES[key][1])
        identities.append(key)
    return identities, unit_count


def checkpoint_descriptors(pages, index_keys=None):
    """Complete descriptor value of each kind-3 contribution, by its 40-byte position key."""
    descriptors = {}
    for kind, inputs in pages:
        if kind == 3:
            for key, value, _ in inputs:
                require(len(key) == 40 and key not in descriptors, "duplicate checkpoint descriptor")
                descriptors[key] = expand_checkpoint_descriptor(value, index_keys, key)
    return descriptors


def read_checkpoint_shards(store, manifest, checkpoint_data, used):
    """Authenticate the physical catalogue and its shard references (PageKind 2 & 1)."""
    physical_sizes = {}

    def fetch_checkpoint_data(data_name):
        name = str(data_name)
        data = checkpoint_data.get(name)
        if data is not None:
            used.add(name)
            physical_sizes[name] = len(data)
        return data

    verified_pages = []
    record_sizes = {}
    held_pages, page_units = set(), 0
    index_keys = checkpoint_index_keys(store, getattr(manifest, "cut_epochs", None))
    references = iter_checkpoint_shard_references(
        manifest.bytes(4), store.vault_id, fetch_checkpoint_data,
        index_keys.get, hash_shard_chars=store.hash_shard_chars,
    )
    for reference_wire in references:
        (kind, _), _, reference = _checkpoint_shard_reference(reference_wire)
        identity, length, data_name = _checkpoint_data_reference(reference.bytes(2), store.hash_shard_chars)
        data = checkpoint_data.get(data_name)
        require(data is not None and len(data) == length and blake3_hash(data) == identity,
                "checkpoint shard is missing or corrupt")
        _, inputs = open_checkpoint_shard(data, store.vault_id, kind, index_keys.get, index_keys=index_keys)
        if kind == CHECKPOINT_MANIFEST_PAGES:
            identities, units = checkpoint_manifest_pages(inputs)
            require(held_pages.isdisjoint(identities), "duplicate checkpoint manifest page")
            held_pages.update(identities)
            page_units += units
        require(reference.uint(5) == len(inputs) and inputs
                and reference.bytes(3) == inputs[0][0] and reference.bytes(4) == inputs[-1][0],
                "checkpoint shard reference bounds differ")
        for logical_key, input_body, _ in inputs:
            if kind in (3, CHECKPOINT_MANIFEST_PAGES):
                continue
            position = logical_key[:44]
            require(position not in record_sizes, "duplicate checkpoint original position")
            record_sizes[position] = checkpoint_record_metrics(input_body)
        verified_pages.append((kind, inputs))
        used.add(data_name)
        physical_sizes[data_name] = length
    archives = {}
    for tag in (6, 7):
        sizes, _ = archive_tree(store, manifest, tag, checkpoint_data, index_keys.get, used)
        archives.update(sizes)
    summary = manifest.message(8)
    require(tuple(summary.uint(tag) for tag in range(1, 6)) == (
        sum(physical_sizes.values()), sum(archives.values()),
        sum(size for size, _ in record_sizes.values()), len(record_sizes),
        sum(count for _, count in record_sizes.values()) + page_units,
    ), "checkpoint index size summary differs")
    descriptors = checkpoint_descriptors(verified_pages, index_keys)
    for kind, inputs in verified_pages:
        if kind in (3, CHECKPOINT_MANIFEST_PAGES):
            continue
        for key, input_body, _ in inputs:
            require(len(key) == 44, "checkpoint record position length differs")
            descriptor = descriptors.get(key[:40])
            require(descriptor is not None, "checkpoint record has no segment descriptor")
            ordinal = struct.unpack(">I", key[40:44])[0]
            require(ordinal < descriptor.uint(5), "checkpoint record lies outside its descriptor")
    return verified_pages


def verify_checkpoint_manifest_reachability(pages):
    """Match this checkpoint's kind-6 manifest pages to every retained Entry (no missing-page exemption)."""
    held, reached = set(), set()
    for kind, inputs in pages:
        if kind == CHECKPOINT_MANIFEST_PAGES:
            held.update(key for key, _, _ in inputs)
        elif kind == 1:
            for key, input_body, _ in inputs:
                record = Message(Message(input_body).bytes(1))
                if record.has(1):
                    original = record.bytes(1)
                    body = Message(original)
                    if body.has(16) and body.message(16).has(18):
                        reached.update(manifest_pages_of(digest(body.message(16).message(18))))
    require(reached == held, "checkpoint manifest pages differ from the pages its versions reach")


def verify_anchor_checkpoint_inputs(store, candidate, manifest, pages, base_frontier, ancestors=()):
    """Match every checkpoint contribution against signed cut originals and author roots.

    `ancestors` are the verified candidates up to and including the base anchor.
    FORMAT.md §6.4: past the base cut a segment that holds a proof record (tags
    112..=116) is carried as its exact original. Inside the base cut the proof is
    used up, and the segment degrades to the compact descriptor, unless it holds a
    ReclamationPlan that an anchor up to the base accepted and that has no
    ReclamationCompleted inside the base cut. A reader that kept the old log
    therefore accepts the same checkpoint as one that starts from it."""
    limits = {author: seq for author, seq, _ in candidate["frontier"]}
    base_limits = {author: seq for author, seq, _ in base_frontier}
    sources = {(author, seq): source for (author, seq), source in store.accepted.items()
               if seq <= limits.get(author, 0)}
    index_keys = checkpoint_index_keys(store)
    owed = {identity for ancestor in ancestors
            for identity, verdict, _ in ancestor["plans"] if verdict == 1}
    if owed:
        for (author, seq), source in sources.items():
            if seq > base_limits.get(author, 0):
                continue
            for raw in source.records:
                record = Message(raw)
                if record.has(116):
                    owed.discard(digest(record.message(116).message(1)))
    found = set()
    for kind, inputs in pages:
        if kind == CHECKPOINT_MANIFEST_PAGES:
            continue
        for key, body, time in inputs:
            require((kind, key) not in found, "duplicate checkpoint input")
            found.add((kind, key))
            require(len(key) >= 40, "short checkpoint source key")
            author, seq = key[:32], struct.unpack(">Q", key[32:40])[0]
            source = sources.get((author, seq))
            require(source is not None, "checkpoint contribution names a segment outside the cut")
            identity = source.identity
            if kind == 3:
                require(len(key) == 40, "invalid checkpoint descriptor key length")
                proof = checkpoint_segment_holds_proof(source.records)
                if proof and not parse_checkpoint_descriptor(body).has(16):
                    require(seq <= base_limits.get(author, 0),
                            "checkpoint proof descriptor is not exactly its signed segment")
                    require(not any(Message(raw).has(115)
                                    and derive_key(RECLAMATION_PLAN, Message(raw).bytes(115)) in owed
                                    for raw in source.records),
                            "checkpoint dropped the original of an accepted reclamation plan that is not completed")
                else:
                    require(not proof or body == checkpoint_field(16, source.wire),
                            "checkpoint proof descriptor is not exactly its signed segment")
                value = expand_checkpoint_descriptor(body, index_keys, key)
                require(digest(value.message(1)) == identity
                        and digest(value.message(2)) == source.epoch
                        and value.uint(3) == 1
                        and value.bytes(4) == source.context_wire
                        and value.uint(5) == len(source.records)
                        and value.uint(6) == len(source.wire),
                        "checkpoint segment descriptor differs from its original")
            else:
                require(len(key) == 44, "invalid checkpoint record key length")
                value = validate_protobuf_profile("IndexRecord", body)
                ordinal = int.from_bytes(key[40:44], "big")
                require(ordinal < len(source.records)
                        and value.bytes(1) == source.records[ordinal]
                        and value.uint(2) == source.record_commits[ordinal] == time,
                        "checkpoint original differs from source")
                record = Message(value.bytes(1))
                if kind == 1:
                    require(record.has(1), "kind 1 input is not VersionBody")
                elif kind == 2:
                    require(record.has(2), "kind 2 input is not PackLocator")
                elif kind == 4:
                    require(record.has(96), "kind 4 input is not SyncPosition")
                elif kind == 5:
                    require(record.has(80) or record.has(81), "kind 5 input is not Retirement")
                else:
                    raise FormatError("unexpected checkpoint contribution kind %d" % kind)
    verify_checkpoint_author_roots(store, manifest, pages)


def checkpoint_manifest_roots(manifest):
    frontier = manifest.repeated_messages(2)
    roots = manifest.repeated_messages(5)
    require(len(frontier) == len(roots), "checkpoint author coverage is incomplete")
    return {device_id_bytes(position.bytes(1)): (digest(root.message(1)), root.uint(2))
            for position, root in zip(frontier, roots)}


def verify_checkpoint_author_roots(store, manifest, pages):
    """Validate single-LtHash-per-author commitments across kinds 1..=5 (FORMAT.md §6.4)."""
    limits = {device_id_bytes(item.bytes(1)): item.uint(2) for item in manifest.repeated_messages(2)}
    base_anchor = anchor_identity(manifest.message(1))
    grouped = {}
    seen = set()
    for kind, inputs in pages:
        require(1 <= kind <= CHECKPOINT_MANIFEST_PAGES, "invalid checkpoint contribution kind")
        if kind == CHECKPOINT_MANIFEST_PAGES:
            continue
        for key, body, time in inputs:
            require(len(key) == (40 if kind == 3 else 44) and (kind, key) not in seen,
                    "invalid or duplicate checkpoint contribution key")
            author, sequence = key[:32], struct.unpack(">Q", key[32:40])[0]
            require(0 < sequence <= limits.get(author, 0),
                    "checkpoint contribution lies outside the manifest cut")
            seen.add((kind, key))
            grouped.setdefault((author, kind), []).append((key, body, time))

    roots = checkpoint_manifest_roots(manifest)
    require(set(roots) == set(limits), "checkpoint author set differs")
    for author in sorted(limits):
        aggregate = (checkpoint_field(1, store.vault_id)
                     + checkpoint_field(2, _digest_wire(base_anchor))
                     + checkpoint_field(3, author))
        total = 0
        kind_inputs = []
        for kind in range(1, 6):
            items = grouped.get((author, kind), [])
            component = checkpoint_uint(1, kind) + checkpoint_uint(2, len(items))
            aggregate += checkpoint_field(4, component)
            total += len(items)
            kind_inputs.append((kind, items))
        state = checkpoint_author_lthash(store.vault_id, store.genesis[2], kind_inputs)
        aggregate += checkpoint_field(5, state)
        require((derive_key(CHECKPOINT_AUTHOR_ROOT, aggregate), total) == roots[author],
                "checkpoint complete author root differs")


def check_sibling_revocations(candidates, branches, revokers=None):
    """Check every direction before discarding any complete sibling by rank."""
    conflicts = set()
    for identity, (signers, revoked) in branches.items():
        for other, (opposite, _) in branches.items():
            if identity == other:
                continue
            targets = set(revoked).intersection(opposite)
            if not targets:
                continue

            def describe(key, voters):
                return (f"{key.hex()} at {candidates[key]['finalized_epoch_ms']} ms "
                        f"signers {', '.join(device.hex() for device in sorted(voters))}")

            for target in targets:
                authors = (revokers or {}).get(identity, {}).get(target, set())
                issuers = ", ".join(device.hex() for device in sorted(authors))
                conflicts.add(f"{describe(identity, signers)}, [{issuers}] revokes "
                              f"{target.hex()} on {describe(other, opposite)}")
    if conflicts:
        raise FormatError("conflicting verified anchor successors: " + " / ".join(sorted(conflicts)))


def dormant_anchor_replaces(earlier, earlier_votes, later, later_signers, dormant, revoked):
    """Compare complete siblings using their verified vote carrier positions."""
    excluded = earlier_votes.keys() - later_signers
    if not excluded.intersection(dormant) or not excluded <= dormant.keys() | revoked.keys():
        return False
    old = {author: (seq, identity) for author, seq, identity in earlier["frontier"]}
    new = {author: (seq, identity) for author, seq, identity in later["frontier"]}
    if any(old[author][0] == new[author][0] and old[author][1] != new[author][1]
           for author in old.keys() & new.keys()):
        return False
    if any(author not in new or earlier_votes[author] <= new[author][0] for author in excluded):
        return False
    def rank(candidate):
        return sum(seq for _, seq, _ in candidate["frontier"]), candidate["identity"]
    return rank(later) > rank(earlier)


def checkpoint_suffix_certificates(store, manifest, checkpoint_wire, suffix_wires):
    """Find candidate and vote originals for this exact checkpoint above its cut."""
    keys = checkpoint_index_keys(store)
    limits = {device_id_bytes(item.bytes(1)): item.uint(2) for item in manifest.repeated_messages(2)}
    base = anchor_identity(manifest.message(1))
    checkpoint_hash = blake3_hash(checkpoint_wire)
    candidates, carriers, votes = {}, {}, {}
    for wire in suffix_wires:
        try:
            source = open_core_segment(wire, keys, anchor_evidence_only=True)
        except ResourceLimitError:
            raise
        except FormatError:
            continue
        if (source.vault_id != store.vault_id or source.seq <= limits.get(source.device, 0)
                or source.base_anchor != base):
            continue
        for raw in source.records:
            record = Message(raw)
            if record.has(113):
                candidate = resolved_candidate(record.message(113).original)
                if candidate is None:
                    continue
                claim = Message(candidate["checkpoint"])
                if (candidate["previous_anchor"] == base
                        and digest(claim.message(3)) == checkpoint_hash):
                    identity = candidate["identity"]
                    candidates[identity] = candidate
                    carriers.setdefault(identity, set()).add((source.device, source.seq))
            elif record.has(114):
                raw_vote = record.message(114).original
                identity, predecessor = authenticate_anchor_vote(raw_vote, store.vault_id, source.device)
                if predecessor == base:
                    votes.setdefault(identity, {})[source.device] = raw_vote
    for identity, candidate in sorted(candidates.items()):
        yield candidate, sorted(votes.get(identity, {}).items()), sorted(carriers[identity])


def verify_checkpoint_descriptor_coverage(frontier, base_frontier, pages, index_keys=None):
    """FORMAT.md §6.4: exact coverage above base_anchor (seq > base_seq) and pruned coverage at/below base (seq <= base_seq)."""
    bases = {author: (seq, identity) for author, seq, identity in base_frontier}
    tips = {author: (seq, identity) for author, seq, identity in frontier}
    referenced_ordinals = {}
    for kind, inputs in pages:
        if kind in (1, 2, 4, 5):
            for key, _, _ in inputs:
                referenced_ordinals.setdefault(key[:40], []).append(int.from_bytes(key[40:44], "big"))
    referenced = set(referenced_ordinals)
    seen_descriptors = {}
    above_base_counts = {}
    for kind, inputs in pages:
        if kind != 3:
            continue
        for key, body, _ in inputs:
            require(len(key) == 40, "invalid checkpoint source descriptor key")
            author, sequence = key[:32], struct.unpack(">Q", key[32:])[0]
            require(author in tips and 0 < sequence <= tips[author][0],
                    "checkpoint source descriptor exceeds its cut")
            base_sequence, base_hash = bases.get(author, (0, None))
            descriptor = expand_checkpoint_descriptor(body, index_keys, key)
            seen_descriptors[key] = descriptor
            identity = digest(descriptor.message(1))
            if sequence == base_sequence and base_hash is not None:
                require(identity == base_hash, "checkpoint descriptor differs from its base")
            if sequence == tips[author][0]:
                require(identity == tips[author][1], "checkpoint descriptor differs from its cut")
            if sequence <= base_sequence:
                if key not in referenced:
                    # Inside base_anchor's cut, an unreferenced descriptor may survive ONLY
                    # as a retained proof carrier for ReclamationPlan (115) / ReclamationCompleted (116).
                    require(descriptor.has(16),
                            "checkpoint source descriptor at or below base has no record contribution")
                    seg = open_segment(descriptor.bytes(16), index_keys or {}, anchor_evidence_only=True)
                    require(any(Message(r).has(115) or Message(r).has(116) for r in seg.records),
                            "checkpoint pre-base proof descriptor carries no reclamation record")
            else:
                above_base_counts[author] = above_base_counts.get(author, 0) + 1
    require(referenced.issubset(seen_descriptors),
            "checkpoint record contribution lacks a segment descriptor")
    for seg_key, ordinals in referenced_ordinals.items():
        descriptor = seen_descriptors[seg_key]
        require(not descriptor.has(16),
                "checkpoint proof_source descriptor must not have kind 1/2/4/5 record contributions")
        record_count = descriptor.uint(5)
        for ordinal in ordinals:
            require(ordinal < record_count,
                    "checkpoint record ordinal exceeds descriptor record_count")
    for author, tip, _ in frontier:
        base_sequence = bases.get(author, (0, None))[0]
        require(above_base_counts.get(author, 0) == tip - base_sequence,
                "checkpoint source descriptor coverage differs")


def open_anchored_checkpoint_snapshot(store, candidate, votes, carriers, wire, data):
    """Verify and read one Format-1 anchored checkpoint snapshot (FORMAT.md §8 Step 5)."""
    index_keys = checkpoint_index_keys(store)
    manifest = verify_anchor_checkpoint_claim(candidate, wire, index_keys)
    chain = []
    used = verify_checkpoint_archives(store, manifest, data,
                                     head=(candidate, votes, carriers, wire), chain=chain)
    index_keys = checkpoint_index_keys(store, manifest.cut_epochs)
    pages = read_checkpoint_shards(store, manifest, data, used)
    verify_checkpoint_author_roots(store, manifest, pages)
    base_frontier = chain[-2]["frontier"] if len(chain) > 1 else []
    verify_checkpoint_descriptor_coverage(candidate["frontier"], base_frontier, pages, index_keys)

    def collect_list(page_list):
        names, leaves = cfspage_list(page_list, data, store.vault_id, index_keys.get,
                                       store.hash_shard_chars, expected_epoch=manifest.key_epoch)
        for name in names:
            _, (identity, length) = parse_object_name(name)
            used.add(_checkpoint_data_name(identity, length, store.hash_shard_chars))
        return leaves

    compacted = compacted_generations(
        candidate["compacted_pages"], data, store.vault_id, index_keys.get, store.hash_shard_chars,
        candidate["height"], expected_epoch=manifest.key_epoch, collect=used)
    verify_checkpoint_manifest_reachability(pages)
    retained_manifest_ids = {key for kind, inputs in pages if kind == CHECKPOINT_MANIFEST_PAGES
                             for key, _, _ in inputs}

    entry_rows = [(key, body, time) for kind, rows in pages if kind == 1 for key, body, time in rows]
    head_leaves = collect_list(candidate["head_bitmap_pages"])
    head_bits = decode_bitmap_pages(
        authenticated_cfspages(head_leaves, data, store.vault_id, PAGE_KIND_HEAD_BITMAP,
                               index_keys.get, store.hash_shard_chars, expected_epoch=manifest.key_epoch),
        len(entry_rows))
    retired_leaves = collect_list(candidate["retired_bitmap_pages"])
    retired_bits = decode_bitmap_pages(
        authenticated_cfspages(retired_leaves, data, store.vault_id, PAGE_KIND_RETIRED_BITMAP,
                               index_keys.get, store.hash_shard_chars, expected_epoch=manifest.key_epoch),
        len(entry_rows))

    compacted_packs = compacted_pack_generations(
        candidate["compacted_packs_pages"], data, store.vault_id, index_keys.get, store.hash_shard_chars,
        candidate["height"], expected_epoch=manifest.key_epoch, collect=used)
    compacted_packs_by_slot = {pack[:40]: pack for pack in compacted_packs}

    locator_rows = [(key, body) for kind, rows in pages if kind == 2 for key, body, _ in rows]
    released_leaves = collect_list(candidate["released_bitmap_pages"])
    released_bits = decode_bitmap_pages(
        authenticated_cfspages(released_leaves, data, store.vault_id, PAGE_KIND_RELEASED_BITMAP,
                               index_keys.get, store.hash_shard_chars, expected_epoch=manifest.key_epoch),
        len(locator_rows))
    released_from_bitmap = {pack_id_object_path(pack, store.sequence_shard_digits)
                            for pack in compacted_packs}
    live_locator_slots = {}
    for index, (key, body) in enumerate(locator_rows):
        locator = Message(Message(body).bytes(1)).message(2)
        pack = pack_locator_identity(locator, key[:32])
        slot_key = pack[:40]
        require(slot_key not in live_locator_slots, "duplicate pack author slot in checkpoint locators")
        prior_pack = compacted_packs_by_slot.get(slot_key)
        require(prior_pack is None or prior_pack == pack,
                "pack author slot conflicts with compacted_packs_pages")
        live_locator_slots[slot_key] = pack
        if released_bits[index // 8] & (128 >> (index % 8)):
            released_from_bitmap.add(pack_id_object_path(pack, store.sequence_shard_digits))

    descriptors = checkpoint_descriptors(pages, index_keys)
    frontier = {author: (seq, digest_value) for author, seq, digest_value in candidate["frontier"]}
    heads_by_file = {}
    surviving_versions = {}
    for index, (key, body, time) in enumerate(entry_rows):
        is_head = bool(head_bits[index // 8] & (128 >> (index % 8)))
        is_retired = bool(retired_bits[index // 8] & (128 >> (index % 8)))
        entry = validate_protobuf_profile("IndexRecord", body)
        original_record = entry.bytes(1)
        version_id = derive_key(VERSION_ID, Message(original_record).bytes(1))
        require(is_retired == (version_id in compacted), "snapshot retired bitmap disagrees with compacted")
        if is_retired:
            require(not is_head, "snapshot head bitmap marks a retired entry")
            continue
        descriptor = descriptors[key[:40]]
        version = StoredVersion.__new__(StoredVersion)
        version.device = key[:32]
        version.seq, version.ordinal = struct.unpack(">QI", key[32:44])
        version.epoch = digest(descriptor.message(2))
        version.time_ms = time
        version.original_record = original_record
        version.checkpoint_frontier = checkpoint_descriptor_past(version.device, version.seq, descriptor)
        version.parse_record(master_key=store.master_key())
        tip, tip_hash = frontier.get(version.device, (0, None))
        source_hash = digest(descriptor.message(1))
        require(version.seq <= tip and (version.seq != tip or source_hash == tip_hash)
                and version.time_ms <= candidate["finalized_epoch_ms"], "surviving entry outside cut")
        prev = surviving_versions.get(version.id)
        require(prev is None or prev.original_body == version.original_body,
                "conflicting checkpoint version identity")
        if prev is None or (time, version.device, version.seq, version.ordinal) < (
                prev.time_ms, prev.device, prev.seq, prev.ordinal):
            surviving_versions[version.id] = version
        if is_head:
            file_heads = heads_by_file.setdefault(version.file_id, {})
            require(version.id not in file_heads, "duplicate head bitmap entry for version")
            file_heads[version.id] = version

    heads_lists = {file_id: list(versions_map.values())
                   for file_id, versions_map in heads_by_file.items()}
    return (pages, heads_lists, compacted, used, chain,
            retained_manifest_ids, released_from_bitmap, compacted_packs, surviving_versions)


def select_verified_chain(paths, selected=None, successor_votes=None):
    """Compare verified paths at their first divergence, including later evidence."""
    depth = 0
    while len(paths) > 1:
        groups = {}
        for path in paths:
            if len(path) > depth:
                groups.setdefault(path[depth]["identity"], []).append(path)
        require(groups, "no distinct verified anchor path")
        if len(groups) == 1:
            paths = next(iter(groups.values()))
            depth += 1
            continue
        forks = {key: group[0][depth] for key, group in groups.items()}
        branches = {}
        descendants = {}
        revokers = {}
        for key, group in groups.items():
            signed, revoked, later = set(), set(), set()
            for path in group:
                for index in range(depth, len(path)):
                    signed.update(path[index]["required_voters"])
                    if successor_votes:
                        later.update(successor_votes.get(path[index]["identity"], ()))
                    revoked.update(path[index]["revoked_voters"])
                    for target, authors in path[index].get("revokers", {}).items():
                        revokers.setdefault(key, {}).setdefault(target, set()).update(authors)
                    if index > depth:
                        later.update(path[index]["required_voters"])
            branches[key] = signed, revoked
            descendants[key] = later
        choice = next((key for key, group in groups.items()
                       if selected is not None and any(link["identity"] == selected
                                                       for path in group for link in path[depth:])), None)
        if choice is None:
            check_sibling_revocations(forks, branches, revokers)
        valid = [key for key, fork in forks.items()
                 if not any(fork["required_voters"] & later
                            for other, later in descendants.items() if other != key)]
        require(valid, "all anchor branches have cross-signatures")
        if choice is not None:
            require(choice in valid, "selected branch has a cross-signature")
        winner = choice or max(valid, key=lambda key: (sum(seq for _, seq, _ in forks[key]["frontier"]), key))
        paths = groups[winner]
        depth += 1
    require(selected is None or any(link["identity"] == selected for link in paths[0]),
            "selected anchor has no verified path")
    return paths[0][-1]["identity"]


def find_anchored_checkpoint(store, manifests, data, segments):
    """Compare complete snapshots with proof carriers in their closed suffixes."""
    index_keys = checkpoint_index_keys(store)
    snapshots = {}
    for name, wire in sorted(manifests.items()):
        try:
            require(len(wire) >= MIN_SIGNED_OBJECT_BYTES
                    and _checkpoint_manifest_name(wire, store.sequence_shard_digits) == name,
                    "checkpoint manifest name differs")
            manifest = open_checkpoint_manifest(wire, index_keys.get(wire[84:116]), store.vault_id)
            frontier = [(device_id_bytes(item.bytes(1)), item.uint(2), digest(item.message(3)))
                        for item in manifest.repeated_messages(2)]
            remember_archived_candidates(store, manifest, data)
            suffix, pending = replay_anchored_suffix(
                segments, frontier, earlier_anchor_tips(anchor_identity(manifest.message(1))))
            wires = (source.wire for source in suffix.values())
            for candidate, votes, carriers in checkpoint_suffix_certificates(store, manifest, wire, wires):
                try:
                    snapshot = open_anchored_checkpoint_snapshot(store, candidate, votes, carriers, wire, data)
                except ResourceLimitError:
                    raise
                except UnsupportedVersion as error:
                    store.partial_reasons.append(f"{name}: {error}")
                    continue
                except (FormatError, KeyError):
                    continue
                snapshots[candidate["identity"]] = (candidate, snapshot, suffix, pending, manifest)
        except ResourceLimitError:
            raise
        except UnsupportedVersion as error:
            store.partial_reasons.append(f"{name}: {error}")
            if hasattr(store, "_unsupported_errors"):
                store._unsupported_errors.append(error)
            continue
        except (FormatError, KeyError):
            continue
    verified = {link["identity"]: link for _, snapshot, *_ in snapshots.values()
                for link in snapshot[4]}
    heads = {}
    ancestors = set()
    for identity, entry in snapshots.items():
        try:
            validate_checkpoint_suffix_bases(store, entry[2], verified.values())
        except ResourceLimitError:
            raise
        except FormatError:
            continue
        heads[identity] = entry
        ancestors.update(link["identity"] for link in entry[1][4][:-1])
    for ancestor in ancestors:
        heads.pop(ancestor, None)
    if not heads:
        return None
    paths = [snapshot[4] for _, snapshot, *_ in heads.values()]
    successor_votes = {}
    if len(paths) > 1:
        for source in segments.values():
            if source.vault_id != store.vault_id or source.base_anchor not in verified:
                continue
            for raw in source.records:
                record = Message(raw)
                if record.has(114):
                    _, parent = authenticate_anchor_vote(record.message(114).original, store.vault_id, source.device)
                    if parent == source.base_anchor:
                        successor_votes.setdefault(parent, set()).add(source.device)
    return heads[select_verified_chain(paths, getattr(store, "recovery_anchor", None), successor_votes)]


def validate_checkpoint_suffix_bases(store, suffix, chain):
    """Bind each suffix source to a verified base and its exact signed frontier."""
    frontiers = {anchor["identity"]: anchor["frontier"] for anchor in chain}
    for source in suffix.values():
        base = source.base_anchor
        if base in (b"", store.genesis[2]):
            continue
        require(base in frontiers, "suffix source base is not a verified anchor")
        past = {author: (sequence, identity) for author, sequence, identity in source.author_list}
        require_frontier_extends(frontiers[base], past)


def checkpoint_suffix_authority(store, manifest, data, suffix):
    """Rebuild the current authority view from archive originals and the closed suffix."""
    keys = checkpoint_index_keys(store)
    originals, _ = decode_checkpoint_authority_archive(store, manifest, data, keys, set())
    require(originals.keys().isdisjoint(suffix), "ordinary suffix overlaps checkpoint authority")
    originals.update(suffix)
    for source in suffix.values():
        verify_checkpoint_authority_context(source, originals)
    return CoreStoreAuthority(store, store_authority_events(originals.values())), originals


def checkpoint_reclamation_records(pages, authority, index_keys=None):
    """Extract ReclamationPlan inner bytes from proof descriptors (kind 3) in the checkpoint."""
    for kind, inputs in pages:
        if kind != 3:
            continue
        for key, body, _ in inputs:
            descriptor = parse_checkpoint_descriptor(body)
            if not descriptor.has(16):
                continue
            device, sequence = key[:32], struct.unpack(">Q", key[32:40])[0]
            if not authority.can_write_at(device, sequence):
                continue
            segment = open_segment(descriptor.bytes(16), index_keys or {}, anchor_evidence_only=True)
            for raw in segment.records:
                rec = Message(raw)
                if rec.has(115):
                    yield rec.bytes(115)


def checkpoint_descriptor_past(device, sequence, descriptor):
    """Complete past of a checkpoint segment descriptor."""
    ctx = parse_segment_context(descriptor.bytes(4), device, sequence)
    return join_source(device, sequence, ctx["prev"], ctx["base_anchor"],
                       ctx["listed"], ctx["authority_listed"])[0]


def checkpoint_replay_inputs(store, pages, compacted, authority=None):
    """Decode all surviving Entries (kind 1) and Locators (kind 2) from verified checkpoint shards."""
    versions, locators = {}, []
    descriptors = checkpoint_descriptors(pages, checkpoint_index_keys(store))
    for kind, inputs in pages:
        if kind not in (1, 2):
            continue
        for key, body, time in inputs:
            require(len(key) == 44, "checkpoint source position is invalid")
            entry = validate_protobuf_profile("IndexRecord", body)
            descriptor = descriptors.get(key[:40])
            require(descriptor is not None, "checkpoint record has no segment descriptor")
            device = key[:32]
            sequence, ordinal = struct.unpack(">QI", key[32:44])
            require(ordinal < descriptor.uint(5) and entry.uint(2) == time,
                    "checkpoint replay original context differs")
            if authority is not None and not authority.can_write_at(device, sequence):
                continue
            if kind == 2:
                locators.append((device, Message(entry.bytes(1)).message(2)))
                continue
            version = StoredVersion.__new__(StoredVersion)
            version.device, version.seq, version.ordinal = device, sequence, ordinal
            version.epoch, version.time_ms = digest(descriptor.message(2)), time
            version.original_record = entry.bytes(1)
            version.checkpoint_frontier = checkpoint_descriptor_past(device, sequence, descriptor)
            version.parse_record(master_key=store.master_key())
            require(object_file_id(store.master_key(), version.namespace_kind, version.entry_kind,
                                   version.object_key) == version.file_id,
                    "object key and FileId differ")
            if version.id in compacted:
                continue
            previous = versions.get(version.id)
            require(previous is None or previous.original_body == version.original_body,
                    "conflicting checkpoint version identity")
            if previous is None or (time, device, sequence, ordinal) < (
                    previous.time_ms, previous.device, previous.seq, previous.ordinal):
                versions[version.id] = version
    return versions, locators


def admit_store_anchor_chain(store, checkpoints, data):
    """Admit only complete, independently verified Format-1 chains."""
    candidates, carriers, vote_positions = {}, {}, {}
    successor_votes = {}
    for source in store.accepted.values():
        for ordinal, raw in enumerate(source.records):
            record = Message(raw)
            if record.has(113):
                candidate = resolved_candidate(record.message(113).original)
                if candidate is None:
                    continue
                candidates[candidate["identity"]] = candidate
                carriers.setdefault(candidate["identity"], []).append(CoreAuthorityEvent(source, ordinal, 113, record.message(113)))
            elif record.has(114):
                identity, predecessor = authenticate_anchor_vote(record.message(114).original,
                                                                  store.vault_id, source.device)
                if predecessor == source.base_anchor:
                    successor_votes.setdefault(predecessor, set()).add(source.device)
                vote_positions.setdefault((identity, predecessor), {}).setdefault(source.device, source.seq)
    destination = store
    pending = [(store, [], set(), store.genesis[2], {}, set(), [])]
    complete = {}
    while pending:
        store, chain, used, previous, prior_compacted, prior_compacted_packs, path = pending.pop()
        eligible = {}
        revokers = {}
        pending_reasons = []
        missing_checkpoints = set()
        verified_children = {}
        for identity, candidate in sorted(candidates.items()):
            if candidate["previous_anchor"] != previous or candidate["height"] != len(chain) + 1:
                continue
            try:
                _, _, _, previous_signers = verify_store_anchor_links(store, chain + [identity])
            except FormatError as error:
                pending_reasons.append("anchor link pending or invalid: " + str(error))
                continue
            try:
                name_value = Message(candidate["checkpoint"])
                physical = sharded_object_name("c", device_id_bytes(name_value.bytes(1)), name_value.uint(2),
                                               digest(name_value.message(3)), name_value.uint(4), store.sequence_shard_digits)
                if physical not in checkpoints:
                    missing_checkpoints.add(identity)
                    continue
                wire, manifest, pages = checkpoints[physical]
                index_keys = checkpoint_index_keys(store, manifest.cut_epochs)
                checked_manifest = verify_anchor_checkpoint_claim(candidate, wire, index_keys)
                require(checked_manifest.original == manifest.original, "anchor checkpoint differs")
                base_frontier = candidates[chain[-1]]["frontier"] if chain else []
                verify_anchor_checkpoint_inputs(store, candidate, manifest, pages, base_frontier,
                                                [candidates[item] for item in chain])
                verify_checkpoint_descriptor_coverage(candidate["frontier"], base_frontier, pages, index_keys)
                verify_checkpoint_manifest_reachability(pages)
                reasons_before_proof = len(store.partial_reasons)
                try:
                    released_before = (store.verify_reclamation_plans(
                        candidates, data, used, anchor_chain=chain)
                        if chain else set())
                    released_inclusive = store.verify_reclamation_plans(
                        candidates, data, used, anchor_chain=chain + [identity])
                except MissingReclamationProof:
                    del store.partial_reasons[reasons_before_proof:]
                    missing_checkpoints.add(identity)
                    continue
                locations = {} if released_before else None
                cut = anchor_retirement_cut(store, candidate, locations)
                ancestors = [candidates[item] for item in chain]
                verified_children[identity] = verify_retained_compaction(
                    store, candidate, cut, prior_compacted, data, index_keys.get,
                    released_before, released_inclusive, locations, pages, ancestors,
                    expected_epoch=checked_manifest.key_epoch, prior_compacted_packs=prior_compacted_packs)
                retained_pages = {key for kind, inputs in pages if kind == CHECKPOINT_MANIFEST_PAGES
                                  for key, _, _ in inputs}
                verified_children[identity] = (*verified_children[identity], retained_pages)
                limits = {author: seq for author, seq, _ in candidate["frontier"]}
                authority_events = []
                for (author, seq), source in store.accepted.items():
                    if seq > limits.get(author, 0):
                        continue
                    for ordinal, raw in enumerate(source.records):
                        record = Message(raw)
                        tag = next(iter(record.fields))
                        if tag in CORE_RECORD_KINDS and tag not in (1, 2):
                            authority_events.append(CoreAuthorityEvent(source, ordinal, tag, record.message(tag)))
                authority = CoreStoreAuthority(store, authority_events)
                publisher = wire[32:64]
                require(publisher in limits and authority.authorized(publisher, limits[publisher])
                        and authority.is_full_member(publisher),
                        "anchor checkpoint publisher is not an authorized full member")
                current_members, _, dormant = anchor_cut_facts(store, candidate, include_dormancy=True)
                if chain:
                    previous_members, _ = anchor_cut_facts(store, candidates[chain[-1]])
                    _, _, _, old_signers = verify_store_anchor_links(store, chain)
                else:
                    old_signers = [store.genesis[1]]
                    previous_members = {store.genesis[1]: (True, True)}
                required, _ = anchor_required_signers(old_signers, previous_members, current_members)
                require(any(event.device in required and authority.can_rotate_epoch(event.device)
                            for event in carriers[identity]), "anchor candidate lacks authorized carrier")
                positions = vote_positions[(identity, previous)]
                revokers[identity] = authority.revokers
                eligible[identity] = ({author: positions[author] for author in required},
                                      dormant, authority.cutoffs)
            except UnsupportedVersion as error:
                pending_reasons.append(str(error))
            except (FormatError, KeyError) as error:
                pending_reasons.append("anchor verification pending or invalid: " + str(error))
        if not eligible:
            complete[previous] = (path, store, chain, used, prior_compacted, prior_compacted_packs,
                                  missing_checkpoints, pending_reasons)
            continue
        for identity, (votes, _, revoked) in eligible.items():
            if len(eligible) > 1:
                branch = copy.copy(store)
                branch.partial_reasons = store.partial_reasons.copy()
                branch.retained_manifest_sources = store.retained_manifest_sources.copy()
                branch.notice_voters = store.notice_voters.copy()
                branch.notice_upgrades = store.notice_upgrades.copy()
                branch_used, branch_chain, branch_path = used.copy(), chain.copy(), path.copy()
            else:
                branch = store
                branch_used, branch_chain, branch_path = used, chain, path
            branch_chain.append(identity)
            branch_path.append(dict(candidates[identity], required_voters=set(votes),
                                    revoked_voters=set(revoked), revokers=revokers[identity]))
            children, heads_by_file, compacted, compacted_packs, retained = verified_children[identity]
            branch.retained_manifest_sources[identity] = retained
            branch_used.update(children)
            branch.compacted_packs = set(compacted_packs)
            branch.anchor_compaction = (
                {author: seq for author, seq, _ in candidates[identity]["frontier"]},
                heads_by_file, compacted,
            )
            branch.manifest_cut_references = {
                author: digest_val for author, _, digest_val in candidates[identity]["frontier"]
            }
            pending.append((branch, branch_chain, branch_used, identity, compacted, compacted_packs, branch_path))
    winner = next(iter(complete))
    if len(complete) > 1:
        winner = select_verified_chain([entry[0] for entry in complete.values()],
                                       getattr(destination, "recovery_anchor", None), successor_votes)
    (_, branch, chain, used, prior_compacted, prior_compacted_packs,
     missing_checkpoints, pending_reasons) = complete[winner]
    store = destination
    if branch is not store:
        store.retained_manifest_sources = branch.retained_manifest_sources
        store.anchor_compaction = branch.anchor_compaction
        store.compacted_packs = getattr(branch, "compacted_packs", set())
        store.manifest_cut_references = branch.manifest_cut_references
        store.notice_voters = branch.notice_voters
        store.notice_upgrades = branch.notice_upgrades
        store.partial_reasons = branch.partial_reasons
    else:
        store.compacted_packs = set(prior_compacted_packs)
    store.closed_positions = {}
    for identity in chain:
        _, _, dormant = anchor_cut_facts(store, candidates[identity], include_dormancy=True)
        store.closed_positions.update(dormant)
    # The admitted chain decides an upgrade, and so does its one link-verified
    # successor that only waits for a checkpoint: every required signer voted.
    waiting = [candidates[identity] for identity in missing_checkpoints] if len(missing_checkpoints) == 1 else []
    store.select_snapshot([candidates[identity] for identity in chain])
    # A link alone can stop a reader, but cannot supply a verified snapshot.
    require_no_approved_upgrade(waiting)
    return chain, used, missing_checkpoints, pending_reasons


def parse_store_checkpoint_bootstrap(wire):
    """One exact local continuation; this does not admit the named checkpoint."""
    require(len(wire) <= 1024, "store bootstrap exceeds local bound")
    value = _audit_closed(wire, {1: True})
    name = value.text(1)
    kind, position = parse_object_name(name)
    require(kind == "checkpoint" and 0 < position[1] and 0 < position[2][1] <= 32 * 1024 * 1024,
            "invalid store checkpoint bootstrap candidate")
    return name


def checkpoint_element(vault_id, genesis_hash, kind, key, value):
    """Full LtHash element; BLAKE3 derive_key XOF (FORMAT.md §6.4)."""
    require(len(vault_id) == 16 and len(genesis_hash) == 32 and 1 <= kind <= 5,
            "invalid checkpoint commitment context")
    material = (vault_id + struct.pack(">I", 1) + genesis_hash
                + struct.pack(">II", kind, len(key)) + key
                + struct.pack(">I", len(value)) + value)
    return _blake3.blake3(material, derive_key_context=CONTRIBUTION).digest(length=2048)


def checkpoint_commitment(vault_id, genesis_hash, kind, inputs):
    lanes = [0] * 1024
    for key, value, _ in inputs:
        for index, lane in enumerate(struct.unpack("<1024H", checkpoint_element(vault_id, genesis_hash, kind, key, value))):
            lanes[index] = (lanes[index] + lane) % 65536
    return struct.pack("<1024H", *lanes)


def checkpoint_author_lthash(vault_id, genesis_hash, kind_inputs):
    """Single 2,048 B LtHash summed across all author-scoped kinds 1..=5."""
    lanes = [0] * 1024
    for kind, inputs in kind_inputs:
        for key, value, _ in inputs:
            for index, lane in enumerate(struct.unpack("<1024H", checkpoint_element(vault_id, genesis_hash, kind, key, value))):
                lanes[index] = (lanes[index] + lane) % 65536
    return struct.pack("<1024H", *lanes)


def parse_checkpoint_attestation(wire, author):
    """FORMAT.md §7.6 Tier 1 (segment-level): validate 38-byte CheckpointAttestation { manifest_hash = 1 }."""
    require(len(wire) <= 32 * 1024 * 1024, "attestation exceeds source bound")
    outer = validate_protobuf_profile("IndexRecordBody", wire)
    require(set(outer.fields) == {112}, "record is not a CheckpointAttestation")
    value = validate_protobuf_profile("CheckpointAttestation", outer.bytes(112))
    return {"manifest_hash": digest(value.message(1)), "author": author}


def verify_checkpoint_attestation_acceptance(attestation, carrier, manifest_wire, manifest, authority):
    """FORMAT.md §7.6 Tier 2 (manifest-paired acceptance): verify hash, member authority, and causal coverage."""
    require(blake3_hash(manifest_wire) == attestation["manifest_hash"],
            "attestation manifest hash differs from manifest wire")
    require(carrier.device == attestation["author"], "attestation carrier author differs")
    require(authority.authorized(carrier.device, carrier.seq),
            "attestation carrier author is not authorized at carrier position")
    manifest_cut = {device_id_bytes(item.bytes(1)): (item.uint(2), digest(item.message(3)))
                    for item in manifest.repeated_messages(2)}
    own = manifest_cut.get(carrier.device)
    require(own is not None and own[0] < carrier.seq,
            "attestation manifest cut omits carrier author or does not precede carrier")
    carrier_past = {author: (seq, identity) for author, seq, identity in carrier.author_list}
    for author, (cut_seq, cut_hash) in manifest_cut.items():
        observed = carrier_past.get(author)
        require(observed is not None and (observed[0] > cut_seq or observed == (cut_seq, cut_hash)),
                "attestation manifest cut is not covered by carrier complete causal past")
    return True


def parse_position_list(message):
    """Parse Format-1 PositionList { bool rest_at_base = 1; repeated DeviceSequence entries = 2; }."""
    validate_protobuf_profile("PositionList", message.original)
    rest_at_base = bool(message.uint(1))
    entries = []
    previous = None
    for item in message.repeated_messages(2):
        device = device_id_bytes(item.bytes(1))
        require(previous is None or previous < device, "PositionList entries are unsorted or repeated")
        entries.append((device, item.uint(2)))
        previous = device
    return rest_at_base, entries


def parse_sync_position(message):
    """Parse Format-1 SyncPosition { PositionList content = 1; repeated StorePosition stores = 2; }."""
    validate_protobuf_profile("SyncPosition", message.original)
    content = parse_position_list(message.message(1)) if message.has(1) else (False, [])
    stores = []
    previous_store = None
    for item in message.repeated_messages(2):
        store_id = item.bytes(1)
        require(len(store_id) == 16 and store_id != bytes(16), "invalid StorePosition store_id")
        require(previous_store is None or previous_store < store_id,
                "SyncPosition stores are unsorted or repeated")
        positions = parse_position_list(item.message(2)) if item.has(2) else (False, [])
        stores.append((store_id, positions))
        previous_store = store_id
    return {"content": content, "stores": stores}


def expand_position_list(position_list, base_anchor, *, genesis_device=None, genesis_hash=None):
    """FORMAT.md §7.6 deterministic SyncPosition expansion against SegmentContext.base_anchor."""
    rest_at_base, entries = position_list
    if rest_at_base:
        if base_anchor == b"":
            expanded = {}
        elif (genesis_hash is not None and base_anchor == genesis_hash) or base_anchor in GENESIS_ANCHORS:
            dev = genesis_device if genesis_device is not None else GENESIS_ANCHOR_DEVICES.get(base_anchor)
            require(dev is not None, "genesis device required for rest_at_base genesis expansion")
            expanded = {dev: 1}
        else:
            cut, _ = anchor_cut(base_anchor)
            expanded = {author: seq for author, seq, _ in cut}
    else:
        expanded = {}
    for device, seq in entries:
        if seq == 0:
            expanded.pop(device, None)
        else:
            expanded[device] = seq
    return expanded


def expand_sync_position(sync_position, base_anchor, *, genesis_device=None, genesis_hash=None):
    """Expand content and per-store PositionLists deterministically against base_anchor."""
    return {
        "content": expand_position_list(sync_position["content"], base_anchor,
                                        genesis_device=genesis_device, genesis_hash=genesis_hash),
        "stores": {
            store_id: expand_position_list(positions, base_anchor,
                                           genesis_device=genesis_device, genesis_hash=genesis_hash)
            for store_id, positions in sync_position["stores"]
        },
    }


def parse_checkpoint_author_commitment(wire):
    """Closed Format-1 per-author aggregate (5 kind_counts + single 2,048 B lthash)."""
    require(len(wire) <= 32 * 1024, "checkpoint author aggregate exceeds its bound")
    value = validate_protobuf_profile("CheckpointAuthorCommitment", wire)
    vault = value.bytes(1)
    base = anchor_identity(value.message(2))
    author = device_id_bytes(value.bytes(3))
    require(len(vault) == 16 and base != bytes(32), "invalid checkpoint author context")
    counts = []
    total = 0
    for kind_msg in value.repeated_messages(4):
        kind_num, count = kind_msg.uint(1), kind_msg.uint(2)
        require(kind_num == len(counts) + 1, "invalid checkpoint author kind component")
        total += count
        require(total <= 0xffffffffffffffff, "checkpoint author count overflow")
        counts.append(count)
    require(len(counts) == 5, "checkpoint author omits a contribution kind")
    lthash = value.bytes(5)
    require(len(lthash) == 2048 and (total != 0 or lthash == bytes(2048)),
            "invalid checkpoint author lthash")
    return vault, base, author, counts, lthash


def checkpoint_author_root(wire):
    """Digest/count of the complete canonical claim, never implied approval."""
    _, _, _, counts, _ = parse_checkpoint_author_commitment(wire)
    return derive_key(CHECKPOINT_AUTHOR_ROOT, wire), sum(counts)


def page_reference_name(raw, hash_shard_chars=1):
    """The logical `k/` name of one 40-byte fixed-width page reference (PageRef40)."""
    require(len(raw) == PAGE_REFERENCE_BYTES, "truncated page reference")
    hash_alg = struct.unpack_from(">I", raw, 0)[0]
    require(hash_alg != 0, "zero page reference hash algorithm")
    if hash_alg > 1:
        raise UnsupportedVersion("unsupported page reference hash algorithm %d" % hash_alg)
    length = struct.unpack_from(">I", raw, 36)[0]
    require(PAGE_OVERHEAD_BYTES <= length <= PAGE_MAX_BYTES, "invalid page reference length")
    return _checkpoint_data_name(raw[4:36], length, hash_shard_chars)


def page_references(raw, count, hash_shard_chars=1):
    """``count`` PageRef40 page names from the front of ``raw`` and the rest."""
    size = count * PAGE_REFERENCE_BYTES
    require(size <= len(raw), "truncated page references")
    return ([page_reference_name(raw[i:i + PAGE_REFERENCE_BYTES], hash_shard_chars)
             for i in range(0, size, PAGE_REFERENCE_BYTES)], raw[size:])


def open_checkpoint_shard(wire, vault_id, expected_kind, key_for,
                          shard_max_bytes=8 * 1024 * 1024, *, index_keys=None):
    """Validate one immutable Format-1 CFSPAGE\\n checkpoint shard (PageKind = 1)."""
    if len(wire) > shard_max_bytes:
        raise ResourceLimitError("checkpoint shard exceeds byte limit")
    require(PAGE_OVERHEAD_BYTES < shard_max_bytes <= PAGE_MAX_BYTES,
            "invalid checkpoint shard limits")
    require(1 <= expected_kind <= CHECKPOINT_MANIFEST_PAGES and len(vault_id) == 16,
            "invalid checkpoint shard kind or vault")
    if not callable(key_for):
        fixed_key = key_for
        key_for = lambda _epoch, _k=fixed_key: _k
    epoch, plaintext = open_cfspage(wire, vault_id, PAGE_KIND_SHARD, key_for)
    payload = validate_protobuf_profile("CheckpointShardPayload", plaintext)
    key_width = 40 if expected_kind == 3 else (32 if expected_kind == CHECKPOINT_MANIFEST_PAGES else 44)
    if index_keys is None:
        index_keys = {epoch: key_for(epoch)}
    inputs = []
    for entry in payload.repeated_messages(1):
        key, body = entry.bytes(1), entry.bytes(2)
        require(len(key) == key_width and body and (not inputs or inputs[-1][0] < key),
                "checkpoint shard key width, emptiness, or order invalid")
        if expected_kind == CHECKPOINT_MANIFEST_PAGES:
            time_ms = 0
        elif expected_kind == 3:
            expanded = expand_checkpoint_descriptor(body, index_keys, key)
            ctx = parse_segment_context(expanded.bytes(4), key[:32], struct.unpack(">Q", key[32:40])[0])
            time_ms = ctx["time_ms"]
        else:
            rec = validate_protobuf_profile("IndexRecord", body)
            validate_protobuf_profile("IndexRecordBody", rec.bytes(1))
            time_ms = rec.uint(2)
        inputs.append((key, body, time_ms))
    require(inputs, "empty checkpoint shard")
    return epoch, inputs


def parse_author_list_messages(entries, limit=MAX_LISTED_AUTHORS):
    require(len(entries) <= limit, "author list lists more than %d authors" % limit)
    result = []
    for reference in entries:
        validate_protobuf_profile("SegmentRef", reference.original)
        author, position, identity = device_id_bytes(reference.bytes(1)), reference.uint(2), digest(reference.message(3))
        require(position > 0 and (not result or result[-1][0] < author), "author list is not sorted and unique")
        result.append((author, position, identity))
    return result


class MissingAnchorBase(FormatError):
    """A list's base candidate or its predecessor chain is not available yet:
    the reader waits instead of reading the list against an empty cut."""


# Candidate originals by identity, and the complete cuts resolved from them.
# A candidate's identity is the hash of its signed bytes, so the resolved cut
# depends only on the bytes, never on whether this reader admitted it.
ANCHOR_CANDIDATE_WIRES = {}
ANCHOR_CUTS = {}
# Genesis segment identities: a base naming one has an empty cut.
GENESIS_ANCHORS = set()
GENESIS_ANCHOR_DEVICES = {}


def register_genesis_anchor(identity, device=None):
    if identity:
        GENESIS_ANCHORS.add(identity)
        if device is not None:
            GENESIS_ANCHOR_DEVICES[identity] = device


def anchor_cut(identity):
    """Complete (cut, authority tips) of a base anchor; genesis is empty."""
    if identity == b"" or identity in GENESIS_ANCHORS:
        return [], []
    if identity in ANCHOR_CUTS:
        return ANCHOR_CUTS[identity]
    pending, cursor = [], identity
    while cursor not in ANCHOR_CUTS:
        wire = ANCHOR_CANDIDATE_WIRES.get(cursor)
        if wire is None:
            raise MissingAnchorBase("base anchor candidate or its predecessor chain is missing")
        require(len(pending) <= len(ANCHOR_CANDIDATE_WIRES), "anchor candidate chain has a cycle")
        pending.append(wire)
        value = Message(wire)
        if value.uint(4) == 1:
            break
        cursor = anchor_identity(value.message(3))
    for wire in reversed(pending):
        parse_anchor_candidate(wire)
    return ANCHOR_CUTS[identity]


def restore_past(base, listed, own=None):
    """Merge a signed list into its base cut. Each entry lies strictly past the
    base cut, never names `own`, and the list holds at most 16,384 entries."""
    require(len(listed) <= MAX_LISTED_AUTHORS, "author list names more than 16384 authors")
    past = {author: (seq, identity) for author, seq, identity in base}
    for author, seq, identity in listed:
        require(author != own, "author list names its own author")
        at = past.get(author)
        require(at is None or seq > at[0], "author list entry is not past its base cut")
        past[author] = (seq, identity)
    return [(author, seq, identity) for author, (seq, identity) in sorted(past.items())]


def restore_tips(base, listed, own=None):
    """Merge listed authority tips into the base tips; each lies past its base tip."""
    require(len(listed) <= MAX_LISTED_AUTHORS, "authority list names more than 16384 authors")
    tips = {tip[0]: tip for tip in base}
    for tip in listed:
        require(tip[0] != own, "authority list names its own author")
        at = tips.get(tip[0])
        require(at is None or (tip[1] > at[1] and tip[2] > at[2]), "authority list entry is not past its base tip")
        tips[tip[0]] = tip
    return [tip for _, tip in sorted(tips.items())]


def merge_past(*pasts):
    """Highest position per author; one position with two hashes is a fork."""
    merged = {}
    for past in pasts:
        for author, seq, identity in past:
            at = merged.get(author)
            if at is not None and at[0] == seq:
                require(at[1] == identity, "one author position carries two hashes")
            if at is None or seq > at[0]:
                merged[author] = (seq, identity)
    return [(author, seq, identity) for author, (seq, identity) in sorted(merged.items())]


def parse_authority_reference(wire):
    value = validate_protobuf_profile("AuthorityRef", wire)
    author, count, seq, identity = (
        device_id_bytes(value.bytes(1)), value.uint(2), value.uint(3), digest(value.message(4)))
    require(0 < count <= seq, "invalid sparse authority position")
    return author, count, seq, identity


def parse_authority_context(wire):
    """Decode Format-1 SegmentAuthority -> ((derived_count, previous, dependencies), carries_authority)."""
    value = validate_protobuf_profile("SegmentAuthority", wire)
    previous = parse_authority_reference(value.bytes(1)) if value.has(1) else None
    dependencies = tuple(parse_authority_reference(raw) for raw in value.repeated_bytes(2))
    require(all(a[0] < b[0] for a, b in zip(dependencies, dependencies[1:])),
            "authority dependencies repeat or are unordered")
    carries = bool(value.uint(3))
    count = (0 if previous is None else previous[1]) + int(carries)
    return (count, previous, dependencies), carries


def validate_authority_context(position, context, carries, frontier):
    author, seq, _ = position
    count, previous, dependencies = context
    require(count <= seq and all(tip[0] != author for tip in dependencies)
            and (previous is None or (previous[0] == author and previous[2] < seq))
            and (0 if previous is None else previous[1]) + int(carries) == count,
            "authority counter or predecessor differs")
    past = {device: (seq, identity) for device, seq, identity in frontier}
    for device, _, sequence, identity in (() if previous is None else (previous,)) + dependencies:
        require(device in past and sequence <= past[device][0]
                and (sequence != past[device][0] or identity == past[device][1]),
                "authority position is outside the signed causal past")


def authority_after(position, context, carries):
    count, previous, dependencies = context
    own = (position[0], count, position[1], position[2]) if carries else previous
    return sorted(dependencies + (() if own is None else (own,)))


def merge_authority(tips, value):
    previous = tips.get(value[0])
    if previous is not None:
        if previous[1] == value[1]:
            require(previous == value, "authority counter maps to conflicting carriers")
            return
        require(previous[2] != value[2] and (previous[1] < value[1]) == (previous[2] < value[2]),
                "authority and ordinary positions disagree")
        if previous[1] > value[1]:
            return
    tips[value[0]] = value


def verify_sparse_authority(wires, index_keys, vault_id, genesis_device, genesis_hash, master_key):
    """Verify permission parents and complete atomic companions across ordinary gaps."""
    genesis_epoch = derive_key(EPOCH_IDENTITY, master_key)
    require(index_keys.get(genesis_epoch) == derive_key(INDEX_KEY, master_key),
            "sparse authority root key differs")
    sources, permissions = {}, {}
    for wire in wires:
        source = open_segment(wire, index_keys)
        for ordinal, raw in enumerate(source.records):
            if Message(raw).has(1):
                version = StoredVersion.from_record(source, ordinal, master_key)
                require(object_file_id(master_key, version.namespace_kind,
                                       version.entry_kind, version.object_key) == version.file_id,
                        "object key and FileId differ in authority source")
        verify_source_base(source, wire, vault_id, genesis_device, genesis_hash)
        require(source.vault_id == vault_id, "foreign sparse authority source")
        identity, position = blake3_hash(wire), (source.device, source.seq)
        require(position not in sources or sources[position][0] == identity, "sparse authority ordinary position fork")
        if source.carries_authority:
            counter = source.device, source.authority_context[0]
            require(counter not in permissions or permissions[counter] == position, "sparse authority counter fork")
            permissions[counter] = position
        sources[position] = identity, source
    genesis = sources.get(permissions.get((genesis_device, 1)))
    require(genesis is not None and genesis[0] == genesis_hash and genesis[1].seq == 1
            and genesis[1].epoch == genesis_epoch, "sparse authority anchored genesis is missing")
    record = next((Message(body).message(16) for body in genesis[1].records if Message(body).has(16)), None)
    require(record is not None and record.original == b"", "sparse authority genesis record is missing")
    dormancy_observations = {}
    for _, source in sources.values():
        for raw in source.records:
            record = Message(raw)
            if record.has(19):
                declaration = record.message(19)
                ref = declaration.message(1)
                pos = (device_id_bytes(ref.bytes(1)), ref.uint(2))
                expected = (digest(ref.message(3)), declaration.uint(2))
                prior = dormancy_observations.get(pos)
                require(prior is None or prior == expected,
                        "conflicting dormancy observation in sparse authority")
                dormancy_observations[pos] = expected
    for pos, expected in dormancy_observations.items():
        found = sources.get(pos)
        require(found is not None and (found[0], found[1].time_ms) == expected,
                "sparse authority archive omits an exact dormancy observation")
    for _, source in sources.values():
        _, previous, dependencies = source.authority_listed
        batch = source.batch
        require(source.carries_authority
                or (source.device, source.seq) in dormancy_observations,
                "ordinary sparse source is not a dormancy observation")
        tips = base_authority_tips(source)
        for parent in (() if previous is None else (previous,)) + dependencies:
            original = sources.get(permissions.get(parent[:2]))
            require(original is not None and original[0] == parent[3] and original[1].seq == parent[2],
                    "sparse authority parent is missing or differs")
            for tip in authority_after((parent[0], parent[2], parent[3]), original[1].authority_context, True):
                merge_authority(tips, tip)
        own = tips.pop(source.device, None)
        require(((0 if own is None else own[1]) + int(source.carries_authority), own,
                 tuple(value for _, value in sorted(tips.items())))
                == source.authority_context, "sparse authority parent union differs")
        if batch is not None:
            part, total = batch
            require(0 < part <= total <= len(sources) and part <= source.seq,
                    "sparse authority atomic batch is incomplete")
            first = source.seq - part + 1
            for number in range(1, total + 1):
                member = sources.get((source.device, first + number - 1))
                require(member is not None and member[1].batch == (number, total),
                        "sparse authority atomic batch is incomplete")
                require(member[1].carries_authority == source.carries_authority,
                        "atomic batch mixes ordinary and authority segments")
                if number > 1:
                    prior = sources.get((source.device, first + number - 2))
                    require(prior is not None and member[1].prev == prior[0],
                            "sparse atomic author chain differs")
    return [source for _, (_, source) in sorted(sources.items())]


def verify_authority_mapping(key, mapping, source, wire):
    reference = parse_authority_reference(mapping)
    require(source.carries_authority and reference == (source.device, source.authority_listed[0], source.seq, blake3_hash(wire))
            and key == reference[0] + struct.pack(">Q", reference[1]), "permanent permission counter mapping differs")
    return reference


def _checkpoint_data_name(identity, length, hash_shard_chars=1):
    digest_text = base32(identity)
    prefix = (digest_text[:hash_shard_chars] + "/") if hash_shard_chars else ""
    return "k/%sb3-%s-%08x" % (prefix, digest_text, length)


def _checkpoint_manifest_name(wire, sequence_shard_digits=13):
    publisher, sequence = wire[32:64], struct.unpack_from(">Q", wire, 64)[0]
    sequence_text = "%016x" % sequence
    return "c/%s/%s/%s-b3-%s-%08x" % (
        base32(publisher), sequence_text[:sequence_shard_digits], sequence_text,
        base32(blake3_hash(wire)), len(wire))


def _checkpoint_data_reference(wire, hash_shard_chars=1):
    value = validate_protobuf_profile("PageReference", wire)
    identity = digest(value.message(1))
    length = value.uint(2)
    require(PAGE_OVERHEAD_BYTES <= length <= PAGE_MAX_BYTES, "invalid checkpoint data length")
    return identity, length, _checkpoint_data_name(identity, length, hash_shard_chars)


def _checkpoint_catalogue_reference(wire):
    value = validate_protobuf_profile("CheckpointCatalogueReference", wire)
    _checkpoint_data_reference(value.bytes(1))
    level = value.uint(2)
    fk, fb, lk, lb = value.uint(3), value.bytes(4), value.uint(5), value.bytes(6)
    require(level < 16, "catalogue depth exceeds limit")
    if fk == 0 and not fb and lk == 0 and not lb:
        require(level == 0, "nonzero-level empty catalogue page")
    else:
        require(1 <= fk <= CHECKPOINT_MANIFEST_PAGES and 1 <= lk <= CHECKPOINT_MANIFEST_PAGES,
                "invalid catalogue kind bounds")
        fw = 40 if fk == 3 else (32 if fk == CHECKPOINT_MANIFEST_PAGES else 44)
        lw = 40 if lk == 3 else (32 if lk == CHECKPOINT_MANIFEST_PAGES else 44)
        require(len(fb) == fw and len(lb) == lw and (fk, fb) <= (lk, lb),
                "invalid catalogue subtree range")
    return value


def _checkpoint_shard_reference(wire):
    require(len(wire) <= 256, "checkpoint shard reference exceeds limit")
    value = validate_protobuf_profile("CheckpointShardReference", wire)
    kind = value.uint(1)
    require(1 <= kind <= CHECKPOINT_MANIFEST_PAGES, "invalid shard reference kind")
    _checkpoint_data_reference(value.bytes(2))
    first, last, count = value.bytes(3), value.bytes(4), value.uint(5)
    width = 40 if kind == 3 else (32 if kind == CHECKPOINT_MANIFEST_PAGES else 44)
    require(count > 0 and len(first) == width and len(last) == width and first <= last,
            "invalid shard reference bounds or count")
    return (kind, first), (kind, last), value


def open_checkpoint_catalogue_page(wire, vault_id, reference_wire, key_for,
                                 page_max_bytes=8 * 1024 * 1024, fanout_max_count=128):
    """Verify one exact Format-1 CFSPAGE\\n catalogue page (PageKind = 2)."""
    require(PAGE_OVERHEAD_BYTES < page_max_bytes <= PAGE_MAX_BYTES and 2 <= fanout_max_count <= 128,
            "invalid catalogue limits")
    reference = _checkpoint_catalogue_reference(reference_wire)
    identity, length, _ = _checkpoint_data_reference(reference.bytes(1))
    require(len(wire) == length and blake3_hash(wire) == identity and len(wire) <= page_max_bytes,
            "invalid catalogue container")
    if not callable(key_for):
        fixed_key = key_for
        key_for = lambda _epoch, _k=fixed_key: _k
    _, plaintext = open_cfspage(wire, vault_id, PAGE_KIND_CATALOGUE, key_for)
    payload = validate_protobuf_profile("CheckpointCataloguePayload", plaintext)
    level = payload.uint(1)
    entries = payload._values(2, 2)
    require(level == reference.uint(2) and len(entries) <= fanout_max_count and (level == 0 or entries),
            "invalid catalogue child levels or count")
    result, bounds, previous = [], [], None
    for original in entries:
        entry = validate_protobuf_profile("CheckpointCatalogueEntry", original)
        require(set(entry.fields) == ({1} if level == 0 else {2}), "mixed catalogue leaf and branch entries")
        child_wire = entry.bytes(1 if level == 0 else 2)
        if level == 0:
            first, last, _ = _checkpoint_shard_reference(child_wire)
        else:
            child = _checkpoint_catalogue_reference(child_wire)
            require(child.uint(2) + 1 == level and child.uint(3) != 0, "catalogue child level differs")
            first = (child.uint(3), child.bytes(4))
            last = (child.uint(5), child.bytes(6))
        require(previous is None or previous < first, "overlapping or unordered catalogue ranges")
        previous = last
        result.append(child_wire)
        bounds.append((first, last))
    if bounds:
        require((reference.uint(3), reference.bytes(4)) == bounds[0][0]
                and (reference.uint(5), reference.bytes(6)) == bounds[-1][1],
                "catalogue subtree bounds differ")
    else:
        require(reference.uint(3) == 0 and not reference.bytes(4)
                and reference.uint(5) == 0 and not reference.bytes(6),
                "empty catalogue subtree bounds differ")
    return level, result


def iter_checkpoint_shard_references(root_wire, vault_id, fetch, key_for, depth_max_count=16,
                                     hash_shard_chars=1):
    """Depth-first bounded traversal; a missing page raises instead of finishing."""
    require(0 < depth_max_count <= 16, "invalid catalogue depth limit")
    frames, previous = [], None

    def load(reference_wire):
        ref = _checkpoint_catalogue_reference(reference_wire)
        if ref.uint(2) >= depth_max_count:
            raise ResourceLimitError("catalogue depth exceeds configured limit")
        _, _, name = _checkpoint_data_reference(ref.bytes(1), hash_shard_chars)
        require(name not in [frame[0] for frame in frames], "catalogue reference cycle")
        wire = fetch(name)
        require(wire is not None, "checkpoint catalogue page is unavailable")
        level, entries = open_checkpoint_catalogue_page(wire, vault_id, reference_wire, key_for)
        return [name, level, entries, 0]

    frames.append(load(root_wire))
    while frames:
        name, level, entries, at = frames[-1]
        if at == len(entries):
            frames.pop()
            continue
        original = entries[at]
        if level:
            child = load(original)
            frames[-1][3] += 1
            frames.append(child)
            continue
        first, last, _ = _checkpoint_shard_reference(original)
        require(previous is None or previous < first, "duplicate or unordered checkpoint shard key")
        previous = last
        frames[-1][3] += 1
        yield original


def open_checkpoint_manifest(wire, index_key, expected_vault=None):
    """Authenticate a Format-1 CFSCMAN\\n checkpoint manifest; approvals remain separate."""
    if len(wire) > 32 * 1024 * 1024:
        raise ResourceLimitError("checkpoint manifest exceeds byte limit")
    require(len(wire) >= SIGNED_PREFIX_BYTES and wire[:8] == b"CFSCMAN\n",
            "invalid checkpoint manifest container")
    form = struct.unpack_from(">I", wire, 8)[0]
    vault_id = wire[12:28]
    public = struct.unpack_from(">I", wire, 28)[0]
    publisher, seq = wire[32:64], struct.unpack_from(">Q", wire, 64)[0]
    signature, rest_len = struct.unpack_from(">II", wire, 72)
    require(form != 0 and public != 0 and seq != 0 and signature != 0,
            "zero field in checkpoint manifest prefix")
    require(expected_vault is None or vault_id == expected_vault, "checkpoint manifest vault differs")
    if public > 1 or signature > 1:
        raise UnsupportedVersion("unsupported checkpoint signature algorithms")
    require(len(wire) >= SIGNED_PREFIX_BYTES + rest_len + 64, "truncated checkpoint manifest")
    ed25519_verify(publisher, wire[-64:], wire[:-64])
    require_wire_format(form, "checkpoint manifest format")
    signed_header_rest(wire, form)
    require(len(wire) >= MIN_SIGNED_OBJECT_BYTES, "truncated format-1 checkpoint manifest")
    hash_algorithm = struct.unpack_from(">I", wire, 80)[0]
    aead = struct.unpack_from(">I", wire, 116)[0]
    require(hash_algorithm != 0 and aead != 0, "invalid checkpoint header")
    if hash_algorithm > 1 or aead > 1:
        raise UnsupportedVersion("unsupported checkpoint header algorithm")
    require(index_key is not None, "checkpoint manifest epoch is unavailable")
    plaintext = aead_open(1, index_key, wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                          wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES])
    value = validate_protobuf_profile("CheckpointManifest", plaintext)
    require(value.has(8), "checkpoint index size summary is missing")
    value.publication_sequence = seq
    value.key_epoch = wire[84:116]
    value.vault_id = vault_id
    anchor_identity(value.message(1))
    for tag in (6, 7):
        if value.has(tag):
            decode_page_list(value.bytes(tag))
    frontier, previous = [], None
    for raw in value._values(2, 2):
        p = Message(raw)
        device, position, hash_value = device_id_bytes(p.bytes(1)), p.uint(2), digest(p.message(3))
        require(position > 0 and (previous is None or previous < device),
                "checkpoint frontier is not sorted and unique")
        previous = device
        frontier.append((device, position, hash_value))
    roots = value._values(5, 2)
    require(frontier and publisher in [p[0] for p in frontier] and len(roots) == len(frontier),
            "checkpoint author coverage is incomplete")
    for raw in roots:
        digest(Message(raw).message(1))
    previous = None
    for raw in value._values(3, 2):
        author, number, position, hash_value = parse_authority_reference(raw)
        cut = next((p for p in frontier if p[0] == author), None)
        require(previous is None or previous < author, "checkpoint authority tips are unordered")
        require(0 < number <= position and cut is not None and position <= cut[1]
                and (position != cut[1] or hash_value == cut[2]),
                "checkpoint authority tip is outside the cut")
        previous = author
    root = _checkpoint_catalogue_reference(value.bytes(4))
    _, root_length, _ = _checkpoint_data_reference(root.bytes(1))
    require(value.message(8).uint(1) >= root_length, "checkpoint size summary is smaller than its root")
    return value


def _audit_event(wire, device):
    require(len(wire) <= 8192, "audit event exceeds budget")
    event = validate_protobuf_profile("AuditEvent", wire)
    require(event.uint(1) == 1 and event.uint(3) > 0, "invalid audit schema or sequence")
    for number, maximum in {2: 7, 7: 3, 16: 29, 17: 5, 18: 6, 20: 4, 21: 5, 28: 3}.items():
        require(1 <= event.uint(number) <= maximum, "unknown audit enum")
    if event.has(19):
        require(1 <= event.uint(19) <= 11, "unknown audit error")
    for number in (4, 5, 6, 8, 13, 15, 29, 30):
        if number in (4, 5) or event.has(number):
            require(len(event.bytes(number)) == 16, "invalid audit identity length")
    if event.has(14):
        digest(event.message(14))
    if event.has(31):
        require(event.uint(31) >= 2, "invalid audit callback summary count")
    actor = validate_protobuf_profile("AuditActor", event.bytes(12))
    require(device_id_bytes(actor.bytes(1)) == device, "audit event author mismatch")
    source = actor.uint(5)
    require(source in range(1, 9) and actor.uint(6) == {1: 1, 2: 1, 3: 1, 4: 2, 5: 3, 6: 3, 7: 4, 8: 5}[source],
            "audit identity assurance mismatch")
    for number in (7, 8, 9):
        if actor.has(number):
            require(actor.uint(number) <= (1 << 32) - 1, "audit OS identity overflow")
    if actor.has(2):
        app = actor.text(2)
        require(1 <= len(app) <= 128 and all(c.isascii() and (c.isalnum() or c in "_-") for c in app),
                "invalid audit application reference")
    require(actor.has(3) == actor.has(4), "partial audit credential reference")
    if actor.has(3):
        source_name, name = actor.text(3), actor.text(4)
        require(1 <= len(source_name) <= 64 and all(c.isascii() and (c.isalnum() or c in "_-") for c in source_name),
                "invalid audit credential source")
        require(1 <= len(name.encode("utf-8")) <= 255 and name not in (".", "..")
                and not any(ord(c) < 32 or ord(c) == 127 or c in '/\\:*?"<>|' for c in name),
                "invalid audit credential name")
    if source == 8:
        require(not any(actor.has(n) for n in (2, 3, 4, 7, 8, 9)), "unknown audit actor contains claims")
    if source == 2:
        require(actor.has(2) and actor.has(3), "S3 audit actor lacks registered identity")
    if source == 4:
        require(any(actor.has(n) for n in (7, 8, 9)), "OS audit actor lacks observations")
    return event


def open_audit_segment(wire, epoch_keys, vault_id=None):
    """Signature first; epoch/device-derived key; never an index segment."""
    require(MIN_SIGNED_OBJECT_BYTES <= len(wire) <= 33554432 and wire[:8] == b"CFSAUDT\n",
            "invalid audit framing")
    form = struct.unpack_from(">I", wire, 8)[0]
    header_vault_id = wire[12:28]
    signer_id_type = struct.unpack_from(">I", wire, 28)[0]
    sig_alg = struct.unpack_from(">I", wire, 72)[0]
    if signer_id_type > 1 or sig_alg > 1:
        raise UnsupportedVersion("unsupported audit signature algorithm")
    require(signer_id_type == 1 and sig_alg == 1, "invalid audit signature algorithm")
    device, signed = wire[32:64], wire[:-64]
    ed25519_verify(device, wire[-64:], signed)
    require_wire_format(form, "audit format")
    signed_header_rest(wire, form)
    require(vault_id is None or header_vault_id == vault_id, "audit vault mismatch")
    hash_alg, aead_alg = struct.unpack_from(">I", wire, 80)[0], struct.unpack_from(">I", wire, 116)[0]
    if hash_alg > 1 or aead_alg > 1:
        raise UnsupportedVersion("unsupported audit hash or AEAD algorithm")
    require(hash_alg == 1 and aead_alg == 1, "invalid audit hash or AEAD algorithm")
    epoch, seq = wire[84:116], struct.unpack_from(">Q", wire, 64)[0]
    require(seq > 0 and epoch in epoch_keys, "audit uses invalid sequence or unknown epoch")
    key = derive_key(AUDIT_KEY, epoch_keys[epoch] + device)
    plaintext = aead_open(1, key, wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                          signed[SEGMENT_HEADER_BYTES:], signed[:SIGNED_AAD_BYTES])
    payload = validate_protobuf_profile("AuditSegmentPayload", plaintext)
    require(payload.has(1) == (seq > 1), "invalid audit predecessor")
    if payload.has(1):
        digest(payload.message(1))
    events = [_audit_event(event, device) for event in payload.repeated_bytes(3)]
    require(bool(events), "empty audit segment")
    require(len({e.bytes(4) for e in events}) == len(events), "duplicate audit event identity")
    require(all(a.uint(3) + 1 == b.uint(3) for a, b in zip(events, events[1:])), "audit event sequence gap")
    segment = Segment()
    segment.vault_id, segment.device, segment.seq, segment.epoch = header_vault_id, device, seq, epoch
    segment.events, segment.payload, segment.plaintext = events, payload, plaintext
    return segment


def read_secret(variable, prompt):
    value = os.environ.get(variable)
    return value if value is not None else getpass.getpass(prompt)


def open_vault(path, use_recovery_key, source_id=None, key_file=None):
    if source_id is not None or key_file is not None:
        require(source_id is not None and key_file is not None and not use_recovery_key, "choose one complete unlock source")
        require(1 <= len(source_id) <= 64 and all(c.isascii() and (c.isalnum() or c in "_-") for c in source_id), "invalid source identity")
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(key_file, flags)
            with os.fdopen(descriptor, "rb") as handle:
                info = os.fstat(handle.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unlock key file must be regular with one link")
                if os.name == "posix":
                    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in (0o400, 0o600), "unlock key file must be private and owner-controlled")
                key = handle.read(33)
                require(len(key) == 32, "unlock key must contain exactly 32 raw bytes")
        except OSError:
            raise FormatError("unlock key file is unavailable") from None
        return Vault(path, source_id=source_id, unlock_key=key)
    if use_recovery_key:
        key = parse_recovery_key(read_secret("CIPHERFS_RECOVERY_KEY_SECRET", "Recovery key: "))
        return Vault(path, recovery_key=key)
    return Vault(path, password=read_secret("CIPHERFS_PASSWORD_SECRET", "Password: "))


def command_list(arguments):
    vault = open_vault(arguments.vault, arguments.recovery_key, arguments.source_id, arguments.key_file)
    for path, version, contenders in vault.current_files():
        note = "  (%d files at this path)" % contenders if contenders > 1 else ""
        if isinstance(version, LocalStored):
            note += "  (local-only)"
        print("%12d  %s  b3-%s  %s%s" % (version.content.size, version.content.content_type,
                                          base32(version.id), path, note))
        for line in format_attributes(version.content.attributes):
            print("              %s" % line)
    for path, version in vault.current_directories():
        note = "  (local-only)" if isinstance(version, LocalStored) else ""
        print("%12s  b3-%s  %s%s" % ("directory", base32(version.id), path, note))
        for line in format_attributes(version.attributes):
            print("              %s" % line)


MAX_PATH_BYTES = 12_288
MAX_PATH_COMPONENT_BYTES = 765


def check_export_layout(paths, directory_paths=(), allow_conflicts=False):
    """9: reject a file that would also be a directory, before writing anything."""
    directories = set()
    for path in list(paths) + list(directory_paths):
        require(len(path.encode("utf-8")) <= MAX_PATH_BYTES, "logical path exceeds its byte limit")
        parts = path.split("/")
        require(
            all(part not in ("", ".", "..") and "\0" not in part
                and len(part.encode("utf-8")) <= MAX_PATH_COMPONENT_BYTES for part in parts),
            "noncanonical path",
        )
        for end in range(1, len(parts)):
            directories.add("/".join(parts[:end]))
    directories.update(directory_paths)
    clash = sorted(directories.intersection(paths))
    if not allow_conflicts:
        require(not clash, "both a file and a directory at %r" % (clash[:1],))



def export_component_error(component, windows=None):
    """Return a host representation error without changing the logical name."""
    if windows is None:
        windows = os.name == "nt"
    if not component or component in (".", "..") or "\0" in component:
        return "invalid logical component"
    if windows:
        if any(char in component for char in '\\:*?"<>|') or any(ord(char) < 32 for char in component):
            return "invalid Windows filename character or separator"
        if component.endswith((".", " ")):
            return "Windows trailing dot or space"
        stem = component.split(".", 1)[0].rstrip(" .").upper()
        if stem in ("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$") or stem in {
            prefix + digit for prefix in ("COM", "LPT") for digit in "0123456789¹²³"
        }:
            return "Windows reserved device name"
    return None


def classify_export_layout(files, directories, windows=None):
    """Exclude unsafe names and descendants before any host path is probed."""
    rejected = {}
    def reason(path):
        for component in path.split("/"):
            error = export_component_error(component, windows)
            if error:
                return error
        return None
    safe_files = []
    safe_directories = []
    for entry in directories:
        error = reason(entry[0])
        if error:
            rejected[entry[0]] = error
        else:
            safe_directories.append(entry)
    for entry in files:
        error = reason(entry[0])
        if error:
            rejected[entry[0]] = error
        else:
            safe_files.append(entry)
    return safe_files, safe_directories, [
        "unsafe export path %r: %s" % (path, rejected[path]) for path in sorted(rejected)
    ]

def ensure_export_directory(target, logical_path, known):
    """Create each parent once; refuse host aliases of distinct logical names."""
    current = target
    parts = []
    for part in logical_path.split("/") if logical_path else ():
        parts.append(part)
        logical = "/".join(parts)
        current = os.path.join(current, part)
        try:
            os.mkdir(current, 0o700)
        except OSError as error:
            if error.errno not in (errno.EEXIST, errno.ENOTDIR):
                raise
            if not os.path.isdir(current) or os.path.islink(current):
                return False
        identity = (os.stat(current).st_dev, os.stat(current).st_ino)
        if logical in known:
            if known[logical] != identity:
                return False
        elif identity in known.values():
            return False
        else:
            known[logical] = identity
    return True


def export_long_path_reason(path):
    return "export path exceeds the host name or path limit: %r" % path


def prepare_export_directory(target, path, logical_directory, known, collisions, partial_reasons):
    try:
        if ensure_export_directory(target, logical_directory, known):
            return True
    except OSError as error:
        if error.errno != errno.ENAMETOOLONG:
            raise
        partial_reasons.append(export_long_path_reason(path))
    else:
        collisions.append(path)
    return False


def object_export_directory(occupied, target):
    """Choose an OBJECT root against the target host's actual name equivalence."""
    parent = os.path.dirname(os.path.abspath(target))
    with tempfile.TemporaryDirectory(prefix=".cipherfs-export-probe-", dir=parent) as probe:
        for path in occupied:
            top = path.split("/", 1)[0]
            candidate = os.path.join(probe, top)
            if not os.path.lexists(candidate):
                try:
                    os.mkdir(candidate, 0o700)
                except OSError as error:
                    if error.errno != errno.ENAMETOOLONG:
                        raise
        suffix = 0
        while True:
            name = "objects" if suffix == 0 else "objects-%d" % suffix
            if not os.path.lexists(os.path.join(probe, name)):
                return name
            suffix += 1


def unsupported_scheme_reasons(schemes):
    """9.2: content kept only under schemes this reader does not open is
    intact; a newer reader exports it."""
    return ["content scheme %d is not opened by this reader; a newer version reads it" % scheme
            for scheme in sorted(schemes)]


MAX_SYMLINK_TARGET_BYTES = MAX_PATH_BYTES


def read_symlink_target(version, chunks):
    """7.1: the target held by a symlink version (ContentBody.is_symlink = true), whose plaintext is
    `chunks`: 1..=12,288 bytes of UTF-8 without NUL. The indexed size is judged
    before any content is read, so no more than the bound is ever collected."""
    bound = "must be 1..=%d bytes" % MAX_SYMLINK_TARGET_BYTES
    try:
        size = version.content.size
    except MissingManifestPage:
        raise MissingExportContent() from None
    if not 1 <= size <= MAX_SYMLINK_TARGET_BYTES:
        raise InvalidSymlinkTarget(bound)
    target = bytearray()
    for chunk in chunks:
        if len(target) + len(chunk) > MAX_SYMLINK_TARGET_BYTES:
            raise InvalidSymlinkTarget(bound)
        target += chunk
    if not target:
        raise InvalidSymlinkTarget(bound)
    try:
        text = target.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidSymlinkTarget("is not valid UTF-8") from None
    if "\0" in text:
        raise InvalidSymlinkTarget("contains a NUL byte")
    return bytes(target)


def invalid_symlink_reason(path, error):
    return "symlink target for %r %s" % (path, error)


def note_materialized_symlink(path, version):
    """9: links are written as regular files, so no later path can follow one."""
    if getattr(version.content, "is_symlink", False):
        print("symlink materialized as regular file: %s" % path, file=sys.stderr)


def write_export(target, files, directories, read, verify_carrier, objects=(), partial_reasons=(), unreadable_packs=(),
                 unsupported_schemes=()):
    """Write an authenticated view into a fresh directory (9)."""
    require(not os.path.lexists(target), "the export target must not exist")
    files, directories, objects = list(files), list(directories), list(objects)
    files, directories, unsafe = classify_export_layout(files, directories)
    partial_reasons = list(partial_reasons) + unsafe
    object_directory, mapping = None, []
    if objects:
        occupied = [path for path, *_ in files] + [path for path, _ in directories]
        object_directory = object_export_directory(occupied, target)
        for version in sorted(objects, key=lambda v: v.file_id):
            files.append((object_directory + "/" + base32(version.file_id), version, 1))
            mapping.append({"file_id": base32(version.file_id),
                            "key_base64": base64.b64encode(version.object_key).decode("ascii")})
    check_export_layout([path for path, _, _ in files], [path for path, _ in directories],
                        allow_conflicts=True)
    os.makedirs(target, mode=0o700)
    missing, expired_paths, collisions, written = [], [], [], 0
    exported_objects = set()
    known_directories = {}

    for path, version in directories:
        verify_carrier(version)
        prepare_export_directory(target, path, path, known_directories, collisions, partial_reasons)
    for path, version, _ in files:
        verify_carrier(version)
        content = read(version)
        if content is None:
            missing.append(path)
            continue
        destination = os.path.join(target, *path.split("/"))
        if isinstance(content, (bytes, bytearray, memoryview)):
            content = (content,)
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=".cipherfs-recover-", dir=target)
        except OSError as error:
            if error.errno != errno.ENAMETOOLONG:
                raise
            partial_reasons.append(export_long_path_reason(path))
            continue
        try:
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    if getattr(version.content, "is_symlink", False):
                        content = (read_symlink_target(version, content),)
                    for plaintext in content:
                        handle.write(plaintext)
            except MissingExportContent as err:
                missing.append(path)
                if str(err) == "content expired":
                    expired_paths.append(path)
                continue
            except InvalidSymlinkTarget as error:
                partial_reasons.append(invalid_symlink_reason(path, error))
                continue
            if not prepare_export_directory(target, path, path.rpartition("/")[0],
                                            known_directories, collisions, partial_reasons):
                continue
            if version.content.executable:
                os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            os.utime(temporary, ns=(version.content.mtime_ns,) * 2)
            try:
                os.link(temporary, destination)
            except OSError as error:
                if error.errno == errno.ENAMETOOLONG:
                    partial_reasons.append(export_long_path_reason(path))
                elif error.errno in (errno.EEXIST, errno.EISDIR):
                    collisions.append(path)
                else:
                    raise
            else:
                written += 1
                note_materialized_symlink(path, version)
                if object_directory is not None and path.startswith(object_directory + "/"):
                    exported_objects.add(path.rsplit("/", 1)[1])
        finally:
            os.unlink(temporary)
    if object_directory is not None:
        os.makedirs(os.path.join(target, object_directory), mode=0o700, exist_ok=True)
        mapping_path = os.path.join(target, object_directory, "keys.jsonl")
        descriptor = os.open(mapping_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            for entry in mapping:
                if entry["file_id"] not in exported_objects:
                    continue
                handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
        print("object mapping directory: " + object_directory, file=sys.stderr)
    print("exported %d files to %s%s" % (written, target, " and %d directories" % len(directories) if directories else ""))
    expired_set = set(expired_paths)
    for path in missing:
        if path in expired_set:
            print("content expired: %s" % path, file=sys.stderr)
        else:
            print("content not held by this device: %s" % path, file=sys.stderr)
    for path in collisions:
        print("export path collision: %s" % path, file=sys.stderr)
    partial_reasons.extend("unreadable pack range in " + path for path in sorted(unreadable_packs))
    partial_reasons.extend(unsupported_scheme_reasons(unsupported_schemes))
    for reason in partial_reasons:
        print("partial recovery: %s" % reason, file=sys.stderr)
    if missing or collisions or partial_reasons:
        suffix = 0
        while True:
            name = "missing.json" if suffix == 0 else "missing-%d.json" % suffix
            try:
                descriptor = os.open(os.path.join(target, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                suffix += 1
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"missing_paths": sorted(missing), "colliding_paths": sorted(collisions),
                       "partial_reasons": list(partial_reasons)}, handle, sort_keys=True)
            handle.write("\n")
        print("recovery report: %s" % name, file=sys.stderr)
    return 3 if missing or collisions or partial_reasons else 0


def command_export(arguments):
    vault = open_vault(arguments.vault, arguments.recovery_key, arguments.source_id, arguments.key_file)
    return write_export(arguments.target, vault.current_files(), vault.current_directories(),
                        vault.iter_content, vault.verify_carrier, vault.current_objects())


# The core store reader deliberately has no local database, authority-context,
# checkpoint, finality or retention dependency.
KNOWN_RECORD_KINDS = frozenset((
    1, 2, 3, 4,
    16, 17, 18, 19, 20,
    32, 33, 34,
    48, 49, 50, 51,
    64, 65,
    80, 81,
    96,
    112, 113, 114, 115, 116,
))
CORE_RECORD_KINDS = frozenset((
    1, 2, 3, 4,
    16, 17, 18, 19, 20,
    32, 33, 34,
    48, 49, 50, 51,
    64, 65,
    113, 114,
))

MAX_LOCAL_ONLY_PATTERNS = 1024
MAX_LOCAL_ONLY_PATTERN_BYTES = 4096
MAX_LOCAL_ONLY_RULE_FILES = 64
# ASCII whitespace: a pattern made only of these characters counts as empty.
LOCAL_ONLY_WHITE_SPACE = frozenset(" \t\r\n")
READER_MAX_MEMBER_LABEL_BYTES = 1024


def check_local_only_policy(policy):
    """8.3: bound the local-only lists. This reader does not apply the rules."""
    patterns = policy.repeated_bytes(4)
    require(len(patterns) <= MAX_LOCAL_ONLY_PATTERNS, "too many local-only patterns")
    for raw in patterns:
        try:
            pattern = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise FormatError("invalid UTF-8 in protobuf string")
        require(len(raw) <= MAX_LOCAL_ONLY_PATTERN_BYTES and not pattern.startswith("#")
                and not any(mark in pattern for mark in "\n\r\0")
                and any(char not in LOCAL_ONLY_WHITE_SPACE for char in pattern),
                "invalid local-only pattern")
    rule_files = policy.repeated_bytes(5)
    require(len(rule_files) <= MAX_LOCAL_ONLY_RULE_FILES, "too many local-only rule files")
    for raw in rule_files:
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise FormatError("invalid UTF-8 in protobuf string")
        require(name not in ("", ".", "..") and "/" not in name and "\0" not in name
                and len(raw) <= MAX_PATH_COMPONENT_BYTES, "invalid local-only rule file")


def _check_readable_content_schemes(schemes_msg):
    schemes = schemes_msg.repeated_uints(1)
    require(all(a < b for a, b in zip(schemes, schemes[1:]))
            and all(1 <= scheme <= MAX_CONTENT_SCHEME for scheme in schemes)
            and 1 in schemes and 2 in schemes,
            "readable content schemes must ascend strictly and include 1 and 2")


def _normalized_content_scheme_set(message, tag=9):
    """Validate optional open ContentSchemeSet and return (present, schemes_tuple),
    ignoring unknown extension fields on ContentSchemeSet (FORMAT.md §2.1)."""
    if not message.has(tag):
        return (False, ())
    schemes_msg = validate_protobuf_profile("ContentSchemeSet", message.bytes(tag))
    _check_readable_content_schemes(schemes_msg)
    return (True, tuple(schemes_msg.repeated_uints(1)))


def format_retirement_reason(reason):
    """Format an open RetirementReason (1=explicit, 2=policy, 3..=2^31-1=unknown)."""
    if reason == 1:
        return "explicit"
    if reason == 2:
        return "policy"
    require(type(reason) is int and 1 <= reason <= 0x7fffffff, "invalid retirement reason")
    return f"unknown({reason})"


def _check_device_key_wraps(wraps, *, allow_empty=True):
    require(allow_empty or bool(wraps), "epoch wrap list must not be empty")
    previous = None
    for wrap in wraps:
        target = device_id_bytes(wrap.bytes(1))
        require(previous is None or previous < target, "epoch key wraps are not sorted and unique")
        sealed_box_fields(wrap.message(2))
        previous = target


def check_core_record(tag, value, author=None, vault_id=None, anchor_evidence_only=False):
    """Reject critical algorithm/role choices instead of treating them as extensions."""
    if tag == 20:
        validate_protobuf_profile("MemberActive", value.original)
        require(author is not None, "return author is missing")
        return
    if tag == 19:
        validate_protobuf_profile("MemberDormant", value.original)
        position = value.message(1)
        device = device_id_bytes(position.bytes(1))
        require(position.uint(2) > 0, "dormancy position sequence must be positive")
        digest(position.message(3))
        limit_ms = value.uint(4)
        require(DAY_MS <= limit_ms <= MAX_POLICY_DURATION_MS, "dormancy policy duration is out of range")
        require(author is not None, "dormancy author is missing")
        if author != device:
            deadline = value.uint(2) + limit_ms
            require(deadline <= (1 << 64) - 1, "dormancy deadline overflows")
            require(anchor_evidence_only or value.uint(3) >= deadline,
                    "dormancy observation precedes its deadline")
        return
    if tag == 113:
        parse_signed_candidate(value.original)
        return
    if tag == 114:
        if author is not None and vault_id is not None:
            authenticate_anchor_vote(value.original, vault_id, author)
        require(author is not None and vault_id is not None, "anchor vote carrier context missing")
        require(anchor_evidence_only, "anchor vote requires independently verified store chain")
        return
    if tag == 1:
        original = value if isinstance(value, (bytes, bytearray)) else value.original
        require(original, "version body is missing")
        validate_version_record_wire(original)
        parse_version_identity(Message(original))
        return
    if tag == 80:
        original = value if isinstance(value, (bytes, bytearray)) else value.original
        body = validate_protobuf_profile("RetirementBody", original)
        device_id_bytes(body.bytes(1))
        for target in body.repeated_messages(3):
            digest(target)
        reason = body.uint(4)
        require(1 <= reason <= 0x7fffffff, "invalid retirement reason")
        return
    profile_name = {
        16: "Genesis", 17: "MemberRecord", 18: "MemberUpdate",
        32: "EpochKeys", 33: "EpochWrap", 34: "Revocation",
        48: "RecoveryRatification", 49: "RecoveryClaim",
        50: "RecoveryObjection", 51: "RecoveryClaimActivation",
        64: "VaultPolicy", 65: "RetentionPolicy",
        81: "RetirementCancellation",
    }.get(tag)
    if profile_name is not None:
        validate_protobuf_profile(profile_name, value.original)
    if tag == 2:
        require(author is not None, "pack locator owner is missing")
        validate_pack_locator(value, author, 13)
    elif tag == 17:
        device_id_bytes(value.bytes(1))
        device_id_bytes(value.bytes(2))
        recipient_key(value.message(3))
        require(value.uint(4) in (1, 2, 3) and value.uint(5) in (1, 2) and value.uint(8) >= 1,
                "unsupported member role or format capability")
        require(len(value.text(6).encode("utf-8")) <= READER_MAX_MEMBER_LABEL_BYTES,
                "invalid member name")
        require(1 <= len(value.text(7).encode("utf-8")) <= READER_MAX_MEMBER_LABEL_BYTES,
                "invalid member owner label")
        if value.has(9):
            _check_readable_content_schemes(value.message(9))
        digest(value.message(10))
        if value.has(11):
            bundle = value.message(11)
            sealed_box_fields(bundle)
            size = len(bundle.message(2).bytes(3))
            require(size >= 90 and (size - 16) % 74 == 0, "invalid admission bundle ciphertext length")
        if value.has(16):
            proof = validate_protobuf_profile("SignedBytes", value.bytes(16))
            enrollment = validate_protobuf_profile("RecoveryEnrollmentBody", proof.bytes(1))
            device_id_bytes(enrollment.bytes(2))
            recipient_key(enrollment.message(3))
            if enrollment.has(9):
                _check_readable_content_schemes(enrollment.message(9))
    elif tag == 18:
        require(not value.has(2) or value.uint(2) in (1, 2), "unsupported member storage role")
        require(not value.has(3) or value.uint(3) >= 1, "unsupported member format ceiling")
        if value.has(4):
            _check_readable_content_schemes(value.message(4))
    elif tag == 32:
        digest(value.message(1))
        if value.has(4):
            aead_ciphertext(value.message(4))
        _check_device_key_wraps(value.repeated_messages(5), allow_empty=True)
        recipient, _ = optional_recovery_authority(value, 16, 17)
        if value.has(18):
            require(recipient is not None, "recovery wrap without recovery public key")
            sealed_box_fields(value.message(18))
        if value.has(19):
            require(recipient is not None, "recovery rotation without recovery public key")
            sig = value.message(19)
            require(sig.uint(1) == 1 and len(sig.bytes(2)) == 64,
                    "unsupported recovery rotation signature")
    elif tag == 33:
        digest(value.message(1))
        _check_device_key_wraps(value.repeated_messages(2), allow_empty=False)
    elif tag == 34:
        device_id_bytes(value.bytes(1))
    elif tag == 48:
        ref = value.message(1)
        device_id_bytes(ref.bytes(1))
        require(ref.uint(2) == 1, "recovery ratification must reference sequence 1")
        digest(ref.message(3))
    elif tag in (50, 51):
        ref = value.message(1)
        device_id_bytes(ref.bytes(1))
        require(ref.uint(2) > 0, "invalid recovery claim reference")
        digest(ref.message(3))
    elif tag == 64:
        require(value.uint(1) <= MAX_POLICY_DURATION_MS, "invalid key epoch rotation")
        require(DAY_MS <= value.uint(2) <= MAX_POLICY_DURATION_MS, "invalid recovery notice duration")
        require(not value.has(3) or DAY_MS <= value.uint(3) <= MAX_POLICY_DURATION_MS,
                "invalid offline member limit")
        check_local_only_policy(value)
    elif tag == 65:
        require(all(value.uint(i) <= MAX_POLICY_DURATION_MS for i in (1, 2, 4, 5, 6)),
                "invalid retention policy duration")
    elif tag == 81:
        digest(value.message(1))


def open_core_segment(wire, index_keys, anchor_evidence_only=False):
    """Authenticate only the core Format-1 CFSSEGM\\n carrier and its original records."""
    _, vault_id, device, seq, epoch, _, _ = authenticate_segment_header(wire)
    require(len(wire) >= MIN_SIGNED_OBJECT_BYTES, "invalid segment framing")
    require(epoch in index_keys, "segment uses an unknown key epoch")
    payload = validate_protobuf_profile(
        "SegmentPayload",
        aead_open(1, index_keys[epoch], wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                  wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES]))
    segment = Segment()
    segment.device, segment.seq, segment.epoch = device, seq, epoch
    segment.vault_id, segment.identity = vault_id, blake3_hash(wire)
    segment.payload, segment.wire = payload, wire
    segment.context_wire = payload.bytes(1)
    require(len(segment.vault_id) == 16 and seq > 0, "invalid core segment identity")
    ctx = parse_segment_context(segment.context_wire, device, seq)
    check_segment_record_classes(payload, ctx["batch"], ctx["carries_authority"])
    segment.prev = ctx["prev"]
    segment.time_ms = ctx["time_ms"]
    segment.batch = ctx["batch"]
    segment.base_anchor = ctx["base_anchor"]
    segment.listed = ctx["listed"]
    segment.authority_listed = ctx["authority_listed"]
    segment.carries_authority = ctx["carries_authority"]
    segment.records, segment.record_commits = [], []
    epoch_keys_count = 0
    for ordinal, record in enumerate(payload.repeated_messages(2)):
        commit_time_ms = record.uint(2)
        require(commit_time_ms <= segment.time_ms, "record commit time exceeds publication time")
        record_wire = record.bytes(1)
        body = validate_protobuf_profile("IndexRecordBody", record_wire)
        require(len(body.fields) == 1 and all(len(values) == 1 and values[0][0] == 2
                for values in body.fields.values()), "record must have exactly one variant")
        tag = next(iter(body.fields))
        require(tag in KNOWN_RECORD_KINDS, "unsupported record variant")
        if tag == 32:
            epoch_keys_count += 1
            require(epoch_keys_count <= 1, "segment carries multiple EpochKeys records")
        if tag in (49, 50, 51):
            require(segment.batch is None, "recovery notice record may not appear in an atomic batch")
        check_checkpoint_original_size(tag, record_wire, commit_time_ms)
        if tag in (3, 4):
            register_manifest_page(tag, body.bytes(tag), ("segment", device, seq, ordinal, segment.identity))
        elif tag == 96:
            parse_sync_position(body.message(tag))
        elif tag == 112:
            parse_checkpoint_attestation(record_wire, device)
        elif tag == 115:
            parse_reclamation_plan(body.bytes(tag))
        elif tag == 116:
            completed = validate_protobuf_profile("ReclamationCompleted", body.bytes(tag))
            digest(completed.message(1))
        elif tag in (1, 80):
            check_core_record(tag, body.bytes(tag), device, segment.vault_id, anchor_evidence_only)
        elif tag in CORE_RECORD_KINDS or tag == 81:
            check_core_record(tag, body.message(tag), device, segment.vault_id, anchor_evidence_only)
        if tag == 20:
            require(ordinal == 0 and seq > 1 and segment.base_anchor != b"",
                    "MemberActive must begin its author chain with an admitted base anchor")
        segment.records.append(record_wire)
        segment.record_commits.append(commit_time_ms)
    actual_carries = any(next(iter(Message(raw).fields)) in CHECKPOINT_MEMBERSHIP_RECORD_TAGS
                         for raw in segment.records)
    require(segment.carries_authority == actual_carries,
            "SegmentAuthority.carries_authority disagrees with segment records")
    check_checkpoint_descriptor_size(wire, payload, device, seq, epoch)
    if segment.base_anchor == b"":
        register_genesis_anchor(segment.identity, device)
    try_complete_segment_past(segment)
    return segment


def complete_core_batches(accepted, partial_reasons):
    """Keep only complete atomic groups and their applied dependency closure."""
    rejected = set()
    by_author = {}
    for position, segment in accepted.items():
        by_author.setdefault(segment.device, {})[segment.seq] = segment
    for author, segments in by_author.items():
        bad_suffix = None
        for seq in sorted(segments):
            segment = segments[seq]
            batch = segment.batch
            if batch is None:
                previous = segments.get(seq - 1)
                if previous is not None and previous.batch is not None and previous.batch[0] < previous.batch[1]:
                    bad_suffix = seq - 1 if bad_suffix is None else min(bad_suffix, seq - 1)
                    partial_reasons.append("ordinary segment interrupts batch for " + base32(author))
                continue
            part, count = batch
            start = seq - part + 1
            if part != 1:
                previous = segments.get(seq - 1)
                if previous is not None and previous.batch != (part - 1, count):
                    bad_suffix = seq if bad_suffix is None else min(bad_suffix, seq)
                    partial_reasons.append("inconsistent atomic batch for " + base32(author))
            if part == 1:
                numbers = sorted(number for number in segments if seq <= number < seq + count)
                members = [segments[number] for number in numbers]
                if len(members) != count:
                    rejected.update((author, number) for number in numbers)
                    partial_reasons.append("incomplete atomic batch for " + base32(author))
                elif any(member.batch != (number, count)
                         or member.carries_authority != segment.carries_authority
                         for number, member in enumerate(members, 1)):
                    bad_suffix = seq if bad_suffix is None else min(bad_suffix, seq)
                    partial_reasons.append("inconsistent atomic batch for " + base32(author))
            elif start not in segments:
                bad_suffix = seq if bad_suffix is None else min(bad_suffix, seq)
                partial_reasons.append("batch starts inside an atomic group for " + base32(author))
        if bad_suffix is not None:
            rejected.update((author, seq) for seq in segments if seq >= bad_suffix)
    while True:
        new = set()
        for position, segment in accepted.items():
            if position in rejected:
                continue
            dependencies = list(segment.author_list)
            if segment.seq > 1:
                dependencies.append((segment.device, segment.seq - 1, segment.prev))
            if any((author, seq) in rejected for author, seq, _ in dependencies):
                new.add(position)
        if not new:
            break
        rejected.update(new)
    if rejected:
        partial_reasons.append("atomic batch or dependent history unapplied: " +
                               ", ".join(base32(author) + ":" + str(seq)
                                         for author, seq in sorted(rejected)))
    return {position: segment for position, segment in accepted.items() if position not in rejected}


def locations_expired(locations):
    """FORMAT.md §7.1: whether these locations expire their unit. Each one says
    whether its pack is released, or None where the pack is compacted."""
    counted = [released for released in locations if released is not None]
    return bool(counted) and all(counted)


class StoreCas:
    def __init__(self, root, sequence_shard_digits=13):
        # Every directory that may hold a copy of a pack; a multi-volume reader
        # lists several.
        self.roots, self.locations, self.packs = [root], {}, {}
        self.remember_pack_reads = True
        self.sequence_shard_digits = sequence_shard_digits
        self.released_paths = frozenset()
        # Packs in the admitted anchor's `compacted_packs_pages`. They are in
        # `released_paths` too, and are read like any other released pack.
        self.compacted_paths = frozenset()
        # Why units that no copy could supply were not read: packs present but
        # unreadable, and schemes this reader does not open. A unit that was
        # read adds nothing.
        self.unreadable_packs = set()
        self.unsupported_schemes = set()
        # Packs already named on stderr; a unit can be read more than once.
        self.passed_over_packs = set()

    def add_locator(self, locator, owner):
        validated = validate_pack_locator(locator, owner, self.sequence_shard_digits, with_encryption=True)
        for path, offset, size, unit_hash, identity, length, encryption in validated:
            self.locations.setdefault(unit_hash, []).append(
                (path, offset, size, identity, length, encryption))

    def _try_copies(self, unit_hash, opener):
        """FORMAT.md §5.4: offer each physical copy of a unit until `opener`
        accepts one.

        A pack marked released is still tried, after the others. Returns
        (plaintext or None, unreadable pack paths, unopened schemes); a copy
        confirmed absent (NotFound) appears in neither set."""
        unreadable, unsupported = set(), set()
        for location in sorted(self.locations.get(unit_hash, []),
                               key=lambda location: location[0] in self.released_paths):
            path, offset, size, _identity, pack_length = location[:5]
            encryption = location[5] if len(location) > 5 else None
            # C3: a scheme this reader does not open is never read.
            if encryption is not None and encryption[0] not in OPENED_CONTENT_SCHEMES:
                unsupported.add(encryption[0])
                continue
            if pack_length > MAX_PACK_OBJECT_BYTES:
                raise ResourceLimitError("pack exceeds physical byte limit")
            for root in self.roots:
                try:
                    with open(os.path.join(root, path), "rb") as handle:
                        if os.fstat(handle.fileno()).st_size != pack_length:
                            unreadable.add(path)
                            continue
                        handle.seek(offset)
                        extent = handle.read(size)
                except FileNotFoundError:
                    continue
                except OSError:
                    unreadable.add(path)
                    continue
                opened = opener(extent, encryption) if len(extent) == size else None
                if opened is not None:
                    if self.remember_pack_reads:
                        self.packs[path] = pack_length
                    return opened, unreadable, unsupported
                unreadable.add(path)
        return None, unreadable, unsupported

    def get(self, unit_hash, opener):
        """The plaintext of the first copy `opener` accepts, or None. Failed
        copies enter the report only when no copy of the unit could be read;
        otherwise they are named on stderr alone."""
        opened, unreadable, unsupported = self._try_copies(unit_hash, opener)
        if opened is None:
            self.unreadable_packs.update(unreadable)
            self.unsupported_schemes.update(unsupported)
        else:
            for path in sorted(unreadable - self.passed_over_packs):
                print("unreadable pack copy passed over: " + path, file=sys.stderr)
            self.passed_over_packs.update(unreadable)
        return opened

    def unit_index_expired(self, unit_hash):
        """FORMAT.md §7.1: whether the unit has locations and all of them are
        marked released. A location in a compacted pack does not count, because
        checkpoints omit it. Never inspects physical files."""
        return locations_expired(
            None if location[0] in self.compacted_paths else location[0] in self.released_paths
            for location in self.locations.get(unit_hash, []))

    def unit_expired(self, unit_hash):
        """FORMAT.md §5.4: a unit has expired only when its locations expire it
        in the index and opening every copy confirms that it is absent. The
        copies are tried exactly as `get` tries them, compacted packs included."""
        if not self.unit_index_expired(unit_hash):
            return False
        _, unreadable, unsupported = self._try_copies(unit_hash, lambda _extent, _encryption: None)
        return not unreadable and not unsupported


def validate_pack_locator(locator, owner, sequence_shard_digits, with_encryption=False, record_wire=None):
    validate_protobuf_profile("PackLocator", locator.original)
    owner = device_id_bytes(owner)
    slot, identity, length = locator.uint(1), digest(locator.message(2)), locator.uint(3)
    validate_pack_identity(slot, length)
    path = sharded_object_name("p", owner, slot, identity, length, sequence_shard_digits)
    result = []
    groups = locator.repeated_messages(4)
    require(groups, "a locator has no unit groups")
    require(len(groups) <= MAX_PACK_ENCRYPTION_GROUPS, "a locator has too many unit groups")
    message_bytes = len(locator.original)
    record_bytes = (
        len(record_wire)
        if record_wire is not None
        else 1 + len(_audit_varint(message_bytes)) + message_bytes
    )
    require(record_bytes <= MAX_PACK_LOCATOR_RECORD_BYTES,
            "a locator record exceeds its byte bound")
    seen_units = set()
    ranges = []
    for group in groups:
        scheme = group.uint(1)
        require(group.has(1) and 1 <= scheme <= MAX_CONTENT_SCHEME,
                "invalid content encryption scheme")
        epoch = digest(group.message(2))
        require(len(epoch) == 32, "invalid group key epoch")
        require(not group.has(3) or (len(group.bytes(3)) == 16 and group.bytes(3) != bytes(16)),
                "invalid group subtree")
        units = group.repeated_messages(4)
        require(units, "a locator group has no units")
        encryption = (scheme, epoch, group.bytes(3) if group.has(3) else bytes(16))
        for unit in units:
            unit_hash, offset, size = digest(unit.message(1)), unit.uint(2), unit.uint(3)
            require(unit_hash not in seen_units, "duplicate unit in pack locator")
            seen_units.add(unit_hash)
            # Only schemes opened by this reader have the 40-byte XChaCha20-Poly1305 frame overhead.
            min_size = 41 if scheme in OPENED_CONTENT_SCHEMES else 1
            require(size >= min_size and offset + size <= length, "pack unit range exceeds pack")
            ranges.append((offset, offset + size))
            item = (path, offset, size, unit_hash, identity, length)
            result.append(item + (encryption,) if with_encryption else item)
    require(len(result) <= MAX_PACK_UNITS, "a locator has too many units")
    ranges.sort()
    cursor = 0
    for start, end in ranges:
        require(start == cursor, "pack unit ranges must partition [0, length_bytes) without gaps or overlap")
        cursor = end
    require(cursor == length, "pack unit ranges do not cover pack length")
    return result


def select_identity_versions(versions, parents_for=lambda version: version.parents, *,
                             verified_heads=(), verified_ancestors=(), compacted=None):
    """Choose valid creation kinds, then accept only complete parent DAGs.

    `verified_ancestors` (all unretired surviving Entries from an admitted anchor)
    and `verified_heads` are accepted directly without backward ancestry re-derivation.
    `compacted` is a dict mapping VersionId32 -> (FileId16, entry_class) from 49-byte
    PageKind = 33 leaves; compacted parents enforce exact (namespace_kind, entry_kind,
    file_id) and own-file parent rules identically to uncompacted parents."""
    keys, inputs, roots = {}, {}, {}
    if compacted is None:
        compacted_meta = {}
    elif isinstance(compacted, dict):
        compacted_meta = compacted
    else:
        require(not compacted, "compacted metadata must map VersionId32 -> (FileId16, entry_class)")
        compacted_meta = {}
    preaccepted = set(verified_heads) | set(verified_ancestors)
    rank = lambda v: (v.time_ms, v.device, v.seq, v.ordinal)
    for version in versions:
        require(version.file_id not in keys or keys[version.file_id] == version.object_key,
                "object identity hash collision")
        keys[version.file_id] = version.object_key
        previous = inputs.get(version.id)
        if previous is None or rank(version) < rank(previous):
            inputs[version.id] = version
    effective = {identity: parents_for(version) for identity, version in inputs.items()}
    for version in inputs.values():
        if effective[version.id] or version.is_tombstone:
            continue
        previous = roots.get(version.file_id)
        if previous is None or (version.time_ms, version.id) < (previous.time_ms, previous.id):
            roots[version.file_id] = version
    remaining, children, ready = {}, {}, deque()
    # Verified anchor surviving Entries (both heads and unretired non-head ancestors)
    # are accepted directly without backward ancestry re-derivation (FORMAT.md §6.4, §8).
    for identity in sorted(preaccepted):
        version = inputs.get(identity)
        require(version is not None, "verified anchor entry missing during replay")
        roots.setdefault(version.file_id, version)
        ready.append(identity)
    for identity, version in sorted(inputs.items()):
        if identity in preaccepted:
            continue
        parents = effective[identity]
        if not parents:
            if not version.is_tombstone:
                root = roots.get(version.file_id)
                if root is not None and version.namespace_kind == root.namespace_kind and (
                        version.is_directory == root.is_directory):
                    ready.append(identity)
            continue
        if len(set(parents)) != len(parents):
            continue
        root = roots.get(version.file_id)
        if root is not None and (version.namespace_kind != root.namespace_kind or (
                not version.is_tombstone and version.is_directory != root.is_directory)):
            continue
        child_class = version_entry_class(version)
        own_parent, valid = False, True
        unresolved = []
        for parent_id in parents:
            if parent_id in compacted_meta:
                parent_file_id, parent_class = compacted_meta[parent_id]
                if (parent_class != child_class
                        or (child_class == COMPACTED_ENTRY_CLASS_OBJECT_FILE
                            and parent_file_id != version.file_id)):
                    valid = False
                    break
                own_parent |= parent_file_id == version.file_id
                continue
            parent = inputs.get(parent_id)
            if parent is None:
                valid = False
                break
            parent_root = roots.get(parent.file_id)
            if (parent.namespace_kind != version.namespace_kind
                    or parent.entry_kind != version.entry_kind
                    or (version.namespace_kind == 2 and parent.file_id != version.file_id)):
                valid = False
                break
            if parent_root is not None and (parent_root.namespace_kind != version.namespace_kind
                                            or parent_root.is_directory != version.is_directory):
                valid = False
                break
            own_parent |= parent.file_id == version.file_id
            unresolved.append(parent_id)
        if valid and own_parent:
            if not unresolved:
                ready.append(identity)
            else:
                remaining[identity] = len(unresolved)
                for parent_id in unresolved:
                    children.setdefault(parent_id, []).append(identity)
    selected = {}
    while ready:
        identity = ready.popleft()
        if identity in selected:
            continue
        selected[identity] = inputs[identity]
        for child in children.get(identity, ()):
            remaining[child] -= 1
            if remaining[child] == 0:
                ready.append(child)
    return selected


class CoreAuthorityEvent:
    """An original record position, never a derived member's mutable fields."""
    def __init__(self, source, ordinal, tag, value):
        self.source, self.ordinal, self.tag, self.value = source, ordinal, tag, value
        self.device, self.seq, self.epoch, self.identity = source.device, source.seq, source.epoch, source.identity
        self.time_ms = source.record_commits[ordinal]

    def before(self, other):
        if self.device == other.device:
            return (self.seq, self.ordinal) < (other.seq, other.ordinal)
        return any(author == self.device and seq >= self.seq
                   for author, seq, _ in other.source.author_list)

    def reference(self):
        return self.device, self.seq, self.identity


def store_authority_events(sources):
    for source in sources:
        for ordinal, raw in enumerate(source.records):
            record = Message(raw)
            tag = next(iter(record.fields))
            if tag in CORE_RECORD_KINDS and tag not in (1, 2):
                yield CoreAuthorityEvent(source, ordinal, tag, record.message(tag))


class CoreStoreAuthority:
    """Rebuild Format-1 core introductions, grants, epochs and revocations together."""
    def __init__(self, store, original_events=None, prepared_claims=None):
        self.store = store
        events = list(store_authority_events(store.accepted.values())
                      if original_events is None else original_events)
        all_events = list(events)
        self.order = []
        while events:
            ready = [event for event in events if not any(other.before(event) for other in events)]
            require(ready, "core authority dependencies cycle")
            event = min(ready, key=lambda e: (e.time_ms, e.device, e.seq, e.ordinal))
            self.order.append(event)
            events.remove(event)
        genesis = next((event for event in self.order if event.tag == 16
                        and event.reference() == (store.genesis[1], 1, store.genesis[2])), None)
        require(genesis is not None, "anchored core genesis missing")
        self.creator = genesis.device
        self.genesis_epoch = getattr(store, "genesis_epoch", genesis.source.epoch)
        self.revokers = {}
        self.members, self.admissions, self.grants, self.cutoffs = {}, {}, {}, {}
        self.activations, self.claims = {}, {}
        self.epochs = {self.genesis_epoch: {
            "epoch": self.genesis_epoch, "generation": 0, "event": genesis, "parents": (),
            "excluded": set(),
            "recipient": None, "verifier": None,
        }}
        self.claims = (self.prepare_claims(all_events) if prepared_claims is None
                       else dict(prepared_claims))
        self.establish_candidates()
        self.close_authority()
        self.project_member_updates()

    def project_member_updates(self):
        """Project authorized MemberUpdate (tag 18) records within this authority cut."""
        self.member_views = {}
        for device, member in self.members.items():
            self.member_views[device] = {
                "access_role": member.uint(4),
                "storage_role": member.uint(5),
                "name": member.text(6),
                "owner_label": member.text(7),
                "max_format": member.uint(8),
                "readable_content_schemes": (
                    tuple(member.message(9).repeated_uints(1)) if member.has(9) else None
                ),
            }
        for event in self.order:
            if event.tag != 18:
                continue
            device = event.device
            intro = self.admissions.get(device)
            if not (self.authorized(device, event.seq) and intro is not None and intro.before(event)):
                continue
            view = self.member_views.get(device)
            if view is None:
                continue
            val = event.value
            if val.has(3) and val.uint(3) == 0:
                continue
            if val.has(1):
                view["name"] = val.text(1)
            if val.has(2):
                role = val.uint(2)
                if role in (1, 2):
                    view["storage_role"] = role
            if val.has(3):
                view["max_format"] = val.uint(3)
            if val.has(4):
                view["readable_content_schemes"] = tuple(val.message(4).repeated_uints(1))

    def storage_role(self, device):
        view = self.member_views.get(device)
        return view["storage_role"] if view is not None else 0

    def is_full_member(self, device):
        return self.storage_role(device) == 1

    def max_format(self, device):
        view = self.member_views.get(device)
        return view["max_format"] if view is not None else 0

    def readable_content_schemes(self, device):
        view = self.member_views.get(device)
        return view["readable_content_schemes"] if view is not None else None

    def active_readable_content_schemes(self, dormant=()):
        """Intersection of readable content schemes across all active (non-revoked, non-dormant) members."""
        dormant_set = set(dormant)
        intersection = None
        for device, view in self.member_views.items():
            if device in self.cutoffs or device in dormant_set:
                continue
            schemes = set(view["readable_content_schemes"] or (1, 2))
            intersection = schemes if intersection is None else (intersection & schemes)
        return tuple(sorted(intersection)) if intersection is not None else ()

    def authorized(self, device, seq):
        return device in self.members and seq <= self.cutoffs.get(device, seq)

    def valid_recovery_envelope(self, envelope):
        epoch = self.epochs.get(envelope["epoch"])
        return (envelope["anchor"] == self.store.genesis
                and self.authorized(envelope["publisher"], (1 << 64) - 1)
                and epoch is not None
                and epoch["generation"] == envelope["generation"]
                and epoch["recipient"] == envelope["recipient"])

    def recovery_key_standing(self, recipient, verifier):
        """Classify a recovery key against the signed, authorized rotations."""
        rotations = list(self.rotations(self.epochs))
        effective = max(rotations, key=lambda pair: self.rank(pair[0]), default=None)
        if effective is not None and (effective[0]["recipient"], effective[0]["verifier"]) == (recipient, verifier):
            return "current"
        if any((epoch["recipient"], epoch["verifier"]) == (recipient, verifier) for epoch, _ in rotations):
            return "historical"
        return None

    def has_active_recovery(self):
        rotations = list(self.rotations(self.epochs))
        effective = max(rotations, key=lambda pair: self.rank(pair[0]), default=None)
        return (effective is not None
                and effective[0]["recipient"] is not None
                and effective[0]["verifier"] is not None)

    def is_admin(self, device):
        member = self.members.get(device)
        return member is not None and member.uint(4) == 3

    def can_write_at(self, device, seq):
        return self.authorized(device, seq) and self.members[device].uint(4) != 2

    def can_rotate_epoch(self, device, seq=(1 << 64) - 1):
        return self.can_write_at(device, seq) and self.management_priority(device) is not None

    def source_epoch_at(self, event):
        epoch = self.epochs.get(event.epoch)
        return (epoch is not None and self.authorized(epoch["event"].device, epoch["event"].seq)
                and (event.epoch == self.genesis_epoch or epoch["event"].before(event)))

    def record_authorized(self, event):
        introduction = self.admissions.get(event.device)
        return (self.can_write_at(event.device, event.seq) and introduction is not None
                and introduction.before(event)
                and (self.source_epoch_at(event) or event.epoch in self.historical_key_epochs()))

    def historical_key_epochs(self):
        if not hasattr(self, "_historical_key_epochs"):
            self._historical_key_epochs = {
                digest(item)
                for opening in self.epochs.values() if opening["event"].tag == 32
                for item in opening["event"].value.repeated_messages(3)
            }
        return self._historical_key_epochs

    def management_at(self, event):
        return self.is_admin(event.device) and self.authority_lineage_at(event)

    def same_segment_revocations(self, event):
        return {device_id_bytes(other.value.bytes(1))
                for other in self.order
                if other.reference() == event.reference() and other.tag == 34}

    def epoch_authorized(self, event):
        if self.management_at(event):
            return True
        if not self.can_write_at(event.device, event.seq) or not self.authority_lineage_at(event):
            return False
        if self.same_segment_revocations(event) or event.value.has(19):
            return False
        recipient, verifier = optional_recovery_authority(event.value, 16, 17)
        parents = [self.epochs.get(digest(parent)) for parent in event.value.repeated_messages(2)]
        return any(parent is not None and (parent["recipient"], parent["verifier"]) == (recipient, verifier)
                   for parent in parents)

    def authority_lineage_at(self, event):
        current, cursor, visited = event.device, event, set()
        while current not in visited:
            visited.add(current)
            if not self.authorized(current, cursor.seq) or not self.source_epoch_at(cursor):
                return False
            member = self.members[current]
            sponsor = device_id_bytes(member.bytes(2))
            if sponsor != current:
                intro = self.admissions.get(current)
                if intro is None or not intro.before(cursor):
                    return False
                current, cursor = sponsor, intro
            elif not member.has(16):
                intro = self.admissions.get(current)
                return current == self.creator and intro is not None and intro.before(cursor)
            else:
                activation = self.activations.get(current)
                if activation is not None and activation.before(cursor):
                    return True
                grant = self.grants.get(current)
                if grant is None or not grant.before(cursor):
                    return False
                current, cursor = grant.device, grant
        return False

    def independent_of(self, signer, target):
        pending, visited = [signer], set()
        while pending:
            current = pending.pop()
            if current == target:
                return False
            if current in visited:
                continue
            visited.add(current)
            member = self.members.get(current)
            if member is None:
                return False
            sponsor = device_id_bytes(member.bytes(2))
            if sponsor != current:
                pending.append(sponsor)
            elif member.has(16):
                if current not in self.activations and current in self.grants:
                    pending.append(self.grants[current].device)
                epoch = self.epochs.get(digest(member.message(10)))
                if epoch is not None:
                    pending.append(epoch["event"].device)
        return True

    def management_priority(self, device):
        current, visited, priority = device, set(), (0, device, 0)
        while current not in visited:
            visited.add(current)
            member = self.members.get(current)
            if member is None:
                return None
            sponsor = device_id_bytes(member.bytes(2))
            if sponsor != current:
                current = sponsor
            elif not member.has(16):
                return max(priority, (0, current, 0)) if current == self.creator else None
            else:
                activation = self.activations.get(current)
                if activation is not None:
                    return max(priority, (activation.time_ms, activation.device, activation.seq))
                grant = self.grants.get(current)
                if grant is None:
                    return None
                priority = max(priority, (grant.time_ms, grant.device, grant.seq))
                current = grant.device
        return None

    def proof(self, member, introduction, verifier):
        if verifier is None:
            return False
        try:
            return self.store.self_admission(member, introduction.source, verifier=verifier)
        except FormatError:
            return False

    @staticmethod
    def rank(epoch):
        event = epoch["event"]
        return epoch["generation"], event.time_ms, event.device, epoch["epoch"]

    def claim_notice_ms(self):
        policies = [event for event in self.order if event.tag == 64 and self.management_at(event)
                    and DAY_MS <= event.value.uint(2) <= MAX_POLICY_DURATION_MS]
        if not policies:
            return 7 * DAY_MS
        latest = [event for event in policies if not any(event.before(other) for other in policies)]
        winner = max(latest, key=lambda event: (event.time_ms,
                     blake3_hash(event.source.records[event.ordinal])))
        return winner.value.uint(2)

    def prepare_claims(self, events):
        claims = {}
        for claim in self.order:
            if claim.tag != 49:
                continue
            device = claim.device
            if sum(event.tag == 49 and event.reference() == claim.reference() for event in events) != 1:
                continue
            historical = [event for event in events if event.before(claim)]
            if not any(event.tag == 16 and event.reference() ==
                       (self.store.genesis[1], 1, self.store.genesis[2]) for event in historical):
                continue
            prior_claims = {reference: state for reference, state in claims.items()
                            if state["event"].before(claim)}
            past = CoreStoreAuthority(self.store, historical, prior_claims)
            intro = past.admissions.get(device)
            member = past.members.get(device)
            if not (member is not None and device_id_bytes(member.bytes(2)) == device
                    and member.has(16) and past.authorized(device, (1 << 64) - 1)
                    and not past.management_at(claim) and intro is not None and intro.seq == 1
                    and not any(state["event"].device == device
                                and not any(objection.before(claim) for objection in state["objections"])
                                for state in past.claims.values())):
                continue
            electorate = {author for author in past.members if author != device
                          and past.can_rotate_epoch(author)
                          and past.admissions[author].before(claim)}
            notice_ms = past.claim_notice_ms()
            deadline = claim.time_ms + notice_ms
            if deadline > (1 << 64) - 1:
                continue
            def claims_reference(event):
                ref = event.value.message(1)
                return (device_id_bytes(ref.bytes(1)), ref.uint(2), digest(ref.message(3)))
            activations = [event for event in events if event.tag == 51 and event.device == device
                           and claim.before(event) and claims_reference(event) == claim.reference()
                           and event.time_ms >= deadline]
            objections = [event for event in events if event.tag == 50 and event.device in electorate
                          and claim.before(event) and claims_reference(event) == claim.reference()
                          and not any(activation.before(event) for activation in activations)]
            claims[claim.reference()] = {"event": claim, "notice_ms": notice_ms,
                "electorate": electorate, "objected": bool(objections),
                "objections": objections,
                "activation": min(activations, key=lambda event: (event.seq, event.ordinal))
                              if activations else None}
        return claims

    def establish_candidates(self):
        for event in self.order:
            value = event.value
            if event.tag == 17 and device_id_bytes(value.bytes(2)) == event.device:
                device = device_id_bytes(value.bytes(1))
                genesis = (device == event.device == self.creator and event.seq == 1
                           and event.identity == self.store.genesis[2])
                if not self.valid_admission_bundle(event):
                    continue
                epoch = self.epochs.get(digest(value.message(10)))
                recovery = (device == event.device and epoch is not None
                            and self.proof(value, event, epoch["verifier"]))
                room = len(self.members) < MAX_VAULT_AUTHORS or device in self.members
                if room and (genesis or recovery or device != event.device and self.management_at(event)):
                    self.members.setdefault(device, value)
                    self.admissions.setdefault(device, event)
            elif event.tag == 51:
                reference = value.message(1)
                claimed = (device_id_bytes(reference.bytes(1)), reference.uint(2),
                           digest(reference.message(3)))
                state = self.claims.get(claimed)
                if (state is not None and not state["objected"]
                        and state["activation"] is event
                        and self.authorized(event.device, event.seq)):
                    self.activations.setdefault(event.device, event)
            elif event.tag == 48:
                ref = value.message(1)
                device = device_id_bytes(ref.bytes(1))
                reference = (device, ref.uint(2), digest(ref.message(3)))
                epoch = event.epoch
                intro, member, authority = self.admissions.get(device), self.members.get(device), self.epochs.get(epoch)
                if (device != event.device and self.management_at(event)
                        and self.independent_of(event.device, device) and intro is not None
                        and intro.device == device and intro.reference() == reference and intro.before(event)
                        and member is not None and authority is not None
                        and self.proof(member, intro, authority["verifier"])):
                    self.grants.setdefault(device, event)
            elif event.tag == 32 and self.epoch_authorized(event):
                epoch = digest(value.message(1))
                parents = tuple(digest(parent) for parent in value.repeated_messages(2))
                recipient, verifier = optional_recovery_authority(value, 16, 17)
                known = self.valid_epoch_parents(parents)
                history_length_valid = valid_epoch_chain(value, epoch, self.genesis_epoch)
                continued = known and any(self.epochs[parent]["recipient"] == recipient
                    and self.epochs[parent]["verifier"] == verifier for parent in parents)
                rotated = value.has(19) and self.management_at(event) and recovery_rotation_signed(self.store.genesis, value)
                excluded = ({d for p in parents if p in self.epochs for d in self.epochs[p]["excluded"]}
                            | self.same_segment_revocations(event))
                wrap_targets = {device_id_bytes(w.bytes(1)) for w in value.repeated_messages(5)}
                if (epoch != self.genesis_epoch and known and history_length_valid
                        and (continued or rotated) and wrap_targets.isdisjoint(excluded)):
                    generation = max(self.epochs[parent]["generation"] for parent in parents) + 1
                    self.epochs.setdefault(epoch, {"epoch": epoch, "generation": generation,
                        "parents": parents, "event": event, "recipient": recipient, "verifier": verifier,
                        "excluded": excluded})

    def accepts_epoch_keys(self, event):
        value = event.value
        opening = self.epochs.get(digest(value.message(1)))
        if opening is None:
            return False
        original = opening["event"]
        if original.tag != 32 or event.reference() != original.reference():
            return False
        return self.epoch_authorized(event) and valid_epoch_chain(value, opening["epoch"], self.genesis_epoch)

    def valid_admission_bundle(self, event):
        bundle = event.value.message(11, required=False)
        if bundle is None:
            return False
        size = len(bundle.message(2).bytes(3))
        if size < 90 or (size - 16) % 74:
            return False
        causal_epochs = set()
        for identity, epoch in self.epochs.items():
            if identity == self.genesis_epoch or epoch["event"].before(event):
                causal_epochs.add(identity)
                if identity != self.genesis_epoch and epoch["event"].tag == 32:
                    causal_epochs.update(digest(item) for item in epoch["event"].value.repeated_messages(3))
        return (size - 16) // 74 <= len(causal_epochs)

    def valid_epoch_parents(self, parents):
        selected = set(parents)
        if not parents or len(selected) != len(parents) or selected.difference(self.epochs):
            return False
        if len(parents) == 1:
            return True
        pending = list(parents)
        visited = set()
        while pending:
            epoch = pending.pop()
            if epoch in visited:
                continue
            visited.add(epoch)
            ancestors = self.epochs[epoch]["parents"]
            if selected.intersection(ancestors):
                return False
            pending.extend(ancestors)
        return True

    def rotations(self, epochs):
        for event in self.order:
            if (event.tag != 32 or not event.value.has(19) or not self.management_at(event)
                    or not recovery_rotation_signed(self.store.genesis, event.value)):
                continue
            value = event.value
            epoch = epochs.get(digest(value.message(1)))
            if (epoch is not None and epoch["event"].reference() == event.reference()
                    and optional_recovery_authority(value, 16, 17) == (epoch["recipient"], epoch["verifier"])):
                yield epoch, event

    def stale_recovery_admissions(self, epochs, candidates, rooted_only):
        invalid = set()
        live_epochs = set()
        for identity, epoch in sorted(epochs.items(), key=lambda pair: pair[1]["generation"]):
            event = epoch["event"]
            if self.authorized(event.device, event.seq) and all(parent in live_epochs for parent in epoch["parents"]):
                live_epochs.add(identity)
        for device, member in candidates.items():
            if device != device_id_bytes(member.bytes(2)) or not member.has(16):
                continue
            descendants = {device}
            while True:
                before = len(descendants)
                for other, value in self.members.items():
                    sponsor = device_id_bytes(value.bytes(2))
                    epoch = epochs.get(digest(value.message(10)))
                    parent = sponsor if other != sponsor else (epoch["event"].device if epoch else None)
                    if parent in descendants:
                        descendants.add(other)
                if len(descendants) == before:
                    break
            subject = self.management_priority(device)
            def independent(epoch):
                event = epoch["event"]
                priority = self.management_priority(event.device)
                rooted = priority is not None and (subject is None or priority <= subject)
                return (event.device not in descendants and (not rooted_only or rooted)
                        and epoch["epoch"] in live_epochs and self.management_at(event))
            rotations = [(epoch, event) for epoch, event in self.rotations(epochs) if independent(epoch)]
            latest = max(rotations, key=lambda pair: self.rank(pair[0]), default=None)
            verifier = latest[0]["verifier"] if latest else self.epochs[self.genesis_epoch]["verifier"]
            epoch, intro = epochs.get(digest(member.message(10))), self.admissions[device]
            current = epoch is not None and (epoch["verifier"] == verifier or rooted_only
                and epoch["event"].device not in descendants
                and epoch["epoch"] in live_epochs
                and epoch["generation"] > (latest[0]["generation"] if latest else 0))
            proof = current and epoch["epoch"] in live_epochs and self.proof(member, intro, epoch["verifier"])
            grant = self.grants.get(device)
            ratified = (grant is not None and self.management_at(grant)
                and self.independent_of(grant.device, device) and (latest is None
                    or self.epochs.get(grant.epoch, {}).get("verifier") == latest[0]["verifier"]
                    or grant.before(latest[1])))
            activation = self.activations.get(device)
            activated = activation is not None and (latest is None
                or latest[0]["event"].device == device or activation.before(latest[0]["event"]))
            if not proof and not ratified and not activated:
                invalid.add(device)
        return invalid

    def cutoff_preserves_admission(self, author, target, through):
        if target == self.creator and through < 1:
            return False
        pending, visited = [author], set()
        while pending:
            device = pending.pop()
            if device in visited:
                continue
            visited.add(device)
            member = self.members.get(device)
            if member is None:
                return False
            sponsor = device_id_bytes(member.bytes(2))
            if sponsor != device:
                intro = self.admissions.get(device)
                if intro is None or intro.device == target and intro.seq > through:
                    return False
                pending.append(sponsor)
            elif device != self.creator:
                if device in self.activations:
                    continue
                grant = self.grants.get(device)
                epoch = self.epochs.get(digest(member.message(10)))
                if (grant is None or epoch is None or grant.device == target and grant.seq > through
                        or epoch["event"].device == target and epoch["event"].seq > through):
                    return False
                pending.extend((grant.device, epoch["event"].device))
        return True

    def resolve_revocations(self, epochs):
        self.cutoffs, self.revokers, winners = {}, {}, []
        epoch_by_source = {epoch["event"].reference(): epoch for epoch in epochs.values()
                           if epoch["event"].tag == 32}
        for event in self.order:
            if event.tag != 34:
                continue
            device = device_id_bytes(event.value.bytes(1))
            observed = next((ref for ref in event.source.author_list if ref[0] == device), None)
            through = observed[1] if observed else 0
            epoch = epoch_by_source.get(event.reference())
            if (device == event.device or device not in self.members
                    or not self.management_at(event)
                    or not self.cutoff_preserves_admission(event.device, device, through)
                    or epoch is None or device not in epoch["excluded"]
                    or any(winner.device == device and winner.seq > through for winner in winners)):
                continue
            self.cutoffs[device] = min(self.cutoffs.get(device, through), through)
            self.revokers.setdefault(device, set()).add(event.device)
            winners.append(event)

    def close_authority(self):
        candidates, epochs, grants = dict(self.members), dict(self.epochs), dict(self.grants)
        candidate_activations = dict(self.activations)
        initial_cutoffs = dict(self.cutoffs)

        def close(excluded):
            self.members = {device: member for device, member in candidates.items()
                            if device not in excluded}
            self.cutoffs = dict(initial_cutoffs)
            return self.close_authority_pass(candidates, epochs, grants, candidate_activations, excluded)

        if close(set()) is not None:
            admitted, listed = [], set()
            for event in self.order:
                if event.tag != 17:
                    continue
                device = device_id_bytes(event.value.bytes(1))
                if (device_id_bytes(event.value.bytes(2)) == event.device
                        and device != self.creator and device in candidates
                        and device not in listed and self.valid_admission_bundle(event)):
                    listed.add(device)
                    admitted.append(device)
            voided = set()
            for added in range(1, len(admitted) + 1):
                while True:
                    lap = close(voided | set(admitted[added:]))
                    if lap is None:
                        break
                    live = [device for device in reversed(admitted[:added]) if device not in voided]
                    require(live, "core authority closure cycles")
                    voided.add(next((device for device in live if device in lap), live[0]))
            require(admitted, "core authority closure cycles")
        self.grants = {target: grant for target, grant in self.grants.items()
                       if target in self.members and self.authorized(grant.device, grant.seq)}
        self.epochs = {identity: epoch for identity, epoch in self.epochs.items()
            if self.authorized(epoch["event"].device, epoch["event"].seq)
            and (identity == self.genesis_epoch or self.epoch_authorized(epoch["event"]))}
        while True:
            before = len(self.epochs)
            self.epochs = {identity: epoch for identity, epoch in self.epochs.items()
                           if all(parent in self.epochs for parent in epoch["parents"])}
            if before == len(self.epochs):
                break

    def close_authority_pass(self, candidates, epochs, grants, candidate_activations, excluded):
        """One closure pass: None at a fixed point, else the devices that the loop it entered admits and removes."""
        stale = set(excluded)
        checkpoint, interval, steps = None, 1, 0
        always, sometimes = set(), set()
        while True:
            previous_members, previous_cutoffs = set(self.members), dict(self.cutoffs)
            state = previous_members, previous_cutoffs, stale
            if state == checkpoint:
                return sometimes - always
            if checkpoint is None or steps == interval:
                checkpoint, interval, steps = state, interval * 2, 0
                always, sometimes = set(previous_members), set(previous_members)
            else:
                always &= previous_members
                sometimes |= previous_members
            steps += 1
            self.activations = {device: event for device, event in candidate_activations.items()
                                if device in self.members and self.authorized(device, event.seq)}
            self.grants = dict(grants)
            while True:
                invalid = {target for target, grant in self.grants.items()
                           if target not in candidates or not self.management_at(grant)
                           or not self.independent_of(grant.device, target)}
                if not invalid:
                    break
                for target in invalid:
                    del self.grants[target]
            self.resolve_revocations(epochs)
            members = {}
            for event in self.order:
                if event.tag != 17:
                    continue
                member = event.value
                if (device_id_bytes(member.bytes(2)) != event.device
                        or event.seq > self.cutoffs.get(event.device, event.seq)):
                    continue
                device = device_id_bytes(member.bytes(1))
                genesis = (device == event.device == self.creator and event.seq == 1
                           and event.identity == self.store.genesis[2])
                if not self.valid_admission_bundle(event):
                    continue
                epoch = epochs.get(digest(member.message(10)))
                recovery = (device == event.device and epoch is not None
                            and self.proof(member, event, epoch["verifier"]))
                room = len(members) < MAX_VAULT_AUTHORS or device in members
                if (room and device in candidates and device not in stale
                        and (genesis or recovery or device != event.device and event.device in members
                             and self.management_at(event))):
                    members.setdefault(device, candidates[device])
            self.members = members
            if previous_members != set(members) or previous_cutoffs != self.cutoffs:
                continue
            expired = set(excluded)
            for rooted_only in (True, False):
                expired.update(self.stale_recovery_admissions(epochs, candidates, rooted_only))
            if expired == stale:
                return None
            stale = expired
            self.members = {device: member for device, member in members.items() if device not in stale}


# 4.1: arrays and objects in a store descriptor, the descriptor object included.
STORE_DESCRIPTOR_MAX_NESTING = 127


def require_bounded_nesting(text):
    """Reject JSON text nested past the store descriptor bound, without parsing or recursion.

    Brackets inside strings do not count. Syntax is left to the JSON parser."""
    depth, in_string, escaped = 0, False, False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            require(depth <= STORE_DESCRIPTOR_MAX_NESTING, "store descriptor nests too deeply")
        elif character in "]}":
            depth -= 1


def parse_store_descriptor(raw):
    """4.2: the parsed `cipherfs-store.json`; unknown members are ignored, a repeated member is an error.

    Types and integer domains are checked before values: a member that is
    missing, mistyped or outside u64 is damage, while an unknown value inside
    its domain is unsupported."""
    require(len(raw) <= 65536, "store descriptor exceeds 65536 bytes")

    def unique(pairs):
        names = [name for name, _ in pairs]
        require(len(set(names)) == len(names), "invalid store descriptor")
        return dict(pairs)

    def finite(text):
        value = float(text)
        if value in (float("inf"), float("-inf")):
            raise ValueError("number out of range")
        return value

    def integer(text):
        # "-0" is a floating-point zero, not an unsigned integer.
        value = finite(text)
        return value if text == "-0" else int(text)

    def constant(text):
        raise ValueError("invalid number " + text)

    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        require_bounded_nesting(text)
        descriptor = json.loads(text, object_pairs_hook=unique, parse_int=integer,
                                parse_float=finite, parse_constant=constant)
        # A lone surrogate escape is not a string.
        json.dumps(descriptor, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError) as error:
        raise FormatError("store descriptor is invalid JSON") from error
    require(isinstance(descriptor, dict), "store descriptor is not a JSON object")
    require(descriptor.get("format") == "cipherfs-store", "invalid store descriptor format")

    def unsigned(name):
        value = descriptor.get(name)
        require(type(value) is int and 0 <= value < 1 << 64, "invalid store descriptor " + name)
        return value

    def string(name):
        value = descriptor.get(name)
        require(isinstance(value, str), "invalid store descriptor " + name)
        return value

    require_version(unsigned("version"), 1, "store descriptor version")
    vault_id, name_encoding = string("vault_id"), string("name_encoding")
    seq_chars, hash_chars = unsigned("sequence_shard_chars"), unsigned("hash_shard_chars")
    if name_encoding != "base32-crockford":
        raise UnsupportedVersion(f"unsupported store descriptor name_encoding {name_encoding!r}")
    unbase32(vault_id, 16)
    if not (12 <= seq_chars <= 15) or not (0 <= hash_chars <= 2):
        raise UnsupportedVersion(
            f"unsupported store descriptor shard widths ({seq_chars}, {hash_chars})")
    return descriptor


def read_store_descriptor(root):
    """4.1: the parsed descriptor at a store root; one that cannot be read is damage."""
    path = os.path.join(root, "cipherfs-store.json")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(65537)
    except OSError as error:
        raise FormatError("cannot read store descriptor %r: %s" % (path, error.strerror)) from error
    return parse_store_descriptor(raw)


def parse_cache_descriptor(raw):
    """4.1: identify a sparse cache and its owning vault and device."""
    require(len(raw) <= 65536, "cache descriptor exceeds 65536 bytes")

    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate cache descriptor member")
        return result

    descriptor = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(descriptor, dict)
            and set(descriptor) == {"format", "version", "vault_id", "device_id", "volume_id"}
            and descriptor["format"] == "cipherfs-cache"
            and type(descriptor["version"]) is int,
            "invalid or unsupported cache descriptor")
    require_version(descriptor["version"], 1, "cache descriptor version")
    for key, length in (("vault_id", 16), ("device_id", 32), ("volume_id", 16)):
        value = descriptor[key]
        require(isinstance(value, str), "invalid cache descriptor identity")
        identity = unbase32(value, length)
        require(value == base32(identity), "noncanonical cache descriptor identity")
    return descriptor


def parse_init_info_trust_anchor(raw):
    """Read the pinned anchor from the versioned public init-info document."""
    require(len(raw) <= 65536, "init-info.json exceeds 65536 bytes")

    def unique(pairs):
        result = {}
        for name, value in pairs:
            require(name not in result, "duplicate init-info.json member")
            result[name] = value
        return result

    try:
        document = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise FormatError("init-info.json is invalid JSON")
    require(isinstance(document, dict), "init-info.json must be an object")
    require(document.get("format") == "cipherfs-init-info", "unsupported init-info.json format")
    require(type(document.get("version")) is int, "unsupported init-info.json version")
    require_version(document["version"], 1, "init-info.json version")
    info = document
    require(isinstance(info.get("stores"), list),
            "init-info.json initialization data is invalid")
    anchor = info.get("trust_anchor")
    require(isinstance(anchor, dict), "init-info.json trust anchor is missing")
    vault_text = anchor.get("vault_id")
    device_text = anchor.get("genesis_device")
    hash_text = anchor.get("genesis_hash")
    require(isinstance(vault_text, str) and isinstance(device_text, str)
            and isinstance(hash_text, str), "init-info.json trust anchor fields are missing")
    vault = unbase32(vault_text, 16)
    require(base32(vault) == vault_text, "init-info.json vault identity is not canonical")
    device = unbase32(device_text, 32)
    require(base32(device) == device_text,
            "init-info.json genesis device is not canonical")
    require(hash_text.startswith("b3-"), "init-info.json genesis hash is invalid")
    genesis_hash = unbase32(hash_text[3:], 32)
    require(genesis_hash != bytes(32) and "b3-" + base32(genesis_hash) == hash_text,
            "init-info.json genesis hash is not canonical")
    return vault, device, genesis_hash


def add_segment(wires, position, name, wire, partial_reasons, alternatives=None):
    """Register originals, retaining alternative carriers for return validation."""
    if position in wires and wires[position][1] != wire:
        if alternatives is None:
            partial_reasons.append("conflicting segment position: " + wires[position][0] + " and " + name)
        else:
            entries = alternatives.setdefault(position, [wires[position]])
            if all(existing != wire for _, existing in entries):
                entries.append((name, wire))
    wires.setdefault(position, (name, wire))


def block_author_suffix(pending, received, author, first_unsupported_seq):
    """Keep the authenticated prefix and unrelated authors around an upgrade barrier."""
    for position in list(pending):
        if position[0] == author and position[1] >= first_unsupported_seq:
            del pending[position]
    for position in list(received):
        if position[0] == author and position[1] >= first_unsupported_seq:
            del received[position]


def earlier_anchor_tips(identity):
    """Hash by position where the cut of an anchor or of one before it ends."""
    tips = {}
    while identity in ANCHOR_CANDIDATE_WIRES:
        tips.update(((author, seq), value) for author, seq, value in anchor_cut(identity)[0])
        identity = anchor_identity(Message(ANCHOR_CANDIDATE_WIRES[identity]).message(3))
    return tips


def replay_source_dependencies(accepted, group, anchored_cut=None, earlier_tips=None):
    """Resolve a group's ordinary parents against its suffix and authenticated cut (6.1).

    A position inside the cut is held only to the hash an admitted cut ends at.
    Without a cut a conflict waits: an anchor may still cover the parent."""
    missing, conflicting = False, False
    first = group[0]
    for index, segment in enumerate(group):
        try:
            references = list(segment.author_list)
        except MissingAnchorBase:
            # The base candidate chain is not here yet: wait for it.
            missing = True
            continue
        if index == 0 and segment.seq > 1:
            references = references + [(segment.device, segment.seq - 1, segment.prev)]
        complete = {author: (seq, identity) for author, seq, identity in references}
        parents = set(segment.listed)
        if segment.seq > 1:
            parents.add((segment.device, segment.seq - 1, segment.prev))
        for author, seq, identity in references:
            tip = None if anchored_cut is None else anchored_cut.get(author)
            if tip is not None and seq <= tip[0]:
                known = tip[1] if seq == tip[0] else (earlier_tips or {}).get((author, seq), identity)
                conflicting |= identity != known
                continue
            source = accepted.get((author, seq))
            if author == first.device and first.seq <= seq < segment.seq:
                source = group[seq - first.seq]
            if source is None:
                missing = True
                continue
            if source.identity != identity:
                conflicting = True
            elif (author, seq, identity) in parents:
                # A held parent's complete past and permission tips lie inside this one's.
                try:
                    inherited = source.author_list
                    known_tips = authority_after((author, seq, identity), source.authority_context,
                                                 source.carries_authority)
                    _, previous, dependencies = segment.authority_context
                except MissingAnchorBase:
                    missing = True
                    continue
                tips = {value[0]: value for value in dependencies + (() if previous is None else (previous,))}
                if not all(point[0] in complete and (complete[point[0]][0] > point[1]
                           or complete[point[0]] == point[1:]) for point in inherited):
                    conflicting = True
                if not all(value[0] in tips and (tips[value[0]][1] > value[1] or tips[value[0]] == value)
                           for value in known_tips):
                    conflicting = True
    return (missing or conflicting, False) if anchored_cut is None else (missing, conflicting)


def replay_anchored_suffix(segments, frontier, earlier_tips=None):
    """Order the complete, dependency-closed atomic groups above an anchor cut.
    A group that is refused stays out, with everything that depends on it."""
    cut = {author: (sequence, identity) for author, sequence, identity in frontier}
    groups = {}
    for position, source in segments.items():
        require(position == (source.device, source.seq), "suffix source position differs")
        limit, identity = cut.get(source.device, (0, None))
        if source.seq <= limit:
            require(source.seq != limit or source.identity == identity, "suffix disagrees with anchor tip")
            continue
        first = source.seq if source.batch is None else source.seq - source.batch[0] + 1
        require(first > limit, "anchor cut splits a suffix atomic group")
        groups.setdefault((source.device, first), []).append(source)

    accepted = {}
    while groups:
        advanced = False
        for position, members in sorted(groups.items()):
            members.sort(key=lambda source: source.seq)
            first = members[0]
            if first.batch is not None:
                part, count = first.batch
                if part != 1 or len(members) != count:
                    continue
                require(all(member.batch == (part, count)
                            and member.carries_authority == first.carries_authority
                            and member.seq == first.seq + part - 1
                            and (part == 1 or member.prev == members[part - 2].identity)
                            for part, member in enumerate(members, 1)),
                        "anchored suffix atomic group differs")
            else:
                require(len(members) == 1, "anchored suffix overlaps an atomic group")
            missing, conflicting = replay_source_dependencies(accepted, members, cut, earlier_tips)
            if missing or conflicting:
                continue
            accepted.update(((source.device, source.seq), source) for source in members)
            del groups[position]
            advanced = True
        if not advanced:
            break
    return accepted, {(source.device, source.seq) for members in groups.values() for source in members}


class StoreManifestSources:
    """Manifest record provenance in one admitted store replay."""

    def __init__(self, sources, authority, retained=None, live_cut=None, cut_references=None):
        self.sources = sources
        self.authority = authority
        self.retained = retained or {}
        self.live_cut = live_cut or {}
        self.cut_references = cut_references or {}

    def retains(self, identity, reader):
        _, device, seq, _ = reader
        source = self.sources[(device, seq)]
        return identity in self.retained.get(getattr(source, "base_anchor", None), ())

    def resend_dependencies_held(self, successor, author, waiting_seq, offered):
        references = tuple(getattr(successor, "author_list", ()))
        for device, seq, identity in references:
            if device == author and seq in offered:
                if offered[seq] != identity:
                    return False
                continue
            if device == author and seq >= waiting_seq:
                return False
            dependency = self.sources.get((device, seq))
            if dependency is None:
                tip = self.live_cut.get(device, 0)
                if seq > tip or (seq == tip and identity != self.cut_references.get(device)):
                    return False
                continue
            if dependency.identity != identity:
                return False
            # A dependency that already follows the waiting commit cannot
            # be needed to resolve it: it is in that commit's causal future
            # when it names a position of the linked chain at or after it.
            following = [(position, hash_) for prior, position, hash_
                         in getattr(dependency, "author_list", ())
                         if device != author and prior == author and position >= waiting_seq]
            if any(offered.get(position) != hash_ for position, hash_ in following):
                return False
        return True

    def allows(self, origin, reader):
        _, device, seq, ordinal = reader
        _, page_device, page_seq, page_ordinal, page_hash = origin
        page_source = self.sources.get((page_device, page_seq))
        if page_source is None or page_source.identity != page_hash:
            return False
        if (page_device, page_seq) == (device, seq):
            return page_ordinal < ordinal
        # An older file already represented in an admitted cut can still
        # be replayed from its original log. A new suffix source cannot
        # rely on a historical carrier that the cut may have removed.
        if seq > self.live_cut.get(device, 0) and page_seq <= self.live_cut.get(page_device, 0):
            return False
        source = self.sources[(device, seq)]
        if page_device == device and page_seq > seq:
            carrier_batch = getattr(page_source, "batch", None)
            first = page_seq if carrier_batch is None else page_seq - carrier_batch[0] + 1
            through = page_seq if carrier_batch is None else page_seq - carrier_batch[0] + carrier_batch[1]
            batch = getattr(source, "batch", None)
            if batch is not None and page_seq <= seq - batch[0] + batch[1]:
                return False
            previous = source.identity
            offered = {seq: previous}
            for position in range(seq + 1, through + 1):
                successor = self.sources.get((device, position))
                if (successor is None or successor.prev != previous
                        or not self.authority.can_write_at(device, position)):
                    return False
                previous = successor.identity
                offered[position] = previous
            for position in range(first, through + 1):
                if not self.resend_dependencies_held(
                        self.sources[(device, position)], device, seq, offered):
                    return False
        elif page_device != device:
            if not any(author == page_device and
                       (page_seq < tip or page_seq == tip and page_hash == identity)
                       for author, tip, identity in source.author_list):
                return False
        record = Message(page_source.records[page_ordinal])
        tag = next(iter(record.fields))
        return self.authority.record_authorized(
            CoreAuthorityEvent(page_source, page_ordinal, tag, record.message(tag)))


def project_store_version_records(store, sources, authority, *, snapshot=None):
    """Apply authorized file and locator records over the verified snapshot, if any."""
    if snapshot is None:
        projected_versions, locators = {}, []
    else:
        projected_versions, locators = dict(snapshot[0]), list(snapshot[1])
    compaction = getattr(store, "anchor_compaction", None)
    page_scope = StoreManifestSources(
        sources, authority, getattr(store, "retained_manifest_sources", None),
        compaction[0] if compaction else None, getattr(store, "manifest_cut_references", None))
    master_key = store.master_key()
    for (device, seq), segment in sorted(sources.items()):
        try:
            for ordinal, raw in enumerate(segment.records):
                record = Message(raw)
                if not record.has(1) and not record.has(2):
                    continue
                tag = 1 if record.has(1) else 2
                event = CoreAuthorityEvent(segment, ordinal, tag, record.message(tag))
                if not authority.record_authorized(event):
                    continue
                if record.has(1):
                    version = StoredVersion.from_record(
                        segment, ordinal, master_key, page_scope=page_scope)
                    if version.content is not None and seq > page_scope.live_cut.get(device, 0):
                        _ = version.content.units
                    require(object_file_id(master_key, version.namespace_kind, version.entry_kind,
                                           version.object_key) == version.file_id,
                            "object key and FileId differ")
                    previous = projected_versions.get(version.id)
                    require(previous is None or previous.original_body == version.original_body,
                            "conflicting version identity")
                    rank = lambda v: (v.time_ms, v.device, v.seq, v.ordinal)
                    if previous is None or rank(version) < rank(previous):
                        projected_versions[version.id] = version
                else:
                    locators.append((device, record.message(2)))
        except FormatError as error:
            return projected_versions, locators, (device, seq, error)
    return projected_versions, locators, None


def defer_store_manifest_source(store, device, seq):
    """Exclude the incomplete commit and sources causally relying on it."""
    sources = store.accepted
    excluded = set()
    pending = [(device, seq)]
    dependents = {}
    for position, source in sources.items():
        references = list(source.author_list)
        if source.seq > 1:
            references.append((source.device, source.seq - 1, source.prev))
        for author, sequence, _ in references:
            dependents.setdefault((author, sequence), set()).add(position)
    while pending:
        position = pending.pop()
        if position in excluded or position not in sources:
            continue
        excluded.add(position)
        source = sources[position]
        if source.batch is not None:
            part, count = source.batch
            first = source.seq - part + 1
            pending.extend((source.device, sequence) for sequence in range(first, first + count))
        pending.extend(dependents.get(position, ()))
    for position in excluded:
        del sources[position]
    store.partial_reasons.append(
        "manifest page pending at %s sequence %d" % (base32(device), seq))
    global ACCEPTED_SEGMENTS
    ACCEPTED_SEGMENTS = set(sources)


def parse_stop_notice(name, wire, vault):
    """Format-1 184-byte CFSSTOP\\n stop notice (FORMAT.md §7.3).
    Returns None for unknown/future format or algorithm notices so they are skipped
    during store listing without halting before authority reconstruction."""
    if len(wire) < SIGNED_PREFIX_BYTES or wire[:8] != b"CFSSTOP\n":
        return None
    form = struct.unpack_from(">I", wire, 8)[0]
    notice_vault = wire[12:28]
    signer_id_type = struct.unpack_from(">I", wire, 28)[0]
    signer = wire[32:64]
    height = struct.unpack_from(">Q", wire, 64)[0]
    sig_alg, rest_len = struct.unpack_from(">II", wire, 72)
    if form > 1 or signer_id_type > 1 or sig_alg > 1:
        return None
    if len(wire) != 184 or name != "u/b3-" + base32(blake3_hash(wire)) + "-000000b8":
        return None
    if form != 1 or signer_id_type != 1 or sig_alg != 1 or rest_len != 40:
        return None
    cand_hash_alg = struct.unpack_from(">I", wire, 80)[0]
    if cand_hash_alg > 1:
        return None
    if cand_hash_alg != 1 or notice_vault != vault or height == 0:
        return None
    candidate = wire[84:116]
    required_format = struct.unpack_from(">I", wire, 116)[0]
    if required_format < 2:
        return None
    try:
        ed25519_verify(signer, wire[120:184], wire[:120])
    except FormatError:
        return None
    return height, candidate, signer, required_format


def check_stop_notices(notices, chain, voters, upgrade_targets=None, *, skip_nonvoter=False,
                       snapshot_identity=None):
    """Verify Format-1 stop notices ONLY after authority and admitted anchor chain reconstruction.

    A 184 B Format-1 CFSSTOP\\n notice takes effect iff:
    - 1 <= height <= len(chain) and chain[height - 1] == identity
    - A_h.upgrade_to_format == required_format (with required_format >= 2)
    - signer in required_signers(A_h)
    Any notice pointing to an ordinary anchor (upgrade_to_format == 0), mismatched
    required_format, non-required signer (when skip_nonvoter=True), or height > len(chain)
    is silently skipped."""
    targets = upgrade_targets or {}
    for height, identity, author, version in notices:
        if height <= 0 or height > len(chain) or chain[height - 1] != identity or identity not in voters:
            continue
        approved = targets.get(identity, 0)
        if approved < 2 or approved != version:
            continue
        if author not in voters[identity]:
            if skip_nonvoter:
                print(f"ignored format notice from non-voter {author.hex()} at height {height}", file=sys.stderr)
                continue
            require(False, "format notice author did not vote at the stated height")
        if identity != snapshot_identity and (version not in ORIGINAL_FORMATS or version > FORMAT):
            raise UnsupportedVersion(f"store requires format {version}, upgrade the reader")


def require_no_approved_upgrade(anchors):
    """FORMAT.md §6.5 and §8 step 4: the verified anchor is the upgrade decision.

    `anchors` are verified candidates of one chain in height order. An anchor that
    approves a later format stops this reader by itself; a `u/` notice only points
    a reader that lacks the anchor's log at the archive that proves it."""
    for candidate in anchors:
        version = candidate.get("upgrade_to_format", 0)
        if version >= 2 and (version not in ORIGINAL_FORMATS or version > FORMAT):
            raise UnsupportedVersion(f"store requires format {version}, upgrade the reader")


class Store:
    """Reconstruct a current view from original store logs and recovery keys."""

    def select_snapshot(self, chain):
        """Only the fully verified tip can supply an optional upgrade snapshot."""
        self.snapshot_identity = None
        if self.allow_pre_upgrade_snapshot and chain and chain[-1].get("upgrade_to_format", 0) >= 2:
            require_no_approved_upgrade(chain[:-1])
            self.snapshot_identity = chain[-1]["identity"]
        else:
            require_no_approved_upgrade(chain)

    def report_snapshot(self, candidate):
        msg = (f"warning: store upgraded to format {candidate['upgrade_to_format']} "
               f"at anchor height {candidate['height']}; exported pre-upgrade snapshot")
        self.partial_reasons.append(msg)
        print(msg, file=sys.stderr)

    def master_key(self):
        require(self.genesis_epoch is not None and self.genesis_epoch in self.epoch_keys,
                "genesis epoch key is unavailable")
        return self.epoch_keys[self.genesis_epoch]

    def __init__(self, root, recovery_key, trust_anchor=None, verify_store=False, *,
                 recovery_anchor=None, allow_pre_upgrade_snapshot=False):
        self.recovery_anchor = recovery_anchor
        self.allow_pre_upgrade_snapshot = allow_pre_upgrade_snapshot and not verify_store
        self.snapshot_identity = None
        global ACCEPTED_SEGMENTS
        ACCEPTED_SEGMENTS = None
        if trust_anchor is not None:
            register_genesis_anchor(trust_anchor[2], trust_anchor[1])
        torn_containers = []
        self.stop_notices, self.notice_voters, self.notice_upgrades = [], {}, {}
        self._unsupported_errors = []
        self.compacted_packs = set()
        self.root = root
        self.recovery_key = XWingPrivateKey(derive_key(RECOVERY_KX, recovery_key))
        self.recipient = self.recovery_key.public
        self.recovery_verifier = Ed25519PrivateKey.from_private_bytes(
            derive_key(RECOVERY_SIGNING_KEY, recovery_key)).public_key().public_bytes_raw()
        self.trust_anchor = trust_anchor
        self.recovery_standing = None
        self.genesis_epoch = None
        require(os.path.isdir(root), "store is unavailable: %r" % root)
        descriptor = read_store_descriptor(root)
        self.vault_id = unbase32(descriptor["vault_id"], 16)
        self.sequence_shard_digits = descriptor["sequence_shard_chars"]
        self.hash_shard_chars = descriptor["hash_shard_chars"]
        self.epoch_keys, self.accepted, self.members = {}, {}, set()
        self.cas, self.versions, self.revoked = StoreCas(root, self.sequence_shard_digits), {}, {}
        self.kinds, self.skipped = set(), set()
        self.retained_manifest_sources = {}
        self.partial_reasons = []
        envelopes, wires, markers = [], {}, set()
        alternatives = {}
        checkpoint_manifests, checkpoint_data = {}, {}
        ignored_objects = []
        ignored_recovery_count = 0

        def fail_walk(error):
            raise error

        for directory, subdirectories, files in os.walk(root, followlinks=False, onerror=fail_walk):
            require(not any(os.path.islink(os.path.join(directory, child)) for child in subdirectories),
                    "store must not contain symbolic links")
            for filename in sorted(files):
                path = os.path.join(directory, filename)
                relative = os.path.relpath(path, root).replace(os.sep, "/")
                kind = relative.split("/", 1)[0]
                if kind == "u":
                    require(not os.path.islink(path), "store must not contain symbolic links")
                    try:
                        category, _ = parse_object_name(relative, self.sequence_shard_digits, self.hash_shard_chars)
                        require(category == "format-notice", "invalid format notice path")
                    except FormatError:
                        ignored_objects.append(relative)
                        continue
                    with open(path, "rb") as handle:
                        raw_notice = handle.read(65537)
                    parsed_notice = parse_stop_notice(relative, raw_notice, self.vault_id)
                    if parsed_notice is not None:
                        self.stop_notices.append(parsed_notice)
                    else:
                        ignored_objects.append(relative)
                    continue
                if kind not in ("s", "i", "p", "r"):
                    if kind in ("c", "k"):
                        try:
                            category, identity = parse_object_name(relative, self.sequence_shard_digits, self.hash_shard_chars)
                        except ResourceLimitError:
                            raise
                        except FormatError:
                            ignored_objects.append(relative)
                            continue
                        expected_hash, length = identity if category == "checkpoint-data" else identity[-1]
                        limit = 8 * 1024 * 1024 if category == "checkpoint-data" else CONTAINER_MAX_BYTES
                        with open(path, "rb") as handle:
                            wire = handle.read(limit + 1)
                            if len(wire) > limit:
                                future_error = None
                                if category == "checkpoint-data" and len(wire) >= 12 and wire[:8] == PAGE_MAGIC:
                                    page_version = struct.unpack_from(">I", wire, 8)[0]
                                    if page_version > 1:
                                        future_error = UnsupportedVersion(
                                            f"unsupported page version {page_version}"
                                        )
                                elif category == "checkpoint" and len(wire) >= 12 and wire[:8] == b"CFSCMAN\n":
                                    manifest_format = struct.unpack_from(">I", wire, 8)[0]
                                    if manifest_format > FORMAT:
                                        future_error = UnsupportedVersion(
                                            f"unsupported checkpoint manifest format {manifest_format}"
                                        )
                                if future_error is not None:
                                    if os.stat(path).st_size != length:
                                        ignored_objects.append(relative)
                                        continue
                                    hasher = _blake3.blake3(wire)
                                    total_read = len(wire)
                                    while total_read < length:
                                        chunk = handle.read(min(1024 * 1024, length - total_read))
                                        if not chunk:
                                            break
                                        hasher.update(chunk)
                                        total_read += len(chunk)
                                    if total_read != length or hasher.digest() != expected_hash:
                                        ignored_objects.append(relative)
                                        continue
                                    if verify_store:
                                        raise future_error
                                    self._unsupported_errors.append(future_error)
                                    self.partial_reasons.append(f"{relative}: {future_error}")
                                    continue
                                raise ResourceLimitError("checkpoint object exceeds byte limit")
                        if len(wire) != length or blake3_hash(wire) != expected_hash:
                            ignored_objects.append(relative)
                            continue
                        destination = checkpoint_manifests if category == "checkpoint" else checkpoint_data
                        require(relative not in destination, "duplicate checkpoint object name")
                        destination[relative] = wire
                    elif relative != "cipherfs-store.json":
                        ignored_objects.append(relative)
                    continue
                require(not os.path.islink(path), "store must not contain symbolic links")
                if kind == "i" and filename.startswith(".open-"):
                    try:
                        tail_device, tail_first = parse_tail_name(relative, self.sequence_shard_digits)
                    except ResourceLimitError:
                        raise
                    except FormatError:
                        ignored_objects.append(relative)
                        continue
                    with open(path, "rb") as handle:
                        residue = []
                        try:
                            entries = container_segments(
                                handle.read(CONTAINER_MAX_BYTES + 1), sealed=False,
                                residue=residue, expected_vault_id=self.vault_id)
                        except ResourceLimitError:
                            raise
                        except UnsupportedVersion as error:
                            self._unsupported_errors.append(error)
                            self.partial_reasons.append(f"{relative}: {error}")
                            continue
                        except FormatError:
                            ignored_objects.append(relative)
                            continue
                    if entries and (entries[0][0], entries[0][1]) != (tail_device, tail_first):
                        ignored_objects.append(relative)
                        continue
                    for reason in residue:
                        print("tail stopped at %s: %s" % (relative, reason), file=sys.stderr)
                    for device, seq, segment in entries:
                        add_segment(wires, (device, seq), relative, segment, self.partial_reasons, alternatives)
                    continue
                try:
                    category, identity = parse_object_name(relative, self.sequence_shard_digits, self.hash_shard_chars)
                except FormatError:
                    ignored_objects.append(relative)
                    continue
                if category == "segment":
                    ignored_objects.append(relative)
                    continue
                if category == "store":
                    require(os.stat(path).st_size == 0, "store identity marker must be empty")
                    markers.add((category, identity))
                    continue
                if category == "pack" and not verify_store:
                    length = os.stat(path).st_size
                    if length > CONTAINER_MAX_BYTES:
                        raise ResourceLimitError("store object exceeds physical byte limit")
                    if length != identity[3]:
                        ignored_objects.append(relative)
                    continue
                with open(path, "rb") as handle:
                    wire = handle.read(CONTAINER_MAX_BYTES + 1)
                if len(wire) > CONTAINER_MAX_BYTES:
                    raise ResourceLimitError("store object exceeds physical byte limit")
                expected_hash, length = identity[2:] if category == "pack" else (
                    identity if category == "recovery" else identity[-1])
                if len(wire) != length or blake3_hash(wire) != expected_hash:
                    if category == "recovery":
                        ignored_recovery_count += 1
                        print("ignored store object: " + relative, file=sys.stderr)
                    else:
                        ignored_objects.append(relative)
                    continue
                if category == "pack":
                    continue
                if category == "segment-container":
                    try:
                        residue = []
                        entries = container_segments(
                            wire, sealed=True, residue=residue, allow_torn=True,
                            expected_vault_id=self.vault_id)
                    except ResourceLimitError:
                        raise
                    except UnsupportedVersion as error:
                        # Untrusted-store non-shadowing: unverified/future sibling containers
                        # are recorded as partial reasons and never shadow valid Format-1 siblings.
                        self._unsupported_errors.append(error)
                        self.partial_reasons.append(f"{relative}: {error}")
                        continue
                    except FormatError:
                        ignored_objects.append(relative)
                        continue
                    if (entries[0][0], entries[0][1], entries[-1][1]) != identity[:3]:
                        ignored_objects.append(relative)
                        continue
                    if residue:
                        torn_containers.append((relative, entries[0][0], entries[-1][1]))
                    for device, seq, segment in entries:
                        add_segment(wires, (device, seq), relative, segment, self.partial_reasons, alternatives)
                else:
                    try:
                        envelope = parse_recovery_envelope(wire, expected_vault_id=self.vault_id)
                        require(envelope["anchor"][0] == self.vault_id,
                                "recovery object vault identity differs")
                    except ResourceLimitError:
                        raise
                    except UnsupportedVersion as error:
                        self._unsupported_errors.append(error)
                        self.partial_reasons.append(f"{relative}: {error}")
                        print(f"{relative}: {error}", file=sys.stderr)
                        continue
                    except FormatError:
                        ignored_recovery_count += 1
                        print("ignored store object: " + relative, file=sys.stderr)
                        continue
                    if envelope["recipient"] == self.recipient:
                        self.add_keys(envelope["sealed_keys"], envelope["epoch"], envelope["prefix"])
                        envelopes.append(envelope)
        require(len(markers) == 1,
                "store must contain exactly one store identity marker")
        self.store_id = next(iter(markers))[1]
        if not envelopes or not self.epoch_keys:
            if self._unsupported_errors:
                raise UnsupportedVersion(str(self._unsupported_errors[0]))
            raise RecoveryPartial("epoch keys missing: no matching recovery object")
        # Discover genesis_epoch from genesis segment wire (seq == 1 for trust anchor / envelope anchor).
        anchor_candidates_init = ({trust_anchor} if trust_anchor is not None
                                  else {env["anchor"] for env in envelopes})
        for _v, g_dev, g_hash in sorted(anchor_candidates_init):
            pos = (g_dev, 1)
            choices = alternatives.get(pos, [wires[pos]] if pos in wires else [])
            for _, g_wire in choices:
                if blake3_hash(g_wire) == g_hash and len(g_wire) >= MIN_SIGNED_OBJECT_BYTES:
                    g_epoch = g_wire[84:116]
                    if g_epoch in self.epoch_keys:
                        self.genesis_epoch = g_epoch
                        break
            if self.genesis_epoch is not None:
                break
        if self.genesis_epoch is None and len(self.epoch_keys) == 1:
            self.genesis_epoch = next(iter(self.epoch_keys))
        self.original_source_wires = dict(wires)
        self.original_source_alternatives = alternatives
        return_starts = {}
        index_keys = {e: derive_key(INDEX_KEY, key) for e, key in self.epoch_keys.items()}
        for position in sorted(wires):
            if position[0] in return_starts:
                continue
            choices = alternatives.get(position, [wires[position]])
            returns = []
            for name, wire in choices:
                try:
                    segment = open_core_segment(wire, index_keys, anchor_evidence_only=True)
                    if segment.records and Message(segment.records[0]).has(20):
                        returns.append((name, wire, segment))
                except FormatError:
                    pass
            if len(returns) == 1 and position[0] not in return_starts:
                name, wire, segment = returns[0]
                wires[position] = (name, wire)
                return_starts[position[0]] = (position[1], segment.identity)
            elif len(choices) > 1:
                self.partial_reasons.append("conflicting segment position: " + choices[0][0] + " and " + choices[1][0])
        for author, (first_seq, first_hash) in return_starts.items():
            previous = first_hash
            for position in sorted(key for key in wires if key[0] == author and key[1] > first_seq):
                choices = alternatives.get(position, [wires[position]])
                matching = []
                for name, wire in choices:
                    try:
                        segment = open_core_segment(wire, index_keys, anchor_evidence_only=True)
                        if segment.prev == previous:
                            matching.append((name, wire, segment))
                    except FormatError:
                        pass
                if len(matching) > 1:
                    returns = [entry for entry in matching
                               if entry[2].records and Message(entry[2].records[0]).has(20)]
                    if len(returns) == 1:
                        matching = returns
                if len(matching) == 1:
                    name, wire, selected = matching[0]
                    previous = selected.identity
                    wires[position] = (name, wire)
                elif not matching:
                    del wires[position]
                else:
                    self.partial_reasons.append("conflicting return segment position: " + matching[0][0])
                    del wires[position]
        pending, received, rejected = dict(wires), {}, []
        self.genesis, self.recovery_verifiers = None, {}
        self.replay_log(pending, received, rejected, trust_anchor)
        by_author = {}
        for author, sequence in self.accepted:
            by_author.setdefault(author, []).append(sequence)
        for author, sequences in by_author.items():
            ordered = sorted(sequences)
            if ordered[0] != 1 or any(b != a + 1 for a, b in zip(ordered, ordered[1:])):
                self.partial_reasons.append("signed history has a hole for " + base32(author))
        if self.genesis is None and trust_anchor is not None and any(
                "store differs from trust anchor" in reason for reason in self.partial_reasons):
            raise FormatError("store differs from trust anchor")
        if (self.genesis is None or pending or received or recovery_anchor is not None) and not verify_store:
            if self.recover_anchored_snapshot(
                    self.genesis or trust_anchor, envelopes, wires,
                    checkpoint_manifests, checkpoint_data, torn_containers, unopened=pending):
                return
        require(recovery_anchor is None, "selected anchor has no verified path")
        if self.genesis is None:
            self.verify_archive_stop_notices(trust_anchor, envelopes, checkpoint_manifests, checkpoint_data)
            for name, wire in sorted(checkpoint_manifests.items()):
                try:
                    open_checkpoint_manifest(wire, None, self.vault_id)
                except UnsupportedVersion as error:
                    self._unsupported_errors.append(error)
                except FormatError:
                    pass
            if self._unsupported_errors:
                raise UnsupportedVersion(str(self._unsupported_errors[0]))
            raise RecoveryPartial("genesis missing")
        expected_checkpoint_data = set()
        verified_manifests = 0
        verified_checkpoints = {}
        for name, wire in checkpoint_manifests.items():
            try:
                epoch = wire[84:116] if len(wire) >= 116 else None
                key = self.epoch_keys.get(epoch) if epoch is not None else None
                index_key = derive_key(INDEX_KEY, key) if key is not None else None
                manifest = open_checkpoint_manifest(wire, index_key, self.vault_id)
                require(_checkpoint_manifest_name(wire, self.sequence_shard_digits) == name,
                        "checkpoint manifest name differs from its signed header")
                ancestors = []
                used = verify_checkpoint_archives(self, manifest, checkpoint_data, chain=ancestors)
                verified_pages = read_checkpoint_shards(self, manifest, checkpoint_data, used)
                expected_checkpoint_data.update(used)
                verified_checkpoints[name] = (wire, manifest, verified_pages)
                verified_manifests += 1
            except ResourceLimitError:
                raise
            except UnsupportedVersion as error:
                if verify_store:
                    raise
                self._unsupported_errors.append(error)
                self.partial_reasons.append(f"{name}: {error}")
            except (FormatError, KeyError) as error:
                if verify_store:
                    self.verify_archive_stop_notices(
                        self.genesis, envelopes, checkpoint_manifests, checkpoint_data)
                    raise FormatError(
                        f"checkpoint listing differs from exact manifest reachability: {name}: {error}"
                    ) from error
                ignored_objects.append(name)
        while True:
            reasons = list(self.partial_reasons)
            (self.admitted_anchors, anchor_objects, missing_checkpoints,
             link_reasons) = admit_store_anchor_chain(self, verified_checkpoints, checkpoint_data)
            if not received or not self.admitted_anchors:
                break
            # 6.1: judge what was refused again behind the admitted anchor. A
            # longer log can carry a later anchor, so admission runs again too.
            head, accepted_count = self.admitted_anchors[-1], len(self.accepted)
            previous = anchor_identity(Message(ANCHOR_CANDIDATE_WIRES[head]).message(3))
            admission_reasons, self.partial_reasons = self.partial_reasons, reasons
            self.replay_log(pending, received, rejected, trust_anchor,
                            {author: (seq, value) for author, seq, value in anchor_cut(head)[0]},
                            earlier_anchor_tips(previous))
            if len(self.accepted) == accepted_count:
                self.partial_reasons = admission_reasons + self.partial_reasons[len(reasons):]
                break
        descendant_votes = set()
        if missing_checkpoints:
            if not verify_store and self.recover_anchored_snapshot(
                    self.genesis, envelopes, wires, checkpoint_manifests, checkpoint_data,
                    torn_containers, admitted_prefix=self.admitted_anchors,
                    required_anchors=missing_checkpoints, unopened=pending):
                return
            self.partial_reasons.append(
                "anchor verification pending or invalid: anchor checkpoint is missing or unverified")
            evidence = copy.copy(self)
            evidence.notice_voters = self.notice_voters.copy()
            evidence.notice_upgrades = self.notice_upgrades.copy()
            paths = {identity: self.admitted_anchors + [identity] for identity in missing_checkpoints}
            descendants = {}
            for source in self.accepted.values():
                for raw in source.records:
                    record = Message(raw)
                    if record.has(113):
                        child = resolved_candidate(record.message(113).original)
                        if child is not None:
                            descendants[child["identity"]] = child
            for identity, child in sorted(descendants.items(), key=lambda pair: pair[1]["height"]):
                parent = paths.get(child["previous_anchor"])
                if parent is None or child["height"] != len(parent) + 1:
                    continue
                try:
                    verify_store_anchor_links(evidence, parent + [identity], verified_votes=descendant_votes)
                except FormatError as error:
                    link_reasons.append(f"descendant {identity.hex()} pending or invalid: {error}")
                else:
                    paths[identity] = parent + [identity]
        check_stop_notices(self.stop_notices, self.admitted_anchors, self.notice_voters,
                           self.notice_upgrades, skip_nonvoter=True,
                           snapshot_identity=self.snapshot_identity)
        self.verify_archive_stop_notices(self.genesis, envelopes, checkpoint_manifests, checkpoint_data)
        self.partial_reasons.extend(link_reasons)
        self.anchor_evidence = dict(self.accepted)
        anchor_candidates = {}
        for source in self.accepted.values():
            for raw in source.records:
                body = Message(raw)
                if body.has(113):
                    candidate = resolved_candidate(body.message(113).original)
                    if candidate is not None:
                        anchor_candidates[candidate["identity"]] = candidate
        released_metadata = set()
        self.cas.compacted_paths = frozenset(
            pack_id_object_path(pack, self.sequence_shard_digits) for pack in self.compacted_packs)
        self.released_paths = (
            set(self.cas.compacted_paths)
            | self.verify_reclamation_plans(
                anchor_candidates, checkpoint_data, expected_checkpoint_data,
                released_metadata=released_metadata)
        )
        self.cas.released_paths = self.released_paths
        closures = {}
        for height, identity in enumerate(self.admitted_anchors):
            _, _, dormant = anchor_cut_facts(self, anchor_candidates[identity], include_dormancy=True)
            for author, position in dormant.items():
                closures.setdefault(author, []).append((height, position))
        self.filter_anchored_suffix(anchor_candidates, closures, torn_containers)
        if descendant_votes:
            for source in self.accepted.values():
                for raw in source.records:
                    record = Message(raw)
                    if record.has(114):
                        vote = authenticate_anchor_vote(record.message(114).original, self.vault_id, source.device)
                        descendant_votes.discard((*vote, source.device))
            for identity, base, author in sorted(descendant_votes):
                self.partial_reasons.append(
                    f"anchor vote carrier is missing from the admitted log for {identity.hex()} "
                    f"by {author.hex()} (signed copy excluded, base {base.hex()})")
        expected_checkpoint_data.update(anchor_objects)
        for name in checkpoint_data.keys() - expected_checkpoint_data:
            ignored_objects.append(name)
        if verify_store:
            require(verified_manifests == len(checkpoint_manifests)
                    and expected_checkpoint_data == set(checkpoint_data),
                    "checkpoint listing differs from exact manifest reachability")
        if self.snapshot_identity is not None:
            # Proof carriers are needed above to admit the anchor. Rebuild
            # authority, locators and versions from its signed cut alone.
            snapshot = anchor_candidates[self.snapshot_identity]
            limits = {author: seq for author, seq, _ in snapshot["frontier"]}
            self.accepted = {pos: source for pos, source in self.accepted.items()
                             if pos[1] <= limits.get(pos[0], 0)}
        while True:
            authority = CoreStoreAuthority(self)
            projected_versions, locators, malformed = project_store_version_records(
                self, self.accepted, authority)
            if malformed is None:
                break
            device, seq, error = malformed
            if isinstance(error, MissingManifestPage):
                defer_store_manifest_source(self, device, seq)
                continue
            self.partial_reasons.append(
                "author blocked at %s sequence %d: malformed signed record: %s"
                % (base32(device), seq, error))
            for position in list(self.accepted):
                if position[0] == device and position[1] >= seq:
                    del self.accepted[position]
            for position in list(self.anchor_evidence):
                if position[0] == device and position[1] >= seq:
                    del self.anchor_evidence[position]
        self.members, self.revoked = set(authority.members), dict(authority.cutoffs)
        self.report_pending_sources(pending, received)
        self.bind_recovery_identity(authority)
        eligible_envelope = any(authority.valid_recovery_envelope(envelope) for envelope in envelopes)
        if not eligible_envelope and self.partial_reasons:
            self.partial_reasons.append("no recovery envelope has an eligible anchored publisher")
        else:
            require(eligible_envelope, "no recovery envelope has an eligible anchored publisher")
        self.verify_epoch_chain_bundles(authority)
        self.versions = projected_versions
        seen_pack_slots = {pack[:40]: pack for pack in self.compacted_packs}
        for owner, locator in locators:
            pack_id = pack_locator_identity(locator, owner)
            slot_key = pack_id[:40]
            prior_pack = seen_pack_slots.get(slot_key)
            require(prior_pack is None or prior_pack == pack_id,
                    "conflicting pack locator for author slot")
            seen_pack_slots[slot_key] = pack_id
            self.cas.add_locator(locator, owner)
        self.build_view()
        if self.snapshot_identity is not None:
            self.report_snapshot(snapshot)
        print("core record kinds: " + ",".join(map(str, sorted(self.kinds))), file=sys.stderr)
        print("skipped extension record kinds: " + ",".join(map(str, sorted(self.skipped))), file=sys.stderr)
        print("ignored store objects: %d" % (len(ignored_objects) + ignored_recovery_count), file=sys.stderr)
        for name in ignored_objects:
            print("ignored store object: " + name, file=sys.stderr)
        print("verified checkpoint manifests: %d, data objects: %d" %
              (verified_manifests, len(expected_checkpoint_data)), file=sys.stderr)
        for name in rejected:
            print("rejected non-member segment: " + name, file=sys.stderr)
        for reason in self.partial_reasons:
            print("partial recovery: " + reason, file=sys.stderr)

    def replay_log(self, pending, received, rejected, trust_anchor, cut=None, earlier_tips=None):
        """Accept every atomic group whose dependencies the log and the admitted cut meet.
        What is refused or waits stays in `pending` and `received` (6.1)."""
        global ACCEPTED_SEGMENTS
        while pending or received:
            progress = False
            index_keys = {e: derive_key(INDEX_KEY, key) for e, key in self.epoch_keys.items()}
            for position, (name, wire) in sorted(list(pending.items())):
                if position not in pending:
                    continue
                try:
                    _, _, _, _, epoch, _, _ = authenticate_segment_header(wire, expected_vault_id=self.vault_id)
                    if epoch not in index_keys:
                        continue
                    segment = open_core_segment(wire, index_keys, anchor_evidence_only=True)
                except UnsupportedVersion as error:
                    self._unsupported_errors.append(error)
                    self.partial_reasons.append("author blocked at %s: %s" % (name, error))
                    block_author_suffix(pending, received, position[0], position[1])
                    progress = True
                    continue
                except BatchFormatError as error:
                    self.partial_reasons.append("corrupt atomic batch %s: %s" % (name, error))
                    for item in list(pending):
                        if item[0] == position[0] and item[1] >= position[1]:
                            del pending[item]
                    for item in list(received):
                        if item[0] == position[0] and item[1] >= position[1]:
                            del received[item]
                    progress = True
                    continue
                except FormatError as error:
                    self.partial_reasons.append("corrupt segment header at %s: %s" % (name, error))
                    block_author_suffix(pending, received, position[0], position[1])
                    progress = True
                    continue
                require(segment.vault_id == self.vault_id, "segment belongs to another vault: " + name)
                for raw in segment.records:
                    record = Message(raw)
                    if record.has(32):
                        try:
                            self.discover_epoch_chain(record.message(32))
                        except FormatError:
                            pass
                received[position] = (name, segment)
                del pending[position]
                progress = True
            for position, (name, first) in sorted(list(received.items())):
                if position not in received:
                    continue
                if first.batch is not None and first.batch[0] != 1:
                    continue
                count = first.batch[1] if first.batch is not None else 1
                positions = sorted(item for item in received if item[0] == first.device
                                   and first.seq <= item[1] < first.seq + count)
                entries = [received[item] for item in positions]
                if first.batch is not None and any(
                    entry[1].batch != (item[1] - first.seq + 1, count)
                    for item, entry in zip(positions, entries)
                ):
                    self.partial_reasons.append("corrupt atomic batch for " + base32(first.device))
                    for item in list(received):
                        if item[0] == first.device and item[1] >= first.seq:
                            del received[item]
                    for item in list(pending):
                        if item[0] == first.device and item[1] >= first.seq:
                            del pending[item]
                    progress = True
                    continue
                if len(entries) != count:
                    continue
                group = [entry[1] for entry in entries]
                invalid = any(segment.batch != (part, count)
                              for part, segment in enumerate(group, 1)) if first.batch else False
                invalid |= len({segment.carries_authority for segment in group}) > 1
                invalid |= any(segment.prev != group[index - 1].identity
                               for index, segment in enumerate(group) if index)
                previous = self.accepted.get((first.device, first.seq - 1))
                if first.seq > 1 and previous is not None and previous.batch is not None \
                        and previous.batch[0] < previous.batch[1]:
                    invalid = True
                if invalid:
                    self.partial_reasons.append("corrupt atomic batch for " + base32(first.device))
                    for item in list(received):
                        if item[0] == first.device and item[1] >= first.seq:
                            del received[item]
                    for item in list(pending):
                        if item[0] == first.device and item[1] >= first.seq:
                            del pending[item]
                    progress = True
                    continue
                # What conflicts waits with what is missing: a later anchor may cover it (6.1).
                if any(replay_source_dependencies(self.accepted, group, cut, earlier_tips)):
                    continue
                if first.device not in self.members:
                    bodies = [Message(raw) for segment in group for raw in segment.records]
                    genesis = any(body.has(16) for body in bodies)
                    self_members = [body.message(17) for body in bodies if body.has(17)
                                    and device_id_bytes(body.message(17).bytes(1)) == first.device]
                    if not genesis and not self_members:
                        continue
                    if not genesis and not any(digest(member.message(10)) in self.recovery_verifiers
                                               for member in self_members):
                        continue
                snapshot = (dict(self.accepted), set(self.members), dict(self.revoked),
                            dict(self.recovery_verifiers), dict(self.epoch_keys),
                            set(self.kinds), set(self.skipped), self.genesis, self.genesis_epoch)
                try:
                    for group_position, segment in zip(positions, group):
                        records = [Message(raw) for raw in segment.records]
                        genesis_records = [n for n, body in enumerate(records) if body.has(16)]
                        if genesis_records:
                            require(self.genesis is None, "invalid or duplicate genesis")
                            self.genesis_epoch = segment.epoch
                            self.genesis, genesis = authenticate_store_genesis(
                                segment, self.vault_id, self.epoch_keys, trust_anchor)
                            self.members.add(segment.device)
                        if segment.device not in self.members:
                            for record in records:
                                if record.has(17) and self.self_admission(record.message(17), segment):
                                    self.members.add(segment.device)
                                    break
                        if segment.device not in self.members:
                            rejected.append(received[group_position][0])
                            raise FormatError("segment author is not a member")
                        for record in records:
                            if record.has(19):
                                value = record.message(19)
                                ref = value.message(1)
                                target = device_id_bytes(ref.bytes(1))
                                observed = self.accepted.get((target, ref.uint(2)))
                                require(observed is not None and observed.identity == digest(ref.message(3))
                                        and observed.time_ms == value.uint(2),
                                        "dormancy original position or time differs")
                        self.accepted[group_position] = segment
                        for record in records:
                            tag = next(iter(record.fields))
                            if tag not in CORE_RECORD_KINDS:
                                self.skipped.add(tag)
                                continue
                            self.kinds.add(tag)
                            value = record.message(tag)
                            if tag == 17:
                                require(device_id_bytes(value.bytes(2)) == segment.device,
                                        "member sponsor differs from author")
                                self.members.add(device_id_bytes(value.bytes(1)))
                            elif tag == 34:
                                device = device_id_bytes(value.bytes(1))
                                observed = next((r for r in segment.author_list if r[0] == device), None)
                                through = observed[1] if observed else 0
                                self.revoked[device] = min(self.revoked.get(device, through), through)
                            elif tag == 32:
                                epoch = digest(value.message(1))
                                _, verifier = optional_recovery_authority(value, 16, 17)
                                if verifier is not None and (not value.has(19) or recovery_rotation_signed(self.genesis, value)):
                                    self.recovery_verifiers[epoch] = verifier
                except FormatError as error:
                    (self.accepted, self.members, self.revoked, self.recovery_verifiers,
                     self.epoch_keys, self.kinds, self.skipped, self.genesis, self.genesis_epoch) = snapshot
                    self.partial_reasons.append("corrupt or unauthorized atomic group %s: %s" % (name, error))
                    for item in list(received):
                        if item[0] == first.device and item[1] >= first.seq:
                            del received[item]
                    for item in list(pending):
                        if item[0] == first.device and item[1] >= first.seq:
                            del pending[item]
                else:
                    for item in positions:
                        del received[item]
                progress = True
            if not progress:
                break
        self.accepted = complete_core_batches(self.accepted, self.partial_reasons)
        ACCEPTED_SEGMENTS = set(self.accepted)
        self.anchor_evidence = self.accepted

    def bind_recovery_identity(self, authority):
        """Confirm the vault identity from the recovery key's own signature (8.2, 9.1).

        Only a rotation signed by this key over this store's trust anchor, and
        published with management authority, confirms the vault without an
        external trust anchor. With one, the store must match it and the key
        must still be bound by such a rotation. An unconfirmed identity is
        never reported as a verified success.
        """
        self.recovery_standing = authority.recovery_key_standing(self.recipient, self.recovery_verifier)
        anchored = self.trust_anchor is not None and self.trust_anchor == self.genesis
        if self.recovery_standing is None:
            self.partial_reasons.append(
                "vault identity unconfirmed: no authorized recovery rotation signed by this recovery key")
            print("vault identity: unconfirmed", file=sys.stderr)
        else:
            print("vault identity: confirmed by the recovery key's signed rotation"
                  + (" and the trust anchor" if anchored else ""), file=sys.stderr)
        if self.recovery_standing == "current":
            print("recovery key: current in this store; entitled to join if the store is the latest "
                  "(a signature does not prove freshness)", file=sys.stderr)
        elif self.recovery_standing == "historical":
            print("recovery key: historical; it can read this backup but is no longer entitled to join",
                  file=sys.stderr)

    def report_pending_sources(self, pending, received, *, anchored=False):
        # Only the completed authority view can distinguish an unreadable
        # revoked tail from a source whose absence makes recovery partial.
        missing = [(name, wire) for (device, seq), (name, wire) in pending.items()
                   if seq <= self.revoked.get(device, seq)]
        first_left_out = {}
        for device, seq in sorted([*pending, *received]):
            if seq <= self.revoked.get(device, seq):
                first_left_out.setdefault(device, seq)
        for device, seq in first_left_out.items():
            print("left out segments of %s from sequence %d: refused, or waiting for a dependency or a key"
                  % (base32(device), seq), file=sys.stderr)
        unknown = [name for name, wire in missing if wire[84:116] not in self.epoch_keys]
        if unknown:
            self.partial_reasons.append("epoch keys missing: " + ", ".join(sorted(unknown)))
        if anchored:
            if any(seq <= self.revoked.get(device, seq) for device, seq in received):
                self.partial_reasons.append("anchored suffix has incomplete atomic groups or dependencies")
        else:
            blocked = [name for (device, seq), (name, _) in received.items()
                       if seq <= self.revoked.get(device, seq)]
            if blocked:
                self.partial_reasons.append("incomplete atomic batch or segment dependencies: " +
                                            ", ".join(sorted(blocked)))
            if missing:
                self.partial_reasons.append("segment dependencies missing: " +
                                            ", ".join(sorted(name for name, _ in missing)))

    def verify_archive_stop_notices(self, trust_anchor, envelopes, manifests, data):
        """Dedicated archive-only stop-notice verification path (FORMAT.md §6.5 / §10).

        Scan c/ manifests and verify their authority_archive_pages (6) and
        anchor_archive_pages (7) chain A_1..A_h using only recovery epoch keys, WITHOUT
        requiring i/, p/, or catalogue_root data shards. Raises UnsupportedVersion if a
        verified A_h matches a u/ notice, or if a verified archive that continues the
        admitted chain holds an anchor that approved a later format: the anchor is the
        decision, so a store that lost or never received its notice still stops.

        Anchors are hash-chained, so a manifest whose base is already admitted can
        add nothing; without notices only the other manifests are opened."""
        if not manifests or not self.epoch_keys:
            return
        anchors = {envelope["anchor"] for envelope in envelopes}
        if trust_anchor is not None:
            anchors = anchors.intersection({trust_anchor})
        if not anchors:
            return
        admitted = list(getattr(self, "admitted_anchors", None) or ())
        settled = set(admitted) | {anchor[2] for anchor in anchors}
        index_keys = checkpoint_index_keys(self)
        for name, wire in sorted(manifests.items()):
            try:
                epoch = wire[84:116] if len(wire) >= 116 else None
                manifest = open_checkpoint_manifest(
                    wire, index_keys.get(epoch) if epoch is not None else None, self.vault_id)
                require(_checkpoint_manifest_name(wire, self.sequence_shard_digits) == name,
                        "checkpoint manifest name differs")
                if not (manifest.has(6) and manifest.has(7)):
                    continue
                if not self.stop_notices and anchor_identity(manifest.message(1)) in settled:
                    continue
            except ResourceLimitError:
                raise
            except (FormatError, KeyError):
                continue
            for anchor in sorted(anchors):
                scratch = copy.copy(self)
                scratch.genesis = anchor
                scratch.accepted = {}
                scratch.notice_voters = {}
                scratch.notice_upgrades = {}
                register_genesis_anchor(anchor[2], anchor[1])
                verified_chain = []
                try:
                    verify_checkpoint_archives(scratch, manifest, data, head=None, chain=verified_chain)
                except ResourceLimitError:
                    raise
                except UnsupportedVersion:
                    raise
                except (FormatError, KeyError):
                    continue
                if not verified_chain:
                    continue
                admitted_ids = [link["identity"] for link in verified_chain]
                if admitted_ids[:len(admitted)] == admitted:
                    require_no_approved_upgrade(verified_chain[len(admitted):])
                check_stop_notices(self.stop_notices, admitted_ids, scratch.notice_voters,
                                   scratch.notice_upgrades, skip_nonvoter=True,
                                   snapshot_identity=self.snapshot_identity)

    def recover_anchored_snapshot(self, trust_anchor, envelopes, wires, manifests, data, torn_containers,
                                  *, admitted_prefix=(), required_anchors=(), unopened):
        if not manifests:
            return False
        anchors = {envelope["anchor"] for envelope in envelopes}
        anchors = anchors if trust_anchor is None else anchors.intersection({trust_anchor})
        if not anchors:
            return False
        keys = {epoch: derive_key(INDEX_KEY, key) for epoch, key in self.epoch_keys.items()}
        segments = {}
        for position, (_, wire) in wires.items():
            try:
                source = open_core_segment(wire, keys, anchor_evidence_only=True)
            except ResourceLimitError:
                raise
            except FormatError:
                continue
            require(source.vault_id == self.vault_id, "suffix source belongs to another vault")
            segments[position] = source
        completed = []
        local_genesis = self.genesis
        for anchor in sorted(anchors):
            self.genesis = anchor
            register_genesis_anchor(anchor[2], anchor[1])
            found = find_anchored_checkpoint(self, manifests, data, segments)
            if found is not None:
                identities = [proof["identity"] for proof in found[1][4]]
                if (identities[:len(admitted_prefix)] == list(admitted_prefix)
                        and set(required_anchors).issubset(identities)):
                    completed.append((anchor, found))
        self.genesis = local_genesis
        if not completed:
            return False
        require(len(completed) == 1, "recovery envelopes identify conflicting anchored vault histories")
        self.genesis, (candidate, snapshot, suffix, pending, manifest) = completed[0]
        (pages, heads_by_file, compacted, used, chain,
         retained, released_from_bitmap, compacted_packs, surviving_versions) = snapshot
        self.retained_manifest_sources[candidate["identity"]] = retained
        self.compacted_packs = set(compacted_packs)
        candidates = {anchor["identity"]: anchor for anchor in chain}
        self.admitted_anchors = [anchor["identity"] for anchor in chain]
        self.select_snapshot(chain)
        check_stop_notices(self.stop_notices, self.admitted_anchors, self.notice_voters,
                           self.notice_upgrades, skip_nonvoter=True,
                           snapshot_identity=self.snapshot_identity)
        self.verify_archive_stop_notices(self.genesis, envelopes, manifests, data)
        # The checkpoint already contains the whole cut. Keep the suffix as
        # proof evidence without projecting any of it into the snapshot.
        self.anchor_evidence = dict(suffix)
        self.accepted = {} if self.snapshot_identity is not None else suffix
        _, originals = checkpoint_suffix_authority(self, manifest, data, self.accepted)
        closures = {}
        closed_positions = {}
        for height, anchor in enumerate(chain):
            _, _, authority = anchor_archived_cut_facts(self, anchor, originals)

            def validate_dormancy(event, closed):
                value = event.value
                deadline = value.uint(2) + value.uint(4)
                if value.uint(3) < deadline:
                    require(self.blocked_dormancy_source(closed, closed_positions),
                            "early dormancy store evidence is unavailable")

            for author, position in anchor_dormant_positions(
                    authority, anchor["frontier"], originals=originals, validate=validate_dormancy).items():
                closures.setdefault(author, []).append((height, position))
                closed_positions[author] = position
        self.closed_positions = closed_positions
        self.filter_anchored_suffix(candidates, closures, torn_containers, authority.cutoffs)
        validate_checkpoint_suffix_bases(self, self.accepted, chain)
        authority, _ = checkpoint_suffix_authority(self, manifest, data, self.accepted)
        self.bind_recovery_identity(authority)
        require(any(authority.valid_recovery_envelope(envelope) for envelope in envelopes),
                "no recovery envelope has an eligible anchored publisher")
        self.members, self.revoked = set(authority.members), dict(authority.cutoffs)
        self.checkpoint_versions, locators = checkpoint_replay_inputs(self, pages, compacted, authority)
        limits = {author: sequence for author, sequence, _ in candidate["frontier"]}
        heads_ids = {}
        for file_id, versions_list in heads_by_file.items():
            authorized_ids = [version.id for version in versions_list
                              if authority.can_write_at(version.device, version.seq)]
            if authorized_ids:
                heads_ids[file_id] = authorized_ids
        self.anchor_compaction = (limits, heads_ids, compacted, frozenset(self.checkpoint_versions))
        self.manifest_cut_references = {author: identity for author, _, identity in candidate["frontier"]}
        released_metadata = set()
        self.cas.compacted_paths = frozenset(
            pack_id_object_path(pack, self.sequence_shard_digits) for pack in self.compacted_packs)
        self.released_paths = (
            set(released_from_bitmap)
            | self.cas.compacted_paths
            | self.verify_reclamation_plans(
                candidates, data, used, anchor_chain=self.admitted_anchors,
                archived_records=checkpoint_reclamation_records(pages, authority, checkpoint_index_keys(self)),
                authority=authority, released_metadata=released_metadata,
                allow_pruned_history=True)
        )
        snapshot_inputs = self.checkpoint_versions, locators
        while True:
            self.versions, locators, malformed = project_store_version_records(
                self, self.accepted, authority, snapshot=snapshot_inputs)
            if malformed is None:
                break
            device, seq, error = malformed
            require(isinstance(error, MissingManifestPage), "malformed signed record in anchored suffix")
            defer_store_manifest_source(self, device, seq)
            authority, _ = checkpoint_suffix_authority(self, manifest, data, self.accepted)
        self.members, self.revoked = set(authority.members), dict(authority.cutoffs)
        self.report_pending_sources(unopened, pending, anchored=True)
        self.verify_epoch_chain_bundles(authority)
        self.cas.released_paths = self.released_paths
        seen_pack_slots = {pack[:40]: pack for pack in self.compacted_packs}
        for owner, locator in locators:
            pack_id = pack_locator_identity(locator, owner)
            slot_key = pack_id[:40]
            prior_pack = seen_pack_slots.get(slot_key)
            require(prior_pack is None or prior_pack == pack_id,
                    "conflicting pack locator for author slot")
            seen_pack_slots[slot_key] = pack_id
            self.cas.add_locator(locator, owner)
        self.build_view()
        if self.snapshot_identity is not None:
            self.report_snapshot(candidate)
        return True

    def filter_anchored_suffix(self, anchor_candidates, closures, torn_containers, cutoffs=None):
        """Drop closed tails, invalid returns and dependent originals from the view."""
        for name, author, last in torn_containers:
            if not any(closed[1] <= last for _, closed in closures.get(author, [])):
                self.partial_reasons.append("sealed container tear has no earlier closed position: " + name)
        valid_returns = {}
        invalid_returns = set()
        for position, source in self.accepted.items():
            if not source.records or not Message(source.records[0]).has(20):
                continue
            base = source.base_anchor
            matches = [(height, closed) for height, closed in closures.get(source.device, [])
                       if source.seq == closed[1] + 1 and source.prev == closed[2]]
            if base not in self.admitted_anchors or not matches:
                invalid_returns.add(position)
                continue
            base_height = self.admitted_anchors.index(base)
            past = {author: (seq, identity) for author, seq, identity in source.author_list}
            if (not any(height <= base_height for height, _ in matches)
                    or not all(author in past and (past[author][0] > seq or past[author] == (seq, identity))
                               for author, seq, identity in anchor_candidates[base]["frontier"])):
                invalid_returns.add(position)
                continue
            valid_returns[source.device] = source.seq
        if invalid_returns:
            self.partial_reasons.append("member return is not supported by an admitted anchor")
        invalid_bases = set()
        for position, source in self.accepted.items():
            if source.base_anchor in (b"", self.genesis[2]):
                continue
            if source.base_anchor not in self.admitted_anchors:
                invalid_bases.add(position)
                continue
            past = {author: (seq, identity) for author, seq, identity in source.author_list}
            if not all(author in past and (past[author][0] > seq or past[author] == (seq, identity))
                       for author, seq, identity in anchor_candidates[source.base_anchor]["frontier"]):
                invalid_bases.add(position)
        if invalid_bases:
            self.partial_reasons.append("segment base is not admitted or omits its anchor history")
        excluded = {position for position in self.accepted
                    if position in invalid_returns or position in invalid_bases or (position[0] in self.closed_positions
                    and position[1] > self.closed_positions[position[0]][1]
                    and valid_returns.get(position[0]) != self.closed_positions[position[0]][1] + 1)}
        if cutoffs:
            excluded.update((device, seq) for device, seq in self.accepted
                            if device in cutoffs and seq > cutoffs[device])
        while True:
            dependents = set()
            for position, source in self.accepted.items():
                references = list(source.author_list)
                if source.seq > 1:
                    references.append((source.device, source.seq - 1, source.prev))
                if any((author, seq) in excluded for author, seq, _ in references):
                    dependents.add(position)
            new = dependents - excluded
            if not new:
                break
            excluded.update(new)
        self.accepted = {position: source for position, source in self.accepted.items()
                         if position not in excluded}
        global ACCEPTED_SEGMENTS
        ACCEPTED_SEGMENTS = set(self.accepted)

    def blocked_dormancy_source(self, position, closed_positions):
        device, sequence, identity = position
        keys = {epoch: derive_key(INDEX_KEY, key) for epoch, key in self.epoch_keys.items()}

        def originals(author, seq):
            point = (author, seq)
            default = self.original_source_wires.get(point)
            for _, wire in self.original_source_alternatives.get(point, [default] if default else []):
                try:
                    source = open_core_segment(wire, keys, anchor_evidence_only=True)
                    if (source.device, source.seq, source.vault_id) == (author, seq, self.vault_id):
                        yield source
                except FormatError:
                    continue

        for successor in originals(device, sequence + 1):
            if (successor.prev != identity or successor.batch is not None and successor.batch[0] != 1
                    or successor.records and Message(successor.records[0]).has(20)):
                continue
            for author, seq, digest_value in successor.author_list:
                closed = closed_positions.get(author)
                if author == device or closed is None or seq <= closed[1]:
                    continue
                while seq > closed[1]:
                    exact = next((source for source in originals(author, seq)
                                  if source.identity == digest_value), None)
                    if exact is None:
                        break
                    if seq == closed[1] + 1:
                        if (exact.prev == closed[2]
                                and not (exact.records and Message(exact.records[0]).has(20))):
                            return True
                        break
                    digest_value = exact.prev
                    seq -= 1
        return False

    def verify_reclamation_plans(self, anchor_candidates, checkpoint_data, expected_checkpoint_data,
                                 anchor_chain=None, archived_records=(),
                                 authority=None, released_metadata=None,
                                 allow_pruned_history=False):
        """The pack objects that the accepted plans of the admitted anchors let go."""
        plans = {}
        if authority is None:
            authority = CoreStoreAuthority(self)
        suffix_records = (raw for source in self.accepted.values()
                          if authority.can_write_at(source.device, source.seq)
                          for raw in source.records)
        for records in (archived_records, suffix_records):
            for raw in records:
                body = Message(raw)
                if not body.has(115):
                    continue
                try:
                    plan = parse_reclamation_plan(body.bytes(115))
                except FormatError as error:
                    self.partial_reasons.append("malformed reclamation plan record: %s" % error)
                    continue
                plans.setdefault(plan["identity"], plan)
        key_for = lambda epoch: (derive_key(INDEX_KEY, self.epoch_keys[epoch]) if epoch in self.epoch_keys else None)
        verified = {}
        for identity, plan in plans.items():
            used = set()
            try:
                superseded = []
                survivors = set()
                packs = verify_reclamation_pages(
                    plan, self.vault_id, checkpoint_data, key_for, self.hash_shard_chars,
                    used, superseded, survivors)
                packed_bytes = sum(struct.unpack(">I", pack[76:80])[0] for pack in packs)
                superseded_bytes = sum(ref[-1] for _, ref in superseded)
                require(len(packs) + len(superseded) == plan["delete_count"]
                        and packed_bytes + superseded_bytes == plan["delete_bytes"],
                        "plan pages differ from the counts of the plan")
            except KeyError:
                self.partial_reasons.append("reclamation plan %s: a page is missing" % identity.hex())
                expected_checkpoint_data.update(used.intersection(checkpoint_data))
                continue
            except FormatError as error:
                self.partial_reasons.append("reclamation plan %s: %s" % (identity.hex(), error))
                expected_checkpoint_data.update(used.intersection(checkpoint_data))
                continue
            expected_checkpoint_data.update(used.intersection(checkpoint_data))
            verified[identity] = (
                set(packs),
                [pack_id_object_path(pack, self.sequence_shard_digits) for pack in packs],
                survivors,
                superseded,
            )
        released = set()
        for anchor in self.admitted_anchors if anchor_chain is None else anchor_chain:
            candidate = anchor_candidates[anchor]
            store_deletes = {}
            all_deletes = set()
            all_survivors = set()
            for identity, verdict, _ in candidate["plans"]:
                if verdict != 1:
                    continue
                plan = plans.get(identity)
                if plan is not None and plan["previous_anchor"] != candidate["previous_anchor"]:
                    if anchor_chain is not None:
                        raise MissingReclamationProof("predecessor reclamation plan is missing or invalid")
                    continue
                if plan is None or identity not in verified:
                    if allow_pruned_history:
                        continue
                    if anchor_chain is not None:
                        raise MissingReclamationProof("predecessor reclamation plan is missing or invalid")
                    if identity not in plans:
                        self.partial_reasons.append("accepted reclamation plan %s has no record" % identity.hex())
                    continue
                pack_ids, pack_paths, survivor_ids, superseded = verified[identity]
                per_store = store_deletes.setdefault(plan["store"], set())
                require(pack_ids.isdisjoint(per_store),
                        "accepted reclamation plans duplicate a pack deletion in the same store")
                require(pack_ids.isdisjoint(all_survivors) and survivor_ids.isdisjoint(all_deletes),
                        "accepted reclamation plans have conflicting deletes and survivors across stores")
                per_store.update(pack_ids)
                all_deletes.update(pack_ids)
                all_survivors.update(survivor_ids)
                released.update(pack_paths)
                if released_metadata is not None:
                    for kind, ref in superseded:
                        if kind == "checkpoint-data":
                            released_metadata.add(_checkpoint_data_name(
                                ref[0], ref[1], self.hash_shard_chars))
        return released

    def version_index_expired(self, version):
        """Deterministic signed-index expiration for head selection (FORMAT.md §7.2):
        true iff a unit has pack locations outside compacted_packs_pages AND every one
        of those is released. NEVER inspects physical files."""
        if version.content is None:
            return False
        try:
            units = version.content.units
        except MissingManifestPage:
            return False
        return any(self.cas.unit_index_expired(unit.id) for unit in units)

    def version_expired(self, version):
        """FORMAT.md §5.4: whether a unit of the version has expired physically.
        Never used to choose the shown version."""
        if version.content is None:
            return False
        try:
            units = version.content.units
        except MissingManifestPage:
            return False
        return any(self.cas.unit_expired(unit.id) for unit in units)

    def read_unit(self, body, unit):
        return Vault.read_unit(self, body, unit)

    iter_content = Vault.iter_content
    read = Vault.read

    def inspect_anchor_links(self, identities):
        """Verify link evidence without admitting anchors into the recovered view."""
        class EvidenceStore:
            pass
        evidence = EvidenceStore()
        evidence.vault_id, evidence.genesis = self.vault_id, self.genesis
        evidence.genesis_epoch = self.genesis_epoch
        evidence.master_key = self.master_key
        evidence.accepted, evidence.self_admission = self.anchor_evidence, self.self_admission
        evidence.blocked_dormancy_source = self.blocked_dormancy_source
        return verify_store_anchor_links(evidence, identities)

    def discover_epoch_chain(self, value):
        epoch = digest(value.message(1))
        recipient, _ = optional_recovery_authority(value, 16, 17)
        if epoch not in self.epoch_keys and recipient == self.recipient and value.has(18):
            try:
                key = open_sealed_box(self.recovery_key, value.message(18).original,
                                      EPOCH_RECOVERY_WRAP_AAD, epoch_context(self.vault_id, epoch))
                self.add_epoch_key(epoch, key)
            except FormatError:
                pass
        if epoch not in self.epoch_keys or not valid_epoch_chain(value, epoch, self.genesis_epoch):
            return
        try:
            keys = open_epoch_chain(value, self.vault_id, epoch, self.epoch_keys[epoch],
                                    self.genesis_epoch)
            require(all(self.epoch_keys.get(identity, key) == key for identity, key in keys.items()),
                    "conflicting epoch chain key")
        except FormatError:
            pass
        else:
            self.epoch_keys.update(keys)

    def verify_epoch_chain_bundles(self, authority):
        openings = {}
        for event in authority.order:
            if event.tag == 32 and authority.accepts_epoch_keys(event):
                epoch = digest(event.value.message(1))
                openings.setdefault(epoch, []).append(event.value)
        pending = list(self.epoch_keys)
        while pending:
            epoch = pending.pop()
            key = self.epoch_keys[epoch]
            for value in openings.pop(epoch, ()):
                try:
                    keys = open_epoch_chain(value, self.vault_id, epoch, key, self.genesis_epoch)
                    require(all(self.epoch_keys.get(identity, secret) == secret
                                for identity, secret in keys.items()), "conflicting epoch chain key")
                except FormatError as error:
                    self.partial_reasons.append(f"unusable epoch chain bundle {epoch.hex()}: {error}")
                else:
                    pending.extend(identity for identity in keys if identity not in self.epoch_keys)
                    self.epoch_keys.update(keys)
        allowed = authority.epochs.keys() | authority.historical_key_epochs()
        self.epoch_keys = {identity: key for identity, key in self.epoch_keys.items()
                           if identity in allowed}

    def add_keys(self, sealed, epoch, prefix):
        plaintext = open_sealed_box(
            self.recovery_key, sealed, RECOVERY_BUNDLE_AAD, prefix + recovery_bundle_context(epoch))
        bundle = validate_protobuf_profile("EpochKeyBundle", plaintext)
        require(bundle.has(1), "empty recovered epoch bundle")
        previous = None
        for material in bundle.repeated_messages(1):
            validate_protobuf_profile("EpochKeyMaterial", material.original)
            identity, key = digest(material.message(1)), material.bytes(2)
            require(previous is None or previous < identity, "epoch bundle is not sorted and unique")
            self.add_epoch_key(identity, key)
            previous = identity

    def add_epoch_key(self, identity, key):
        require(len(key) == 32 and derive_key(EPOCH_IDENTITY, key) == identity,
                "invalid recovered epoch key")
        require(identity not in self.epoch_keys or self.epoch_keys[identity] == key, "conflicting epoch keys")
        self.epoch_keys[identity] = key

    def self_admission(self, member, segment, verifier=None):
        if segment.seq != 1 or device_id_bytes(member.bytes(1)) != segment.device or not member.has(16):
            return False
        proof = member.message(16)
        validate_protobuf_profile("SignedBytes", proof.original)
        epoch = digest(member.message(10))
        if verifier is None:
            verifier = self.recovery_verifiers.get(epoch)
        require(verifier is not None and ed25519_key(proof.message(3)) == verifier,
                "untrusted recovery enrollment signer")
        signature = proof.message(2)
        require(signature.uint(1) == 1, "invalid recovery enrollment signature algorithm")
        ed25519_verify(verifier, signature.bytes(2),
                       RECOVERY_ENROLLMENT.encode() + b"\x00" + proof.bytes(1))
        body = validate_protobuf_profile("RecoveryEnrollmentBody", proof.bytes(1))
        member_schemes = _normalized_content_scheme_set(member, 9)
        body_schemes = _normalized_content_scheme_set(body, 9)
        require(body.bytes(1) == self.vault_id
                and device_id_bytes(body.bytes(2)) == segment.device
                and recipient_key(body.message(3)) == recipient_key(member.message(3))
                and body.uint(4) == member.uint(4)
                and body.uint(5) == member.uint(5)
                and body.text(6) == member.text(6)
                and body.text(7) == member.text(7)
                and body.uint(8) == member.uint(8)
                and body_schemes == member_schemes
                and digest(body.message(10)) == epoch,
                "recovery enrollment body differs from member")
        return True

    def happened_before(self, earlier, later):
        def frontier():
            segment = self.accepted.get((later.device, later.seq))
            return (segment.author_list if segment is not None
                    else self.checkpoint_carrier(later).checkpoint_frontier)
        return precedes(earlier, later, frontier)

    def build_view(self):
        anchor = getattr(self, "anchor_compaction", None)
        compacted = anchor[2] if anchor is not None else {}
        has_checkpoint = hasattr(self, "checkpoint_versions") and anchor is not None
        verified_ancestors = set(self.checkpoint_versions) if has_checkpoint else set()
        verified_heads = set()
        if has_checkpoint:
            for head_entry in anchor[1].values():
                if isinstance(head_entry, (list, tuple, set, frozenset)):
                    verified_heads.update(head_entry)
                else:
                    verified_heads.add(head_entry)
        candidate_versions = [v for v in self.versions.values() if v.id not in compacted]
        selected = select_identity_versions(
            candidate_versions,
            verified_heads=verified_heads,
            verified_ancestors=verified_ancestors,
            compacted=compacted,
        )
        if has_checkpoint:
            suffix_ids = selected.keys() - verified_ancestors
            superseded_by_suffix = {parent for vid in suffix_ids for parent in selected[vid].parents}
            head_ids = (verified_heads | suffix_ids) - superseded_by_suffix
            heads = {}
            for vid in head_ids:
                version = selected[vid]
                heads.setdefault(version.file_id, []).append(version)
        else:
            parents = {parent for version in selected.values() for parent in version.parents}
            heads = {}
            for version in selected.values():
                if version.id not in parents:
                    heads.setdefault(version.file_id, []).append(version)
        self.groups = {1: {}, 2: {}}
        self.objects = []

        def ancestor_in(file_id, identity):
            if identity in compacted:
                return None
            version = selected.get(identity)
            require(version is not None, "a version ancestor is missing")
            return version if version.file_id == file_id else None

        for file_id, candidates in heads.items():
            _, _, version, path = present_heads(
                candidates, self.happened_before, self.version_index_expired,
                lambda identity: ancestor_in(file_id, identity))
            if not version.is_tombstone:
                if version.namespace_kind == 2:
                    self.objects.append(version)
                else:
                    self.groups[2 if version.is_directory else 1].setdefault(path, []).append(version)

    def namespace(self, kind):
        return self.groups[kind]

    def checkpoint_carrier(self, version):
        original = getattr(self, "checkpoint_versions", {}).get(version.id)
        require(original is not None and comparison_position(original) == comparison_position(version)
                and original.original_record == version.original_record and original.epoch == version.epoch
                and original.time_ms == version.time_ms, "checkpoint version carrier differs")
        return original

    def verify_carrier(self, version):
        segment = self.accepted.get((version.device, version.seq))
        if segment is None:
            self.checkpoint_carrier(version)
        else:
            require(segment.records[version.ordinal] == version.original_record, "version carrier differs")

    def current_objects(self):
        return sorted(self.objects, key=lambda version: version.file_id)

    def local_entries(self):
        return []

    current_files = Vault.current_files
    current_directories = Vault.current_directories


def command_export_store(arguments):
    anchor = None
    if arguments.trust_anchor:
        with open(arguments.trust_anchor, "rb") as handle:
            anchor = parse_init_info_trust_anchor(handle.read(65537))
    key = parse_recovery_key(read_secret("CIPHERFS_RECOVERY_KEY_SECRET", "Recovery key: "))
    try:
        selected = getattr(arguments, "recovery_anchor", None)
        if selected is not None:
            require(len(selected) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in selected),
                    "recovery anchor must contain 64 hex digits")
            selected = bytes.fromhex(selected)
        store = Store(arguments.store, key, anchor, recovery_anchor=selected,
                      allow_pre_upgrade_snapshot=getattr(arguments, "allow_pre_upgrade_snapshot", False))
    except RecoveryPartial as error:
        require(not os.path.lexists(arguments.target), "the export target must not exist")
        os.makedirs(arguments.target, mode=0o700)
        report = os.path.join(arguments.target, "missing.json")
        with open(report, "x", encoding="utf-8") as output:
            json.dump({"partial_reasons": [str(error)], "missing_paths": []}, output, sort_keys=True)
            output.write("\n")
        print("partial recovery: " + str(error), file=sys.stderr)
        return 3
    store.cas.remember_pack_reads = False
    return write_export(arguments.target, store.current_files(), store.current_directories(),
                        store.iter_content, store.verify_carrier, store.current_objects(), store.partial_reasons,
                        store.cas.unreadable_packs, store.cas.unsupported_schemes)


def command_verify_store(arguments):
    anchor = None
    if arguments.trust_anchor:
        with open(arguments.trust_anchor, "rb") as handle:
            anchor = parse_init_info_trust_anchor(handle.read(65537))
    key = parse_recovery_key(read_secret("CIPHERFS_RECOVERY_KEY_SECRET", "Recovery key: "))
    store = Store(arguments.store, key, anchor, verify_store=True)
    require(not store.partial_reasons, "store history is incomplete")
    print("store verified")


def command_check_vectors(arguments):
    from_directory = arguments.directory
    with open(os.path.join(from_directory, "manifest.json"), "rb") as handle:
        manifest = json.load(handle)
    if "format_revision" in manifest:
        require(manifest["format_revision"] == 1, "unsupported vector manifest format_revision")
    checker = VectorChecker(from_directory)
    for check in manifest["checks"]:
        checker.run(check)
    unused = sorted(set(os.listdir(from_directory)) - checker.used - {"manifest.json"})
    require(not unused, "vector files without a check: %s" % ", ".join(unused))
    print("%d vector checks passed" % len(manifest["checks"]))
    return 0


# ---------------------------------------------------------- 12. Vector checks


def unhex(text):
    return bytes.fromhex(text)


class _VectorUnit:
    def __init__(self, unit_id, plain_length):
        self.id = unit_id
        self.plain_length = plain_length


def _vector_encryption(value):
    if value is None:
        return None
    return value["scheme"], unhex(value["epoch"]), unhex(value["subtree"])


def verify_content_frames(check):
    """6.8: each scheme-2 case opens, or fails at its stated layer after the
    AEAD passes, and a good copy of the same unit then still opens. Returns
    {case name: "open" or "refuse"}."""
    master, local = unhex(check["master_key"]), unhex(check["local_key"])
    epoch_keys = {derive_key(EPOCH_IDENTITY, unhex(key)): unhex(key) for key in check["epoch_keys"]}
    vault_id = unhex(check["vault_id"])
    results, groups = {}, set()
    for case in check["cases"]:
        name, layer = case["name"], case["layer"]
        groups.add(case["group"])
        scheme, epoch, subtree = _vector_encryption(case["sealed"])
        stated = _vector_encryption(case["stated"])
        unit = _VectorUnit(unhex(case["unit_id"]), case["plain_length"])
        names = [unit_names(master, subtree), local_unit_names(local, subtree)]
        expected = unhex(case["plaintext_blake3"])
        ciphertext = unhex(case["ciphertext"])
        key = unit_key(epoch_keys[epoch], subtree, unit.id, scheme)
        aad = unit_aad(vault_id, subtree, epoch, unit.id, scheme)
        require(key == unhex(case["unit_key"]) and aad == unhex(case["unit_aad"]),
                "%s: unit key or AAD differs" % name)
        opened = open_unit(unit, ciphertext, epoch_keys, vault_id, subtree, names, stated)
        if layer == "open":
            require(opened is not None and blake3_hash(opened) == expected, "%s: does not open" % name)
            results[name] = "open"
            continue
        require(opened is None, "%s: opened" % name)
        if layer != "stated":
            require(open_unit(unit, ciphertext, epoch_keys, vault_id, subtree, names) is None,
                    "%s: opened without a stated encryption" % name)
        # The targeted check fails, after the AEAD passes.
        encoded = aead_open(AEAD_XCHACHA20POLY1305, key, ciphertext[:24], ciphertext[24:], aad)
        if layer == "header":
            require(_fails(lambda: check_zstd_frame(encoded, unit.plain_length)),
                    "%s: header passes" % name)
        elif layer == "frame":
            check_zstd_frame(encoded, unit.plain_length)
            require(_fails(lambda: decode_zstd_unit(encoded, unit.plain_length)),
                    "%s: frame decodes" % name)
        elif layer == "identity":
            require(blake3_hash(decode_zstd_unit(encoded, unit.plain_length)) != expected,
                    "%s: decodes to the unit" % name)
        else:
            require(layer == "stated" and open_unit(unit, ciphertext, epoch_keys, vault_id, subtree,
                                                    names, (scheme, epoch, subtree)) is not None,
                    "%s: unknown layer or the sealed encryption does not open" % name)
        good = open_unit(unit, unhex(case["good_ciphertext"]), epoch_keys, vault_id, subtree, names)
        require(good is not None and blake3_hash(good) == expected, "%s: good copy does not open" % name)
        results[name] = "refuse"
    require(groups == {"success", "combination", "frame-header", "frame-body"}, "content frame groups differ")
    require(check["smallest_compressible_bytes"] > 1, "smallest compressible sample is missing")
    return results


def _fails(action):
    try:
        action()
    except FormatError:
        return True
    return False


def verify_mixed_packs(check):
    """6.8: one version reads to the same bytes from each pack, whatever
    scheme each pack stored a unit under. Returns the schemes read."""
    master, epoch_key = unhex(check["master_key"]), unhex(check["epoch_key"])
    epoch, vault_id, subtree = derive_key(EPOCH_IDENTITY, epoch_key), unhex(check["vault_id"]), bytes(16)
    names = [unit_names(master, subtree)]
    schemes = []
    for pack in check["packs"]:
        data, output = unhex(pack["bytes"]), b""
        for entry in pack["units"]:
            unit = _VectorUnit(unhex(entry["unit_id"]), entry["plain_length"])
            packed = data[entry["offset"]:entry["offset"] + entry["length"]]
            plaintext = open_unit(unit, packed, {epoch: epoch_key}, vault_id, subtree, names,
                                  (entry["scheme"], epoch, subtree))
            require(plaintext is not None, "mixed pack unit does not open")
            schemes.append(entry["scheme"])
            output += plaintext
        require(blake3_hash(output) == unhex(check["plaintext_blake3"]), "mixed pack content differs")
    require(sorted(set(schemes)) == [1, 2], "mixed packs do not mix schemes")
    return schemes


class VectorChecker:
    """Each check names one FORMAT.md step and recomputes its expected output."""

    def __init__(self, directory):
        self.directory = directory
        self.used = set()

    def check_content_frames(self, check):
        verify_content_frames(check)

    def check_content_mixed_packs(self, check):
        verify_mixed_packs(check)

    def check_local_pending(self, check):
        record, state = Message(unhex(check["record"])), Message(unhex(check["state"]))
        validate_protobuf_profile("LocalPendingRecord", record.original)
        require(record.bytes(1) == unhex(check["original_record"]) and record.uint(2) == 1000,
                "pending original vector differs")
        original = validate_protobuf_profile("IndexRecordBody", record.bytes(1))
        if original.has(1):
            require(derive_key(VERSION_ID, original.bytes(1)) == unhex(check["version_id"]),
                    "pending version identity differs")
        elif original.has(2):
            locator = original.message(2)
            require(locator.uint(3) == check.get("pack_length_bytes", locator.uint(3)),
                    "pending pack length differs")
        else:
            raise FormatError("unexpected pending record variant")
        require(state.uint(9) == check["referenced_content_bytes"], "pending byte budget differs")
        require(state.fixed64(1) == 128 and state.fixed64(2) == 128 and state.uint(3) == 9
                and state.uint(5) == 1
                and state.uint(7) == 1000 and state.uint(8) == 1000
                and state.uint(9) == pending_body_content_bytes(record.bytes(1)), "pending state vector differs")
        require(state.uint(6) == pending_index_record_length(len(record.bytes(1)), record.uint(2)),
                "pending envelope length differs")

    def check_local_policy_candidate_cursor(self, check):
        file = unhex(check["file_id"])
        value = Message(unhex(check["file_cursor"]))
        expected_cursor = (b"policy-candidate-version/v1/" + file
                           + bytes(byte ^ 255 for byte in struct.pack(">Q", check["oldest_time_epoch_ms"]))
                           + bytes(byte ^ 255 for byte in unhex(check["version_id"])))
        require(len(file) == 16 and value.bytes(3) == expected_cursor, "policy candidate cursor vector differs")
        for field, name in ((1, "oldest_time_epoch_ms"), (2, "next_due_epoch_ms"),
                            (4, "kept_version_count"), (5, "next_future_epoch_ms"), (6, "queue_position")):
            require(value.uint(field) == check[name], "policy candidate scalar vector differs")
        require(value.has(2) and value.has(5), "policy candidate optional deadline vector differs")
        require(Message(unhex(check["sweep_cursor"])).bytes(1) == file, "policy candidate sweep vector differs")

    def file(self, name):
        self.used.add(name)
        with open(os.path.join(self.directory, name), "rb") as handle:
            return handle.read()

    def run(self, check):
        method = getattr(self, "check_" + check["kind"].replace("-", "_"), None)
        require(method is not None, "unknown vector kind %s" % check["kind"])
        try:
            method(check)
        except FormatError as error:
            raise FormatError("vector %s: %s" % (check["name"], error))

    def check_object_identity(self, check):
        master = unhex(check["synthetic_master_key_hex"])
        require(derive_key(OBJECT_IDENTITY, master) == unhex(check["derived_identity_key_hex"]),
                "object identity key derivation differs")
        for sample in check["samples"]:
            raw_key = unhex(sample["key_hex"])
            ns_kind = sample["namespace_kind"]
            entry_kind = sample.get("entry_kind", 1)
            require(ns_kind in (1, 2) and entry_kind in (1, 2), "unknown namespace or entry kind")
            if ns_kind == 1:
                require(len(raw_key) == 16, "invalid path creation token vector")
            preimage = FILE_ID.encode() + b"\x00" + bytes([ns_kind, entry_kind]) + raw_key
            require(preimage == unhex(sample["file_id_preimage_hex"]), "object identity preimage differs")
            require(object_file_id(master, ns_kind, entry_kind, raw_key) == unhex(sample["file_id_hex"]),
                    "object identity vector differs")

    def check_identity_roots(self, check):
        master = unhex(check["synthetic_master_key_hex"])
        for sample in check["samples"]:
            inputs = []
            for row in sample["inputs"]:
                version = StoredVersion(Message(unhex(row["input_hex"])), master_key=master)
                require(object_file_id(master, version.namespace_kind, version.entry_kind,
                                       version.object_key) == version.file_id,
                        "identity root vector FileId differs")
                if row["source_eligible"]:
                    inputs.append(version)
            actual = sorted(identity.hex() for identity in select_identity_versions(inputs))
            require(actual == sample["selected_version_ids_hex"], "identity root vector selection differs")

    def check_shown_presentation(self, check):
        master = unhex(check["synthetic_master_key_hex"])
        for case in check["cases"]:
            try:
                self.shown_presentation(case, master)
            except FormatError as error:
                raise FormatError("%s: %s" % (case["name"], error))

    def shown_presentation(self, case, master):
        versions, names, pasts = {}, {}, {}
        for row in case["versions"]:
            version = StoredVersion(Message(unhex(row["input_hex"])), master_key=master)
            require(version.id == unhex(row["version_id_hex"]), "version identity differs")
            if version.content is not None:
                version.content._reader = None  # The row holds its own unit list.
            versions[version.id], names[row["name"]] = version, version
            pasts[version.id] = [(unhex(author), seq) for author, seq in row["complete_past"]]
        labels = {version.id: name for name, version in names.items()}
        locations = {}
        for row in case["locations"]:
            locations.setdefault(unhex(row["unit_id_hex"]), []).append(
                None if row["compacted"] else row["released"])
        compacted = {names[name].id for name in case["compacted_versions"]}

        def happened_before(earlier, later):
            return precedes(earlier, later, lambda: pasts[later.id])

        def expired(version):
            return version.content is not None and any(
                locations_expired(locations.get(unit.id, [])) for unit in version.content.units)

        at_path = {}
        for file in case["files"]:
            heads = [names[name] for name in file["heads"]]
            require(sorted(labels[head.id] for head in heads if expired(head))
                    == sorted(file["index_expired"]), "index expiration differs")

            def ancestor(identity, file_id=heads[0].file_id):
                version = versions[identity]
                return None if identity in compacted or version.file_id != file_id else version

            for order in (heads, heads[::-1]):
                winner, base, shown, path = present_heads(order, happened_before, expired, ancestor)
                require((labels[winner.id], base and labels[base.id], labels[shown.id], path,
                         shown.is_tombstone)
                        == (file["selected"], file["base"], file["content_version"], file["path"],
                            file["deleted"]), "merged presentation differs")
            if not shown.is_tombstone:
                at_path.setdefault(path, []).append(shown)
        for path, name in case["shown_at_path"].items():
            for order in (at_path[path], at_path[path][::-1]):
                require(labels[select_current(order, happened_before, expired).id] == name,
                        "the file shown at a path differs")

    def check_closed_past(self, check):
        """6.1: judge each segment against the stated parents and admitted cuts."""
        devices = {name: unhex(value) for name, value in check["devices"].items()}
        points = {name: (devices[row["author"]], row["sequence"], unhex(row["hash_hex"]))
                  for name, row in check["positions"].items()}
        counts = check["permission_sequences"]

        def past(names):
            return sorted(points[name] for name in names)

        def tip(name):
            author, seq, identity = points[name]
            return author, counts[name], seq, identity

        def tips(names):
            return tuple(sorted(tip(name) for name in names))

        def previous(row):
            name = row["previous_permission"]
            return None if name is None else tip(name)

        genesis = unhex(check["genesis_hash_hex"])
        register_genesis_anchor(genesis)
        anchors = {}
        for name, row in check["anchors"].items():
            wire = unhex(row["candidate_hex"])
            anchors[name] = parse_signed_candidate(wire)
        for name, row in check["anchors"].items():
            cut, known = anchor_cut(anchors[name]["identity"])
            require(cut == past(row["cut"]) and known == list(tips(row["permission_tips"])),
                    "anchor %s has another cut" % name)
        segments = {}
        for name, row in check["segments"].items():
            segment = Segment()
            segment.device, segment.seq, segment.identity = points[name]
            own = previous(row)
            segment.carries_authority = name in counts
            segment.author_list = past(row["complete_past"])
            segment.authority_context = ((0 if own is None else own[1]) + segment.carries_authority,
                                         own, tips(row["permission_dependencies"]))
            validate_authority_context(points[name], segment.authority_context,
                                       segment.carries_authority, segment.author_list)
            require(authority_after(points[name], segment.authority_context, segment.carries_authority)
                    == list(tips(row["permission_tips_after"])), "segment %s knows other tips" % name)
            segments[name] = segment
        for case in check["cases"]:
            segment, own = Segment(), previous(case)
            segment.device, before, segment.prev = points[case["predecessor"]]
            segment.seq, segment.identity, segment.records = before + 1, bytes(32), []
            segment.base_anchor = genesis if case["base"] == "genesis" else anchors[case["base"]]["identity"]
            segment.listed, segment.carries_authority = past(case["author_list"]), False
            segment.authority_listed = (0 if own is None else own[1], own,
                                        tips(case["permission_dependencies"]))
            cut, earlier = None, None
            if case["admitted_anchors"]:
                chain = [anchors[name] for name in case["admitted_anchors"]]
                require([row["previous_anchor"] for row in chain]
                        == [row["identity"] for row in chain[1:]] + [genesis],
                        "%s: admitted anchors are not a chain" % case["name"])
                cut = {author: (seq, value) for author, seq, value in anchor_cut(chain[0]["identity"])[0]}
                earlier = earlier_anchor_tips(chain[0]["previous_anchor"])
            accepted = {points[name][:2]: segments[name] for name in case["held"]}
            missing, conflicting = replay_source_dependencies(accepted, [segment], cut, earlier)
            verdict = "refuse" if conflicting else "wait" if missing else "accept"
            require(verdict == case["verdict"], "%s: the reader gives %s, the vector %s"
                    % (case["name"], verdict, case["verdict"]))

    def check_member_declarations(self, check):
        record = validate_protobuf_profile("IndexRecordBody", unhex(check["member_record_hex"]))
        require(set(record.fields) == {17}, "member declaration record kind differs")
        member = record.message(17)
        check_core_record(17, member)
        require(member.text(7) == check["owner_label"] and member.uint(4) == check["access_role"]
                and member.uint(5) == check["storage_role"], "member declarations differ")
        proof = member.message(16)
        verifier = unhex(check["recovery_verifier_hex"])
        require(ed25519_key(proof.message(3)) == verifier
                and proof.message(2).uint(1) == 1, "member recovery proof signer differs")
        ed25519_verify(verifier, proof.message(2).bytes(2),
                       RECOVERY_ENROLLMENT.encode() + b"\x00" + proof.bytes(1))
        require(proof.bytes(1) == unhex(check["enrollment_body_hex"]), "enrollment original body differs")
        body = validate_protobuf_profile("RecoveryEnrollmentBody", proof.bytes(1))
        require(body.text(7) == member.text(7) and body.uint(4) == member.uint(4),
                "enrollment declarations differ from member")

    def check_local_store_checkpoint_bootstrap(self, check):
        require(parse_store_checkpoint_bootstrap(unhex(check["wire"])) == check["manifest_name"],
                "store bootstrap candidate differs")

    def check_recovery_notice_records(self, check):
        for field, variant in (("claim_record", 49), ("objection_record", 50), ("activation_record", 51)):
            original = validate_protobuf_profile("IndexRecordBody", unhex(check[field]))
            require(original.has(variant) and not original.has(1), "invalid recovery notice variant")
            check_core_record(variant, original.message(variant))

    def check_local_unlock_source(self, check):
        source = validate_protobuf_profile("LocalUnlockSource", self.file(check["file"]))
        password = source.message(1)
        kdf = password.message(1)
        params = kdf.message(3)
        require(kdf.uint(1) == 1 and kdf.bytes(2) == b"synthetic-salt"
                and [params.uint(n) for n in (1, 2, 3, 4, 5)] == [64, 2, 3, 32, 19],
                "local unlock KDF differs")
        algorithm, nonce, ciphertext = aead_ciphertext(password.message(2))
        require(aead_open(algorithm, unhex(check["key"]), nonce, ciphertext, b"")
                == self.file(check["plaintext_file"]), "local unlock plaintext differs")

    def check_local_retirement_slot(self, check):
        for value in check["encodings"]:
            wire = unhex(value["encoded"])
            validate_protobuf_profile("LocalRetirementTarget", wire)
            require(bool(Message(wire).uint(1)) == value["rejected"],
                    "retirement target slot flag differs")
        for value in check["invalid"]:
            try:
                validate_protobuf_profile("LocalRetirementTarget", unhex(value))
            except FormatError:
                continue
            raise FormatError("invalid retirement target slot wire accepted")

    def check_local_retention_policy_order(self, check):
        publication = unhex(check["publication"])
        require(retention_policy_order_key(Message(publication)) == unhex(check["key"]),
                "retention policy order vector key differs")
        require(Message(unhex(check["slot"])).bytes(1) == blake3_hash(publication),
                "retention policy order vector digest differs")
        rows = LocalRows(None, unhex(check["local_key"]))
        authority = rows.lookup(RETENTION_AUTHORITY_SOURCE, unhex(check["authority_source"]))
        check_retention_policy_winner(rows, unhex(check["winner"]), 1, unhex(check["key"]), authority, 1, blake3_hash(publication))

    def check_management_records(self, check):
        policy_rec = validate_protobuf_profile("IndexRecordBody", unhex(check["policy_record"]))
        policy = policy_rec.message(64)
        check_core_record(64, policy)
        require(policy.uint(1) == check["key_epoch_rotation_ms"], "rotation duration differs")
        require(policy.uint(2) == check["recovery_notice_ms"], "notice duration differs")
        patterns = [bytes_.decode("utf-8") for bytes_ in policy.repeated_bytes(4)]
        rule_files = [bytes_.decode("utf-8") for bytes_ in policy.repeated_bytes(5)]
        require(patterns == check["local_only_patterns"], "local-only patterns differ")
        require(rule_files == check["local_only_rule_files"], "local-only rule files differ")
        epoch_rec = validate_protobuf_profile("IndexRecordBody", unhex(check["epoch_record"]))
        check_core_record(32, epoch_rec.message(32))
        require(not policy_rec.has(1), "policy is a file version")
        require(not epoch_rec.has(1), "epoch is a file version")

    def check_id_text(self, check):
        require(base32(unhex(check["bytes"])) == check["text"], "base32 encoding differs")
        require(unbase32(check["text"], len(unhex(check["bytes"]))) == unhex(check["bytes"]), "base32 decoding differs")

    def check_algorithm_values(self, check):
        lengths = {"b3": (32,), "ed25519": (32, 64), "x-wing": (X_WING_PUBLIC_BYTES,)}
        lines = self.file(check["file"]).decode("ascii").splitlines()
        require(lines == check["lines"], "algorithm value lines differ")
        require(len(lines) == len(check["lengths"]), "algorithm value length count differs")
        for line, length in zip(lines, check["lengths"]):
            prefix, separator, value = line.rpartition("-")
            if separator:
                require(length in lengths.get(prefix, ()), "unknown text prefix or invalid length")
            else:
                require(length in (16, 32), "invalid unprefixed value length")
            require(unbase32(value, length) == bytes(length), "algorithm value differs")

    def check_object_names(self, check):
        lines = self.file(check["file"]).decode("ascii").splitlines()
        require(len(lines) == len(check["kinds"]), "object name count differs")
        for line, kind in zip(lines, check["kinds"]):
            require(parse_object_name(line)[0] == kind, "object name %s parses differently" % line)
        for line in check["invalid"]:
            try:
                parse_object_name(line)
            except FormatError:
                continue
            raise FormatError("invalid object name accepted: %s" % line)

    def check_version_id(self, check):
        body = self.file(check["body_file"])
        text = self.file(check["id_file"]).decode("ascii")
        require(text == "b3-%s\n" % base32(derive_key(VERSION_ID, body)), "version id differs")

    def check_version_envelope(self, check):
        body = self.file(check["body_file"])
        if "file" in check and check["file"] != check["body_file"]:
            self.file(check["file"])
        version = validate_version_record_wire(body)
        namespace, entry_kind, key = parse_version_identity(version)
        require(namespace == check["namespace_kind"] and key == unhex(check["object_key_hex"]),
                "version immutable identity fields differ")
        require(object_file_id(unhex(check["master_key"]), namespace, entry_kind, key) == unhex(check["file_id"])
                and version.text(4) == check["path"], "version identity or path differs")
        require([digest(parent).hex() for parent in version.repeated_messages(3)] == check["parents"], "parents differ")
        require((version.has(18) or version.has(19)) == check["tombstone"], "version kind differs")
        require((entry_kind == 2) == check.get("directory", False), "version kind differs")

    def check_signed_bytes(self, check):
        signed = validate_protobuf_profile("SignedBytes", self.file(check["file"]))
        body, signature, signer = signed.bytes(1), signed.message(2), signed.message(3)
        require(signature.uint(1) == 1 and len(signature.bytes(2)) == 64, "unsupported signature")
        public = ed25519_key(signer)
        domain = check.get("domain")
        payload = (domain.encode() + b"\x00" + body) if domain else body
        ed25519_verify(public, signature.bytes(2), payload)
        require(body == self.file(check["body_file"]), "signed body differs")
        require(self.file(check["signer_file"]) == ("ed25519-%s\n" % base32(public)).encode(), "signer text differs")
        require(self.file(check["signature_file"]) == ("ed25519-%s\n" % base32(signature.bytes(2))).encode(),
                "signature text differs")

    def check_aead(self, check):
        if "file" in check:
            algorithm, nonce, ciphertext = aead_ciphertext(Message(self.file(check["file"])))
        else:
            algorithm, nonce, ciphertext = check["algorithm"], unhex(check["nonce"]), unhex(check["ciphertext"])
        require(algorithm == check["algorithm"], "AEAD algorithm differs")
        plaintext = self.file(check["plaintext_file"]) if "plaintext_file" in check else unhex(check["plaintext"])
        require(aead_open(algorithm, unhex(check["key"]), nonce, ciphertext, unhex(check["aad"])) == plaintext,
                "AEAD plaintext differs")

    def check_argon2id(self, check):
        output = argon2id(check["password"].encode("utf-8"), phc_salt(check["salt"]), check["memory_kib"],
                          check["iterations"], check["parallelism"])
        require(output == unhex(check["output"]), "Argon2id output differs")

    def check_password_unlock(self, check):
        seed, local_key = unlock_with_password(unhex(check["config"]), check["password"])
        require(seed == unhex(check["device_seed"]) and local_key == unhex(check["local_key"]), "secrets differ")

    def check_recovery_unlock(self, check):
        key = parse_recovery_key(check["recovery_key"])
        require(key == unhex(check["recovery_secret"]) and recovery_key_text(key) == check["recovery_key"],
                "recovery key text differs")
        seed, local_key = unlock_with_recovery_key(unhex(check["wrap"]), unhex(check["recovery_public"]), key)
        require(seed == unhex(check["device_seed"]) and local_key == unhex(check["local_key"]), "secrets differ")

    def check_local_rows(self, check):
        rows = LocalRows(None, unhex(check["local_key"]))
        require(rows.seal_key == unhex(check["seal_key"]) and rows.lookup_key == unhex(check["lookup_key"]),
                "local keys differ")
        lookup_preimage = struct.pack(">I", len(check["domain"])) + check["domain"].encode() + check["identity"].encode()
        require(lookup_preimage == unhex(check["lookup_preimage"]), "lookup preimage differs")
        require(rows.lookup(check["domain"], check["identity"].encode("utf-8")) == unhex(check["lookup"]),
                "lookup differs")
        source = check["unlock_source_identity"].encode()
        source_aad = LOCAL_UNLOCK_SOURCE.encode() + b"\0" + struct.pack(">II", 1, len(source)) + source
        require(source_aad == unhex(check["unlock_source_aad_preimage"]), "unlock source AAD differs")
        plaintext = rows.open(check["table"], unhex(check["row_key"]), unhex(check["sealed"]))
        require(plaintext == unhex(check["plaintext"]), "sealed row differs")

    def check_local_value_pages(self, check):
        fixture = json.loads(self.file(check["file"]))
        values = {unhex(row["key"]): unhex(row["sealed"]) for row in fixture["pages"]}
        class Database:
            def get(self, table, key):
                require(table == "local_value_pages", "unexpected page table")
                return values.get(key)
        rows = LocalRows(Database(), unhex(fixture["local_key"]))
        plain = rows.open(fixture["table"], unhex(fixture["row_key"]), unhex(fixture["sealed"]))
        require(len(plain) == fixture["length_bytes"] and _blake3.blake3(plain).hexdigest() == fixture["plaintext_hash"],
                "paged local vector differs")

    def check_local_frontier(self, check):
        row = Message(unhex(check["encoded"]))
        require(len(unhex(check["encoded"])) == 45 + len(_audit_varint(check["sequence"])) + len(_audit_varint(check["applied_sequence"]))
                and row.uint(1) == check["sequence"] and row.bytes(2) == unhex(check["segment_hash"])
                and row.uint(3) == check["applied_sequence"] and row.fixed64(4) == check["total_length_bytes"],
                "local frontier vector differs")

    def check_x25519_canonical(self, check):
        for case in check["cases"]:
            raw = unhex(case["value"])
            try:
                require(validate_x25519_public_key(raw) == raw, "X25519 coordinate differs")
                accepted = True
            except FormatError:
                accepted = False
            require(accepted == case["accepted"], "X25519 canonical boundary differs")

    def check_x_wing_kat(self, check):
        cases = check["cases"]
        require(len(cases) == 3, "expected 3 X-Wing Appendix C KAT cases")
        for case in cases:
            seed, sk, pk = unhex(case["seed"]), unhex(case["sk"]), unhex(case["pk"])
            ct, ss = unhex(case["ct"]), unhex(case["ss"])
            require(seed == sk and len(seed) == 32 and len(pk) == X_WING_PUBLIC_BYTES
                    and len(ct) == X_WING_CIPHERTEXT_BYTES and len(ss) == 32,
                    "X-Wing KAT lengths differ")
            key = XWingPrivateKey(seed)
            require(key.public == pk, "X-Wing KAT public key differs")
            require(validate_x25519_public_key(pk[ML_KEM_PUBLIC_BYTES:]) == pk[ML_KEM_PUBLIC_BYTES:],
                    "X-Wing KAT X25519 public key invalid")
            require(key.decapsulate(ct) == ss, "X-Wing KAT shared secret differs")

    def check_device_keys(self, check):
        seed = unhex(check["device_seed"])
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        require(base32(public) == check["device_id"], "device identity differs")
        recipient = XWingPrivateKey(derive_key(DEVICE_KX, seed))
        require(recipient.public == unhex(check["kx_public"]), "key-agreement key differs")
        aad = epoch_context(unhex(check["vault_id"]), unhex(check["key_epoch"]))
        require(check["member_wrap_context"].encode() == EPOCH_MEMBER_WRAP_AAD
                and aad == unhex(check["member_wrap_preimage"]), "member wrap preimage differs")
        require(open_sealed_box(recipient, unhex(check["sealed_epoch_key"]), EPOCH_MEMBER_WRAP_AAD, aad) == unhex(check["epoch_key"]),
                "sealed epoch key differs")

    def check_epoch_chain(self, check):
        epoch_key = unhex(check["epoch_key"])
        vault_id, new_epoch = unhex(check["vault_id"]), unhex(check["key_epoch"])
        require(check["chain_context"] == EPOCH_CHAIN
                and epoch_key == unhex(check["chain_key_preimage"]), "chain key preimage differs")
        chain_key = derive_key(EPOCH_CHAIN_KEY, epoch_key)
        require(chain_key == unhex(check["chain_key"]), "chain key differs")
        algorithm, nonce, ciphertext = aead_ciphertext(Message(unhex(check["frame"])))
        aad = EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", algorithm) + epoch_context(vault_id, new_epoch)
        require(aad == unhex(check["aad_preimage"]), "chain AAD preimage differs")
        require(aead_open(algorithm, chain_key, nonce, ciphertext, aad) == unhex(check["plaintext"]),
                "epoch chain plaintext differs")
        parent_key = unhex(check.get("parent_epoch_key", check["epoch_key"]))
        parent_epoch = derive_key(EPOCH_IDENTITY, parent_key)
        digest_wire = _digest_wire(parent_epoch)
        frame = unhex(check["frame"])
        history = [unhex(identity) for identity in check.get("historical_key_epochs", [])]
        opening = Message(checkpoint_field(2, digest_wire)
                          + b"".join(checkpoint_field(3, _digest_wire(identity)) for identity in history)
                          + checkpoint_field(4, frame))
        expected = {parent_epoch: parent_key, **{identity: bytes([0x49]) * 32 for identity in history}}
        require(open_epoch_chain(opening, vault_id, new_epoch, epoch_key) == expected,
                "epoch chain keys differ")

    def check_recovery_key_wraps(self, check):
        secret = unhex(check["recovery_secret"])
        recipient = XWingPrivateKey(derive_key(RECOVERY_KX, secret))
        require(recipient.public == unhex(check["recovery_public"]),
                "recovery public key differs")
        ctx = epoch_context(unhex(check["vault_id"]), unhex(check["key_epoch"]))
        wrap_context = ctx
        bundle_context = unhex(check.get("bundle_prefix", "")) + recovery_bundle_context(unhex(check["key_epoch"]))
        require(check["recovery_wrap_context"].encode() == EPOCH_RECOVERY_WRAP_AAD
                and wrap_context == unhex(check["recovery_wrap_preimage"]),
                "recovery wrap preimage differs")
        require(check["bundle_context"].encode() == RECOVERY_BUNDLE_AAD
                and bundle_context == unhex(check["bundle_preimage"]),
                "recovery bundle preimage differs")
        require(open_sealed_box(recipient, unhex(check["recovery_wrap"]), EPOCH_RECOVERY_WRAP_AAD, wrap_context)
                == unhex(check["epoch_key"]), "recovery epoch key differs")
        require(open_sealed_box(recipient, unhex(check["sealed_bundle"]), RECOVERY_BUNDLE_AAD, bundle_context)
                == unhex(check["bundle_plaintext"]), "recovery bundle differs")

    def check_epoch(self, check):
        key = unhex(check["epoch_key"])
        require(derive_key(EPOCH_IDENTITY, key) == unhex(check["key_epoch"]), "epoch identity differs")
        require(derive_key(INDEX_KEY, key) == unhex(check["index_key"]), "index key differs")

    def check_content(self, check):
        master, epoch_key = unhex(check["master_key"]), unhex(check["epoch_key"])
        vault_id, epoch = unhex(check["vault_id"]), unhex(check["epoch"])
        require(derive_key(EPOCH_IDENTITY, epoch_key) == epoch and check["scheme"] == CONTENT_SCHEME_V1,
                "content epoch or scheme differs")
        for page in check["manifest_pages"]:
            require(page["kind"] in ("leaf", "root"), "invalid vector manifest page kind")
            identity = register_manifest_page(3 if page["kind"] == "leaf" else 4, unhex(page["wire"]))
            require(identity == unhex(page["digest"]), "vector manifest page digest differs")
        body = ContentBody(validate_protobuf_profile("ContentBody", unhex(check["content_body"])))
        root_key = derive_key(UNIT_IDENTITY, master)
        require(check["unit_identity_context"] == UNIT_IDENTITY
                and root_key == unhex(check["unit_root_key"]), "unit root key differs")
        require(check["unit_subtree_context"] == UNIT_SUBTREE
                and root_key + body.subtree == unhex(check["unit_subtree_preimage"])
                and unit_names(master, body.subtree) == unhex(check["unit_subtree_key"]),
                "unit subtree key differs")
        require(check["unit_key_context"] == UNIT_KEY, "unit key context differs")
        names = [unit_names(master, body.subtree)]
        output = b""
        require(len(body.units) == len(check["units"]), "content unit count differs")
        for unit, expected in zip(body.units, check["units"]):
            require(unit.id == unhex(expected["unit_id"]), "unit identity differs")
            sub = epoch_subtree_key(epoch_key, body.subtree)
            preimage = (sub + struct.pack(">II", CONTENT_SCHEME_V1, UNIT_ID_ALGORITHM)
                        + unit.id)
            require(preimage == unhex(expected["unit_key_preimage"])
                    and unit_key(epoch_key, body.subtree, unit.id) == unhex(expected["unit_key"])
                    and unit_aad(vault_id, body.subtree, epoch, unit.id) == unhex(expected["unit_aad"]),
                    "unit key or AAD differs")
            plaintext = open_unit(unit, unhex(expected["ciphertext"]), {epoch: epoch_key}, vault_id,
                                  body.subtree, names)
            require(plaintext is not None and keyed_hash(names[0], plaintext) == unit.id,
                    "unit does not open as its identity")
            output += plaintext
        require(output == unhex(check["plaintext"]), "content plaintext differs")
        require(body.content_type == check["content_type"], "content type differs")
        require(body.attributes == [(key, unhex(value)) for key, value in check["attributes"]], "attributes differ")
        require(Message(unhex(check["content_body"])).has(4), "content type is not stored")
        preview = body.preview()
        if preview is not None:
            offset, length, content_type = preview
            ends = [sum(unit.plain_length for unit in body.units[:count]) for count in range(1, len(body.units) + 1)]
            require(offset + length in ends, "preview does not end a unit")
            require(output[offset:offset + 2] == b"\xff\xd8" and content_type == "image/jpeg", "preview differs")
        dimensions = [dict(body.attributes).get("cipherfs.image." + name) for name in ("width", "height")]
        if output.startswith(b"\x89PNG\r\n\x1a\n"):
            require(dimensions == [str(struct.unpack(">I", output[16:20])[0]).encode(),
                                   str(struct.unpack(">I", output[20:24])[0]).encode()], "image size differs")

    def check_segment(self, check):
        index_key = unhex(check["index_key"])
        wire = self.file(check["file"])
        segment = open_segment(wire, {wire[84:116]: index_key})
        payload = aead_open(1, index_key, wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                            wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES])
        require(payload == self.file(check["payload_file"]), "segment payload differs")
        require(base32(segment.device) == check["device"] and segment.seq == check["seq"],
                "segment header differs")
        require([derive_key(VERSION_ID, Message(r).bytes(1)).hex() for r in segment.records]
                == check["version_ids"], "segment records differ")
        require(segment.record_commits == check["commit_times_ms"],
                "segment commit times differ")

    def check_segment_container(self, check):
        wire, segment = self.file(check["file"]), self.file(check["segment_file"])
        entries = container_segments(wire, sealed=True)
        device, seq, entry = entries[0]
        require(len(entries) == 1 and entry == segment and seq == check["first_seq"] == check["last_seq"]
                and base32(device) == check["device"], "container entries differ")
        require(wire == CONTAINER_HEADER + struct.pack(">I", check["segment_length"]) + segment,
                "container framing differs")
        name = "i/%s/%013x/%016x-%016x-b3-%s-%08x" % (
            base32(device), seq >> 12, seq, seq, base32(blake3_hash(wire)), len(wire))
        require(name == check["container_name"], "container name differs")
        require(parse_object_name(name) == ("segment-container", (device, seq, seq, (blake3_hash(wire), len(wire)))),
                "container name parses differently")

    def check_received_unit_name(self, check):
        unit_hash = unhex(check["unit_hash_hex"])
        epoch, subtree = unhex(check["key_epoch_hex"]), unhex(check["subtree_id_hex"])
        copy = received_copy_name(check["scheme"], epoch, subtree)
        directory = received_unit_directory(LocalRows(None, unhex(check["local_key_hex"])), unit_hash)
        require(check["path"] == "staging/%s/%s" % (directory, copy),
                "received staging unit name differs")
        require(base32(unit_hash) not in check["path"] and check["unit_hash_hex"] not in check["path"],
                "received staging unit name shows the unit")
        require(parse_received_copy_name(copy) == (check["scheme"], epoch, subtree),
                "received copy name parses differently")

    def check_cache_descriptor(self, check):
        descriptor = parse_cache_descriptor(check["json"].encode("ascii"))
        for field in ("vault_id", "device_id", "volume_id"):
            require(descriptor[field] == base32(unhex(check[field + "_hex"])),
                    "cache descriptor identity differs")

    def check_store_descriptor(self, check):
        for case in check["cases"]:
            try:
                parse_store_descriptor(case["text"].encode())
            except FormatError:
                require(case["result"] in ("unsupported", "invalid"),
                        "descriptor case %s is rejected" % case["name"])
            else:
                require(case["result"] == "accepted", "descriptor case %s is accepted" % case["name"])

    def check_audit_segment(self, check):
        wire = self.file(check["file"])
        segment = open_audit_segment(wire, {wire[84:116]: unhex(check["epoch_key"])}, unhex(check["vault_id"]))
        require(segment.plaintext == self.file(check["payload_file"]), "audit payload differs")
        require(base32(segment.device) == check["device"] and segment.seq == check["seq"], "audit header differs")
        require([event.bytes(4).hex() for event in segment.events] == check["event_ids"], "audit event identities differ")

    def check_local_reference_repair_cursor(self, check):
        journal = Message(unhex(check["journal"]))
        check_reference_repair_journal(journal)
        generation_wire = unhex(check["generation"])
        generation = _audit_closed(generation_wire, {1: False}).uint(1)
        require(generation == check["source_generation"] == journal.uint(3)
                and journal.uint(8) == check["scanned_occurrence_count"]
                and journal.uint(9) == check["validated_unit_count"]
                and journal.uint(10) == check["unit_index_revision"]
                and journal.uint(13) == check["staged_unit_row_count"],
                "reference repair cursor differs")

    def check_local_table_generation(self, check):
        journal = Message(unhex(check["journal"]))
        check_reference_table_generation(journal, check["remaining_row_counts"])
        require(journal.uint(1) == check["generation"]
                and journal.uint(6) == check["retired_row_count"]
                and journal.uint(7) == check["reclaimed_row_count"], "table generation vector differs")

    def check_checkpoint_publication(self, check):
        vault, key = unhex(check["vault_id"]), unhex(check["index_key"])
        wire = unhex(check["manifest_wire"])
        manifest = open_checkpoint_manifest(wire, key, vault)
        require(aead_open(1, key, wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                          wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES])
                == unhex(check["manifest_payload"]),
                "checkpoint manifest plaintext differs")
        require(manifest.bytes(4) == unhex(check["catalogue_root"]), "checkpoint catalogue root differs")
        pages = {p["name"]: unhex(p["wire"]) for p in check["catalogue_pages"]}
        shards = list(iter_checkpoint_shard_references(manifest.bytes(4), vault, pages.get, lambda _: key))
        require(shards == [unhex(check["shard_reference"])], "checkpoint recursive leaves differ")
        (kind, _), _, reference = _checkpoint_shard_reference(shards[0])
        identity, length, _ = _checkpoint_data_reference(reference.bytes(2))
        shard_wire = unhex(check["shard_wire"])
        require(blake3_hash(shard_wire) == identity and len(shard_wire) == length, "checkpoint physical shard differs")
        genesis = unhex(check.get("genesis_hash", check["base_anchor"]))
        require(genesis != unhex(check["base_anchor"]), "checkpoint vector must distinguish base and genesis")
        _, inputs = open_checkpoint_shard(shard_wire, vault, kind, lambda _: key)
        require(len(inputs) == reference.uint(5) == 1 and reference.bytes(3) == inputs[0][0] == reference.bytes(4),
                "checkpoint input bounds differ")
        body_bytes, units = checkpoint_record_metrics(inputs[0][1])
        summary = manifest.message(8)
        require(tuple(summary.uint(tag) for tag in range(1, 6)) == (
            sum(map(len, pages.values())) + len(shard_wire), 0, body_bytes, 1, units,
        ), "checkpoint indexed size summary differs")
        require(parse_object_name(check["manifest_name"])[1] == (wire[32:64], manifest.publication_sequence, (blake3_hash(wire), len(wire))),
                "checkpoint manifest physical name differs")

    def check_checkpoint_attestation(self, check):
        author = unhex(check["author"])
        value = parse_checkpoint_attestation(unhex(check["wire"]), author)
        require(value["manifest_hash"] == unhex(check["manifest_hash"]),
                "attestation manifest_hash binding differs")

    def check_checkpoint_attestation_proof(self, check):
        raw = self.file(check["file"])
        require(blake3_hash(raw) == unhex(check["file_blake3"]), "approval fixture original changed")
        fixture = json.loads(raw)
        vault_id, genesis_device, genesis_hash = (
            unhex(fixture[name]) for name in ("vault_id", "genesis_device", "genesis_hash"))
        author = unhex(check["author"])
        master = unhex(fixture["synthetic_master_key"])
        genesis_epoch = derive_key(EPOCH_IDENTITY, master)
        index_key = derive_key(INDEX_KEY, master)
        keys = {genesis_epoch: index_key}
        proof = validate_protobuf_profile("CheckpointAttestationProof", unhex(fixture["proof_wire"]))
        manifest_wire = proof.bytes(1)
        manifest = open_checkpoint_manifest(manifest_wire, index_key, vault_id)
        require(parse_object_name(check["manifest_name"])[1]
                == (manifest_wire[32:64], manifest.publication_sequence,
                    (blake3_hash(manifest_wire), len(manifest_wire))),
                "approval fixture manifest name differs")
        authority_sources = verify_sparse_authority(
            proof.repeated_bytes(5), keys, vault_id, genesis_device, genesis_hash, master)
        carrier_wires = proof.repeated_bytes(2)
        require(carrier_wires, "approval fixture missing carrier segment")
        carrier = open_segment(carrier_wires[0], keys)
        ordinal = proof.uint(4)
        require((carrier.device, carrier.seq, carrier.identity)
                == (author, check["source_seq"], unhex(check["source_hash"])),
                "native approval fixture original carrier differs")
        attestation = parse_checkpoint_attestation(carrier.records[ordinal], author)
        events = store_authority_events(authority_sources)
        class _StoreStub:
            def __init__(self):
                self.vault_id = vault_id
                self.genesis = (vault_id, genesis_device, genesis_hash)
                self.genesis_epoch = genesis_epoch
                self.accepted = {(s.device, s.seq): s for s in authority_sources}
            def self_admission(self, *_args, **_kwargs):
                return False
        authority = CoreStoreAuthority(_StoreStub(), events)
        verify_checkpoint_attestation_acceptance(attestation, carrier, manifest_wire, manifest, authority)
        root_entry = next(
            (r for c, r in zip(manifest.repeated_messages(2), manifest.repeated_messages(5))
             if device_id_bytes(c.bytes(1)) == author),
            None,
        )
        require(root_entry is not None
                and digest(root_entry.message(1)) == unhex(check["author_root"])
                and root_entry.uint(2) == check["contribution_count"],
                "native approval fixture author root differs")

    def check_checkpoint_author_commitment(self, check):
        """Format-1 5-kind per-author commitment with uniform 44 B / 40 B keys and single 2,048 B LtHash."""
        original = unhex(check["wire"])
        index_key = unhex(check["index_key"])
        source = open_segment(original, {original[84:116]: index_key})
        identity = blake3_hash(original)
        genesis = unhex(check.get("genesis_hash", check["base_anchor"]))
        vault, base, author, counts, lthash = parse_checkpoint_author_commitment(unhex(check["aggregate"]))
        require((vault, base, author) == tuple(unhex(check[name]) for name in ("vault_id", "base_anchor", "author")),
                "checkpoint author aggregate context differs")
        require(author == source.device and vault == source.vault_id, "checkpoint aggregate belongs to another original")
        grouped, seen = [[] for _ in range(5)], set()
        for item in check["inputs"]:
            kind, key, body, time = item["kind"], unhex(item["key"]), unhex(item["value"]), item["commit_time_ms"]
            require(1 <= kind <= 5 and (kind, key) not in seen, "checkpoint projection duplicates a logical input")
            seen.add((kind, key))
            if kind == 3:
                needs_proof = checkpoint_segment_holds_proof(source.records)
                require(body == checkpoint_segment_input(original, source.payload, source.device, source.seq,
                                                         source.epoch),
                        "checkpoint segment descriptor differs from its original")
                value = expand_checkpoint_descriptor(body, {original[84:116]: index_key}, key)
                require(value.original == checkpoint_segment_full_input(
                            original, source.payload, source.epoch, include_proof=needs_proof),
                        "checkpoint segment descriptor derives another value than its original")
                require(value.has(16) == needs_proof and (not needs_proof or value.bytes(16) == original),
                        "checkpoint proof carrier is absent or differs from complete signed original")
                require(digest(value.message(1)) == identity
                        and digest(value.message(2)) == source.epoch
                        and value.uint(3) == struct.unpack(">I", original[8:12])[0]
                        and value.bytes(4) == source.context_wire
                        and value.uint(5) == len(source.records)
                        and value.uint(6) == len(original),
                        "checkpoint exact segment projection or original container length differs")
                expected_key = author + struct.pack(">Q", source.seq)
            else:
                value = validate_protobuf_profile("IndexRecord", body)
                require(len(key) == 44, "checkpoint record key must be 44 bytes")
                ordinal = int.from_bytes(key[40:44], "big")
                require(value.bytes(1) == source.records[ordinal]
                        and value.uint(2) == source.record_commits[ordinal] == time,
                        "checkpoint immutable original record differs")
                record = validate_protobuf_profile("IndexRecordBody", value.bytes(1))
                expected_key = author + struct.pack(">QI", source.seq, ordinal)
                if kind == 1:
                    require(record.has(1), "checkpoint entry has no version original")
                elif kind == 2:
                    require(record.has(2), "checkpoint locator has no PackLocator original")
                elif kind == 4:
                    require(record.has(96), "checkpoint position has no SyncPosition original")
                elif kind == 5:
                    require(record.has(80) or record.has(81),
                            "checkpoint retirement input must be tag 80 or 81")
            require(key == expected_key, "checkpoint projection logical key differs")
            grouped[kind - 1].append((key, body, time))
        expected_counts = [0, 0, 1, 0, 0]
        for original_record in source.records:
            record = Message(original_record)
            if record.has(1): expected_counts[0] += 1
            elif record.has(2): expected_counts[1] += 1
            elif record.has(96): expected_counts[3] += 1
            elif record.has(80) or record.has(81): expected_counts[4] += 1
        require(expected_counts == check["kind_counts"] == counts == [len(inputs) for inputs in grouped],
                "checkpoint projection completeness differs")
        expected_lthash = checkpoint_author_lthash(vault, genesis, list(enumerate(grouped, 1)))
        require(lthash == expected_lthash, "checkpoint author LtHash differs")
        require(checkpoint_author_root(unhex(check["aggregate"])) == (unhex(check["root"]), check["contribution_count"]),
                "checkpoint complete author root differs")

    def check_checkpoint_record_input(self, check):
        wire = unhex(check["wire"]) if "wire" in check else self.file(check["file"])
        index_key = unhex(check["index_key"])
        segment = open_segment(wire, {wire[84:116]: index_key})
        key = unhex(check["key"])
        value = validate_protobuf_profile("IndexRecord", unhex(check["value"]))
        ordinal = int.from_bytes(key[40:44], "big")
        commit_time = segment.record_commits[ordinal]
        require(value.bytes(1) == segment.records[ordinal] and value.uint(2) == commit_time,
                "checkpoint original record or commit time differs")
        expected_key = segment.device + struct.pack(">QI", segment.seq, ordinal)
        require(expected_key == key, "checkpoint original logical key differs")
        require(commit_time == check["commit_time_ms"], "checkpoint original commit facts differ")
        tag = next(iter(Message(segment.records[ordinal]).fields))
        measured_record = checkpoint_record_contribution_size(tag, segment.records[ordinal], commit_time)
        require(measured_record == checkpoint_contribution_size(len(key), len(value.original)),
                "checkpoint record contribution sizing differs from the native vector")
        if "descriptor_value" not in check and check.get("kind") != "checkpoint-record-input":
            return
        descriptor_key, descriptor_value = unhex(check["descriptor_key"]), unhex(check["descriptor_value"])
        require(descriptor_key == segment.device + struct.pack(">Q", segment.seq),
                "checkpoint segment descriptor key differs")
        expected_descriptor = checkpoint_segment_input(wire, segment.payload, segment.device, segment.seq,
                                                       segment.epoch)
        require(descriptor_value == expected_descriptor, "checkpoint segment descriptor differs from its original")
        derived = expand_checkpoint_descriptor(descriptor_value, {wire[84:116]: index_key}, descriptor_key)
        require(derived.original == checkpoint_segment_full_input(
                    wire, segment.payload, segment.epoch,
                    include_proof=checkpoint_segment_holds_proof(segment.records)),
                "checkpoint segment descriptor derives another value than its original")
        require(checkpoint_contribution_size(40, len(expected_descriptor))
                == checkpoint_contribution_size(len(descriptor_key), len(descriptor_value)),
                "checkpoint descriptor contribution sizing differs from the native vector")
        require(checkpoint_contribution_admission_max() == check["contribution_admission_max_bytes"],
                "checkpoint contribution admission bound differs from the native formula")

    def check_authority_archive(self, check):
        wire, key = unhex(check["source_wire"]), unhex(check["map_key"])
        source = open_segment(wire, {wire[84:116]: unhex(check["index_key"])})
        mapping = LocalRows(None, unhex(check["local_key"])).open("authority_map", key, unhex(check["sealed_mapping"]))
        require(mapping == unhex(check["mapping"]), "sealed permission mapping plaintext differs")
        verify_authority_mapping(key, mapping, source, wire)
        require(source.carries_authority and set(Message(source.records[0]).fields) == {18},
                "member update must count as a permission source")

    def check_sparse_authority_chain(self, check):
        master_key = unhex(check["master_key"])
        genesis_epoch = derive_key(EPOCH_IDENTITY, master_key)
        keys = {genesis_epoch: unhex(check["index_key"])}
        sources = verify_sparse_authority([unhex(wire) for wire in check["source_wires"]],
            keys, unhex(check["vault_id"]),
            unhex(check["genesis_device"]), unhex(check["genesis_hash"]), master_key)
        require([source.authority_context[0] for source in sources] == check["authority_counters"]
                and [source.seq for source in sources] == check["ordinary_positions"],
                "sparse permission and ordinary positions differ")
        for sample in check.get("rejected_genesis", ()):
            try:
                open_segment(unhex(sample["source_wire"]), keys)
            except FormatError:
                continue
            raise FormatError("invalid signed genesis was accepted")

    def check_revocation_observed(self, check):
        wire = unhex(check["wire"])
        source = open_segment(wire, {wire[84:116]: unhex(check["index_key"])})
        rev = next(Message(raw).message(34) for raw in source.records if Message(raw).has(34))
        target = device_id_bytes(rev.bytes(1))
        require(target == unhex(check["target"]), "revocation target differs")
        observed = next((entry for entry in source.listed if entry[0] == target), None)
        cutoff = observed[1] if observed is not None else 0
        require(cutoff == check["accepted_through_seq"], "derived revocation cutoff differs")
        if cutoff > 0 and "observed_hash" in check:
            require(observed[2] == unhex(check["observed_hash"]), "derived revocation hash differs")

    def check_causal_source_original(self, check):
        self.check_checkpoint_record_input(check)
        wire = unhex(check["wire"])
        source = open_segment(wire, {wire[84:116]: unhex(check["index_key"])})
        require(source.listed == [(unhex(check["parent_author"]), check["parent_seq"], unhex(check["parent_hash"]))],
                "signed author list differs")

    def check_checkpoint_shard(self, check):
        vault, base = unhex(check["vault_id"]), unhex(check["base_anchor"])
        genesis, key = unhex(check["genesis_hash"]), unhex(check["index_key"])
        require(base != genesis, "checkpoint vector must distinguish base and genesis")
        wire = unhex(check["wire"])
        kind = check.get("contribution_kind", 1)
        _, inputs = open_checkpoint_shard(wire, vault, kind, lambda _: key)
        nonce = wire[PAGE_AAD_PREFIX_BYTES:PAGE_AAD_PREFIX_BYTES + 24]
        aad = wire[:PAGE_AAD_PREFIX_BYTES]
        plaintext = aead_open(1, key, nonce, wire[PAGE_AAD_PREFIX_BYTES + 24:], aad)
        require(nonce == page_nonce(key, aad, plaintext), "checkpoint derived nonce differs")
        expected = [(unhex(value["key"]), unhex(value["value"]), value["commit_time_ms"])
                    for value in check["contributions"]]
        require(inputs == expected and len(inputs) == 2, "checkpoint originals differ")
        require(checkpoint_element(vault, genesis, kind, inputs[0][0], inputs[0][1]) == unhex(check["element_a"]),
                "checkpoint element XOF differs")
        require(checkpoint_commitment(vault, genesis, kind, inputs) == unhex(check["state"])
                and checkpoint_commitment(vault, genesis, kind, inputs[1:]) == unhex(check["only_b"]),
                "checkpoint additive state differs")
        state = struct.unpack("<1024H", unhex(check["state"]))
        element = struct.unpack("<1024H", unhex(check["element_a"]))
        require(struct.pack("<1024H", *((a - b) % 65536 for a, b in zip(state, element)))
                == unhex(check["only_b"]), "checkpoint lane subtraction differs")
        require(parse_object_name(check["shard_name"])
                == ("checkpoint-data", (blake3_hash(wire), len(wire))),
                "checkpoint shard name differs")
        if "manifest_name" in check:
            require(parse_object_name(check["manifest_name"])[0] == "checkpoint",
                    "checkpoint publication name differs")

    def check_slot_pack_publication(self, check):
        identity = unhex(check["identity"])
        owner, slot, hash_value, length_bytes = pack_identity(identity)
        ciphertext = unhex(check["ciphertext"])
        require(blake3_hash(ciphertext) == hash_value and len(ciphertext) == length_bytes,
                "slot ciphertext identity differs")
        locator = validate_protobuf_profile("PackLocator", unhex(check["locator"]))
        require(pack_locator_identity(locator, owner) == identity, "pack locator identity differs")
        validate_pack_locator(locator, owner, 13, with_encryption=True)
        require(parse_object_name(check["pack_name"])[1] == (owner, slot, hash_value, length_bytes),
                "slot canonical object name differs")

    def check_local_slot_pack(self, check):
        owner, slot, hash_value, length_bytes = pack_identity(unhex(check["identity"]))
        preparation = Message(unhex(check["slot"]))
        intern = check_pack_slot(preparation)
        require(owner.hex() == check["owner"] and slot == check["slot_index"]
                and hash_value.hex() == check["ciphertext_hash"] and length_bytes == check["length_bytes"]
                and preparation.bytes(3).hex() == check["units_root"]
                and Message(unhex(check["counter"])).uint(1) == slot
                and Message(unhex(check["reverse"])).uint(1) == intern,
                "slot pack preparation differs")

    def check_local_audit_cursor(self, check):
        value = Message(unhex(check["encoded"]))
        quota_bytes, payload_bytes = value.uint(4), value.uint(5)
        oldest = value.uint(6) if 6 in value.fields else None
        require((quota_bytes == 0) == (payload_bytes == 0) == (oldest is None),
                "audit outbox accounting differs")
        require(quota_bytes >= payload_bytes and quota_bytes == check["quota_bytes"]
                and payload_bytes == check["payload_bytes"] and oldest == check["oldest_at_epoch_ms"],
                "audit payload quota or clock differs")

    def check_walkthrough(self, check):
        """9: recompute every row of the page from the objects beside it."""
        sections = {}
        for line in self.file(check["page"]).decode("utf-8").splitlines():
            if line.startswith("## "):
                rows = sections[line[3:]] = {}
            elif "` | " in line:
                label, value = line[2:].split(" | ")[:2]
                require(label not in rows, "repeated row %s" % label)
                rows[label] = value.strip("`")
        steps = walkthrough_steps(self.file(check["objects"]), sections)
        for heading, stated in sections.items():
            try:
                found = {label: " ".join(v.hex() if isinstance(v, bytes) else str(v) for v in values)
                         for label, values in next(steps).items()}
                for label in list(stated) + list(found):
                    require(found.get(label) == stated.get(label), "%s differs" % label)
            except (FormatError, LookupError, ValueError, StopIteration) as error:
                raise FormatError("%s: %s" % (heading, error or "unexpected section")) from error
        require(next(steps, None) is None, "the page lacks a section")

    def check_protobuf(self, check):
        message = Message(self.file(check["file"]))
        for field, expected in check["uints"].items():
            require(message.uint(int(field)) == expected, "field %s differs" % field)
        for field, expected in check.get("digests", {}).items():
            require(digest(message.message(int(field))).hex() == expected, "digest field %s differs" % field)

    def check_protobuf_profile(self, check):
        for case in check["cases"]:
            wire = unhex(case["wire"])
            if case["accept"]:
                validate_protobuf_profile(case["message"], wire)
            else:
                try:
                    validate_protobuf_profile(case["message"], wire)
                except FormatError:
                    continue
                raise FormatError("protobuf-profile case accepted: %s" % case["label"])

    def check_ed25519_strict(self, check):
        message = unhex(check["message"])
        valid_pk = unhex(check["valid_public_key"])
        valid_sig = unhex(check["valid_signature"])
        ed25519_verify(valid_pk, valid_sig, message)
        for case in check["rejected_public_keys"]:
            try:
                ed25519_verify(unhex(case["public_key"]), valid_sig, message)
            except FormatError:
                continue
            raise FormatError("ed25519-strict accepted public key: %s" % case["label"])
        for case in check["rejected_signatures"]:
            try:
                ed25519_verify(valid_pk, unhex(case["signature"]), message)
            except FormatError:
                continue
            raise FormatError("ed25519-strict accepted signature: %s" % case["label"])


def walkthrough_steps(data, page):
    """9: the rows of each walkthrough section, computed from the store objects
    alone; the page gives only the object names, their lengths and the recovery key."""
    objects, starts, rows = {}, {}, {}
    for label, value in page["Physical objects"].items():
        name, start = label.strip("`"), sum(map(len, objects.values()))
        wire = objects[name] = data[start:start + int(value.split()[1])]
        starts[name], rows[label] = start, (start, len(wire))
        require(name[:2] not in ("c/", "k/", "p/", "r/")
                or name.endswith("b3-%s-%08x" % (base32(blake3_hash(wire)), len(wire))), "%s differs" % name)
    require(sum(map(len, objects.values())) == len(data), "bytes after the last object")
    yield rows

    text = page["Recovery key and epoch keys"]["recovery key"]
    secret = parse_recovery_key(text)
    seed = derive_key(RECOVERY_KX, secret)
    box = parse_recovery_envelope(next(wire for name, wire in objects.items() if name[:2] == "r/"))
    vault, author, _ = box["anchor"]
    recipient, sealed = XWingPrivateKey(seed), box["sealed_keys"]
    kem = sealed_box_fields(Message(sealed))[0]
    shared = recipient.decapsulate(kem)
    bundle = Message(open_sealed_box(recipient, sealed, RECOVERY_BUNDLE_AAD,
                                     box["prefix"] + recovery_bundle_context(box["epoch"])))
    keys = {derive_key(EPOCH_IDENTITY, item.bytes(2)): item.bytes(2) for item in bundle.repeated_messages(1)}
    tails = sorted((wire[48:80] != author, wire) for name, wire in objects.items() if name[:2] == "i/")
    first = tails[0][1][100:132]
    (later,) = keys.keys() - {first}
    master, key = keys[first], keys[later]
    yield {"recovery key": (text,), "recovery secret": (secret,), "X-Wing seed": (seed,), "shared secret": (shared,),
           "box key": (derive_key(SEAL_KEY, shared + struct.pack(">I", PUBLIC_KEY_X_WING) + kem + recipient.public),),
           "K_0": (master,), "K_1": (key,), "epoch 0": (first,), "epoch 1": (later,)}

    index_keys = {epoch: derive_key(INDEX_KEY, value) for epoch, value in keys.items()}
    names = unit_names(master, bytes(16))
    yield {"index key 0": (index_keys[first],), "index key 1": (index_keys[later],),
           "object identity key": (derive_key(OBJECT_IDENTITY, master),),
           "unit identity root": (derive_key(UNIT_IDENTITY, master),), "unit identity key": (names,)}

    rows, log, records = {}, {}, {}
    for other, tail in tails:
        start = 16
        for device, seq, wire in container_segments(tail, sealed=False):
            label, segment = "ab"[other] + str(seq), open_core_segment(
                wire, index_keys, anchor_evidence_only=True)
            kinds = [next(iter(Message(raw).fields)) for raw in segment.records]
            rows[label] = (start, len(wire), int(segment.epoch == later), ",".join(map(str, kinds)), segment.identity[:8])
            log[label] = segment
            if kinds[0] in (1, 80):
                records.setdefault(kinds[0], []).append((label, Message(segment.records[0]).bytes(kinds[0])))
            else:
                records.setdefault(kinds[0], []).append((label, Message(segment.records[0]).message(kinds[0])))
            start += len(wire) + 4
            if label == "a4":
                rows["a4 nonce"] = (wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],)
                rows["a4 plaintext"] = (aead_open(1, index_keys[later], wire[SIGNED_AAD_BYTES:SEGMENT_HEADER_BYTES],
                                                  wire[SEGMENT_HEADER_BYTES:-64], wire[:SIGNED_AAD_BYTES]),)
    yield rows

    rows = {}
    base, move, edit = (StoredVersion.from_record(log[label], 0, master) for label in ("a4", "a5", "b1"))
    for name, version in (("base", base), ("move", move), ("edit", edit)):
        rows.update({name + " body": (version.original_body,), name + " VersionId": (version.id,),
                     name + " path and time": (version.path, version.time_ms)})
    yield {**rows, "object key": (base.object_key,), "FileId": (base.file_id,)}

    # The archive page repeats a1 to a3, so it is rebuilt with the writer's nonce.
    plain = b"".join(struct.pack(">I", len(wire)) + wire for _, _, wire in container_segments(tails[0][1], False)[:3])
    head = PAGE_MAGIC + struct.pack(">I", 1) + vault + struct.pack(">II", PAGE_HEADER_BYTES, 1) + later + struct.pack(">II", 1, 48)
    nonce = page_nonce(index_keys[later], head, plain)
    wire = head + nonce + _sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        plain, head, nonce, index_keys[later])
    archive = _checkpoint_data_name(blake3_hash(wire), len(wire))
    with tempfile.TemporaryDirectory() as root:
        for name, content in [*objects.items(), (archive, wire)]:
            path = os.path.join(root, "store", *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(content)
        store = Store(os.path.join(root, "store"), secret)
        one, two = (parse_anchor_candidate(value.original) for _, value in records[113])
        require(not store.partial_reasons and store.admitted_anchors == [one["identity"], two["identity"]],
                "the store does not read completely")
        votes = [(label, vote) for label, vote in records[114] if digest(vote.message(1)) == one["identity"]]
        rows = {"cut of device " + "ab"[device != author]: (seq, identity) for device, seq, identity in one["frontier"]}
        rows.update({"vote of device " + label[0]: (vote.message(3).bytes(2),) for label, vote in votes})
        signers = anchor_configuration_digest(vault, sorted({segment.device for segment in log.values()}))
        yield {**rows, "candidate 1 identity": (one["identity"],), "previous anchor": (log["a1"].identity,),
               "height and finalized time": (one["height"], one["finalized_epoch_ms"]), "signer configuration": (signers,),
               "vote preimage": (_anchor_vote_preimage(vault, one["previous_anchor"], one["identity"], votes[0][1].uint(4)),)}

        pages = {name: wire for name, wire in objects.items() if name[:2] == "k/"}

        def leaves(anchor, field):
            found = cfspage_list(anchor[field], pages, vault, index_keys.get, 1)[1]
            return found, [open_cfspage(pages[leaf], vault, peek_cfspage_header(pages[leaf])[2], index_keys.get)[1]
                           for leaf in found]

        manifest = next(name for name in objects if name[:2] == "c/")
        require(blake3_hash(objects[manifest]) == digest(Message(two["checkpoint"]).message(3)), "checkpoint differs")
        shards = read_checkpoint_shards(
            store, open_checkpoint_manifest(objects[manifest], index_keys[later], vault), {**pages, archive: wire}, set())
        resolved = StoredVersion.from_record(
            next(seg for label, seg in log.items()
                 if label.startswith("b") and seg.seq > edit.seq and 1 in Message(seg.records[0]).fields),
            0, master)
        versions = {(version.device, version.seq): version for version in (base, move, edit, resolved)}
        order_two = [versions[key[:32], struct.unpack(">Q", key[32:40])[0]]
                     for kind, entries in shards if kind == 1 for key, _, _ in entries]
        order = [version for version in order_two if version is not resolved]
        (page_name,), (bits,) = leaves(one, "head_bitmap_pages")
        rows = {"bit %d" % index: ("ab"[version.device != author] + str(version.seq), version.id)
                for index, version in enumerate(order)}
        yield {**rows, "head bitmap page": (starts[page_name],), "head bitmap": (bits,),
               "retired bitmap": leaves(one, "retired_bitmap_pages")[1],
               "released bitmap": leaves(one, "released_bitmap_pages")[1]}

        called = {base.id: "base", move.id: "move", edit.id: "edit", resolved.id: "resolved"}
        heads = [version for index, version in enumerate(order) if bits[0] & 128 >> index]
        selected, common, shown, path = present_heads(
            heads, store.happened_before, store.version_index_expired, {base.id: base}.get)
        yield {"selected head": (called[selected.id],), "merge base": (called[common.id],),
               "shown content": (called[shown.id],), "shown path": (path,)}

        ((path, shown, _),) = store.current_files()
        compacted_leaves_two = [
            open_cfspage(pages[leaf], vault, peek_cfspage_header(pages[leaf])[2], index_keys.get)[1]
            for _, page_list in two["compacted_pages"]
            for leaf in cfspage_list(page_list, pages, vault, index_keys.get, 1)[1]
        ]
        yield {"retirement body": (records[80][0][1],), "deadline": (one["finalized_epoch_ms"] + 30 * DAY_MS,),
               "candidate 2 identity": (two["identity"],),
               "candidate 2 height and finalized time": (two["height"], two["finalized_epoch_ms"]),
               "retired bitmap": leaves(two, "retired_bitmap_pages")[1], "head bitmap": leaves(two, "head_bitmap_pages")[1],
               "checkpoint manifest": (starts[manifest],), "authority archive page": (archive,),
               "compacted data": compacted_leaves_two,
               "shown content": (called[shown.id],), "shown path": (path,)}

        (unit,), group = shown.content.units, records[2][1][1].message(4)
        name = pack_id_object_path(pack_locator_identity(records[2][1][1], shown.device), 13)
        place = group.message(4)
        copy_ = objects[name][place.uint(2):place.uint(2) + place.uint(3)]
        aad, unit_secret = unit_aad(vault, bytes(16), later, unit.id), unit_key(key, bytes(16), unit.id)
        plain = aead_open(1, unit_secret, copy_[:24], copy_[24:], aad)
        with contextlib.redirect_stdout(sys.stderr):
            write_export(os.path.join(root, "out"), store.current_files(), (), store.iter_content, store.verify_carrier)
        with open(os.path.join(root, "out", path), "rb") as handle:
            require(handle.read() == plain and keyed_hash(names, plain) == unit.id, "the export differs")
        yield {"unit identity": (unit.id,), "pack": (starts[name],),
               "scheme, offset and length": (group.uint(1), place.uint(2), place.uint(3)), "unit key": (unit_secret,),
               "unit associated data": (aad,), "unit nonce": (copy_[:24],), "unit plaintext": (plain,),
               "exported file": (path,), "exported text": (plain.decode(),)}


OBJECT_KINDS = {"c": "checkpoint", "k": "checkpoint-data", "s": "store", "i": "segment", "p": "pack",
                "r": "recovery", "a": "audit-segment", "u": "format-notice"}


def _hashed_length(text, prefix):
    require(text.startswith(prefix), "invalid object name")
    value, separator, length = text[len(prefix):].partition("-")
    require(separator and len(length) == 8 and all(c in "0123456789abcdef" for c in length), "invalid length")
    return unbase32(value, 32), int(length, 16)


def sharded_object_name(kind, owner, seq, identity, length, sequence_shard_digits=13):
    """4.2: segment, audit, checkpoint and pack names sit in a shard directory
    named by the declared first digits of the 16 sequence (or slot) hex digits."""
    sequence = "%016x" % seq
    return "%s/%s/%s/%s-b3-%s-%08x" % (kind, base32(owner), sequence[:sequence_shard_digits], sequence, base32(identity), length)


def _sharded_position(rest, sequence_shard_digits=13):
    """Owner, sequence and remaining text of `<owner>/<seq[0..13]>/<seq:016x>-...`."""
    parts = rest.split("/")
    require(len(parts) == 3, "invalid sharded object name framing")
    owner, shard, tail = parts
    require(len(tail) > 17 and tail[16] == "-", "invalid sharded object name")
    seq = tail[:16]
    require(all(c in "0123456789abcdef" for c in seq), "invalid sequence")
    require(len(shard) == sequence_shard_digits and seq.startswith(shard), "object shard differs from its sequence")
    return unbase32(owner, 32), int(seq, 16), tail[17:]


CONTAINER_MAGIC = b"CFSSCTR\n"
CONTAINER_HEADER = CONTAINER_MAGIC + struct.pack(">I", 1)
CONTAINER_MAX_BYTES = 33554432
CONTAINER_MAX_SEGMENTS_COUNT = 4096
MIN_SEGMENT_BYTES = MIN_SIGNED_OBJECT_BYTES
MAX_SEGMENT_BYTES = 32 * 1024 * 1024 - 16


def _container_name_identity(device, first, tail):
    """4.2: `<last:016x>-b3-<hash>-<length:08x>` after the first sequence of a container name."""
    require(len(tail) > 17 and tail[16] == "-" and all(c in "0123456789abcdef" for c in tail[:16]),
            "invalid container last sequence")
    last = int(tail[:16], 16)
    require(0 < first <= last and last - first < CONTAINER_MAX_SEGMENTS_COUNT, "invalid container sequence range")
    hashed = _hashed_length(tail[17:], "b3-")
    require(len(CONTAINER_HEADER) + 4 + MIN_SEGMENT_BYTES <= hashed[1] <= CONTAINER_MAX_BYTES,
            "invalid container length")
    return device, first, last, hashed


def container_segments(wire, sealed, residue=None, *, allow_torn=False, expected_vault_id=None):
    """7.1: the (device, seq, segment bytes) entries of a container or tail file.

    A sealed container must be complete. A tail stops at its first damaged entry
    or zero-filled remainder; scanning never resumes after it."""
    if len(wire) > CONTAINER_MAX_BYTES:
        raise ResourceLimitError("container exceeds its byte limit")
    if len(wire) >= len(CONTAINER_HEADER) and wire[:8] == CONTAINER_MAGIC:
        require_container_version(wire, "index container version")
    require(wire[:len(CONTAINER_HEADER)] == CONTAINER_HEADER[:len(wire)], "invalid container header")
    entries, position = [], len(CONTAINER_HEADER)
    while len(wire) >= len(CONTAINER_HEADER) and position < len(wire):
        if (not sealed or allow_torn) and not any(wire[position:]):
            if residue is not None:
                residue.append("zero-filled remainder")
            break
        rest = len(wire) - position
        if rest < 4:
            if residue is not None:
                residue.append("incomplete entry length")
            break
        length = struct.unpack_from(">I", wire, position)[0]
        if length > rest - 4:
            if residue is not None:
                residue.append("incomplete entry")
            break
        if not MIN_SEGMENT_BYTES <= length <= MAX_SEGMENT_BYTES:
            if not sealed:
                if residue is not None:
                    residue.append("entry length out of range")
                break
            raise FormatError("container entry length out of range")
        segment = wire[position + 4:position + 4 + length]
        last = position + 4 + length == len(wire)
        try:
            require(len(segment) >= SIGNED_PREFIX_BYTES and segment[:8] == SEGMENT_MAGIC, "invalid segment framing")
            seg_form = struct.unpack_from(">I", segment, 8)[0]
            seg_id_type = struct.unpack_from(">I", segment, 28)[0]
            seg_sig_alg = struct.unpack_from(">I", segment, 72)[0]
            require(seg_form != 0 and seg_id_type != 0 and seg_sig_alg != 0, "zero field in segment header")
            require(expected_vault_id is None or segment[12:28] == expected_vault_id,
                    "segment belongs to another vault")
            if seg_id_type > 1:
                raise UnsupportedVersion("unsupported segment signer id type %d" % seg_id_type)
            if seg_sig_alg > 1:
                raise UnsupportedVersion("unsupported segment signature algorithm %d" % seg_sig_alg)
            ed25519_verify(segment[32:64], segment[-64:], segment[:-64])
        except UnsupportedVersion:
            raise
        except FormatError:
            if not sealed or (allow_torn and last):
                if residue is not None:
                    residue.append("invalid signed entry")
                break
            raise
        device, seq = segment[32:64], struct.unpack_from(">Q", segment, 64)[0]
        if entries:
            if not sealed and (entries[-1][0] != device or entries[-1][1] + 1 != seq):
                if residue is not None:
                    residue.append("entry author or sequence differs")
                break
            require(entries[-1][0] == device and entries[-1][1] + 1 == seq, "container entries are not consecutive")
        entries.append((device, seq, segment))
        position += 4 + length
    if len(entries) > CONTAINER_MAX_SEGMENTS_COUNT:
        raise ResourceLimitError("container exceeds its entry limit")
    if sealed:
        require(entries and (position == len(wire) or allow_torn and residue),
                "invalid sealed container")
    return entries


def parse_tail_name(relative, sequence_shard_digits=13):
    """4.2: `i/<device>/<first:016x[0..13]>/.open-<first:016x>` -> (device, first)."""
    parts = relative.split("/")
    require(len(parts) == 4 and parts[0] == "i" and parts[3].startswith(".open-"), "invalid tail file name")
    owner, shard, tail = parts[1], parts[2], parts[3][6:]
    require(len(tail) == 16 and all(c in "0123456789abcdef" for c in tail),
            "invalid tail file name")
    require(len(shard) == sequence_shard_digits and tail.startswith(shard), "tail shard differs from its sequence")
    return unbase32(owner, 32), int(tail, 16)


def parse_object_name(name, sequence_shard_digits=13, hash_shard_chars=1):
    """4.2: canonical Format-1 store object names."""
    try:
        length_bytes = len(name.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise FormatError("invalid UTF-8 in object name") from error
    require(length_bytes <= 256, "object name exceeds its byte limit")
    require("/" in name, "invalid object name")
    kind, rest = name.split("/", 1)
    require(kind in OBJECT_KINDS, "unknown object kind")
    if kind == "s":
        require("/" not in rest, "invalid store marker path")
        store_id = unbase32(rest, 16)
        require(store_id != bytes(16), "all-zero store identity")
        return OBJECT_KINDS[kind], store_id
    if kind == "u":
        require("/" not in rest and rest.startswith("b3-"), "invalid format notice path")
        identity = _hashed_length(rest, "b3-")
        require(identity[1] >= SIGNED_PREFIX_BYTES, "invalid format notice length")
        return OBJECT_KINDS[kind], identity
    if kind == "i":
        device, seq, tail = _sharded_position(rest, sequence_shard_digits)
        if not tail.startswith("b3-"):
            return OBJECT_KINDS["i"] + "-container", _container_name_identity(device, seq, tail)
        return OBJECT_KINDS[kind], (device, seq, _hashed_length(tail, "b3-"))
    if kind in ("a", "c"):
        device, seq, tail = _sharded_position(rest, sequence_shard_digits)
        identity = (device, seq, _hashed_length(tail, "b3-"))
        if kind == "c":
            require(identity[1] > 0 and identity[2][1] > 0, "invalid checkpoint sequence or length")
        return OBJECT_KINDS[kind], identity
    if kind == "p":
        owner, slot, tail = _sharded_position(rest, sequence_shard_digits)
        digest_value, length = _hashed_length(tail, "b3-")
        validate_pack_identity(slot, length)
        return OBJECT_KINDS[kind], (owner, slot, digest_value, length)
    if kind in ("k", "r"):
        if hash_shard_chars:
            shard, separator, tail = rest.partition("/")
            require(separator and len(shard) == hash_shard_chars and tail.startswith("b3-")
                    and shard == tail[3:3 + hash_shard_chars], "hash-sharded object shard differs from its hash")
        else:
            tail = rest
            require("/" not in tail and tail.startswith("b3-"), "invalid hash-sharded object path")
        identity = _hashed_length(tail, "b3-")
        require(identity[1] > 0, "invalid hash-sharded object length")
        return OBJECT_KINDS[kind], identity
    raise FormatError("unknown object kind")


def main(argv=None):
    parser = argparse.ArgumentParser(description="CipherFS reference decryptor (format 1).")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="list the current files")
    listing.add_argument("vault")
    listing.add_argument("--recovery-key", action="store_true", help="unlock with the recovery key")
    export = commands.add_parser("export", help="export the current files into a new directory")
    export.add_argument("vault")
    export.add_argument("target")
    export.add_argument("--recovery-key", action="store_true", help="unlock with the recovery key")
    store = commands.add_parser("export-store", help="replay core store logs and export current files")
    store.add_argument("store")
    store.add_argument("target")
    store.add_argument("--recovery-anchor", help="select a verified recovery branch by anchor identity (64 hex digits)")
    store.add_argument("--trust-anchor", help="versioned init-info.json file to pin the store's vault")
    store.add_argument("--allow-pre-upgrade-snapshot", action="store_true",
                       help="export the last verified pre-upgrade anchor snapshot (exits with code 3)")
    verify = commands.add_parser("verify-store", help="check exact store and checkpoint reachability")
    verify.add_argument("store")
    verify.add_argument("--trust-anchor", help="versioned init-info.json file to pin the store's vault")
    for command in (listing, export):
        command.add_argument("--source-id", help="symmetric unlock source identity")
        command.add_argument("--key-file", help="private file containing exactly 32 raw key bytes")
    vectors = commands.add_parser("check-vectors", help="verify a format-vectors directory")
    vectors.add_argument("directory")
    arguments = parser.parse_args(argv)
    handler = {"list": command_list, "export": command_export, "export-store": command_export_store,
               "verify-store": command_verify_store,
               "check-vectors": command_check_vectors}
    try:
        return handler[arguments.command](arguments) or 0
    except FormatError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
