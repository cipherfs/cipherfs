"""Synthetic values used only by the private test harness, never cloud accounts."""
from dataclasses import dataclass

AWS_CREDENTIAL_ENV_NAMES = (
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"
)
TEST_BUCKET = "test-bucket"
TEST_REGION = "us-east-1"
TEST_PREFIX = "vault"


@dataclass(frozen=True, repr=False)
class SyntheticCredentials:
    access_key_secret: bytes
    secret_key_secret: bytes
    session_token_secret: bytes


# Tests in C, Go and Python use these exact synthetic bytes in test source.
# These are not account credentials; no credential values belong in ready JSON.
INITIAL_CREDENTIALS = SyntheticCredentials(
    b"CIPHERFSTESTACCESS0001",
    b"cipherfs-fixture-only-secret-0001",
    b"cipherfs-fixture-only-session-0001",
)
ROTATED_CREDENTIALS = SyntheticCredentials(
    b"CIPHERFSTESTACCESS0002",
    b"cipherfs-fixture-only-secret-0002",
    b"cipherfs-fixture-only-session-0002",
)
WRONG_SECRET_KEY_SECRET = b"cipherfs-fixture-only-wrong-secret"
WRONG_SESSION_TOKEN_SECRET = b"cipherfs-fixture-only-wrong-session"
