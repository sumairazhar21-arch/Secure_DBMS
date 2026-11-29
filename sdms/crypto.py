"""Cryptographic primitives used by SDMS.

Nothing here implements a cryptographic algorithm. Every operation is a thin,
well-named wrapper around the audited `cryptography` (pyca) library so the rest
of the application never touches raw primitives, padding modes or nonces.

Algorithms (see docs/03_cryptographic_design.md for the justification):
  * AES-256-GCM      - authenticated encryption of document content/metadata
                       and of users' private keys (confidentiality + integrity)
  * RSA-3072 OAEP    - wrapping (encrypting) per-document keys for each user
    (SHA-256, MGF1)
  * Ed25519          - digital signature over each stored document version
  * scrypt           - deriving key-encryption keys from passwords / recovery codes
  * SHA-256          - content fingerprints
  * HMAC-SHA256      - audit-log hash chain (see audit.py)
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_LEN = 32          # 256-bit symmetric keys
NONCE_LEN = 12        # 96-bit GCM nonce (NIST SP 800-38D recommendation)
TAG_LEN = 16
SALT_LEN = 16


class IntegrityError(Exception):
    """Raised when authenticated decryption, unwrapping or verification fails."""


# --------------------------------------------------------------------------- #
# Symmetric (AES-256-GCM)
# --------------------------------------------------------------------------- #
def random_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return nonce || ciphertext || tag. A fresh random nonce is used per call.

    Each data key encrypts at most two messages (content + metadata) so random
    96-bit nonces are far from the GCM birthday bound.
    """
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if blob is None or len(blob) < NONCE_LEN + TAG_LEN:
        raise IntegrityError("ciphertext truncated")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as exc:
        raise IntegrityError("authentication tag mismatch (data modified or wrong key/context)") from exc


# --------------------------------------------------------------------------- #
# Key derivation (scrypt)
# --------------------------------------------------------------------------- #
def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive_kek(secret: str, salt: bytes, n: int = 2 ** 15) -> bytes:
    """Derive a 256-bit key-encryption key from a human secret (memory-hard)."""
    return Scrypt(salt=salt, length=KEY_LEN, n=n, r=8, p=1).derive(secret.encode("utf-8"))


# --------------------------------------------------------------------------- #
# Asymmetric encryption (RSA-OAEP) for key wrapping
# --------------------------------------------------------------------------- #
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def generate_encryption_keypair(bits: int = 3072) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def wrap_key(public_key_der: bytes, key: bytes) -> bytes:
    pub = serialization.load_der_public_key(public_key_der)
    return pub.encrypt(key, _OAEP)


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    try:
        return private_key.decrypt(wrapped, _OAEP)
    except ValueError as exc:
        raise IntegrityError("key unwrap failed") from exc


# --------------------------------------------------------------------------- #
# Digital signatures (Ed25519)
# --------------------------------------------------------------------------- #
def generate_signing_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def sign(private_key: ed25519.Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def verify_signature(public_key_raw: bytes, signature: bytes, message: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key_raw).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --------------------------------------------------------------------------- #
# Serialisation helpers
# --------------------------------------------------------------------------- #
def rsa_public_der(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def rsa_private_der(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def load_rsa_private(der: bytes) -> rsa.RSAPrivateKey:
    return serialization.load_der_private_key(der, password=None)


def ed25519_public_raw(private_key: ed25519.Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_private_raw(private_key: ed25519.Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def load_ed25519_private(raw: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw)


# --------------------------------------------------------------------------- #
# Hashing / misc
# --------------------------------------------------------------------------- #
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(public_key_bytes: bytes) -> str:
    h = hashlib.sha256(public_key_bytes).hexdigest()[:32]
    return ":".join(h[i:i + 4] for i in range(0, len(h), 4))


def new_recovery_code() -> str:
    """120-bit random recovery code, shown to the user exactly once."""
    raw = base64.b32encode(secrets.token_bytes(15)).decode("ascii")  # 24 chars
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


# --------------------------------------------------------------------------- #
# Associated-data labels. Binding ciphertext to its context means a blob cannot
# be swapped between documents, versions, users or purposes without detection.
# --------------------------------------------------------------------------- #
def aad_umk(user_id: str, kind: str) -> bytes:
    return f"sdms/v1/umk/{kind}/{user_id}".encode()


def aad_private_key(user_id: str, purpose: str, key_id: str) -> bytes:
    return f"sdms/v1/privkey/{purpose}/{user_id}/{key_id}".encode()


def aad_content(doc_id: str, version: int) -> bytes:
    return f"sdms/v1/doc/{doc_id}/v{version}/content".encode()


def aad_meta(doc_id: str, version: int) -> bytes:
    return f"sdms/v1/doc/{doc_id}/v{version}/meta".encode()
