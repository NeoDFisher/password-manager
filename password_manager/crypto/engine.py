"""
password_manager/crypto/engine.py
-----------------------------------
Cryptographic operations for the vault.

Key derivation:
  PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP 2023 recommendation).
  If a keyfile is provided, its SHA-256 hash is mixed into the password
  before key derivation — requiring both secrets to decrypt.

Encryption:
  AES-256-GCM (authenticated encryption). The 16-byte authentication tag
  is appended to the ciphertext. Any tampering with the vault file causes
  decryption to fail with an authentication error before any data is exposed.

All crypto uses the Python standard library (hashlib + hmac + secrets).
AES-GCM is implemented via the `cryptography` package — the only dependency.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Number of bytes for the AES-256 key
_KEY_LENGTH = 32
# Number of bytes for the GCM nonce (96-bit is standard for AES-GCM)
_NONCE_LENGTH = 12
# Number of bytes for the KDF salt
_SALT_LENGTH = 32


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt."""
    return secrets.token_bytes(_SALT_LENGTH)


def derive_key(
    master_password: str,
    salt:            bytes,
    iterations:      int = 600_000,
    keyfile_path:    Path | None = None,
) -> bytes:
    """
    Derive a 256-bit encryption key from a master password (and optional keyfile).

    If a keyfile is provided, its SHA-256 hash is appended to the password
    bytes before key derivation. This means both the master password AND
    the keyfile are required to unlock the vault.

    Args:
        master_password: The user's master password string.
        salt:            Random salt stored in the vault metadata.
        iterations:      PBKDF2 iteration count (higher = slower brute force).
        keyfile_path:    Optional path to a keyfile for two-factor protection.

    Returns:
        32-byte AES-256 key.
    """
    password_bytes = master_password.encode("utf-8")

    if keyfile_path is not None:
        keyfile_hash = _hash_keyfile(keyfile_path)
        # Combine password and keyfile hash deterministically
        password_bytes = password_bytes + b":" + keyfile_hash

    key = hashlib.pbkdf2_hmac(
        hash_name=  "sha256",
        password=   password_bytes,
        salt=       salt,
        iterations= iterations,
        dklen=      _KEY_LENGTH,
    )
    return key


def _hash_keyfile(path: Path) -> bytes:
    """
    Compute the SHA-256 hash of a keyfile's contents.

    Hashing the file means the key derivation is sensitive to the exact
    content of the keyfile, not just its path.
    """
    if not path.exists():
        raise FileNotFoundError(f"Keyfile not found: {path}")

    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65_536):
            h.update(chunk)
    return h.digest()


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt plaintext with AES-256-GCM.

    Returns: nonce (12 bytes) + ciphertext + auth tag (16 bytes)

    The nonce is prepended to the ciphertext so it can be extracted
    during decryption. A fresh random nonce is generated for every
    encryption operation — never reuse a nonce with the same key.

    Args:
        plaintext: The data to encrypt (e.g. JSON-encoded vault contents).
        key:       32-byte AES-256 key from derive_key().

    Returns:
        nonce + ciphertext_with_tag as a single bytes object.
    """
    nonce = os.urandom(_NONCE_LENGTH)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ciphertext


def decrypt(ciphertext_with_nonce: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext.

    Args:
        ciphertext_with_nonce: nonce (12 bytes) + ciphertext + auth tag.
        key:                   32-byte AES-256 key from derive_key().

    Returns:
        Original plaintext bytes.

    Raises:
        InvalidTag: If the key is wrong or the vault has been tampered with.
    """
    nonce      = ciphertext_with_nonce[:_NONCE_LENGTH]
    ciphertext = ciphertext_with_nonce[_NONCE_LENGTH:]
    aesgcm     = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)


def generate_keyfile(path: Path) -> None:
    """
    Generate a new random keyfile at the given path.

    The keyfile contains 64 bytes of cryptographically secure random data
    encoded as a hex string — safe to store as a text file.

    Args:
        path: Where to write the keyfile.

    Raises:
        FileExistsError: If a file already exists at that path.
    """
    if path.exists():
        raise FileExistsError(f"Keyfile already exists: {path}")

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as f:
        f.write(secrets.token_hex(64))
