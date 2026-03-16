"""
password_manager/vault/store.py
---------------------------------
Vault storage layer — load, save, and CRUD operations.

The vault file format:
  - JSON header (unencrypted): metadata (salt, KDF params, version)
  - Binary blob (encrypted):   AES-256-GCM ciphertext of JSON entries

Separating the header from the encrypted body means we can read the
KDF parameters needed to derive the key before attempting decryption.

File layout (newline-delimited):
  Line 1: JSON metadata header
  Line 2+: base64-encoded encrypted payload
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag

from password_manager.crypto.engine import (
    decrypt,
    derive_key,
    encrypt,
    generate_salt,
)
from password_manager.models import VaultEntry, VaultMetadata

logger = logging.getLogger("password_manager.vault")


class WrongPasswordError(Exception):
    """Raised when the master password or keyfile is incorrect."""


class VaultNotFoundError(Exception):
    """Raised when the vault file does not exist."""


class VaultCorruptedError(Exception):
    """Raised when the vault file cannot be parsed."""


@dataclass
class Vault:
    """
    In-memory representation of the decrypted vault.

    After loading, all entries are available in plain text.
    Call save() to re-encrypt and persist any changes.
    """
    path:            Path
    metadata:        VaultMetadata
    entries:         list[VaultEntry]    = field(default_factory=list)
    _key:            bytes               = field(default=b"", repr=False)
    _keyfile_path:   Path | None         = field(default=None, repr=False)

    # ------------------------------------------------------------------
    # Factory methods
    # ------------------------------------------------------------------

    @classmethod
    def create(
        cls,
        path:            Path,
        master_password: str,
        keyfile_path:    Path | None = None,
        iterations:      int = 600_000,
    ) -> "Vault":
        """
        Initialise a brand-new vault at the given path.

        Generates a fresh salt, derives the key, and saves an empty vault.
        """
        if path.exists():
            raise FileExistsError(f"Vault already exists: {path}")

        salt     = generate_salt()
        metadata = VaultMetadata(
            salt=salt,
            iterations=iterations,
            use_keyfile=keyfile_path is not None,
        )
        key = derive_key(master_password, salt, iterations, keyfile_path)

        vault = cls(
            path=path,
            metadata=metadata,
            entries=[],
            _key=key,
            _keyfile_path=keyfile_path,
        )
        vault.save()
        logger.info("Vault created", extra={"path": str(path)})
        return vault

    @classmethod
    def load(
        cls,
        path:            Path,
        master_password: str,
        keyfile_path:    Path | None = None,
    ) -> "Vault":
        """
        Load and decrypt an existing vault.

        Raises:
            VaultNotFoundError:  If the vault file does not exist.
            WrongPasswordError:  If the password/keyfile is incorrect.
            VaultCorruptedError: If the file cannot be parsed.
        """
        if not path.exists():
            raise VaultNotFoundError(
                f"No vault found at {path}. "
                f"Run 'passman init' to create one."
            )

        try:
            with path.open("rb") as f:
                header_line = f.readline()
                payload     = f.read()
        except OSError as exc:
            raise VaultCorruptedError(f"Cannot read vault file: {exc}") from exc

        try:
            metadata = VaultMetadata.from_dict(json.loads(header_line))
        except (json.JSONDecodeError, KeyError) as exc:
            raise VaultCorruptedError(f"Vault header is corrupted: {exc}") from exc

        key = derive_key(
            master_password,
            metadata.salt,
            metadata.iterations,
            keyfile_path,
        )

        try:
            ciphertext = base64.b64decode(payload)
            plaintext  = decrypt(ciphertext, key)
        except InvalidTag:
            raise WrongPasswordError(
                "Wrong master password or keyfile. Vault could not be decrypted."
            )
        except Exception as exc:
            raise VaultCorruptedError(f"Vault payload is corrupted: {exc}") from exc

        try:
            entries_data = json.loads(plaintext)
            entries      = [VaultEntry.from_dict(e) for e in entries_data]
        except (json.JSONDecodeError, KeyError) as exc:
            raise VaultCorruptedError(f"Vault entries are corrupted: {exc}") from exc

        logger.info(
            "Vault loaded",
            extra={"path": str(path), "entries": len(entries)},
        )
        return cls(
            path=path,
            metadata=metadata,
            entries=entries,
            _key=key,
            _keyfile_path=keyfile_path,
        )

    def save(self) -> None:
        """
        Encrypt and write the vault to disk.

        Uses a write-then-rename pattern to prevent data loss if the
        process is interrupted mid-write.
        """
        plaintext  = json.dumps([e.to_dict() for e in self.entries]).encode()
        ciphertext = encrypt(plaintext, self._key)
        header     = json.dumps(self.metadata.to_dict()).encode()

        # Write to a temp file first, then rename atomically
        tmp_path = self.path.with_suffix(".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with tmp_path.open("wb") as f:
            f.write(header + b"\n")
            f.write(base64.b64encode(ciphertext))

        tmp_path.replace(self.path)
        logger.debug("Vault saved", extra={"path": str(self.path)})

    # ------------------------------------------------------------------
    # CRUD operations
    # ------------------------------------------------------------------

    def add(self, entry: VaultEntry) -> None:
        """Add a new entry. Raises ValueError if name already exists."""
        if self.find_by_name(entry.name):
            raise ValueError(
                f"An entry named '{entry.name}' already exists. "
                f"Use 'update' to modify it."
            )
        self.entries.append(entry)
        self.save()

    def get(self, entry_id: str) -> VaultEntry | None:
        """Find an entry by its UUID."""
        return next((e for e in self.entries if e.id == entry_id), None)

    def find_by_name(self, name: str) -> VaultEntry | None:
        """Case-insensitive name lookup."""
        name_lower = name.lower()
        return next(
            (e for e in self.entries if e.name.lower() == name_lower),
            None,
        )

    def search(self, query: str) -> list[VaultEntry]:
        """
        Search entries by name, URL, username, or tags.

        Case-insensitive substring match across all searchable fields.
        """
        q = query.lower()
        return [
            e for e in self.entries
            if q in e.name.lower()
            or (e.url      and q in e.url.lower())
            or (e.username and q in e.username.lower())
            or any(q in tag.lower() for tag in e.tags)
        ]

    def update(self, entry_id: str, **kwargs) -> VaultEntry:
        """
        Update fields on an existing entry.

        Raises ValueError if the entry is not found.
        """
        for i, entry in enumerate(self.entries):
            if entry.id == entry_id:
                updated         = entry.with_updates(**kwargs)
                self.entries[i] = updated
                self.save()
                return updated
        raise ValueError(f"No entry found with id '{entry_id}'")

    def delete(self, entry_id: str) -> bool:
        """
        Remove an entry by ID.

        Returns True if deleted, False if not found.
        """
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        if len(self.entries) < before:
            self.save()
            return True
        return False

    def list_all(self) -> list[VaultEntry]:
        """Return all entries sorted alphabetically by name."""
        return sorted(self.entries, key=lambda e: e.name.lower())
