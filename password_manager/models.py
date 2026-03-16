"""
password_manager/models.py
---------------------------
Domain models for vault entries and vault metadata.

VaultEntry is the core domain object — one entry per stored credential.
VaultMetadata holds encryption parameters stored unencrypted in the vault
file header so the correct decryption settings can be reconstructed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class VaultEntry:
    """
    A single stored credential.

    All fields except id, name, and created_at are optional so the
    vault can store anything from a simple password to a full login
    with URL, username, notes, and tags.
    """
    id:         str
    name:       str
    username:   str | None        = None
    password:   str               = ""
    url:        str | None        = None
    notes:      str | None        = None
    tags:       list[str]         = field(default_factory=list)
    created_at: datetime          = field(default_factory=datetime.now)
    updated_at: datetime          = field(default_factory=datetime.now)

    @classmethod
    def create(
        cls,
        name:     str,
        password: str,
        username: str | None = None,
        url:      str | None = None,
        notes:    str | None = None,
        tags:     list[str] | None = None,
    ) -> "VaultEntry":
        """Factory with auto-generated ID and timestamps."""
        now = datetime.now()
        return cls(
            id=str(uuid.uuid4()),
            name=name,
            username=username,
            password=password,
            url=url,
            notes=notes,
            tags=tags or [],
            created_at=now,
            updated_at=now,
        )

    def with_updates(self, **kwargs) -> "VaultEntry":
        """Return a new entry with updated fields and refreshed updated_at."""
        updated = {
            "id":         self.id,
            "name":       self.name,
            "username":   self.username,
            "password":   self.password,
            "url":        self.url,
            "notes":      self.notes,
            "tags":       self.tags,
            "created_at": self.created_at,
            "updated_at": datetime.now(),
            **kwargs,
        }
        return VaultEntry(**updated)

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "name":       self.name,
            "username":   self.username,
            "password":   self.password,
            "url":        self.url,
            "notes":      self.notes,
            "tags":       self.tags,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VaultEntry":
        return cls(
            id=data["id"],
            name=data["name"],
            username=data.get("username"),
            password=data.get("password", ""),
            url=data.get("url"),
            notes=data.get("notes"),
            tags=data.get("tags", []),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
        )


@dataclass
class VaultMetadata:
    """
    Encryption parameters stored in the vault file header (unencrypted).

    These values are needed to reconstruct the same key from the master
    password + keyfile on each unlock. They are not secret — only the
    master password and keyfile are secret.
    """
    version:      int   = 1
    kdf:          str   = "pbkdf2-sha256"  # key derivation function
    iterations:   int   = 600_000          # OWASP 2023 recommendation
    salt:         bytes = field(default_factory=lambda: b"")
    use_keyfile:  bool  = False

    def to_dict(self) -> dict:
        return {
            "version":     self.version,
            "kdf":         self.kdf,
            "iterations":  self.iterations,
            "salt":        self.salt.hex(),
            "use_keyfile": self.use_keyfile,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VaultMetadata":
        return cls(
            version=data.get("version", 1),
            kdf=data.get("kdf", "pbkdf2-sha256"),
            iterations=data.get("iterations", 600_000),
            salt=bytes.fromhex(data["salt"]),
            use_keyfile=data.get("use_keyfile", False),
        )
