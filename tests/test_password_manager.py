"""
tests/test_password_manager.py
--------------------------------
Tests for crypto, vault, and generator components.

No real vault files are created outside tmp_path —
all tests are fully isolated.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from password_manager.crypto.engine import (
    decrypt, derive_key, encrypt, generate_keyfile, generate_salt
)
from password_manager.generator.generator import (
    PasswordPolicy, estimate_strength, generate
)
from password_manager.models import VaultEntry, VaultMetadata
from password_manager.vault.store import (
    Vault, WrongPasswordError, VaultNotFoundError
)


# ---------------------------------------------------------------------------
# Crypto tests
# ---------------------------------------------------------------------------

class TestCrypto:
    def test_encrypt_decrypt_roundtrip(self):
        salt      = generate_salt()
        key       = derive_key("password", salt)
        plaintext = b"secret vault data"
        assert decrypt(encrypt(plaintext, key), key) == plaintext

    def test_wrong_key_raises_invalid_tag(self):
        from cryptography.exceptions import InvalidTag
        salt       = generate_salt()
        key        = derive_key("correct", salt)
        wrong_key  = derive_key("wrong",   salt)
        ciphertext = encrypt(b"data", key)
        with pytest.raises(InvalidTag):
            decrypt(ciphertext, wrong_key)

    def test_different_salts_produce_different_keys(self):
        salt1 = generate_salt()
        salt2 = generate_salt()
        key1  = derive_key("password", salt1)
        key2  = derive_key("password", salt2)
        assert key1 != key2

    def test_keyfile_changes_derived_key(self, tmp_path):
        keyfile = tmp_path / "keyfile.key"
        generate_keyfile(keyfile)
        salt     = generate_salt()
        key_with  = derive_key("pass", salt, keyfile_path=keyfile)
        key_without = derive_key("pass", salt)
        assert key_with != key_without

    def test_generate_salt_is_random(self):
        assert generate_salt() != generate_salt()

    def test_salt_is_32_bytes(self):
        assert len(generate_salt()) == 32

    def test_key_is_32_bytes(self):
        key = derive_key("password", generate_salt())
        assert len(key) == 32

    def test_generate_keyfile_creates_file(self, tmp_path):
        path = tmp_path / "my.key"
        generate_keyfile(path)
        assert path.exists()
        assert len(path.read_text()) > 0

    def test_generate_keyfile_raises_if_exists(self, tmp_path):
        path = tmp_path / "existing.key"
        path.touch()
        with pytest.raises(FileExistsError):
            generate_keyfile(path)


# ---------------------------------------------------------------------------
# Generator tests
# ---------------------------------------------------------------------------

class TestGenerator:
    def test_generates_password_of_correct_length(self):
        pw = generate(PasswordPolicy(length=16))
        assert len(pw) == 16

    def test_default_includes_all_character_classes(self):
        pw = generate(PasswordPolicy(length=32))
        assert any(c.isupper() for c in pw)
        assert any(c.islower() for c in pw)
        assert any(c.isdigit() for c in pw)

    def test_no_symbols_excludes_symbols(self):
        symbols = set("!@#$%^&*-_=+?")
        for _ in range(20):
            pw = generate(PasswordPolicy(length=20, use_symbols=False))
            assert not any(c in symbols for c in pw)

    def test_exclude_similar_removes_ambiguous_chars(self):
        similar = set("lLiI1oO0")
        for _ in range(20):
            pw = generate(PasswordPolicy(length=30, exclude_similar=True))
            assert not any(c in similar for c in pw)

    def test_passwords_are_unique(self):
        passwords = {generate() for _ in range(20)}
        assert len(passwords) == 20

    def test_length_too_short_raises(self):
        with pytest.raises(ValueError, match="at least 4"):
            generate(PasswordPolicy(length=3))

    def test_estimate_strength_weak(self):
        label, _ = estimate_strength("abc")
        assert label == "weak"

    def test_estimate_strength_strong(self):
        label, _ = estimate_strength("Tr0ub4dor&3!xK@mP9")
        assert label in ("strong", "very strong")


# ---------------------------------------------------------------------------
# VaultEntry tests
# ---------------------------------------------------------------------------

class TestVaultEntry:
    def test_create_generates_id(self):
        entry = VaultEntry.create("GitHub", "password123")
        assert len(entry.id) == 36  # UUID format

    def test_create_sets_timestamps(self):
        from datetime import datetime
        entry = VaultEntry.create("Test", "pass")
        assert isinstance(entry.created_at, datetime)
        assert isinstance(entry.updated_at, datetime)

    def test_with_updates_refreshes_updated_at(self):
        import time
        entry   = VaultEntry.create("Test", "pass")
        time.sleep(0.01)
        updated = entry.with_updates(password="new_pass")
        assert updated.password == "new_pass"
        assert updated.updated_at >= entry.updated_at

    def test_roundtrip_serialisation(self):
        entry = VaultEntry.create(
            "GitHub", "pass123",
            username="alice",
            url="https://github.com",
            tags=["work", "dev"],
        )
        restored = VaultEntry.from_dict(entry.to_dict())
        assert restored.name     == entry.name
        assert restored.password == entry.password
        assert restored.tags     == entry.tags


# ---------------------------------------------------------------------------
# Vault tests
# ---------------------------------------------------------------------------

class TestVault:
    def test_create_and_load_vault(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        Vault.create(vault_path, "master123")
        loaded = Vault.load(vault_path, "master123")
        assert loaded.entries == []

    def test_wrong_password_raises(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        Vault.create(vault_path, "correct")
        with pytest.raises(WrongPasswordError):
            Vault.load(vault_path, "wrong")

    def test_vault_not_found_raises(self, tmp_path):
        with pytest.raises(VaultNotFoundError):
            Vault.load(tmp_path / "nonexistent.vault", "pass")

    def test_add_and_retrieve_entry(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        entry      = VaultEntry.create("GitHub", "secret123", username="alice")
        vault.add(entry)

        loaded = Vault.load(vault_path, "master")
        found  = loaded.find_by_name("GitHub")
        assert found is not None
        assert found.password == "secret123"
        assert found.username == "alice"

    def test_add_duplicate_name_raises(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        vault.add(VaultEntry.create("GitHub", "pass1"))
        with pytest.raises(ValueError, match="already exists"):
            vault.add(VaultEntry.create("GitHub", "pass2"))

    def test_update_entry(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        entry      = VaultEntry.create("GitHub", "old_pass")
        vault.add(entry)
        vault.update(entry.id, password="new_pass")

        loaded = Vault.load(vault_path, "master")
        assert loaded.find_by_name("GitHub").password == "new_pass"

    def test_delete_entry(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        entry      = VaultEntry.create("GitHub", "pass")
        vault.add(entry)
        vault.delete(entry.id)

        loaded = Vault.load(vault_path, "master")
        assert loaded.find_by_name("GitHub") is None

    def test_search_by_name(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        vault.add(VaultEntry.create("GitHub",   "pass1", tags=["dev"]))
        vault.add(VaultEntry.create("GitLab",   "pass2", tags=["dev"]))
        vault.add(VaultEntry.create("Facebook", "pass3"))
        results = vault.search("git")
        assert len(results) == 2

    def test_search_by_tag(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        vault.add(VaultEntry.create("Work Email", "pass1", tags=["work"]))
        vault.add(VaultEntry.create("Personal",   "pass2", tags=["personal"]))
        results = vault.search("work")
        assert len(results) == 1

    def test_vault_with_keyfile(self, tmp_path):
        vault_path   = tmp_path / "test.vault"
        keyfile_path = tmp_path / "keyfile.key"
        generate_keyfile(keyfile_path)

        Vault.create(vault_path, "master", keyfile_path=keyfile_path)

        # Correct password + keyfile → success
        loaded = Vault.load(vault_path, "master", keyfile_path=keyfile_path)
        assert loaded is not None

        # Correct password but no keyfile → failure
        with pytest.raises(WrongPasswordError):
            Vault.load(vault_path, "master")

    def test_list_all_sorted_alphabetically(self, tmp_path):
        vault_path = tmp_path / "test.vault"
        vault      = Vault.create(vault_path, "master")
        vault.add(VaultEntry.create("Zoom",    "pass"))
        vault.add(VaultEntry.create("Amazon",  "pass"))
        vault.add(VaultEntry.create("Netflix", "pass"))
        names = [e.name for e in vault.list_all()]
        assert names == ["Amazon", "Netflix", "Zoom"]
