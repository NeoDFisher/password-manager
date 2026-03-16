Password Manager - Python Command Line
A local, encrypted command-line password manager. All stored in a single AES-256-GCM encrypted vault file on your machine


Installing

```bash
pip install -e .
```

Only one external dependency: `cryptography` (for AES-GCM).

---

Using::
```bash
# Create a new vault (password only)
passman init

# Create a vault with master password + keyfile (two-factor)
passman init --keyfile ~/.passman.key

# Add an entry (prompts for password)
passman add GitHub --username alice --url https://github.com --tags dev,work

# Add with auto-generated password
passman add GitHub --generate --length 24

# Retrieve an entry (password masked by default)
passman get GitHub

# Reveal the password
passman get GitHub --show

# List all entries
passman list

# Search by name, URL, username, or tag
passman search work

# Update an entry
passman update GitHub --password   # prompts for new password
passman update GitHub --username bob --url https://github.com/bob

# Delete an entry
passman delete GitHub
passman delete GitHub --yes        # skip confirmation

# Generate a standalone password
passman generate
passman generate --length 32 --no-symbols
```

---

Security:



Vault Protection::

With `--keyfile`, both the master password AND the keyfile are required to decrypt the vault. Losing either one means the vault cannot be opened.

```bash
passman init --keyfile ~/.passman.key
# Back up ~/.passman.key somewhere safe (USB drive, secure storage)
# Every subsequent command needs: passman --keyfile ~/.passman.key <command>
```

Testing::
```bash
pytest
```

