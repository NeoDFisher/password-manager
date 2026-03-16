"""
password_manager/cli/main.py
------------------------------
CLI entry point — all 6 commands with secure password prompting.

Security notes:
  - Passwords are always read via getpass (no terminal echo).
  - Passwords are never printed in full by default — use --show to reveal.
  - The vault is loaded fresh for each command — no in-memory state persists
    between invocations.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# ANSI colours
# ---------------------------------------------------------------------------

_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_DIM    = "\033[2m"
_GREEN  = "\033[32m"
_YELLOW = "\033[33m"
_RED    = "\033[31m"
_CYAN   = "\033[36m"

_DEFAULT_VAULT = Path.home() / ".passman.vault"


def _prompt_master_password(confirm: bool = False) -> str:
    """Prompt for master password with optional confirmation."""
    password = getpass.getpass("  Master password: ")
    if confirm:
        confirm_pw = getpass.getpass("  Confirm password: ")
        if password != confirm_pw:
            print(f"{_RED}Error:{_RESET} Passwords do not match.")
            sys.exit(1)
    return password


def _load_vault(vault_path: Path, keyfile: Path | None):
    """Load and decrypt the vault, handling common errors."""
    from password_manager.vault.store import (
        VaultNotFoundError,
        WrongPasswordError,
        VaultCorruptedError,
        Vault,
    )
    password = _prompt_master_password()
    try:
        return Vault.load(vault_path, password, keyfile)
    except VaultNotFoundError as exc:
        print(f"{_RED}Error:{_RESET} {exc}")
        sys.exit(1)
    except WrongPasswordError as exc:
        print(f"{_RED}Error:{_RESET} {exc}")
        sys.exit(1)
    except VaultCorruptedError as exc:
        print(f"{_RED}Error:{_RESET} {exc}")
        sys.exit(1)


def _mask_password(password: str, show: bool) -> str:
    """Show full password or masked version."""
    if show:
        return f"{_YELLOW}{password}{_RESET}"
    return f"{_DIM}{'*' * min(len(password), 12)}{_RESET}"


def _print_entry(entry, show_password: bool = False) -> None:
    """Print a formatted entry."""
    print(f"\n  {_BOLD}{entry.name}{_RESET}  {_DIM}({entry.id[:8]}){_RESET}")
    if entry.username:
        print(f"  {'Username':<12} {entry.username}")
    print(f"  {'Password':<12} {_mask_password(entry.password, show_password)}")
    if entry.url:
        print(f"  {'URL':<12} {_CYAN}{entry.url}{_RESET}")
    if entry.tags:
        print(f"  {'Tags':<12} {', '.join(entry.tags)}")
    if entry.notes:
        print(f"  {'Notes':<12} {_DIM}{entry.notes}{_RESET}")
    print(f"  {'Updated':<12} {_DIM}{entry.updated_at.strftime('%Y-%m-%d %H:%M')}{_RESET}")


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def cmd_init(args) -> int:
    from password_manager.vault.store import Vault
    from password_manager.crypto.engine import generate_keyfile

    vault_path = args.vault

    if vault_path.exists():
        print(f"{_RED}Error:{_RESET} Vault already exists at {vault_path}")
        return 1

    keyfile_path = None
    if args.keyfile:
        keyfile_path = Path(args.keyfile)
        if not keyfile_path.exists():
            print(f"  Generating keyfile at {keyfile_path}...")
            generate_keyfile(keyfile_path)
            print(f"  {_GREEN}✓{_RESET} Keyfile created. {_YELLOW}Keep this file safe — losing it means losing your vault.{_RESET}")

    password = _prompt_master_password(confirm=True)

    Vault.create(vault_path, password, keyfile_path)
    print(f"\n  {_GREEN}✓{_RESET} Vault created at {vault_path}")
    return 0


def cmd_add(args) -> int:
    from password_manager.models import VaultEntry
    from password_manager.generator.generator import generate, PasswordPolicy

    vault = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)

    # Generate password if not provided
    if args.generate:
        policy   = PasswordPolicy(length=args.length)
        password = generate(policy)
        print(f"  {_DIM}Generated password: {_YELLOW}{password}{_RESET}")
    else:
        password = getpass.getpass("  Password (leave blank to generate): ")
        if not password:
            from password_manager.generator.generator import generate
            password = generate()
            print(f"  {_DIM}Generated: {_YELLOW}{password}{_RESET}")

    tags = [t.strip() for t in args.tags.split(",")] if args.tags else []

    entry = VaultEntry.create(
        name=args.name,
        password=password,
        username=args.username,
        url=args.url,
        notes=args.notes,
        tags=tags,
    )

    try:
        vault.add(entry)
    except ValueError as exc:
        print(f"{_RED}Error:{_RESET} {exc}")
        return 1

    print(f"\n  {_GREEN}✓{_RESET} '{args.name}' added to vault.")
    return 0


def cmd_get(args) -> int:
    vault = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)

    entry = vault.find_by_name(args.name)
    if not entry:
        print(f"{_RED}Error:{_RESET} No entry found for '{args.name}'")
        return 1

    _print_entry(entry, show_password=args.show)
    return 0


def cmd_list(args) -> int:
    vault   = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)
    entries = vault.list_all()

    if not entries:
        print(f"\n  {_DIM}Vault is empty. Use 'passman add' to store a password.{_RESET}")
        return 0

    print(f"\n  {_BOLD}{len(entries)} entries{_RESET}\n")
    print(f"  {'#':<4} {'Name':<30} {'Username':<20} {'Tags'}")
    print(f"  {'─' * 70}")

    for i, entry in enumerate(entries, 1):
        tags     = ", ".join(entry.tags) if entry.tags else _DIM + "—" + _RESET
        username = entry.username or f"{_DIM}—{_RESET}"
        print(f"  {_DIM}{i:<4}{_RESET} {entry.name:<30} {username:<20} {tags}")

    print()
    return 0


def cmd_search(args) -> int:
    vault   = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)
    results = vault.search(args.query)

    if not results:
        print(f"\n  {_DIM}No entries match '{args.query}'{_RESET}")
        return 0

    print(f"\n  {_BOLD}{len(results)} result(s) for '{args.query}'{_RESET}")
    for entry in results:
        _print_entry(entry, show_password=False)
    return 0


def cmd_update(args) -> int:
    vault = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)

    entry = vault.find_by_name(args.name)
    if not entry:
        print(f"{_RED}Error:{_RESET} No entry found for '{args.name}'")
        return 1

    updates = {}
    if args.username is not None: updates["username"] = args.username
    if args.url      is not None: updates["url"]      = args.url
    if args.notes    is not None: updates["notes"]    = args.notes
    if args.tags     is not None:
        updates["tags"] = [t.strip() for t in args.tags.split(",")]

    if args.password:
        new_password = getpass.getpass("  New password (leave blank to generate): ")
        if not new_password:
            from password_manager.generator.generator import generate
            new_password = generate()
            print(f"  {_DIM}Generated: {_YELLOW}{new_password}{_RESET}")
        updates["password"] = new_password

    if not updates:
        print(f"{_YELLOW}Warning:{_RESET} No fields to update. Use --password, --username, etc.")
        return 0

    vault.update(entry.id, **updates)
    print(f"\n  {_GREEN}✓{_RESET} '{args.name}' updated.")
    return 0


def cmd_delete(args) -> int:
    vault = _load_vault(args.vault, Path(args.keyfile) if args.keyfile else None)

    entry = vault.find_by_name(args.name)
    if not entry:
        print(f"{_RED}Error:{_RESET} No entry found for '{args.name}'")
        return 1

    if not args.yes:
        confirm = input(f"  Delete '{entry.name}'? [y/N] ")
        if confirm.lower() != "y":
            print("  Cancelled.")
            return 0

    vault.delete(entry.id)
    print(f"\n  {_GREEN}✓{_RESET} '{entry.name}' deleted from vault.")
    return 0


def cmd_generate(args) -> int:
    from password_manager.generator.generator import (
        generate, estimate_strength, PasswordPolicy
    )
    policy   = PasswordPolicy(
        length=args.length,
        use_symbols=not args.no_symbols,
        use_digits=not args.no_digits,
        exclude_similar=not args.allow_similar,
    )
    password = generate(policy)
    label, desc = estimate_strength(password)

    colour = {
        "weak": _RED, "fair": _YELLOW,
        "strong": _GREEN, "very strong": _GREEN
    }.get(label, _GREEN)

    print(f"\n  {_YELLOW}{password}{_RESET}")
    print(f"  Strength: {colour}{label.upper()}{_RESET}  {_DIM}{desc}{_RESET}\n")
    return 0


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passman",
        description="A local, encrypted password manager.",
    )
    parser.add_argument(
        "--vault", type=Path, default=_DEFAULT_VAULT,
        help=f"Vault file path (default: {_DEFAULT_VAULT})",
    )
    parser.add_argument(
        "--keyfile", default=None,
        help="Path to keyfile for two-factor vault protection",
    )

    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.required = True

    # init
    p = sub.add_parser("init", help="Create a new vault")
    p.add_argument("--keyfile", default=None, help="Generate and use a keyfile")

    # add
    p = sub.add_parser("add", help="Add a new password entry")
    p.add_argument("name",            help="Entry name (e.g. 'GitHub')")
    p.add_argument("--username", "-u", default=None)
    p.add_argument("--url",            default=None)
    p.add_argument("--notes",          default=None)
    p.add_argument("--tags",           default=None, help="Comma-separated tags")
    p.add_argument("--generate", "-g", action="store_true", help="Auto-generate password")
    p.add_argument("--length",         type=int, default=20)

    # get
    p = sub.add_parser("get", help="Retrieve a password entry")
    p.add_argument("name")
    p.add_argument("--show", "-s", action="store_true", help="Reveal the password")

    # list
    sub.add_parser("list", help="List all entries")

    # search
    p = sub.add_parser("search", help="Search entries by name, URL, username, or tag")
    p.add_argument("query")

    # update
    p = sub.add_parser("update", help="Update an existing entry")
    p.add_argument("name")
    p.add_argument("--username", "-u", default=None)
    p.add_argument("--url",            default=None)
    p.add_argument("--notes",          default=None)
    p.add_argument("--tags",           default=None)
    p.add_argument("--password", "-p", action="store_true", help="Update password")

    # delete
    p = sub.add_parser("delete", help="Delete an entry")
    p.add_argument("name")
    p.add_argument("--yes", "-y", action="store_true", help="Skip confirmation")

    # generate
    p = sub.add_parser("generate", help="Generate a strong password")
    p.add_argument("--length",        type=int, default=20)
    p.add_argument("--no-symbols",    action="store_true")
    p.add_argument("--no-digits",     action="store_true")
    p.add_argument("--allow-similar", action="store_true")

    return parser


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    handlers = {
        "init":     cmd_init,
        "add":      cmd_add,
        "get":      cmd_get,
        "list":     cmd_list,
        "search":   cmd_search,
        "update":   cmd_update,
        "delete":   cmd_delete,
        "generate": cmd_generate,
    }

    sys.exit(handlers[args.command](args))


if __name__ == "__main__":
    main()
