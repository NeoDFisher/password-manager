"""
password_manager/generator/generator.py
-----------------------------------------
Cryptographically secure password generator.

Uses secrets.choice() — backed by the OS CSPRNG — rather than
random.choice() which uses a Mersenne Twister and is not
suitable for security-sensitive generation.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass


@dataclass(frozen=True)
class PasswordPolicy:
    """
    Constraints for generated passwords.

    All character class flags default to True so a basic
    `generate()` call produces a strong password without configuration.
    """
    length:          int  = 20
    use_uppercase:   bool = True
    use_lowercase:   bool = True
    use_digits:      bool = True
    use_symbols:     bool = True
    exclude_similar: bool = True   # exclude l, 1, O, 0 — easily confused


# Characters excluded when exclude_similar=True
_SIMILAR_CHARS = set("lLiI1oO0")

# Symbol set — excludes characters that break shell quoting
_SYMBOLS = "!@#$%^&*-_=+?"


def generate(policy: PasswordPolicy | None = None) -> str:
    """
    Generate a random password satisfying the given policy.

    Guarantees at least one character from each enabled character class,
    then fills the remainder randomly from the combined alphabet.

    Args:
        policy: Password constraints. Uses sensible defaults if None.

    Returns:
        A cryptographically secure random password string.

    Raises:
        ValueError: If the policy produces an empty alphabet or length < 4.
    """
    policy = policy or PasswordPolicy()

    if policy.length < 4:
        raise ValueError("Password length must be at least 4.")

    # Build the character alphabet
    alphabet = _build_alphabet(policy)

    if not alphabet:
        raise ValueError("At least one character class must be enabled.")

    # Guarantee one character from each enabled class
    required: list[str] = []
    if policy.use_uppercase:
        pool = _filtered(string.ascii_uppercase, policy)
        if pool:
            required.append(secrets.choice(pool))
    if policy.use_lowercase:
        pool = _filtered(string.ascii_lowercase, policy)
        if pool:
            required.append(secrets.choice(pool))
    if policy.use_digits:
        pool = _filtered(string.digits, policy)
        if pool:
            required.append(secrets.choice(pool))
    if policy.use_symbols:
        required.append(secrets.choice(_SYMBOLS))

    # Fill remaining length from the full alphabet
    remaining = policy.length - len(required)
    filler    = [secrets.choice(alphabet) for _ in range(max(0, remaining))]

    # Shuffle to avoid predictable positions for required characters
    combined = required + filler
    for i in range(len(combined) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        combined[i], combined[j] = combined[j], combined[i]

    return "".join(combined)


def estimate_strength(password: str) -> tuple[str, str]:
    """
    Estimate password strength.

    Returns a tuple of (label, description):
      label: "weak" | "fair" | "strong" | "very strong"
    """
    length  = len(password)
    classes = sum([
        any(c.isupper()             for c in password),
        any(c.islower()             for c in password),
        any(c.isdigit()             for c in password),
        any(c in _SYMBOLS           for c in password),
    ])

    # Entropy estimation: log2(alphabet_size ^ length)
    alphabet_size = 0
    if any(c.isupper() for c in password): alphabet_size += 26
    if any(c.islower() for c in password): alphabet_size += 26
    if any(c.isdigit() for c in password): alphabet_size += 10
    if any(c in _SYMBOLS for c in password): alphabet_size += len(_SYMBOLS)

    import math
    entropy = length * math.log2(alphabet_size) if alphabet_size > 0 else 0

    if entropy < 40:
        return "weak",        "Easy to crack — increase length or add more character types."
    if entropy < 60:
        return "fair",        "Moderate — consider increasing length."
    if entropy < 80:
        return "strong",      "Good password."
    return     "very strong", "Excellent — highly resistant to brute force."


def _build_alphabet(policy: PasswordPolicy) -> str:
    parts: list[str] = []
    if policy.use_uppercase: parts.append(_filtered(string.ascii_uppercase, policy))
    if policy.use_lowercase: parts.append(_filtered(string.ascii_lowercase, policy))
    if policy.use_digits:    parts.append(_filtered(string.digits, policy))
    if policy.use_symbols:   parts.append(_SYMBOLS)
    return "".join(parts)


def _filtered(chars: str, policy: PasswordPolicy) -> str:
    if policy.exclude_similar:
        return "".join(c for c in chars if c not in _SIMILAR_CHARS)
    return chars
