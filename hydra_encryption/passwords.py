"""Password-locked Hydra-N messages.

Honey encryption earns its keep with passwords. A 256-bit random key cannot be
brute-forced anyway, but people choose guessable passwords. Normally an attacker
tries passwords until one "works". With Hydra-N every password "works": each
guess opens a believable PIN, so the attacker cannot tell when they hit the
right one.

Passwords become keys with scrypt (built into Python), which makes every guess
deliberately slow and memory-hungry.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Iterable, Tuple

from .core import DEFAULT_HEADS, KEY_BYTES, SALT_BYTES, HydraCiphertext, decrypt, encrypt
from .dte import DEFAULT_DTE, PinDTE

MIN_COST = 10   # 2**10: about 1 MiB of memory per guess. For demos only.
MAX_COST = 18   # 2**18: about 256 MiB per guess. Higher is refused so a
                # booby-trapped message cannot make the reader's machine stall.
DEFAULT_COST = 15  # 2**15: about 32 MiB and well under a second per guess.
_SCRYPT_R = 8


def derive_key(password: str, salt: bytes, cost: int = DEFAULT_COST) -> bytes:
    """Password + salt -> 32-byte key, using scrypt with N = 2**cost."""
    if not isinstance(password, str) or password == "":
        raise ValueError("the password cannot be empty")
    if not isinstance(salt, bytes) or len(salt) != SALT_BYTES:
        raise ValueError(f"the salt must be {SALT_BYTES} bytes")
    if not isinstance(cost, int) or not MIN_COST <= cost <= MAX_COST:
        raise ValueError(f"the scrypt cost must be from {MIN_COST} to {MAX_COST}")
    n = 1 << cost
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=_SCRYPT_R,
        p=1,
        maxmem=2 * 128 * _SCRYPT_R * n + (1 << 20),
        dklen=KEY_BYTES,
    )


def encrypt_with_password(
    message: str,
    password: str,
    *,
    decoys: Iterable[Tuple[str, str]] = (),
    heads: int = DEFAULT_HEADS,
    cost: int = DEFAULT_COST,
    dte: PinDTE = DEFAULT_DTE,
) -> HydraCiphertext:
    """Seal ``message`` under ``password``. ``decoys`` is a list of
    (duress password, decoy message) pairs."""
    salt = secrets.token_bytes(SALT_BYTES)
    key = derive_key(password, salt, cost)
    decoy_keys = [(derive_key(each, salt, cost), text) for each, text in decoys]
    return encrypt(
        message, key, decoys=decoy_keys, heads=heads, dte=dte, salt=salt, kdf_cost=cost
    )


def decrypt_with_password(
    ciphertext: HydraCiphertext, password: str, *, dte: PinDTE = DEFAULT_DTE
) -> str:
    """Open with a password. Every password returns a believable PIN."""
    if ciphertext.kdf_cost == 0:
        raise ValueError("this message was locked with a raw key, not a password")
    key = derive_key(password, ciphertext.salt, ciphertext.kdf_cost)
    return decrypt(ciphertext, key, dte=dte)
