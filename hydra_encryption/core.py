"""Hydra-N: one real message hidden among many heads that all look the same.

The construction, for N heads, real key K, decoy keys K_1..K_j, nonce v:

    slot(K)  = SHAKE256("hydra-n/v1/index"  || K || v)  mod N
    G(K, i)  = SHAKE256("hydra-n/v1/stream" || K || v || i)

              { E(m)   XOR G(K,   i)    if i = slot(K)      (the real head)
    head_i =  { E(d_t) XOR G(K_t, i)    if i = slot(K_t)    (a decoy head)
              { random bytes            otherwise           (filler)

    open(K*) = D( head_slot(K*) XOR G(K*, slot(K*)) )

E and D are the honey encoder in ``dte.py``. Every head is uniformly random
bytes, and ``open`` turns ANY key into a believable message, so the ciphertext
never reveals which head is real or whether a key was right.

Everything here is symmetric (SHAKE256 with 256-bit keys). Against a quantum
computer, Grover's algorithm only halves that to about 2**128 work.

This is a proof of concept. It has not been reviewed by cryptographers and
must not protect real secrets.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
from dataclasses import dataclass
from typing import Iterable, List, Sequence, Tuple

from .dte import DEFAULT_DTE, PinDTE

KEY_BYTES = 32
NONCE_BYTES = 16
SALT_BYTES = 16
MIN_HEADS = 2
MAX_HEADS = 4096
DEFAULT_HEADS = 16
MAX_DECOYS = 8
FORMAT_VERSION = 1
MAGIC = b"HYDR"
_HEADER_BYTES = len(MAGIC) + 4  # magic, version, seed length, kdf cost, salt length
_NONCE_ATTEMPTS = 10_000
_INDEX_TAG = b"hydra-n/v1/index"
_STREAM_TAG = b"hydra-n/v1/stream"
ARMOR_BEGIN = "-----BEGIN HYDRA-N MESSAGE-----"
ARMOR_END = "-----END HYDRA-N MESSAGE-----"


def generate_key() -> bytes:
    """A fresh random 256-bit key."""
    return secrets.token_bytes(KEY_BYTES)


def head_index(key: bytes, nonce: bytes, heads: int) -> int:
    """slot(K): which head this key opens."""
    _check_key(key)
    digest = hashlib.shake_256(_INDEX_TAG + key + nonce).digest(16)
    return int.from_bytes(digest, "big") % heads


def keystream(key: bytes, nonce: bytes, head: int, length: int) -> bytes:
    """G(K, i): the bytes this key mixes into head number ``head``."""
    _check_key(key)
    return hashlib.shake_256(_STREAM_TAG + key + nonce + head.to_bytes(4, "big")).digest(length)


@dataclass(frozen=True)
class HydraCiphertext:
    """A sealed Hydra-N message: a nonce plus N equal-sized heads.

    ``salt`` and ``kdf_cost`` are only set when the keys came from passwords
    (see ``passwords.py``). ``kdf_cost`` is the scrypt work factor as a power
    of two; 0 means "raw key, no password".
    """

    nonce: bytes
    heads: Tuple[bytes, ...]
    salt: bytes = b""
    kdf_cost: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.nonce, bytes) or len(self.nonce) != NONCE_BYTES:
            raise ValueError(f"nonce must be {NONCE_BYTES} bytes")
        if not MIN_HEADS <= len(self.heads) <= MAX_HEADS:
            raise ValueError(f"a message needs between {MIN_HEADS} and {MAX_HEADS} heads")
        size = len(self.heads[0])
        if not 1 <= size <= 255:
            raise ValueError("each head must be between 1 and 255 bytes")
        if any(not isinstance(head, bytes) or len(head) != size for head in self.heads):
            raise ValueError("every head must be the same size")
        if self.kdf_cost == 0:
            if self.salt:
                raise ValueError("a salt only belongs on a password-locked message")
        elif len(self.salt) != SALT_BYTES:
            raise ValueError(f"a password-locked message needs a {SALT_BYTES}-byte salt")

    @property
    def head_count(self) -> int:
        return len(self.heads)

    @property
    def seed_bytes(self) -> int:
        return len(self.heads[0])

    def to_bytes(self) -> bytes:
        """Wire format: MAGIC | version | seed size | kdf cost | salt size |
        salt | nonce | head count (2 bytes) | heads."""
        return b"".join(
            [
                MAGIC,
                bytes([FORMAT_VERSION, self.seed_bytes, self.kdf_cost, len(self.salt)]),
                self.salt,
                self.nonce,
                self.head_count.to_bytes(2, "big"),
                *self.heads,
            ]
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "HydraCiphertext":
        if len(data) < _HEADER_BYTES or data[: len(MAGIC)] != MAGIC:
            raise ValueError("this is not a Hydra-N message")
        version, seed_bytes, kdf_cost, salt_len = data[len(MAGIC) : _HEADER_BYTES]
        if version != FORMAT_VERSION:
            raise ValueError(f"unsupported Hydra-N format version {version}")
        position = _HEADER_BYTES
        fixed = salt_len + NONCE_BYTES + 2
        if len(data) < position + fixed:
            raise ValueError("this Hydra-N message is cut short")
        salt = data[position : position + salt_len]
        position += salt_len
        nonce = data[position : position + NONCE_BYTES]
        position += NONCE_BYTES
        count = int.from_bytes(data[position : position + 2], "big")
        position += 2
        if len(data) - position != count * seed_bytes:
            raise ValueError("this Hydra-N message is the wrong length")
        heads = tuple(
            data[position + i * seed_bytes : position + (i + 1) * seed_bytes] for i in range(count)
        )
        return cls(nonce=nonce, heads=heads, salt=salt, kdf_cost=kdf_cost)

    def to_armor(self) -> str:
        """Copy-paste friendly text, like a PGP block."""
        body = base64.b64encode(self.to_bytes()).decode("ascii")
        lines = [body[i : i + 64] for i in range(0, len(body), 64)]
        return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END]) + "\n"

    @classmethod
    def from_armor(cls, text: str) -> "HydraCiphertext":
        lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
        if len(lines) < 3 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:
            raise ValueError("this is not an armored Hydra-N message")
        try:
            raw = base64.b64decode("".join(lines[1:-1]), validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("the armored Hydra-N message is damaged") from error
        return cls.from_bytes(raw)


def encrypt(
    message: str,
    key: bytes,
    *,
    decoys: Iterable[Tuple[bytes, str]] = (),
    heads: int = DEFAULT_HEADS,
    dte: PinDTE = DEFAULT_DTE,
    salt: bytes = b"",
    kdf_cost: int = 0,
) -> HydraCiphertext:
    """Seal ``message`` under ``key``, plus any number of (decoy key, decoy message) pairs.

    Rules:
    * at most ``MAX_DECOYS`` decoys;
    * at least twice as many heads as messages, so plenty of heads stay pure
      filler and a fresh nonce quickly gives every key its own head;
    * every key must be different.
    """
    decoy_list: List[Tuple[bytes, str]] = list(decoys)
    if not isinstance(heads, int) or not MIN_HEADS <= heads <= MAX_HEADS:
        raise ValueError(f"heads must be a whole number from {MIN_HEADS} to {MAX_HEADS}")
    if len(decoy_list) > MAX_DECOYS:
        raise ValueError(f"at most {MAX_DECOYS} decoys are allowed")
    messages = 1 + len(decoy_list)
    if heads < 2 * messages:
        raise ValueError(
            f"{messages} message(s) need at least {2 * messages} heads; you asked for {heads}"
        )
    keys = [key] + [decoy_key for decoy_key, _ in decoy_list]
    for each in keys:
        _check_key(each)
    if len(set(keys)) != len(keys):
        raise ValueError("every key (real and decoy) must be different")
    seeds = [dte.encode(message)] + [dte.encode(text) for _, text in decoy_list]

    nonce, slots = _pick_nonce(keys, heads)
    body: List[bytes] = []
    for head in range(heads):
        if head in slots:
            owner = slots[head]
            stream = keystream(keys[owner], nonce, head, dte.seed_bytes)
            body.append(_xor(seeds[owner], stream))
        else:
            body.append(secrets.token_bytes(dte.seed_bytes))
    return HydraCiphertext(nonce=nonce, heads=tuple(body), salt=salt, kdf_cost=kdf_cost)


def decrypt(ciphertext: HydraCiphertext, key: bytes, *, dte: PinDTE = DEFAULT_DTE) -> str:
    """Open the head this key points at. ANY key returns a believable message.

    There is deliberately no "wrong key" error: an error would tell an
    attacker which guesses to throw away.
    """
    if ciphertext.seed_bytes != dte.seed_bytes:
        raise ValueError("this message was made with a different encoder")
    head = head_index(key, ciphertext.nonce, ciphertext.head_count)
    stream = keystream(key, ciphertext.nonce, head, dte.seed_bytes)
    return dte.decode(_xor(ciphertext.heads[head], stream))


def _pick_nonce(keys: Sequence[bytes], heads: int) -> Tuple[bytes, dict]:
    """Draw nonces until every key lands on its own head."""
    for _ in range(_NONCE_ATTEMPTS):
        nonce = secrets.token_bytes(NONCE_BYTES)
        slots = {}
        for owner, each in enumerate(keys):
            slot = head_index(each, nonce, heads)
            if slot in slots:
                break
            slots[slot] = owner
        else:
            return nonce, slots
    raise RuntimeError("could not give every key its own head; use more heads")


def _check_key(key: object) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise ValueError(f"a key must be exactly {KEY_BYTES} bytes")


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))
