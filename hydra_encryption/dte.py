"""Honey encoder (a "distribution-transforming encoder", or DTE) for 4-digit PINs.

A DTE is the piece that makes honey encryption work. It does two jobs:

* ``encode(pin)`` turns a PIN into a random-looking 8-byte "seed".
* ``decode(seed)`` turns ANY 8 bytes back into a PIN.

The trick: every PIN owns a slice of the 2**64 possible seeds, and the size of
that slice matches how likely that PIN is. So when someone decrypts with the
wrong key and gets random bytes, ``decode`` hands back a PIN that is exactly as
believable as a real one. Popular PINs come out often, rare PINs come out
rarely, just like real data.

The method is called inverse-transform sampling. It comes from Juels and
Ristenpart, "Honey Encryption: Security Beyond the Brute-Force Bound"
(EUROCRYPT 2014).
"""

from __future__ import annotations

import bisect
import secrets
from typing import List, Sequence

SEED_BYTES = 8
SEED_SPACE = 1 << (8 * SEED_BYTES)
PIN_COUNT = 10_000


def is_valid_pin(pin: object) -> bool:
    """True only for a string of exactly four ASCII digits, such as "0420"."""
    return (
        isinstance(pin, str)
        and len(pin) == 4
        and pin.isascii()
        and pin.isdigit()
    )


def illustrative_weights() -> List[int]:
    """Made-up popularity weights for all 10,000 PINs.

    These are NOT real-world statistics. They only copy the general shape that
    published PIN studies describe: a few PINs (1234, 0000, repeats, runs,
    years, dates) are far more common than the rest. A real deployment would
    fit this table to real data, because the honey property is only as good as
    this table.
    """
    weights = [10] * PIN_COUNT
    for value in range(PIN_COUNT):
        pin = f"{value:04d}"
        first, last = int(pin[:2]), int(pin[2:])
        is_mmdd = 1 <= first <= 12 and 1 <= last <= 31
        is_ddmm = 1 <= first <= 31 and 1 <= last <= 12
        if is_mmdd or is_ddmm:
            weights[value] = max(weights[value], 25)
        if 1940 <= value <= 2026:
            weights[value] = max(weights[value], 60)
        if pin[:2] == pin[2:]:
            weights[value] = max(weights[value], 80)
        if pin == pin[0] * 4:
            weights[value] = max(weights[value], 400)
    for start in range(7):
        up = "".join(str(start + step) for step in range(4))
        down = up[::-1]
        weights[int(up)] = max(weights[int(up)], 600)
        weights[int(down)] = max(weights[int(down)], 600)
    weights[1234] = 2000
    weights[0] = 1200
    return weights


class PinDTE:
    """Inverse-sampling honey encoder over the 10,000 four-digit PINs."""

    seed_bytes = SEED_BYTES

    def __init__(self, weights: Sequence[int]) -> None:
        if len(weights) != PIN_COUNT:
            raise ValueError(f"need exactly {PIN_COUNT} weights, got {len(weights)}")
        for weight in weights:
            if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
                raise ValueError("every weight must be a whole number of at least 1")
        total = sum(weights)
        bounds = [0]
        running = 0
        for weight in weights:
            running += weight
            bounds.append(running * SEED_SPACE // total)
        for value in range(PIN_COUNT):
            if bounds[value + 1] <= bounds[value]:
                raise ValueError("weights are too lopsided: a PIN ended up with no seeds")
        self._weights = list(weights)
        self._total = total
        self._bounds = bounds

    @classmethod
    def uniform(cls) -> "PinDTE":
        """Every PIN equally likely. Simple, but a poor match for real PINs."""
        return cls([1] * PIN_COUNT)

    def probability(self, pin: str) -> float:
        """How likely this PIN is under the table (used by the demo and tests)."""
        self._check_pin(pin)
        return self._weights[int(pin)] / self._total

    def encode(self, pin: str) -> bytes:
        """PIN -> random 8-byte seed from inside that PIN's slice."""
        self._check_pin(pin)
        low = self._bounds[int(pin)]
        high = self._bounds[int(pin) + 1]
        seed = low + secrets.randbelow(high - low)
        return seed.to_bytes(SEED_BYTES, "big")

    def decode(self, seed: bytes) -> str:
        """Any 8 bytes -> a PIN. Never fails; that is the whole point."""
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
            raise ValueError(f"seed must be exactly {SEED_BYTES} bytes")
        number = int.from_bytes(seed, "big")
        value = bisect.bisect_right(self._bounds, number) - 1
        return f"{value:04d}"

    @staticmethod
    def _check_pin(pin: object) -> None:
        if not is_valid_pin(pin):
            raise ValueError("a PIN must be exactly 4 digits, written as text, like \"0420\"")


DEFAULT_DTE = PinDTE(illustrative_weights())
