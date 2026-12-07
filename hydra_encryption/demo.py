"""The guided demo, and the made-up password list the attack uses."""

from __future__ import annotations

import random
from collections import Counter
from typing import Callable, List

from .passwords import MIN_COST, decrypt_with_password, encrypt_with_password

REAL_PIN = "4821"
REAL_PASSWORD = "correct-horse-42"
DECOY_PIN = "1990"
DURESS_PASSWORD = "summer2019"

_WORDS = [
    "password", "dragon", "monkey", "sunshine", "shadow", "master", "hunter",
    "rodeo", "cowboy", "bronco", "mustang", "ranch", "cattle", "saddle",
    "steel", "welder", "excalibur", "hydra", "falcon", "eagle", "tiger",
    "summer", "winter", "spring", "autumn", "denver", "colorado", "pueblo",
    "baseball", "football", "hockey", "soccer", "letmein", "welcome", "qwerty",
    "trustno1", "freedom", "whatever", "princess", "charlie", "maverick",
]


def sample_passwords(count: int, seed: int = 7) -> List[str]:
    """A made-up list of ``count`` different weak passwords (word, word+number,
    Word+year, word+symbol). Not drawn from any real leak."""
    picker = random.Random(seed)
    seen: set = set()
    out: List[str] = []
    patterns = (
        lambda w: w,
        lambda w: f"{w}{picker.randint(0, 99)}",
        lambda w: f"{w}{picker.randint(1950, 2026)}",
        lambda w: f"{w.capitalize()}{picker.randint(1, 999)}",
        lambda w: f"{w}{picker.choice('!@#$')}",
        lambda w: f"{w}-{picker.choice(_WORDS)}-{picker.randint(1, 99)}",
    )
    while len(out) < count:
        guess = picker.choice(patterns)(picker.choice(_WORDS))
        if guess not in seen:
            seen.add(guess)
            out.append(guess)
    return out


def run_demo(guesses: int = 2000, cost: int = MIN_COST, write: Callable[[str], None] = print) -> None:
    write("HYDRA-N DEMO  (proof of concept: not reviewed, do not protect real secrets)")
    write("")

    message = encrypt_with_password(
        REAL_PIN, REAL_PASSWORD, decoys=[(DURESS_PASSWORD, DECOY_PIN)], heads=16, cost=cost
    )
    write(f'1. Alice locks her real PIN {REAL_PIN} with the password "{REAL_PASSWORD}".')
    write(f'   She also plants a decoy PIN {DECOY_PIN} under a duress password, "{DURESS_PASSWORD}".')
    write(f"   Hydra-N writes {message.head_count} heads, all random-looking bytes:")
    for number, head in enumerate(message.heads):
        write(f"     head {number:02d}  {head.hex()}")
    write("   One is real, one is the decoy, the rest are filler. The bytes don't say which.")
    write("")

    write("2. Opening it:")
    write(f"   real password    -> {decrypt_with_password(message, REAL_PASSWORD)}")
    write(f"   duress password  -> {decrypt_with_password(message, DURESS_PASSWORD)}")
    write(f'   wrong: "letmein" -> {decrypt_with_password(message, "letmein")}'
          "   (no error, just another believable PIN)")
    write("")

    candidates = [p for p in sample_passwords(guesses) if p != REAL_PASSWORD][: guesses - 1]
    candidates.insert(random.randrange(len(candidates) + 1), REAL_PASSWORD)
    write(f"3. An attacker steals the message and tries {len(candidates):,} passwords.")
    write("   Their list even includes Alice's real password.")
    results = Counter(decrypt_with_password(message, guess) for guess in candidates)
    write(f"   Guesses that opened to a valid PIN: {sum(results.values()):,} of {len(candidates):,}")
    write(f"   Different PINs the attacker now has to choose between: {len(results):,}")
    write("   Most common answers:")
    for pin, hits in results.most_common(8):
        write(f"     {pin}  x{hits}")
    real_hits = results[REAL_PIN]
    look_alikes = sum(1 for hits in results.values() if hits == real_hits) - 1
    write(f"   The real PIN {REAL_PIN} came up {real_hits} time(s). "
          f"So did {look_alikes:,} other PINs.")
    write("")
    write("   The most common answers are just the PINs people pick most often.")
    write("   So the attacker's best move is the same guess they could make without")
    write("   stealing anything. With normal encryption, every wrong password fails")
    write("   loudly and the one that works stands out at once.")
    write("")

    again = encrypt_with_password(
        REAL_PIN, REAL_PASSWORD, decoys=[(DURESS_PASSWORD, DECOY_PIN)], heads=16, cost=cost
    )
    agree = [guess for guess in candidates
             if decrypt_with_password(message, guess) == decrypt_with_password(again, guess)]
    write("4. Where it breaks: Alice locks the same PIN again with the same password,")
    write("   and the attacker steals both files. They try every guess on both.")
    write(f"   Guesses that opened both files to the same PIN: {len(agree):,} of {len(candidates):,}")
    write("   Alice's real password is one of them. So lock a PIN once, not twice.")
