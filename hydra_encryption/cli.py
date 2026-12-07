"""Command line: hydra-enc encrypt | decrypt | inspect | attack | demo

Secrets (PINs and passwords) are always typed at a hidden prompt, never on
the command line, so they don't end up in shell history.
"""

from __future__ import annotations

import argparse
import getpass
import random
import sys
import time
from collections import Counter
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import DEFAULT_HEADS, FORMAT_VERSION, MAX_DECOYS, HydraCiphertext
from .demo import run_demo, sample_passwords
from .dte import is_valid_pin
from .passwords import (
    DEFAULT_COST,
    MAX_COST,
    MIN_COST,
    decrypt_with_password,
    encrypt_with_password,
)

MAX_GUESSES = 100_000
MAX_FILES = 16

# Kept as a module attribute so the tests can stand in for the keyboard.
ask_secret = getpass.getpass


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hydra-enc",
        description="Hydra-N honey encryption for 4-digit PINs (proof of concept).",
    )
    parser.add_argument("--version", action="version", version=f"hydra-enc {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    enc = commands.add_parser("encrypt", help="lock a PIN, with optional decoy PINs")
    enc.add_argument("-o", "--out", required=True, help="file to write (must not exist yet)")
    enc.add_argument("--heads", type=int, default=DEFAULT_HEADS, help="number of heads (default 16)")
    enc.add_argument("--decoys", type=int, default=0, help=f"how many decoy PINs to plant (0 to {MAX_DECOYS})")
    enc.add_argument("--cost", type=int, default=DEFAULT_COST,
                     help=f"scrypt cost as a power of two, {MIN_COST} to {MAX_COST} (default {DEFAULT_COST})")
    enc.set_defaults(handler=_cmd_encrypt)

    dec = commands.add_parser("decrypt", help="open a message (any password gives a PIN)")
    dec.add_argument("file")
    dec.set_defaults(handler=_cmd_decrypt)

    ins = commands.add_parser("inspect", help="show what an attacker sees")
    ins.add_argument("file")
    ins.set_defaults(handler=_cmd_inspect)

    att = commands.add_parser("attack", help="brute-force a message and see what comes out")
    att.add_argument("files", nargs="+", metavar="file",
                     help=f"one message, or up to {MAX_FILES} to compare (the same PIN locked more than once)")
    att.add_argument("--wordlist", help="file with one password per line (default: a built-in made-up list)")
    att.add_argument("--guesses", type=int, default=300, help="how many passwords to try (default 300)")
    att.add_argument("--include-real", action="store_true",
                     help="prompt for the real password and hide it somewhere in the list")
    att.set_defaults(handler=_cmd_attack)

    demo = commands.add_parser("demo", help="run the guided demo")
    demo.add_argument("--guesses", type=int, default=2000, help="passwords the attacker tries (default 2000)")
    demo.set_defaults(handler=_cmd_demo)
    return parser


def _cmd_encrypt(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists():
        raise ValueError(f"{out} already exists; Hydra never overwrites a file")
    if not 0 <= args.decoys <= MAX_DECOYS:
        raise ValueError(f"--decoys must be from 0 to {MAX_DECOYS}")
    pin = _ask_pin("Real PIN: ")
    password = _ask_password_twice("Real password: ")
    decoys = []
    for number in range(1, args.decoys + 1):
        decoy_pin = _ask_pin(f"Decoy {number} PIN: ")
        decoy_password = _ask_password_twice(f"Decoy {number} (duress) password: ")
        decoys.append((decoy_password, decoy_pin))
    message = encrypt_with_password(pin, password, decoys=decoys, heads=args.heads, cost=args.cost)
    with out.open("x", encoding="ascii") as handle:
        handle.write(message.to_armor())
    print(f"Wrote {out}: {message.head_count} heads, {len(decoys)} decoy(s), scrypt cost 2^{args.cost}.")
    print("Lock each PIN once. Two files with the same PIN under the same password can be")
    print("compared, and the password that opens both to the same PIN stands out.")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    message = _load(args.file)
    password = ask_secret("Password: ")
    print(decrypt_with_password(message, password))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    message = _load(args.file)
    print(f"Hydra-N message, format version {FORMAT_VERSION}")
    print(f"  heads:        {message.head_count} x {message.seed_bytes} bytes")
    print(f"  scrypt cost:  2^{message.kdf_cost}")
    print(f"  salt:         {message.salt.hex()}")
    print(f"  nonce:        {message.nonce.hex()}")
    for number, head in enumerate(message.heads):
        print(f"  head {number:03d}     {head.hex()}")
    print("Nothing here says how many heads are real, decoy or filler.")
    return 0


def _cmd_attack(args: argparse.Namespace) -> int:
    if len(args.files) > MAX_FILES:
        raise ValueError(f"attack compares at most {MAX_FILES} files")
    messages = [_load(path) for path in args.files]
    if not 1 <= args.guesses <= MAX_GUESSES:
        raise ValueError(f"--guesses must be from 1 to {MAX_GUESSES:,}")
    if args.wordlist:
        lines = Path(args.wordlist).read_text(encoding="utf-8", errors="replace").splitlines()
        candidates = [line.strip() for line in lines if line.strip()][: args.guesses]
        if not candidates:
            raise ValueError("the wordlist has no passwords in it")
    else:
        candidates = sample_passwords(args.guesses)
    if args.include_real:
        real = ask_secret("Real password to hide in the list: ")
        candidates = [c for c in candidates if c != real][: max(len(candidates) - 1, 0)]
        candidates.insert(random.randrange(len(candidates) + 1), real)
    costs = ", ".join(sorted({f"2^{m.kdf_cost}" for m in messages}))
    print(f"Trying {len(candidates):,} passwords on {len(messages)} file(s) at scrypt cost {costs}. "
          "The slowness is scrypt doing its job.")
    started = time.perf_counter()
    if len(messages) == 1:
        results = Counter(decrypt_with_password(messages[0], guess) for guess in candidates)
        seconds = time.perf_counter() - started
        print(f"Done in {seconds:.1f} s. Every guess opened to a valid PIN; none was rejected.")
        print(f"Different PINs to choose between: {len(results):,}")
        print("Most common answers:")
        for pin, hits in results.most_common(10):
            print(f"  {pin}  x{hits}")
        print("Nothing marks the real PIN, if it is in there at all.")
        return 0
    agree = []
    for guess in candidates:
        pins = {decrypt_with_password(m, guess) for m in messages}
        if len(pins) == 1:
            agree.append((guess, pins.pop()))
    seconds = time.perf_counter() - started
    print(f"Done in {seconds:.1f} s.")
    print(f"Passwords that opened every file to the same PIN: {len(agree):,} of {len(candidates):,}")
    for guess, pin in agree[:10]:
        print(f"  {pin}  from {guess!r}")
    if len(agree) > 10:
        print(f"  ... and {len(agree) - 10:,} more")
    print("If these files hold the same PIN under the same password, that password is in this list.")
    print("Each extra file shrinks the list. This is why you lock a PIN only once.")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    if not 2 <= args.guesses <= MAX_GUESSES:
        raise ValueError(f"--guesses must be from 2 to {MAX_GUESSES:,}")
    run_demo(guesses=args.guesses, cost=MIN_COST)
    return 0


def _load(path: str) -> HydraCiphertext:
    return HydraCiphertext.from_armor(Path(path).read_text(encoding="ascii", errors="replace"))


def _ask_pin(prompt: str) -> str:
    pin = ask_secret(prompt).strip()
    if not is_valid_pin(pin):
        raise ValueError("a PIN must be exactly 4 digits")
    return pin


def _ask_password_twice(prompt: str) -> str:
    first = ask_secret(prompt)
    if ask_secret("Type it again: ") != first:
        raise ValueError("the two passwords did not match")
    return first
