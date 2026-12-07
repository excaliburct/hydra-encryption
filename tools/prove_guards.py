"""Prove every safety check is really tested.

For each check in the code that refuses something (a bad PIN, a short key, a
damaged file...), this script copies the repo to a temporary folder, breaks
that one check on purpose, and runs the test suite. If the tests still pass,
the check was not really being tested, and the script reports it as MISSED.

Run from the repo root:  python tools/prove_guards.py
Your real files are never changed.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
P = "hydra_encryption/"
MUTATIONS = [
    (P + "dte.py", "        and pin.isascii()\n", ""),
    (P + "dte.py", "and len(pin) == 4", "and len(pin) >= 1"),
    (P + "dte.py", "if len(weights) != PIN_COUNT:", "if False:"),
    (P + "dte.py", "isinstance(weight, bool) or weight < 1:", "isinstance(weight, bool):"),
    (P + "dte.py", "or isinstance(weight, bool) or weight", "or weight"),
    (P + "dte.py", "if not isinstance(weight, int) or ", "if "),
    (P + "dte.py", "if bounds[value + 1] <= bounds[value]:", "if False:"),
    (P + "dte.py", "or len(seed) != SEED_BYTES:", "and False:"),
    (P + "dte.py", "        self._check_pin(pin)\n        low", "        low"),
    (P + "core.py", "if not isinstance(self.nonce, bytes) or len(self.nonce) != NONCE_BYTES:", "if False:"),
    (P + "core.py", "if not MIN_HEADS <= len(self.heads) <= MAX_HEADS:", "if False:"),
    (P + "core.py", "if not 1 <= size <= 255:", "if False:"),
    (P + "core.py", "if any(not isinstance(head, bytes) or len(head) != size for head in self.heads):", "if False:"),
    (P + "core.py", "            if self.salt:", "            if False:"),
    (P + "core.py", "elif len(self.salt) != SALT_BYTES:", "elif False:"),
    (P + "core.py", "if len(data) < _HEADER_BYTES or data[: len(MAGIC)] != MAGIC:", "if len(data) < _HEADER_BYTES:"),
    (P + "core.py", "if len(data) < _HEADER_BYTES or data[: len(MAGIC)] != MAGIC:", "if data[: len(MAGIC)] != MAGIC:"),
    (P + "core.py", "if version != FORMAT_VERSION:", "if False:"),
    (P + "core.py", "if len(data) < position + fixed:", "if False:"),
    (P + "core.py", "if len(data) - position != count * seed_bytes:", "if False:"),
    (P + "core.py", "if len(lines) < 3 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:", "if len(lines) < 3 or lines[-1] != ARMOR_END:"),
    (P + "core.py", "if len(lines) < 3 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:", "if len(lines) < 3 or lines[0] != ARMOR_BEGIN:"),
    (P + "core.py", "if len(lines) < 3 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:", "if lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:"),
    (P + "core.py", "validate=True", "validate=False"),
    (P + "core.py", "or not MIN_HEADS <= heads <= MAX_HEADS:", ":"),
    (P + "core.py", "if not isinstance(heads, int) or not MIN", "if not MIN"),
    (P + "core.py", "if len(decoy_list) > MAX_DECOYS:", "if False:"),
    (P + "core.py", "if heads < 2 * messages:", "if False:"),
    (P + "core.py", "if len(set(keys)) != len(keys):", "if False:"),
    (P + "core.py", "if not isinstance(key, bytes) or len(key) != KEY_BYTES:", "if False:"),
    (P + "core.py", "if ciphertext.seed_bytes != dte.seed_bytes:", "if False:"),
    (P + "core.py", "            if slot in slots:\n                break", "            if False:\n                break"),
    (P + "passwords.py", 'if not isinstance(password, str) or password == "":', "if not isinstance(password, str):"),
    (P + "passwords.py", 'if not isinstance(password, str) or password == "":', 'if password == "":'),
    (P + "passwords.py", "if not isinstance(salt, bytes) or len(salt) != SALT_BYTES:", "if False:"),
    (P + "passwords.py", "or not MIN_COST <= cost <= MAX_COST:", ":"),
    (P + "passwords.py", "if not isinstance(cost, int) or not MIN", "if not MIN"),
    (P + "passwords.py", "if ciphertext.kdf_cost == 0:", "if False:"),
    (P + "cli.py", "if out.exists():", "if False:"),
    (P + "cli.py", 'out.open("x", encoding="ascii")', 'out.open("w", encoding="ascii")'),
    (P + "cli.py", "if not 0 <= args.decoys <= MAX_DECOYS:", "if False:"),
    (P + "cli.py", "if not is_valid_pin(pin):", "if False:"),
    (P + "cli.py", '!= first:', '!= first and False:'),
    (P + "cli.py", "if not 1 <= args.guesses <= MAX_GUESSES:", "if False:"),
    (P + "cli.py", "if not 2 <= args.guesses <= MAX_GUESSES:", "if False:"),
    (P + "cli.py", "        if not candidates:\n", "        if False:\n"),
    (P + "cli.py", "if len(args.files) > MAX_FILES:", "if False:"),
    (P + "cli.py", "if len(pins) == 1:", "if True:"),
]

failures_seen = 0
for number, (rel, old, new) in enumerate(MUTATIONS, 1):
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(REPO, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.egg-info", "build"))
        target = copy / rel
        text = target.read_text()
        assert text.count(old) == 1, f"mutation {number}: pattern found {text.count(old)} times: {old!r}"
        target.write_text(text.replace(old, new))
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "-q"], cwd=copy, capture_output=True, text=True, timeout=600
        )
        caught = result.returncode != 0
        failures_seen += caught
        summary = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else ""
        print(f"{number:2d} {'CAUGHT' if caught else 'MISSED'}  {rel}: {old.strip()[:60]!r}  [{summary}]")
print(f"\n{failures_seen} of {len(MUTATIONS)} broken guards were caught by the tests.")
