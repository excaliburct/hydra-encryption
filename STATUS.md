# Status

Updated 2026-12-07.

**Version 0.2.0.** It's a proof of concept, not a product.

**What works**

- Encrypt and decrypt a 4-digit PIN with up to 8 decoy passwords and 2 to 4096 heads.
- The honey encoder for PINs, using a made-up popularity table.
- Passwords go through scrypt, with a cost cap so a hostile file can't stall the machine opening it.
- Binary and armored (copy-paste) file formats.
- The `encrypt`, `decrypt`, `inspect`, `attack` and `demo` commands. `attack` can compare several files to show why a PIN should be locked only once.
- 71 tests. `tools/prove_guards.py` breaks all 48 safety checks one at a time and the tests catch every one.
- Frozen test vectors in `tests/vectors.json` for ports.

**Next**

1. Replace the made-up PIN table with one fitted to published PIN research.
2. Post-quantum key delivery (ML-KEM-1024), with the deniability limits written down.
3. A way to get integrity without giving away wrong guesses.

**Known problems**

- Nobody who does cryptography for a living has reviewed it yet.
- Two files with the same PIN under the same password give the password away. The tool warns about it, and the README explains why changing the files can't fix it.
- Picking the nonce leaks a tiny bit about pairs of guessed passwords. See the README.
- No integrity. A changed file can't be detected. That's on purpose for now; see the README.
- If real PIN habits don't match the table, fake answers get easier to spot.
- Not to be confused with THC-Hydra, the password cracker.
