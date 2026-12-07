# Status

Updated 2026-12-07.

**Version 0.1.0.** First public version. It's a proof of concept, not a product.

**What works**

- Encrypt and decrypt a 4-digit PIN with up to 8 decoy passwords and 2 to 4096 heads.
- The honey encoder for PINs, using a made-up popularity table.
- Passwords go through scrypt, with a cost cap so a hostile file can't stall the machine opening it.
- Binary and armored (copy-paste) file formats.
- The `encrypt`, `decrypt`, `inspect`, `attack` and `demo` commands.
- 67 tests. `tools/prove_guards.py` breaks all 46 safety checks one at a time and the tests catch every one.
- Frozen test vectors in `tests/vectors.json` for ports.

**Next**

1. Replace the made-up PIN table with one fitted to published PIN research.
2. Post-quantum key delivery (ML-KEM-1024), with the deniability limits written down.
3. A way to get integrity without giving away wrong guesses.

**Known problems**

- Nobody who does cryptography for a living has reviewed it yet.
- No integrity. A changed file can't be detected. That's on purpose for now; see the README.
- If real PIN habits don't match the table, fake answers get easier to spot.
- Not to be confused with THC-Hydra, the password cracker.
