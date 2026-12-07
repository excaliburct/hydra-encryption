# Hydra Encryption (Hydra-N)

> **Proof of concept.** Cryptographers have not reviewed this. Do not use it to protect real secrets.
> Breaking it is welcome. That's what it's here for.

Hydra-N hides one real message among many **heads** that all look like random noise. Any password opens one of the heads:

- the **real password** opens the real message
- a **duress password** opens a decoy message you planted
- a **wrong guess** opens a convincing fake

Hydra-N never says "wrong password." An attacker who brute-forces it gets a believable answer for every guess and has no way to tell which one is real.

Version 0.1 locks **4-digit PINs**. That's a small enough space to watch the whole idea work.

## Try it in one minute

You need Python 3.9 or newer. There are no other dependencies. From this folder, run:

```
python -m hydra_encryption demo
```

On Windows, use `py` instead of `python` if `python` isn't found.

```
2. Opening it:
   real password    -> 4821
   duress password  -> 1990
   wrong: "letmein" -> 3636   (no error, just another believable PIN)

3. An attacker steals the message and tries 2,000 passwords.
   Their list even includes Alice's real password.
   Guesses that opened to a valid PIN: 2,000 of 2,000
   Different PINs the attacker now has to choose between: 1,595
   Most common answers:
     1234  x39
     0000  x14
     9876  x13
     ...
   The real PIN 4821 came up 1 time(s). So did 1,372 other PINs.
   ...

4. Where it breaks: Alice locks the same PIN again with the same password,
   and the attacker steals both files. They try every guess on both.
   Guesses that opened both files to the same PIN: 4 of 2,000
   Alice's real password is one of them. So lock a PIN once, not twice.
```

## Use it

You type every PIN and password at a hidden prompt, so none of them end up in your shell history.

```
python -m hydra_encryption encrypt -o secret.hydra --decoys 1
python -m hydra_encryption decrypt secret.hydra
python -m hydra_encryption inspect secret.hydra
python -m hydra_encryption attack secret.hydra --include-real
python -m hydra_encryption attack secret.hydra copy.hydra --include-real
```

- `encrypt` asks for the real PIN and password, then a PIN and duress password for each decoy. It refuses to overwrite an existing file.
- `decrypt` always prints a PIN, whatever password you type.
- `inspect` shows exactly what an attacker sees.
- `attack` brute-forces the file with a made-up password list, or with your own list via `--wordlist words.txt`. `--include-real` hides your real password somewhere in that list. Give it more than one file and it lists the passwords that open every file to the same PIN.

To get a `hydra-enc` command instead, run `pip install .`.

From Python:

```python
from hydra_encryption import encrypt_with_password, decrypt_with_password

message = encrypt_with_password("4821", "correct-horse-42", decoys=[("summer2019", "1990")])
decrypt_with_password(message, "correct-horse-42")  # '4821'
decrypt_with_password(message, "summer2019")        # '1990'
decrypt_with_password(message, "letmein")           # some believable PIN
text = message.to_armor()                           # copy-paste friendly
```

## How it works

```
slot(K)  = SHAKE256("hydra-n/v1/index"  || K || v)  mod N
G(K, i)  = SHAKE256("hydra-n/v1/stream" || K || v || i)

          { E(m)   XOR G(K,   i)    if i = slot(K)      real head
head_i =  { E(d_t) XOR G(K_t, i)    if i = slot(K_t)    decoy head t
          { random bytes            otherwise           filler

open(K*) = D( head_slot(K*) XOR G(K*, slot(K*)) )
```

It has three ingredients:

1. **A honey encoder (E and D).** Every PIN owns a slice of the 2^64 possible 8-byte values, sized by how often people pick that PIN. `E` picks a random value from a PIN's slice. `D` maps *any* 8 bytes back to a PIN. Random bytes therefore decode to PINs that are exactly as believable as real ones. The idea comes from Juels and Ristenpart (2014).
2. **Heads.** The real message and each decoy go into their own head, and the rest are filler. Every head is uniformly random bytes, so nobody can tell which heads carry anything or how many decoys there are. The file is always N × 8 bytes, whatever is inside. Heads are there to carry decoys. They don't make guessing slower: a wrong password opens noise whether there are 2 heads or 4,096.
3. **Keys pick heads.** Each key's head comes from hashing the key with a fresh nonce. A key opens only its own head, and there is no tag to check, so a wrong key opens a fake instead of raising an error.

Passwords become keys through scrypt, which makes every guess slow and memory-hungry. The core is all symmetric (SHAKE256 with 256-bit keys). With a random 256-bit key, Grover's algorithm on a quantum computer only cuts that to about 2^128 work. With a password, the password is the weak point, quantum or not.

## What it does not do (yet)

- **Don't lock the same PIN twice.** If two files hold the same PIN under the same password, an attacker tries each guess on both. The right password opens both to the same PIN. A wrong one almost never does (a handful out of 2,000 in the demo). Every extra file narrows it further. A different salt each time doesn't help, and making the files identical would give away more than it hides. `attack` takes several files so you can watch this happen.
- **Picking the nonce leaks a little.** Hydra keeps drawing nonces until every password lands on its own head. So someone who suspects both your real and your duress password learns that their heads differ. That rules out about 1 in N such pairs, which is small, but it isn't zero.
- **No integrity.** An authentication tag would tell an attacker when a guess is wrong, which kills the honey property. So someone can tamper with a file, and you can't detect it.
- **The PIN table is made up.** `illustrative_weights()` only copies the general shape of real PIN popularity. The honey property is only as good as this table. If the table is wrong, fakes become spottable.
- **Outside knowledge breaks ties.** If an attacker already knows something, such as "his PIN starts with 4", they can throw away fakes that don't fit.
- **Deniability has limits.** An attacker who knows you use Hydra knows decoys might exist and can demand more passwords. The file can't prove that more exist, but it can't stop the demand either.
- **There's no public-key layer.** Sender and receiver need a shared password or key. Post-quantum key delivery is on the roadmap.
- **It's a teaching implementation**, written in plain Python. It isn't constant-time, it isn't hardened against side channels, and it hasn't been audited.

Found a weakness? Please open an issue.

## Exact construction (for ports)

Any port must reproduce `tests/vectors.json` exactly.

- **Keys:** 32 bytes. **Nonce:** 16 random bytes per message. **Heads:** 2 to 4096. **Decoys:** at most 8, and the number of heads must be at least twice the number of messages.
- **slot(K):** the first 16 bytes of `SHAKE256(b"hydra-n/v1/index" + K + nonce)`, read as a big-endian integer, mod N.
- **G(K, i):** `SHAKE256(b"hydra-n/v1/stream" + K + nonce + i as 4 bytes big-endian)`, truncated to 8 bytes.
- **Nonce choice:** draw a fresh nonce until every key (real and decoy) gets a different slot.
- **Encoder:** for weights w over PINs 0000 to 9999 with total W, the slot boundaries are `b[k] = floor((w[0] + ... + w[k-1]) * 2^64 / W)`. A PIN's slice is `[b[k], b[k+1])`. `E` picks uniformly from the slice, and `D` finds the slice that holds a value. The default table is `illustrative_weights()` in `dte.py`, whose total is 133,585.
- **Password to key:** scrypt with N = 2^cost, r = 8, p = 1, a 32-byte output, and the password as UTF-8. Allowed costs run from 10 to 18, and the default is 15. Readers refuse costs outside that range, so a booby-trapped file can't stall the machine opening it.
- **Wire format:** `"HYDR"` | version (1) | head size (8) | scrypt cost (0 means raw key) | salt length (0 or 16) | salt | nonce (16) | head count (2 bytes, big-endian) | heads. The armored form is base64 in 64-character lines between `-----BEGIN HYDRA-N MESSAGE-----` and `-----END HYDRA-N MESSAGE-----`.

## Running the tests

There's nothing to compile. The code runs straight from this folder. To install the `hydra-enc` command, run:

```
pip install .
```

To run the tests:

```
python -m unittest
```

Passing looks like `Ran 71 tests ... OK`, and it takes about a second. To prove that every safety check is really tested, run this (it takes about a minute):

```
python tools/prove_guards.py
```

That script breaks each of the 48 checks on purpose in a throwaway copy of the code and confirms the tests catch it. Passing looks like `48 of 48 broken guards were caught by the tests.`

## Roadmap

- Fit the PIN table to published research, and add encoders for passwords and short phrases.
- Deliver keys over post-quantum public-key encryption with ML-KEM-1024 (FIPS 203). Then explore a *deniable* post-quantum KEM, in the style of K-Waay and DiSK, so the key exchange itself is deniable.
- Find a way to get integrity without breaking the honey property.
- Ports to other languages, checked against `tests/vectors.json`.

## Prior work this builds on

- Juels & Ristenpart, *Honey Encryption: Security Beyond the Brute-Force Bound*, EUROCRYPT 2014
- Rivest, *Chaffing and Winnowing: Confidentiality without Encryption*, 1998
- Canetti, Dwork, Naor & Ostrovsky, *Deniable Encryption*, CRYPTO 1997
- Coladangelo, Goldwasser & Vazirani, *Deniable Encryption in a Quantum World*, STOC 2022
- Collins et al., *K-Waay: Fast and Deniable Post-Quantum X3DH without Ring Signatures*, USENIX Security 2024
- Goncalves & Mashatan, *DiSK: A Deniable Split KEM from Lattices*, CANS 2025
- VeraCrypt hidden volumes, which apply the decoy-key idea to whole disks

## License

MIT. See `LICENSE`.
