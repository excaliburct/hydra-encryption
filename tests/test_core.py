import base64
import json
import secrets
import unittest
from collections import Counter
from pathlib import Path

from hydra_encryption import core
from hydra_encryption.core import (
    MAX_DECOYS,
    MAX_HEADS,
    HydraCiphertext,
    decrypt,
    encrypt,
    generate_key,
    head_index,
    keystream,
)
from hydra_encryption.dte import is_valid_pin

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text())


class OpeningTests(unittest.TestCase):
    def test_real_key_opens_the_real_pin_and_decoy_key_opens_the_decoy(self):
        for _ in range(200):
            real, decoy = generate_key(), generate_key()
            message = encrypt("4821", real, decoys=[(decoy, "1990")])
            self.assertEqual(decrypt(message, real), "4821")
            self.assertEqual(decrypt(message, decoy), "1990")

    def test_the_most_decoys_allowed_all_open_correctly(self):
        for _ in range(50):
            keys = [generate_key() for _ in range(MAX_DECOYS + 1)]
            pins = [f"{1000 + n:04d}" for n in range(MAX_DECOYS + 1)]
            message = encrypt(
                pins[0], keys[0], decoys=list(zip(keys[1:], pins[1:])), heads=2 * len(keys)
            )
            for key, pin in zip(keys, pins):
                self.assertEqual(decrypt(message, key), pin)

    def test_every_wrong_key_still_opens_a_valid_pin(self):
        message = encrypt("4821", generate_key())
        for _ in range(1000):
            self.assertTrue(is_valid_pin(decrypt(message, generate_key())))

    def test_message_size_says_nothing_about_how_many_decoys_there_are(self):
        plain = encrypt("4821", generate_key())
        loaded = encrypt(
            "4821", generate_key(), decoys=[(generate_key(), "1111"), (generate_key(), "2222")]
        )
        self.assertEqual(len(plain.to_bytes()), len(loaded.to_bytes()))
        self.assertEqual({len(h) for h in plain.heads + loaded.heads}, {8})


class LooksRandomTests(unittest.TestCase):
    def test_keys_land_evenly_across_heads(self):
        key = generate_key()
        counts = Counter(head_index(key, secrets.token_bytes(16), 16) for _ in range(16_000))
        self.assertEqual(set(counts), set(range(16)))
        for slot, count in counts.items():
            self.assertTrue(800 <= count <= 1200, (slot, count))

    def test_real_head_bytes_are_flat_even_for_the_most_common_pin(self):
        # Chi-square on the first byte of the real head. A flat byte averages
        # about 255; 400 would happen by luck less than once in a billion runs.
        counts = [0] * 256
        runs = 4096
        for _ in range(runs):
            key = generate_key()
            message = encrypt("1234", key)
            counts[message.heads[head_index(key, message.nonce, 16)][0]] += 1
        expected = runs / 256
        chi_square = sum((c - expected) ** 2 / expected for c in counts)
        self.assertLess(chi_square, 400)


class WireFormatTests(unittest.TestCase):
    def setUp(self):
        self.message = encrypt("4821", generate_key(), decoys=[(generate_key(), "1990")])

    def test_bytes_and_armor_round_trip(self):
        self.assertEqual(HydraCiphertext.from_bytes(self.message.to_bytes()), self.message)
        self.assertEqual(HydraCiphertext.from_armor(self.message.to_armor()), self.message)

    def test_refuses_the_wrong_magic(self):
        data = b"NOPE" + self.message.to_bytes()[4:]
        with self.assertRaisesRegex(ValueError, "not a Hydra-N message"):
            HydraCiphertext.from_bytes(data)

    def test_refuses_a_stub_too_short_to_hold_a_header(self):
        with self.assertRaisesRegex(ValueError, "not a Hydra-N message"):
            HydraCiphertext.from_bytes(b"HYDR\x01")

    def test_refuses_an_unknown_version(self):
        data = bytearray(self.message.to_bytes())
        data[4] = 2
        with self.assertRaisesRegex(ValueError, "version"):
            HydraCiphertext.from_bytes(bytes(data))

    def test_refuses_a_cut_short_message(self):
        data = self.message.to_bytes()
        cases = [
            (3, "not a Hydra-N message"),
            (10, "cut short"),
            (25, "cut short"),
            (len(data) - 1, "wrong length"),
        ]
        for cut, reason in cases:
            with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, reason):
                HydraCiphertext.from_bytes(data[:cut])

    def test_refuses_a_message_with_extra_bytes_on_the_end(self):
        with self.assertRaisesRegex(ValueError, "wrong length"):
            HydraCiphertext.from_bytes(self.message.to_bytes() + b"\x00")

    def test_refuses_a_header_that_claims_zero_byte_heads(self):
        data = bytearray(self.message.to_bytes())
        data[5] = 0
        with self.assertRaises(ValueError):
            HydraCiphertext.from_bytes(bytes(data))

    def test_refuses_armor_without_its_markers(self):
        body = base64.b64encode(self.message.to_bytes()).decode()
        with self.assertRaisesRegex(ValueError, "not an armored"):
            HydraCiphertext.from_armor(body)
        with self.assertRaisesRegex(ValueError, "not an armored"):
            HydraCiphertext.from_armor(f"{core.ARMOR_BEGIN}\n{core.ARMOR_END}\n")
        lines = self.message.to_armor().splitlines()
        for swap in [(0, "-----BEGIN PGP MESSAGE-----"), (-1, "-----END PGP MESSAGE-----")]:
            changed = list(lines)
            changed[swap[0]] = swap[1]
            with self.subTest(swap=swap), self.assertRaisesRegex(ValueError, "not an armored"):
                HydraCiphertext.from_armor("\n".join(changed))

    def test_refuses_damaged_armor(self):
        lines = self.message.to_armor().splitlines()
        lines[1] = "!!!!" + lines[1][4:]
        with self.assertRaisesRegex(ValueError, "damaged"):
            HydraCiphertext.from_armor("\n".join(lines))


class CiphertextShapeTests(unittest.TestCase):
    def make(self, **changes):
        fields = dict(nonce=bytes(16), heads=(bytes(8),) * 4, salt=b"", kdf_cost=0)
        fields.update(changes)
        return HydraCiphertext(**fields)

    def test_a_good_shape_is_accepted(self):
        self.assertEqual(self.make().head_count, 4)

    def test_refuses_a_nonce_of_the_wrong_size(self):
        with self.assertRaisesRegex(ValueError, "nonce"):
            self.make(nonce=bytes(15))

    def test_refuses_too_few_or_too_many_heads(self):
        for heads in [(bytes(8),), (bytes(8),) * (MAX_HEADS + 1)]:
            with self.subTest(count=len(heads)), self.assertRaisesRegex(ValueError, "heads"):
                self.make(heads=heads)

    def test_refuses_heads_that_are_empty_or_too_big(self):
        for size in [0, 256]:
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "1 and 255"):
                self.make(heads=(bytes(size),) * 4)

    def test_refuses_heads_of_different_sizes(self):
        with self.assertRaisesRegex(ValueError, "same size"):
            self.make(heads=(bytes(8), bytes(8), bytes(7)))

    def test_refuses_a_salt_on_a_raw_key_message(self):
        with self.assertRaisesRegex(ValueError, "salt only belongs"):
            self.make(salt=bytes(16))

    def test_refuses_a_password_message_without_a_proper_salt(self):
        with self.assertRaisesRegex(ValueError, "16-byte salt"):
            self.make(kdf_cost=10, salt=b"")


class EncryptGuardTests(unittest.TestCase):
    def test_refuses_keys_of_the_wrong_size_or_type(self):
        for bad in [bytes(31), bytes(33), "k" * 32, None]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "32 bytes"):
                encrypt("4821", bad)

    def test_refuses_a_decoy_key_of_the_wrong_size(self):
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            encrypt("4821", generate_key(), decoys=[(bytes(16), "1990")])

    def test_refuses_head_counts_out_of_range(self):
        for bad in [0, 1, MAX_HEADS + 1, True, 16.0]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "heads must be"):
                encrypt("4821", generate_key(), heads=bad)

    def test_refuses_more_than_the_maximum_decoys(self):
        decoys = [(generate_key(), "1111") for _ in range(MAX_DECOYS + 1)]
        with self.assertRaisesRegex(ValueError, "at most"):
            encrypt("4821", generate_key(), decoys=decoys, heads=64)

    def test_refuses_too_few_heads_for_the_messages(self):
        with self.assertRaisesRegex(ValueError, "need at least 4 heads"):
            encrypt("4821", generate_key(), decoys=[(generate_key(), "1990")], heads=3)

    def test_refuses_a_decoy_key_that_equals_the_real_key(self):
        key = generate_key()
        with self.assertRaisesRegex(ValueError, "must be different"):
            encrypt("4821", key, decoys=[(key, "1990")])

    def test_refuses_bad_pins_real_or_decoy(self):
        with self.assertRaises(ValueError):
            encrypt("48210", generate_key())
        with self.assertRaises(ValueError):
            encrypt("4821", generate_key(), decoys=[(generate_key(), "19x0")])

    def test_refuses_to_open_heads_made_by_a_different_encoder(self):
        odd = HydraCiphertext(nonce=bytes(16), heads=(bytes(4),) * 4)
        with self.assertRaisesRegex(ValueError, "different encoder"):
            decrypt(odd, generate_key())

    def test_gives_up_cleanly_if_keys_cannot_get_their_own_heads(self):
        saved = core._NONCE_ATTEMPTS
        core._NONCE_ATTEMPTS = 0
        try:
            with self.assertRaises(RuntimeError):
                encrypt("4821", generate_key())
        finally:
            core._NONCE_ATTEMPTS = saved


class KnownAnswerTests(unittest.TestCase):
    """Frozen values from tests/vectors.json. A port must match them exactly."""

    def key(self, name):
        return bytes.fromhex(VECTORS[name])

    def test_head_index(self):
        for case in ("head_index", "head_index_1000"):
            v = VECTORS[case]
            self.assertEqual(
                head_index(self.key(v["key"]), self.key(v["nonce"]), v["heads"]), v["expected"]
            )

    def test_keystream(self):
        v = VECTORS["keystream"]
        stream = keystream(self.key(v["key"]), self.key(v["nonce"]), v["head"], v["length"])
        self.assertEqual(stream.hex(), v["expected"])

    def test_frozen_message_opens_the_same_way_forever(self):
        message = HydraCiphertext.from_armor(VECTORS["message"]["armor"])
        for name, pin in VECTORS["message"]["opens"].items():
            self.assertEqual(decrypt(message, self.key(name)), pin)


if __name__ == "__main__":
    unittest.main()
