import json
import unittest
from pathlib import Path

from hydra_encryption.core import HydraCiphertext, encrypt, generate_key
from hydra_encryption.dte import is_valid_pin
from hydra_encryption.passwords import (
    MAX_COST,
    MIN_COST,
    decrypt_with_password,
    derive_key,
    encrypt_with_password,
)

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text())
FAST = MIN_COST  # cheap scrypt so the tests stay quick


class PasswordTests(unittest.TestCase):
    def test_real_duress_and_wrong_passwords(self):
        message = encrypt_with_password(
            "4821", "correct-horse-42", decoys=[("summer2019", "1990")], cost=FAST
        )
        self.assertEqual(decrypt_with_password(message, "correct-horse-42"), "4821")
        self.assertEqual(decrypt_with_password(message, "summer2019"), "1990")
        for wrong in ["letmein", "Correct-horse-42", "correct-horse-43", "été"]:
            self.assertTrue(is_valid_pin(decrypt_with_password(message, wrong)))

    def test_survives_the_trip_through_armor(self):
        message = encrypt_with_password("0007", "pw-one", cost=FAST)
        again = HydraCiphertext.from_armor(message.to_armor())
        self.assertEqual(decrypt_with_password(again, "pw-one"), "0007")
        self.assertEqual(again.kdf_cost, FAST)

    def test_scrypt_known_answer(self):
        v = VECTORS["scrypt"]
        key = derive_key(v["password"], bytes.fromhex(v["salt"]), v["cost"])
        self.assertEqual(key.hex(), v["expected"])


class PasswordGuardTests(unittest.TestCase):
    def test_refuses_an_empty_or_non_text_password(self):
        for bad in ["", None, b"bytes"]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "password"):
                derive_key(bad, bytes(16), FAST)

    def test_refuses_a_salt_of_the_wrong_size(self):
        with self.assertRaisesRegex(ValueError, "salt"):
            derive_key("pw", bytes(15), FAST)

    def test_refuses_scrypt_costs_out_of_range(self):
        for bad in [MIN_COST - 1, MAX_COST + 1, 64, True, 12.0, "12"]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "cost"):
                derive_key("pw", bytes(16), bad)

    def test_refuses_a_booby_trapped_message_that_demands_huge_scrypt_work(self):
        trap = HydraCiphertext(
            nonce=bytes(16), heads=(bytes(8),) * 4, salt=bytes(16), kdf_cost=40
        )
        with self.assertRaisesRegex(ValueError, "cost"):
            decrypt_with_password(trap, "pw")

    def test_refuses_the_same_password_for_real_and_decoy(self):
        with self.assertRaisesRegex(ValueError, "must be different"):
            encrypt_with_password("4821", "same", decoys=[("same", "1990")], cost=FAST)

    def test_refuses_a_password_on_a_raw_key_message(self):
        message = encrypt("4821", generate_key())
        with self.assertRaisesRegex(ValueError, "raw key"):
            decrypt_with_password(message, "pw")


if __name__ == "__main__":
    unittest.main()
