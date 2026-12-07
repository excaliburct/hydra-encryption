import math
import secrets
import unittest

from hydra_encryption.dte import (
    DEFAULT_DTE,
    PIN_COUNT,
    SEED_BYTES,
    PinDTE,
    illustrative_weights,
    is_valid_pin,
)


class EncodeDecodeTests(unittest.TestCase):
    def test_every_pin_survives_a_round_trip(self):
        for value in range(PIN_COUNT):
            pin = f"{value:04d}"
            self.assertEqual(DEFAULT_DTE.decode(DEFAULT_DTE.encode(pin)), pin)

    def test_any_random_bytes_decode_to_a_valid_pin(self):
        for _ in range(5000):
            self.assertTrue(is_valid_pin(DEFAULT_DTE.decode(secrets.token_bytes(SEED_BYTES))))

    def test_random_seeds_come_out_as_often_as_the_table_says(self):
        draws = 200_000
        hits = {"1234": 0, "0000": 0, "4821": 0}
        for _ in range(draws):
            pin = DEFAULT_DTE.decode(secrets.token_bytes(SEED_BYTES))
            if pin in hits:
                hits[pin] += 1
        for pin, count in hits.items():
            p = DEFAULT_DTE.probability(pin)
            spread = math.sqrt(draws * p * (1 - p))
            self.assertLess(abs(count - draws * p), 6 * spread + 1, pin)

    def test_uniform_table_gives_every_pin_the_same_chance(self):
        uniform = PinDTE.uniform()
        self.assertAlmostEqual(uniform.probability("1234"), 1 / PIN_COUNT)
        self.assertEqual(uniform.decode(uniform.encode("0420")), "0420")

    def test_illustrative_table_ranks_1234_first(self):
        weights = illustrative_weights()
        self.assertEqual(max(range(PIN_COUNT), key=weights.__getitem__), 1234)
        self.assertEqual(sum(weights), 133585)


class GuardTests(unittest.TestCase):
    def test_refuses_things_that_are_not_four_ascii_digits(self):
        for bad in ["123", "12345", "12a4", " 123", "", 1234, None, "١٢٣٤"]:
            with self.subTest(bad=bad):
                self.assertFalse(is_valid_pin(bad))
                with self.assertRaises(ValueError):
                    DEFAULT_DTE.encode(bad)

    def test_refuses_seeds_of_the_wrong_size(self):
        for bad in [b"\x00" * 7, b"\x00" * 9, "00000000"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                DEFAULT_DTE.decode(bad)

    def test_refuses_a_table_of_the_wrong_length(self):
        with self.assertRaises(ValueError):
            PinDTE([1] * (PIN_COUNT - 1))

    def test_refuses_zero_negative_or_non_integer_weights(self):
        for bad in [0, -1, 1.5, True]:
            weights = [1] * PIN_COUNT
            weights[42] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "at least 1"):
                PinDTE(weights)

    def test_refuses_a_table_so_lopsided_a_pin_gets_no_seeds(self):
        weights = [1] * PIN_COUNT
        weights[0] = 1 << 80
        with self.assertRaises(ValueError):
            PinDTE(weights)


if __name__ == "__main__":
    unittest.main()
