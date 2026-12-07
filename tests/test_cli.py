import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hydra_encryption import cli


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "secret.hydra"

    def run_cli(self, argv, answers=()):
        queue = list(answers)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "ask_secret", lambda prompt: queue.pop(0)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def lock_with_decoy(self):
        return self.run_cli(
            ["encrypt", "-o", str(self.path), "--decoys", "1", "--cost", "10"],
            ["4821", "real-pw", "real-pw", "1990", "duress-pw", "duress-pw"],
        )


class EncryptDecryptTests(CliTestCase):
    def test_lock_then_open_with_real_duress_and_wrong_passwords(self):
        code, out, _ = self.lock_with_decoy()
        self.assertEqual(code, 0, out)
        self.assertIn("16 heads, 1 decoy(s)", out)
        self.assertEqual(self.run_cli(["decrypt", str(self.path)], ["real-pw"])[1].strip(), "4821")
        self.assertEqual(self.run_cli(["decrypt", str(self.path)], ["duress-pw"])[1].strip(), "1990")
        code, out, _ = self.run_cli(["decrypt", str(self.path)], ["nope"])
        self.assertEqual(code, 0)
        self.assertRegex(out.strip(), r"^\d{4}$")

    def test_inspect_shows_heads_but_nothing_else(self):
        self.lock_with_decoy()
        code, out, _ = self.run_cli(["inspect", str(self.path)])
        self.assertEqual(code, 0)
        self.assertIn("16 x 8 bytes", out)
        self.assertIn("head 015", out)
        self.assertNotIn("4821", out.split("nonce")[0])

    def test_attack_with_the_built_in_list_and_the_real_password_hidden_in_it(self):
        self.lock_with_decoy()
        code, out, _ = self.run_cli(
            ["attack", str(self.path), "--guesses", "25", "--include-real"], ["real-pw"]
        )
        self.assertEqual(code, 0)
        self.assertIn("Trying 25 passwords", out)
        self.assertIn("Every guess opened to a valid PIN", out)

    def test_attack_with_a_wordlist(self):
        self.lock_with_decoy()
        words = Path(self.folder.name) / "words.txt"
        words.write_text("alpha\n\nbravo\ncharlie\n", encoding="utf-8")
        code, out, _ = self.run_cli(["attack", str(self.path), "--wordlist", str(words)])
        self.assertEqual(code, 0)
        self.assertIn("Trying 3 passwords", out)

    def test_encrypt_warns_against_locking_a_pin_twice(self):
        code, out, _ = self.lock_with_decoy()
        self.assertEqual(code, 0)
        self.assertIn("Lock each PIN once", out)

    def test_attack_on_two_copies_keeps_the_real_password_and_drops_most_others(self):
        self.lock_with_decoy()
        copy = Path(self.folder.name) / "copy.hydra"
        self.run_cli(
            ["encrypt", "-o", str(copy), "--decoys", "1", "--cost", "10"],
            ["4821", "real-pw", "real-pw", "1990", "duress-pw", "duress-pw"],
        )
        code, out, _ = self.run_cli(
            ["attack", str(self.path), str(copy), "--guesses", "200", "--include-real"], ["real-pw"]
        )
        self.assertEqual(code, 0)
        self.assertIn("on 2 file(s)", out)
        self.assertIn("4821  from 'real-pw'", out)
        agreed = int(out.split("same PIN: ")[1].split(" of ")[0].replace(",", ""))
        self.assertLess(agreed, 20)

    def test_attack_on_two_different_pins_finds_no_common_password(self):
        self.lock_with_decoy()
        other = Path(self.folder.name) / "other.hydra"
        self.run_cli(["encrypt", "-o", str(other), "--cost", "10"], ["7777", "real-pw", "real-pw"])
        code, out, _ = self.run_cli(
            ["attack", str(self.path), str(other), "--guesses", "50", "--include-real"], ["real-pw"]
        )
        self.assertEqual(code, 0)
        self.assertNotIn("from 'real-pw'", out)

    def test_demo_runs(self):
        code, out, _ = self.run_cli(["demo", "--guesses", "30"])
        self.assertEqual(code, 0)
        self.assertIn("HYDRA-N DEMO", out)
        self.assertIn("real password    -> 4821", out)
        self.assertIn("duress password  -> 1990", out)
        self.assertIn("4. Where it breaks", out)


class CliGuardTests(CliTestCase):
    def test_refuses_to_overwrite_before_asking_for_any_secrets(self):
        self.path.write_text("keep me", encoding="ascii")
        code, _, err = self.run_cli(["encrypt", "-o", str(self.path)], answers=[])
        self.assertEqual(code, 2)
        self.assertIn("never overwrites", err)
        self.assertEqual(self.path.read_text(encoding="ascii"), "keep me")

    def test_still_refuses_if_the_file_appears_while_secrets_are_typed(self):
        def answers(prompt):
            if not self.path.exists():
                self.path.write_text("keep me", encoding="ascii")
            return {"Real PIN: ": "4821"}.get(prompt, "pw")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "ask_secret", answers), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["encrypt", "-o", str(self.path), "--cost", "10"])
        self.assertEqual(code, 2)
        self.assertEqual(self.path.read_text(encoding="ascii"), "keep me")

    def test_refuses_decoy_counts_out_of_range(self):
        for bad in ["-1", "9"]:
            code, _, err = self.run_cli(["encrypt", "-o", str(self.path), "--decoys", bad])
            self.assertEqual(code, 2)
            self.assertIn("--decoys", err)
        self.assertFalse(self.path.exists())

    def test_refuses_a_bad_pin(self):
        code, _, err = self.run_cli(["encrypt", "-o", str(self.path)], ["48a1"])
        self.assertEqual(code, 2)
        self.assertIn("4 digits", err)
        self.assertFalse(self.path.exists())

    def test_refuses_passwords_that_do_not_match(self):
        code, _, err = self.run_cli(["encrypt", "-o", str(self.path)], ["4821", "one", "two"])
        self.assertEqual(code, 2)
        self.assertIn("did not match", err)
        self.assertFalse(self.path.exists())

    def test_refuses_an_empty_password(self):
        code, _, err = self.run_cli(
            ["encrypt", "-o", str(self.path), "--cost", "10"], ["4821", "", ""]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot be empty", err)
        self.assertFalse(self.path.exists())

    def test_refuses_a_file_that_is_not_a_hydra_message(self):
        self.path.write_text("hello", encoding="ascii")
        code, _, err = self.run_cli(["decrypt", str(self.path)])
        self.assertEqual(code, 2)
        self.assertIn("not an armored", err)

    def test_refuses_guess_counts_out_of_range(self):
        self.lock_with_decoy()
        for bad in ["0", "100001"]:
            code, _, err = self.run_cli(["attack", str(self.path), "--guesses", bad])
            self.assertEqual(code, 2)
            self.assertIn("--guesses", err)
        for bad in ["1", "100001"]:
            code, _, err = self.run_cli(["demo", "--guesses", bad])
            self.assertEqual(code, 2)
            self.assertIn("--guesses", err)

    def test_refuses_too_many_files_before_reading_any(self):
        files = [str(Path(self.folder.name) / f"missing{n}.hydra") for n in range(cli.MAX_FILES + 1)]
        code, _, err = self.run_cli(["attack", *files])
        self.assertEqual(code, 2)
        self.assertIn(f"at most {cli.MAX_FILES} files", err)

    def test_refuses_an_empty_wordlist(self):
        self.lock_with_decoy()
        words = Path(self.folder.name) / "empty.txt"
        words.write_text("\n\n", encoding="utf-8")
        code, _, err = self.run_cli(["attack", str(self.path), "--wordlist", str(words)])
        self.assertEqual(code, 2)
        self.assertIn("no passwords", err)


if __name__ == "__main__":
    unittest.main()
