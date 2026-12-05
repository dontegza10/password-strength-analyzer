"""
Automated tests for the Password Strength Analyzer.

Run from the project folder with:
    python -m unittest discover tests -v
"""

import os
import sys
import unittest

# Make the project folder importable when running the tests.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer import (analyze_password, find_repeats, find_sequences,
                      get_category, is_common_password)


class TestCommonPasswords(unittest.TestCase):
    def test_exact_common_password(self):
        self.assertTrue(is_common_password("123456"))
        self.assertTrue(is_common_password("password"))

    def test_leetspeak_is_caught(self):
        self.assertTrue(is_common_password("P@ssw0rd"))

    def test_numbers_added_at_end_are_caught(self):
        self.assertTrue(is_common_password("sunshine2024"))
        self.assertTrue(is_common_password("Password123!"))

    def test_random_password_is_not_common(self):
        self.assertFalse(is_common_password("tR7#kLp9$wQ2"))


class TestPatterns(unittest.TestCase):
    def test_number_sequence(self):
        self.assertIn("12345", find_sequences("abX12345"))

    def test_reverse_sequence(self):
        self.assertIn("987", find_sequences("Zz987Yy"))

    def test_keyboard_sequence(self):
        self.assertIn("qwerty", find_sequences("myqwertyPass"))

    def test_no_sequence(self):
        self.assertEqual(find_sequences("tR7#kLp9$wQ2"), [])

    def test_repeats(self):
        self.assertEqual(find_repeats("heyyyy111"), ["yyyy", "111"])


class TestWarningPrivacy(unittest.TestCase):
    def test_common_word_warning_hides_matched_and_typed_word(self):
        password = "Vz8#dr@g0n%Km4"
        result = analyze_password(password)
        self.assertTrue(any("common word" in item for item in result["weaknesses"]))
        feedback = " ".join(result["weaknesses"] + result["suggestions"])
        for secret in (password, "dr@g0n", "dragon"):
            self.assertNotIn(secret, feedback)

    def test_sequence_warning_hides_matched_and_typed_sequence(self):
        password = "Vz8#QWERTY%Km4"
        result = analyze_password(password)
        self.assertTrue(any("predictable sequence" in item for item in result["weaknesses"]))
        feedback = " ".join(result["weaknesses"] + result["suggestions"])
        for secret in (password, "QWERTY", "qwerty"):
            self.assertNotIn(secret, feedback)


class TestScoring(unittest.TestCase):
    def test_empty_password(self):
        self.assertEqual(analyze_password("")["category"], "Weak")

    def test_common_password_is_weak(self):
        result = analyze_password("P@ssw0rd123")
        self.assertEqual(result["category"], "Weak")
        self.assertLessEqual(result["score"], 5)

    def test_short_password_is_weak(self):
        self.assertEqual(analyze_password("Ab1!")["category"], "Weak")

    def test_medium_password(self):
        self.assertEqual(analyze_password("Blue#Mango7")["category"], "Medium")

    def test_strong_random_password(self):
        self.assertEqual(analyze_password("tR7#kLp9$wQ2")["category"], "Very Strong")

    def test_long_passphrase(self):
        self.assertEqual(analyze_password("Purple-Tiger-Jumps-42!")["category"], "Very Strong")

    def test_missing_types_give_suggestions(self):
        result = analyze_password("onlylowercaseletters")
        joined = " ".join(result["suggestions"])
        self.assertIn("uppercase", joined)
        self.assertIn("numbers", joined)
        self.assertIn("special", joined)

    def test_score_always_between_0_and_100(self):
        for pw in ["a", "aaa111", "123456", "x" * 200, "Aa1!" * 10]:
            score = analyze_password(pw)["score"]
            self.assertTrue(0 <= score <= 100, f"{pw!r} gave score {score}")

    def test_categories(self):
        self.assertEqual(get_category(10), "Weak")
        self.assertEqual(get_category(45), "Medium")
        self.assertEqual(get_category(65), "Strong")
        self.assertEqual(get_category(95), "Very Strong")

    def test_password_dominated_by_repeated_blocks_is_weak(self):
        result = analyze_password("Aa1!" * 5)
        self.assertEqual(result["score"], 39)
        self.assertEqual(result["category"], "Weak")

    def test_repeat_covering_exactly_three_quarters_triggers_cap(self):
        password = "Aa1!" * 3 + "kLp9"  # 12 repeated characters out of 16.
        result = analyze_password(password)
        self.assertEqual(result["score"], 39)
        self.assertEqual(result["category"], "Weak")

    def test_repeat_below_three_quarters_gets_normal_penalty(self):
        password = "Aa1!" * 3 + "kLp9$"  # 12 repeated characters out of 17.
        result = analyze_password(password)
        self.assertEqual(result["score"], 90)
        self.assertEqual(result["category"], "Very Strong")

    def test_repeat_warnings_hide_password_and_repeated_text(self):
        block = "Aa1!"
        repeated_run = block * 3
        for suffix in ("", "kLp9$"):
            with self.subTest(has_suffix=bool(suffix)):
                password = repeated_run + suffix
                weaknesses = " ".join(analyze_password(password)["weaknesses"])
                self.assertIn("repeat", weaknesses.lower())
                self.assertNotIn(password, weaknesses)
                self.assertNotIn(repeated_run, weaknesses)
                self.assertNotIn(block, weaknesses)

    def test_long_varied_password_without_repeats_keeps_full_score(self):
        result = analyze_password("tR7#kLp9$wQ2%hV4")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["category"], "Very Strong")
        self.assertEqual(result["weaknesses"], [])


if __name__ == "__main__":
    unittest.main()
