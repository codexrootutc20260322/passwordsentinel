#!/usr/bin/env python3

from __future__ import annotations

import json
import subprocess
import unittest

from passwordsentinel import analyze_password, verdict_for_score


class PasswordSentinelTests(unittest.TestCase):
    def test_common_password_is_terrible(self) -> None:
        analysis = analyze_password("password123")
        self.assertEqual(analysis.verdict, "CHANGE IT NOW")
        self.assertLessEqual(analysis.score, 20)

    def test_common_password_with_noise_is_still_terrible(self) -> None:
        analysis = analyze_password("Password123!")
        self.assertIn("common_password", {signal.kind for signal in analysis.signals})
        self.assertIn(analysis.verdict, {"CHANGE IT NOW", "bad"})

    def test_long_mixed_password_scores_well(self) -> None:
        analysis = analyze_password("CorrectHorseBatteryStaple!42")
        self.assertIn(analysis.verdict, {"secure", "highly secure"})
        self.assertGreaterEqual(analysis.score, 68)

    def test_sequence_is_penalized(self) -> None:
        analysis = analyze_password("Qwerty12345!")
        self.assertTrue(any(signal.kind == "sequence" for signal in analysis.signals))

    def test_date_pattern_is_penalized(self) -> None:
        analysis = analyze_password("2001-09-09!")
        self.assertTrue(any(signal.kind == "year" for signal in analysis.signals))
        self.assertTrue(any(signal.kind == "date_pattern" for signal in analysis.signals))

    def test_repeated_chunk_is_penalized(self) -> None:
        analysis = analyze_password("abcabcabcabc")
        self.assertTrue(any(signal.kind == "repeated_chunks" for signal in analysis.signals))

    def test_cli_json_output(self) -> None:
        result = subprocess.run(
            [
                "python3",
                "/root/passwordsentinel/passwordsentinel.py",
                "--password",
                "Admin123!",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(result.stdout)
        self.assertIn("score", payload)
        self.assertIn("verdict", payload)

    def test_verdict_thresholds(self) -> None:
        self.assertEqual(verdict_for_score(90), "highly secure")
        self.assertEqual(verdict_for_score(70), "secure")
        self.assertEqual(verdict_for_score(50), "meh")
        self.assertEqual(verdict_for_score(30), "bad")
        self.assertEqual(verdict_for_score(10), "CHANGE IT NOW")


if __name__ == "__main__":
    unittest.main()
