#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import math
import re
from dataclasses import asdict, dataclass


COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "admin",
    "admin123",
    "qwerty",
    "qwerty123",
    "letmein",
    "welcome",
    "welcome123",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "master",
    "shadow",
    "superman",
    "trustno1",
    "abc123",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "111111",
    "000000",
}

COMMON_WORDS = {
    "password",
    "admin",
    "welcome",
    "login",
    "secret",
    "summer",
    "winter",
    "spring",
    "autumn",
    "football",
    "baseball",
    "soccer",
    "qwerty",
    "dragon",
    "monkey",
    "love",
    "princess",
    "sunshine",
    "manager",
    "company",
    "service",
    "system",
    "office",
}

KEYBOARD_SEQUENCES = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
]


@dataclass
class Signal:
    kind: str
    impact: int
    message: str


@dataclass
class Analysis:
    password: str
    score: int
    verdict: str
    entropy_bits: float
    crack_time_guess: str
    signals: list[Signal]
    strengths: list[str]
    weaknesses: list[str]
    length: int
    charset_size: int


def estimate_charset_size(password: str) -> int:
    size = 0
    if any(ch.islower() for ch in password):
        size += 26
    if any(ch.isupper() for ch in password):
        size += 26
    if any(ch.isdigit() for ch in password):
        size += 10
    if any(not ch.isalnum() for ch in password):
        size += 33
    return size or 1


def normalize_wordish(password: str) -> str:
    text = password.lower()
    substitutions = {
        "@": "a",
        "4": "a",
        "0": "o",
        "1": "i",
        "!": "i",
        "3": "e",
        "5": "s",
        "$": "s",
        "7": "t",
    }
    return "".join(substitutions.get(ch, ch) for ch in text)


def strip_common_affixes(password: str) -> str:
    normalized = password.lower()
    normalized = re.sub(r"^[^a-z]+", "", normalized)
    normalized = re.sub(r"[^a-z]+$", "", normalized)
    normalized = re.sub(r"[^a-z]", "", normalized)
    return normalized


def longest_run(password: str) -> int:
    if not password:
        return 0
    best = 1
    current = 1
    for prev, ch in zip(password, password[1:]):
        if ch == prev:
            current += 1
            best = max(best, current)
        else:
            current = 1
    return best


def ascending_or_descending(password: str) -> bool:
    if len(password) < 4:
        return False
    sequences = []
    lower = password.lower()
    for source in KEYBOARD_SEQUENCES:
        sequences.append(source)
        sequences.append(source[::-1])
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    sequences.extend([alphabet, alphabet[::-1]])
    for source in sequences:
        for width in range(4, min(len(password), len(source)) + 1):
            for start in range(0, len(source) - width + 1):
                if source[start : start + width] in lower:
                    return True
    return False


def contains_year(password: str) -> bool:
    return bool(re.search(r"(19[5-9]\d|20\d{2}|2100)", password))


def looks_like_date(password: str) -> bool:
    date_patterns = [
        r"\b\d{2}[-/]\d{2}[-/]\d{2,4}\b",
        r"\b\d{4}[-/]\d{2}[-/]\d{2}\b",
        r"\b\d{8}\b",
    ]
    return any(re.search(pattern, password) for pattern in date_patterns)


def repeated_chunks(password: str) -> bool:
    for width in range(1, max(2, len(password) // 2 + 1)):
        if len(password) % width == 0:
            chunk = password[:width]
            if chunk * (len(password) // width) == password:
                return True
    return False


def crack_time_guess(entropy_bits: float) -> str:
    guesses_per_second = 1_000_000_000
    seconds = (2**entropy_bits) / guesses_per_second
    if seconds < 60:
        return "seconds"
    if seconds < 3600:
        return "minutes"
    if seconds < 86400:
        return "hours"
    if seconds < 86400 * 365:
        return "days"
    if seconds < 86400 * 365 * 100:
        return "years"
    return "centuries+"


def verdict_for_score(score: int) -> str:
    if score >= 85:
        return "highly secure"
    if score >= 68:
        return "secure"
    if score >= 48:
        return "meh"
    if score >= 28:
        return "bad"
    return "CHANGE IT NOW"


def analyze_password(password: str) -> Analysis:
    signals: list[Signal] = []
    strengths: list[str] = []
    weaknesses: list[str] = []

    length = len(password)
    charset_size = estimate_charset_size(password)
    entropy_bits = round(length * math.log2(charset_size), 2)
    score = 25

    if length >= 20:
        score += 30
        strengths.append("Very long password length")
    elif length >= 16:
        score += 24
        strengths.append("Strong password length")
    elif length >= 12:
        score += 15
        strengths.append("Reasonable password length")
    elif length >= 10:
        score += 8
    elif length >= 8:
        score += 2
    else:
        signals.append(Signal("too_short", -28, "Password is too short"))
        weaknesses.append("Very short passwords collapse quickly under guessing attacks")

    categories = sum(
        [
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        ]
    )
    score += categories * 6
    if categories >= 3:
        strengths.append("Uses multiple character classes")
    elif categories <= 1:
        signals.append(Signal("low_variety", -10, "Low character variety"))
        weaknesses.append("Limited character variety makes the search space smaller")

    normalized = normalize_wordish(password)
    lowered = password.lower()
    stripped = strip_common_affixes(password)
    common_match = (
        normalized in COMMON_PASSWORDS
        or lowered in COMMON_PASSWORDS
        or stripped in COMMON_PASSWORDS
        or stripped in COMMON_WORDS
    )
    if common_match:
        signals.append(Signal("common_password", -45, "Matches a common password pattern"))
        weaknesses.append("Common passwords are the first thing attackers try")

    found_words = sorted(word for word in COMMON_WORDS if word in normalized)
    if found_words:
        penalty = min(18, 6 * len(found_words))
        signals.append(Signal("dictionary_words", -penalty, f"Contains common word fragments: {', '.join(found_words[:4])}"))
        weaknesses.append("Dictionary-style fragments reduce unpredictability")

    if ascending_or_descending(password):
        signals.append(Signal("sequence", -18, "Contains easy keyboard or alphabetical sequences"))
        weaknesses.append("Sequences like qwerty or 1234 are heavily targeted")

    if contains_year(password):
        signals.append(Signal("year", -10, "Contains a year-like pattern"))
        weaknesses.append("Years are common and easy to combine with known words or names")

    if looks_like_date(password):
        signals.append(Signal("date_pattern", -14, "Looks like a date or birthdate pattern"))
        weaknesses.append("Date-based passwords are highly guessable")

    run = longest_run(password)
    if run >= 4:
        signals.append(Signal("repeated_chars", -12, f"Contains repeated character runs of length {run}"))
        weaknesses.append("Repeated characters reduce effective randomness")

    if repeated_chunks(password):
        signals.append(Signal("repeated_chunks", -16, "Repeats the same chunk pattern"))
        weaknesses.append("Repeated chunks are easy to model")

    if password.strip() != password:
        signals.append(Signal("leading_or_trailing_space", -4, "Contains leading or trailing spaces"))

    if any(ch in password for ch in {" ", "\t", "\n"}):
        score += 4
        strengths.append("Whitespace increases surprise if used intentionally")

    if entropy_bits >= 80:
        score += 10
        strengths.append("High estimated entropy")
    elif entropy_bits >= 60:
        score += 5
    elif entropy_bits < 40:
        signals.append(Signal("low_entropy", -16, "Estimated entropy is low"))
        weaknesses.append("The total search space is still too small")

    for signal in signals:
        score += signal.impact

    score = max(0, min(100, score))
    verdict = verdict_for_score(score)
    return Analysis(
        password=password,
        score=score,
        verdict=verdict,
        entropy_bits=entropy_bits,
        crack_time_guess=crack_time_guess(entropy_bits),
        signals=signals,
        strengths=strengths,
        weaknesses=weaknesses,
        length=length,
        charset_size=charset_size,
    )


def render_text(analysis: Analysis) -> str:
    rows = [
        f"Verdict: {analysis.verdict}",
        f"Score: {analysis.score}/100",
        f"Length: {analysis.length}",
        f"Estimated entropy: {analysis.entropy_bits:.2f} bits",
        f"Crack-time guess: {analysis.crack_time_guess}",
    ]
    if analysis.strengths:
        rows.append("Strengths:")
        rows.extend(f"- {item}" for item in analysis.strengths)
    if analysis.weaknesses:
        rows.append("Weaknesses:")
        rows.extend(f"- {item}" for item in analysis.weaknesses)
    if analysis.signals:
        rows.append("Signals:")
        rows.extend(
            f"- {signal.kind} ({signal.impact}): {signal.message}"
            for signal in analysis.signals
        )
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze a password and explain how strong or risky it looks."
    )
    parser.add_argument("--password", required=True, help="Password to analyze")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    analysis = analyze_password(args.password)
    if args.json:
        print(json.dumps(asdict(analysis), indent=2))
    else:
        print(render_text(analysis))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
