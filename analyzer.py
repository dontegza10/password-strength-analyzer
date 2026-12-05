"""
analyzer.py - the core logic of the Password Strength Analyzer.

This module checks a password against several security rules and returns:
  * a score from 0 to 100
  * a strength category (Weak, Medium, Strong, Very Strong)
  * a list of weaknesses that were found
  * a list of suggestions to make the password stronger

Privacy: passwords are only checked in memory. Nothing is saved to disk,
printed to a log, or sent over the network.
"""

import os
import re
import string

# ---------------------------------------------------------------------------
# Settings (change these to tune the analyzer without touching the logic)
# ---------------------------------------------------------------------------

MIN_LENGTH = 8              # Anything shorter is always Weak
GOOD_LENGTH = 12            # Recommended minimum length
GREAT_LENGTH = 16           # Long passwords get full length points

# Score boundaries for each category (score is 0-100)
CATEGORIES = [
    (80, "Very Strong"),
    (60, "Strong"),
    (40, "Medium"),
    (0, "Weak"),
]

# Predictable sequences attackers try first. We also check them backwards.
SEQUENCES = [
    string.ascii_lowercase,     # abcdefghijklmnopqrstuvwxyz
    "0123456789",
    "qwertyuiop",               # keyboard rows
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc",             # keyboard columns, a common trick
]

# "Leetspeak" swaps people use to make words look complicated (p@ssw0rd).
# Attackers' tools undo these swaps automatically, so we do the same.
LEET_SWAPS = str.maketrans({
    "@": "a", "4": "a",
    "3": "e",
    "1": "i", "!": "i",
    "0": "o",
    "$": "s", "5": "s",
    "7": "t",
})

# Common words that make a password easy to guess even inside a longer one.
COMMON_WORDS = [
    "password", "passw", "admin", "welcome", "login", "letmein", "qwerty",
    "iloveyou", "love", "secret", "master", "hello", "monkey", "dragon",
    "football", "princess", "sunshine", "user", "guest", "test",
]


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def load_common_passwords(path=None):
    """Read the common password list into a set for fast lookups."""
    if path is None:
        path = os.path.join(os.path.dirname(__file__), "common_passwords.txt")
    passwords = set()
    with open(path, encoding="utf-8") as file:
        for line in file:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                passwords.add(line)
    return passwords


# Load the list once when the module is imported.
COMMON_PASSWORDS = load_common_passwords()


def normalize(password):
    """Lowercase the password and undo leetspeak swaps (P@ssw0rd -> password)."""
    return password.lower().translate(LEET_SWAPS)


def is_common_password(password):
    """
    Return True if the password is on the common list.

    We check three versions, because attackers do too:
      1. the password as typed       ->  "Password123"
      2. with leetspeak undone        ->  "P@ssw0rd123" becomes "password123"
      3. with numbers/symbols removed from the end -> "password"
    """
    lowered = password.lower()
    normalized = normalize(password)
    without_ending = re.sub(r"[\d\W_]+$", "", lowered)
    # Strip the ending BEFORE undoing leetspeak, so "123" isn't turned into "ize".
    without_ending_norm = normalize(without_ending)

    candidates = {lowered, normalized, without_ending, without_ending_norm}
    return any(c in COMMON_PASSWORDS for c in candidates if c)


def find_common_words(password):
    """Return the common words hidden inside the password (after undoing leetspeak)."""
    normalized = normalize(password)
    return [word for word in COMMON_WORDS if word in normalized]


def find_sequences(password, min_run=3):
    """
    Find predictable runs like "abc", "123", "qwerty" or "987".

    Works by sliding along the password and extending the run for as long
    as it is still part of a known sequence (forwards or backwards).
    """
    text = password.lower()
    all_sequences = SEQUENCES + [s[::-1] for s in SEQUENCES]
    found = []
    i = 0
    while i <= len(text) - min_run:
        end = i + min_run
        if any(text[i:end] in seq for seq in all_sequences):
            # Keep extending the run while it still matches a sequence.
            while end < len(text) and any(text[i:end + 1] in seq for seq in all_sequences):
                end += 1
            found.append(text[i:end])
            i = end          # skip past this run
        else:
            i += 1
    return found


def find_repeats(password):
    """Find runs like 'aaa' and repeated blocks like 'Aa1!Aa1!' starting anywhere."""
    single_character = r"(?P<character>.)(?P=character){2,}"
    repeated_block = r"(?P<block>.{2,}?)(?P=block)+"
    return [match.group(0) for match in re.finditer(f"{single_character}|{repeated_block}", password)]


def get_category(score):
    """Turn a 0-100 score into a strength category."""
    for minimum, name in CATEGORIES:
        if score >= minimum:
            return name
    return "Weak"


# ---------------------------------------------------------------------------
# Main function
# ---------------------------------------------------------------------------

def analyze_password(password):
    """
    Analyze a password and return a dictionary with the results.

    Scoring (out of 100):
      * Length ..................... up to 40 points (8-11 chars: 15, 12-15: 30, 16+: 40)
      * Character variety .......... up to 40 points (10 for each type)
      * Bonus for long + varied .... 20 points
      * Penalties for common words, sequences and repeats
    """
    weaknesses = []
    suggestions = []
    score = 0
    length = len(password)

    if length == 0:
        return {
            "score": 0,
            "category": "Weak",
            "length": 0,
            "weaknesses": ["No password entered."],
            "suggestions": ["Enter a password to check it."],
        }

    # --- 1. Length -------------------------------------------------------
    if length >= GREAT_LENGTH:
        score += 40
    elif length >= GOOD_LENGTH:
        score += 30
    elif length >= MIN_LENGTH:
        score += 15
        suggestions.append(f"Make it at least {GOOD_LENGTH} characters long (longer is better).")
    else:
        score += length * 2
        weaknesses.append(f"Too short: only {length} characters (minimum is {MIN_LENGTH}).")
        suggestions.append(f"Use at least {GOOD_LENGTH} characters. A short phrase of 3-4 random words works well.")

    # --- 2. Character variety -------------------------------------------
    checks = [
        (r"[a-z]", "lowercase letters", "Add lowercase letters (a-z)."),
        (r"[A-Z]", "uppercase letters", "Add uppercase letters (A-Z)."),
        (r"\d", "numbers", "Add numbers (0-9)."),
        (r"[^a-zA-Z0-9]", "special characters", "Add special characters such as ! # % & * ?"),
    ]
    types_used = 0
    for pattern, name, tip in checks:
        if re.search(pattern, password):
            score += 10
            types_used += 1
        else:
            weaknesses.append(f"No {name}.")
            suggestions.append(tip)

    # --- 3. Bonus for a password that is both long and varied ------------
    if length >= GOOD_LENGTH and types_used >= 3:
        score += 20

    # --- 4. Penalties for predictable patterns ---------------------------
    words = find_common_words(password)
    if words:
        score -= 20
        weaknesses.append("Contains a common word that makes the password easier to guess.")
        suggestions.append("Avoid common words, even with swaps like @ for a or 0 for o - attackers try those first.")

    sequences = find_sequences(password)
    if sequences:
        score -= min(15 * len(sequences), 30)
        weaknesses.append("Contains a predictable sequence that makes the password easier to guess.")
        suggestions.append("Avoid consecutive letters, numbers, and keyboard patterns.")

    repeats = find_repeats(password)
    if repeats:
        score -= 10
        longest_repeat = max(len(repeat) for repeat in repeats)
        if longest_repeat * 4 >= length * 3:
            score = min(score, 39)  # Keep repeat-dominated passwords below Medium.
            weaknesses.append("Most of the password is a repeated character or block.")
        else:
            weaknesses.append("Contains repeated characters or blocks.")
        suggestions.append("Avoid repeating the same character or block of characters in a row.")

    # --- 5. Common password check (overrides everything else) ------------
    if is_common_password(password):
        score = min(score, 5)
        weaknesses.insert(0, "This is one of the most common passwords - attackers guess it instantly.")
        suggestions.insert(0, "Choose a completely different password that is not a common word or pattern.")

    # Short passwords can never be better than Weak.
    if length < MIN_LENGTH:
        score = min(score, 30)

    score = max(0, min(score, 100))

    if not weaknesses:
        suggestions.append("Great password! Use it for only one account and store it in a password manager.")

    return {
        "score": score,
        "category": get_category(score),
        "length": length,
        "weaknesses": weaknesses,
        "suggestions": suggestions,
    }
