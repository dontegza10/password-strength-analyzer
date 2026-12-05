"""
main.py - command-line version of the Password Strength Analyzer.

Usage:
    python main.py            # type passwords one at a time (input is hidden)
    python main.py --demo     # check a set of sample passwords and show a table
    python main.py --show     # same as default, but shows what you type
"""

import getpass
import sys
import warnings

from analyzer import analyze_password

# Sample passwords of different strengths, used for testing and screenshots.
DEMO_PASSWORDS = [
    "123456",
    "password",
    "P@ssw0rd123",
    "sunshine2024",
    "abc12345",
    "Lagos2025",
    "Blue#Mango7",
    "mangorainkanoriver42",
    "tR7#kLp9$wQ2",
    "Purple-Tiger-Jumps-42!",
]

LINE = "-" * 60


def print_report(result):
    """Print the analysis result in a readable format."""
    print(LINE)
    print(f"Strength : {result['category']}")
    print(f"Score    : {result['score']}/100  {score_bar(result['score'])}")
    print(f"Length   : {result['length']} characters")

    if result["weaknesses"]:
        print("\nWeaknesses found:")
        for item in result["weaknesses"]:
            print(f"  - {item}")

    print("\nSuggestions:")
    for item in result["suggestions"]:
        print(f"  * {item}")
    print(LINE)


def score_bar(score, width=20):
    """Draw a simple text bar, e.g. [########------------]."""
    filled = round(score / 100 * width)
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def run_demo():
    """Check every demo password and print a summary table."""
    print(f"\n{'Password':<26}{'Score':>7}   Strength")
    print(LINE)
    for password in DEMO_PASSWORDS:
        result = analyze_password(password)
        print(f"{password:<26}{result['score']:>5}/100  {result['category']}")
    print(LINE)
    print("(Demo passwords only - never type your real passwords into a demo.)\n")


def run_interactive(hide_input=True):
    """Ask for passwords one at a time until the user types nothing."""
    print("\n=== Password Strength Analyzer ===")
    print("Your password is checked on this computer only. It is not saved or sent anywhere.")
    print("Press Enter on an empty line to quit.\n")

    while True:
        if hide_input:
            try:
                with warnings.catch_warnings():
                    # Stop before getpass falls back to visible input.
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("Enter a password to check: ")
            except getpass.GetPassWarning:
                print("This terminal cannot hide password input.", file=sys.stderr)
                return
        else:
            password = input("Enter a password to check: ")

        if password == "":
            print("Goodbye!")
            break

        print_report(analyze_password(password))
        print()


if __name__ == "__main__":
    if "--demo" in sys.argv:
        run_demo()
    else:
        run_interactive(hide_input="--show" not in sys.argv)
