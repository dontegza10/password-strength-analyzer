# Password Strength Analyzer

**CYB333 Security Automation with Python · Final Project**

Password Strength Analyzer is a local Python tool that evaluates passwords through a command-line interface (CLI) or a Tkinter graphical interface (GUI). It assigns a score from 0 to 100, identifies common weaknesses, and offers suggestions. The score is a **rule-based estimate** of password strength. Even a score of 100 cannot guarantee password security.

## Project objectives

- Automate password checks with clear, consistent scoring rules.
- Detect predictable patterns that can make a long or varied password easier to guess.
- Explain weaknesses without reproducing the entered password or matched text in the report.
- Use automated tests to catch regressions in detection, scoring, and privacy.

## Key features

- Hidden input by default in both interfaces and an optional visible-input mode.
- Live GUI feedback with a matching label and progress bar color for each strength category.
- Checks for common passwords, embedded common words, predictable sequences, and repeated characters or blocks.
- A demonstration mode that prints scores for built-in sample passwords.

## Technologies and Python libraries

| Technology or module | Purpose |
| --- | --- |
| Python 3 | Implements scoring, detection, and both interfaces. |
| `re` and `string` | Check character types and patterns, and provide the ASCII alphabet for sequence detection. |
| `os` | Locates the bundled password list and supports the test import path. |
| `getpass`, `sys`, and `warnings` | Handle hidden CLI input, command-line options, and terminals that cannot hide input. |
| `tkinter` and `tkinter.ttk` | Provide the GUI and styled progress bar. |
| `unittest` | Discovers and runs the automated tests. |

## Project directory structure

```text
password-strength-analyzer/
|-- .github/
|   `-- workflows/
|       `-- python-tests.yml
|-- .gitignore
|-- README.md
|-- analyzer.py
|-- common_passwords.txt
|-- gui.py
|-- main.py
`-- tests/
    `-- test_analyzer.py
```

| File | Purpose |
| --- | --- |
| `.github/workflows/python-tests.yml` | Runs the unit tests on GitHub Actions with Python 3.12 and 3.13. |
| `.gitignore` | Excludes Python caches, virtual environments, local editor settings, and temporary files from Git. |
| `README.md` | Documents the project, usage, scoring, and test results. |
| `analyzer.py` | Loads the local password list and implements detection, scoring, and feedback. |
| `common_passwords.txt` | Contains the bundled list of common passwords, one entry per line. |
| `gui.py` | Displays live results as the password changes in the Tkinter window. |
| `main.py` | Runs the interactive CLI and prints the demonstration table. |
| `tests/test_analyzer.py` | Tests detection, scoring, category thresholds, and privacy of feedback. |

## Installation and system requirements

1. Download or extract the project and open a terminal in the directory containing `main.py` and `common_passwords.txt`.
2. Use Python 3.8 or newer. The suite was verified with Python 3.15 in the submission workspace. The project uses the standard library and requires no `pip` installation.
3. For hidden CLI input, use a terminal that supports disabling input echo. For the GUI, use a graphical desktop and a Python installation with working Tcl/Tk. Run `python -m tkinter` to check whether Tkinter can open a test window.

On systems where the Python 3 command is `python3`, substitute it for `python` in these instructions.

## Running the project

| Mode | Command | Behavior |
| --- | --- | --- |
| CLI with hidden input | `python main.py` | Prompts for one password at a time and prints its report. Press Enter on a blank line to exit. |
| CLI with visible input | `python main.py --show` | Runs the CLI with typing visible in the terminal. |
| Graphical interface | `python gui.py` | Opens a window with a masked password field and live results. Tick **Show password** to reveal the entry. |
| Demonstration | `python main.py --demo` | Prints a table of built-in sample passwords, scores, and categories without asking for input. |

## Scoring and strength categories

| Rule | Effect on the score |
| --- | --- |
| Length | Two points per character below 8 characters, 15 points for 8–11, 30 points for 12–15, and 40 points for 16 or more. |
| Character variety | 10 points for each detected type, up to 40. The checks look for lowercase letters, uppercase letters, digits, and special characters. |
| Length and variety bonus | 20 points for at least 12 characters and at least three detected character types. |
| Embedded common words | Deducts 20 points once when any listed word is found. |
| Predictable sequences | Deducts 15 points per detected run, up to a 30-point deduction. |
| Repetition | Deducts 10 points once if any repeat is found. If the longest detected repeat covers at least 75% of the password, the score is also capped at 39. |
| Common password | Caps the score at 5 if a checked form matches the bundled list. |
| Short password | Caps the score at 30 for fewer than 8 characters. Empty input scores 0. |

The analyzer limits the final score to 0–100 and assigns the category below.

| Score | Strength | GUI color |
| --- | --- | --- |
| 0–39 | Weak | Red |
| 40–59 | Medium | Yellow |
| 60–79 | Strong | Blue |
| 80–100 | Very Strong | Green |

## How pattern detection works

- **Common passwords.** The analyzer checks the lowercased input, a version with selected letter substitutions reversed, and versions with trailing digits and symbols removed. For example, it can recognize substitutions such as `@` for `a` and `0` for `o`. A separate check searches for listed common words embedded anywhere in the normalized password.
- **Predictable sequences.** The analyzer checks for runs of three or more characters within known alphabetic, numeric, and keyboard patterns. It checks both forward and reverse directions and extends each match while the pattern continues.
- **Repeated characters and blocks.** The analyzer detects runs of at least three identical characters or at least two adjacent copies of a block containing two or more characters. For example, five consecutive copies of `Aa1!` form one 20-character repeat and trigger the 39-point cap.

## Password privacy and security protections

The app checks input in local memory and does not write entered passwords to files or logs or send them over the network. Reports show the type of weakness without quoting the matched words, sequences, or repeats. The CLI also displays the password length.

- The default CLI uses hidden input and stops if the terminal cannot suppress echo. The GUI masks the password field by default.
- **Show password** in the GUI and **`--show`** in the CLI intentionally display what you type. Visible input can be seen by someone nearby or captured in a screenshot or screen recording. CLI input can also remain in terminal scrollback.
- **`--demo`** prints the hard-coded samples in plain text. The samples are public examples for testing and should never be used as account passwords.

## Automated unit testing

From the project directory, run:

```text
python -m unittest discover tests -v
```

**Submission verification:** All 25 unit tests passed locally on Python 3.15 and through GitHub Actions on Python 3.12 and 3.13. The tests cover common-password detection, predictable patterns, score limits, strength categories, repeated blocks, and password privacy. The test suite focuses on the analyzer logic and does not require a graphical desktop.

### GitHub Actions

The [Python tests workflow](.github/workflows/python-tests.yml) runs the same command on Ubuntu in separate jobs for Python 3.12 and 3.13. It runs automatically on pushes and pull requests. No third-party Python packages are needed.

Once the workflow is on the default branch, open **Actions → Python tests → Run workflow** to start it manually. Select a run in the **Actions** tab to see the results for both Python versions. [GitHub's manual workflow guide](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

## Sample password evaluations

These results were generated with the current analyzer using example inputs.

| Sample input | Score | Category | Explanation |
| --- | --- | --- | --- |
| `Ab1!` | 30/100 | Weak | The short-password cap applies. |
| `P@ssw0rd123` | 5/100 | Weak | A checked form matches the bundled common-password list. |
| `Blue#Mango7` | 55/100 | Medium | Length contributes 15 points and character variety contributes 40. |
| `Vz8#QWERTY%Km4` | 55/100 | Medium | Both the embedded common-word and predictable-sequence penalties apply. |
| `Aa1!Aa1!Aa1!Aa1!Aa1!` | 39/100 | Weak | The repeated block covers the entire input. |
| `tR7#kLp9$wQ2%hV4` | 100/100 | Very Strong | The input earns full length and variety points plus the bonus, with no detected weaknesses. |

## Limitations and possible future improvements

- The bundled list and pattern rules cover a limited set of examples. A larger offline list and support for more keyboard layouts could improve detection.
- The score does not measure guessing time or account for password reuse, account-specific information, or protections such as login rate limits. Future work could evaluate a guessing-based estimator with documented assumptions.
- The GUI requires a working Tcl/Tk installation. Future tests could cover live GUI updates and terminal input behavior in addition to analyzer logic.

## Use of AI

Claude (Anthropic) was used as an AI assistant in writing, testing and debugging during project development. OpenAI Codex was used to update the project and in preparation of this README so they align with project requirements.
