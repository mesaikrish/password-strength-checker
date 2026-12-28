# 🔐 Password Strength Checker

A Python command-line tool that evaluates password strength using length, character diversity, common-pattern detection, Shannon-style entropy estimation, and an estimated offline crack time — then gives clear, actionable feedback.

> Built as a BTech CSE (Cyber Security) portfolio project by [@mesaikrish](https://github.com/mesaikrish). It demonstrates secure-coding awareness: passwords are analysed locally, never stored, logged, or transmitted.

## Features
- **Score out of 100** with a rating from *Very Weak* to *Excellent*
- Checks length, uppercase, lowercase, digits, and symbols
- Detects common passwords, repeated characters, keyboard walks (e.g. `qwerty`), and simple sequences (e.g. `1234`, `abcd`)
- Estimates **entropy (bits)** from the effective character pool
- Estimates **crack time** assuming 10 billion guesses/second (offline attack model)
- Specific suggestions to improve a weak password
- Interactive hidden input via `getpass`, plus a `--demo` mode with sample passwords
- Zero dependencies — Python standard library only

## Tech Stack
- Python 3.8+
- `re`, `math`, `getpass`, `argparse` (standard library)

## Usage
```bash
git clone https://github.com/mesaikrish/password-strength-checker.git
cd password-strength-checker
python password_strength_checker.py            # hidden interactive prompt
python password_strength_checker.py --demo     # analyse sample passwords
```

Example output:
```text
Score: 92/100  Rating: Excellent
Entropy: 78.4 bits
Estimated crack time (offline, 1e10 guesses/s): centuries
Feedback: Strong password. Keep it unique and enable MFA.
```

## How It Works
1. **Character pool** — sum of classes present (26 lower + 26 upper + 10 digits + 32 symbols).
2. **Entropy** — `length × log2(pool size)`, penalised for repetition and predictable patterns.
3. **Scoring** — points for length and diversity, deductions for common/sequential/repeated patterns.
4. **Crack time** — `2^entropy / guesses-per-second`, converted to human-readable units.

## Security Notes
- Analysis is fully offline; no network calls and no persistence.
- A strong password is only one layer — use a password manager, unique passwords per site, and multi-factor authentication.
- Entropy estimates are an educational model, not a guarantee against targeted attacks.

## Future Improvements
- Check against a breached-password corpus using k-anonymity (e.g. Have I Been Pwned range API)
- zxcvbn-style pattern matching and a small web UI
- Unit tests with `pytest`

## Author
**mesaikrish** — BTech CSE, Cyber Security. Open to internships and collaboration.

## Licence
MIT — free to use for learning.
