"""Password Strength Checker.

Scores a password, estimates entropy and offline crack time, and gives
feedback. Analysis is local only: nothing is stored or transmitted.
Author: mesaikrish (BTech CSE, Cyber Security).
"""
import argparse
import getpass
import math
import re

COMMON = {"password", "123456", "123456789", "qwerty", "abc123", "letmein",
          "admin", "welcome", "monkey", "dragon", "iloveyou", "sunshine"}
KEYBOARD_WALKS = ("qwerty", "asdf", "zxcv", "12345", "abcd")
GUESSES_PER_SECOND = 10_000_000_000  # offline attack model


def pool_size(pw):
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"[0-9]", pw): pool += 10
    if re.search(r"[^A-Za-z0-9]", pw): pool += 32
    return pool


def has_sequence(pw):
    low = pw.lower()
    for i in range(len(low) - 3):
        chunk = low[i:i + 4]
        if chunk.isalnum() and all(ord(chunk[j + 1]) - ord(chunk[j]) == 1 for j in range(3)):
            return True
    return any(walk in low for walk in KEYBOARD_WALKS)


def human_time(seconds):
    if seconds < 1: return "instantly"
    for name, size in (("centuries", 3.15e9), ("years", 3.15e7), ("days", 86400),
                       ("hours", 3600), ("minutes", 60), ("seconds", 1)):
        if seconds >= size:
            value = seconds / size
            return f"{value:,.1f} {name}" if value < 1000 else f"{value:,.0f} {name}"
    return "instantly"


def check_password(pw):
    feedback, score = [], 0
    if len(pw) >= 16: score += 30
    elif len(pw) >= 12: score += 24
    elif len(pw) >= 8: score += 15
    else: feedback.append("Use at least 12 characters (16+ is better).")
    classes = [bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")]
    score += sum(classes) * 10
    for present, tip in zip(classes, ("Add lowercase letters.", "Add uppercase letters.",
                                      "Add digits.", "Add symbols such as ! @ # $.")):
        if not present: feedback.append(tip)
    if len(set(pw)) >= 10: score += 10
    if pw.lower() in COMMON or any(c in pw.lower() for c in COMMON if len(c) > 5):
        score -= 35; feedback.append("Avoid common passwords and dictionary words.")
    if re.search(r"(.)\1\1", pw):
        score -= 15; feedback.append("Avoid repeating the same character.")
    if has_sequence(pw):
        score -= 15; feedback.append("Avoid sequences and keyboard walks (1234, qwerty).")
    score = max(0, min(100, score))
    pool = pool_size(pw) or 1
    entropy = len(pw) * math.log2(pool)
    if has_sequence(pw): entropy *= 0.7
    crack_seconds = (2 ** entropy) / GUESSES_PER_SECOND if entropy < 200 else float("inf")
    rating = ("Excellent" if score >= 85 else "Strong" if score >= 70 else
              "Fair" if score >= 50 else "Weak" if score >= 30 else "Very Weak")
    if not feedback:
        feedback.append("Strong password. Keep it unique and enable MFA.")
    return {"score": score, "rating": rating, "entropy_bits": round(entropy, 1),
            "crack_time": human_time(crack_seconds), "feedback": feedback}


def report(label, pw):
    r = check_password(pw)
    print(f"\n{label}")
    print(f"Score: {r['score']}/100  Rating: {r['rating']}")
    print(f"Entropy: {r['entropy_bits']} bits")
    print(f"Estimated crack time (offline, 1e10 guesses/s): {r['crack_time']}")
    for tip in r["feedback"]:
        print(f" - {tip}")


def main():
    parser = argparse.ArgumentParser(description="Check password strength locally.")
    parser.add_argument("--demo", action="store_true", help="analyse sample passwords")
    args = parser.parse_args()
    if args.demo:
        for sample in ("password123", "Tr0ub4dor&3", "correct-horse-battery-staple-42!"):
            report(f"Sample: {sample}", sample)
    else:
        pw = getpass.getpass("Enter password (hidden): ")
        if pw:
            report("Result:", pw)


if __name__ == "__main__":
    main()
