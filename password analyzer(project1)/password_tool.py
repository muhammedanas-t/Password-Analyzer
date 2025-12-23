#!/usr/bin/env python3
"""
password_tool.py
Beginner-friendly Password Strength Analyzer + Custom Wordlist Generator
Run: python password_tool.py
"""

import re
import itertools
import sys

# Optional: try to use zxcvbn for a better strength estimate
try:
    from zxcvbn import zxcvbn
    HAVE_ZXCVBN = True
except Exception:
    HAVE_ZXCVBN = False

COMMON = {
    "password", "123456", "123456789", "qwerty", "abc123", "iloveyou", "admin",
    "welcome", "letmein", "monkey", "dragon"
}

def simple_entropy_estimate(pw: str) -> float:
    """Very simple entropy estimate based on variety of character sets."""
    pool = 0
    if re.search(r'[a-z]', pw): pool += 26
    if re.search(r'[A-Z]', pw): pool += 26
    if re.search(r'\d', pw): pool += 10
    if re.search(r'[^A-Za-z0-9]', pw): pool += 32  # rough symbols count
    if pool == 0:
        return 0.0
    # entropy ~ log2(pool**len) = len * log2(pool)
    import math
    return len(pw) * math.log2(pool)

def score_password(pw: str) -> dict:
    """Return a friendly analysis and suggestions."""
    result = {}
    result['length'] = len(pw)
    result['has_lower'] = bool(re.search(r'[a-z]', pw))
    result['has_upper'] = bool(re.search(r'[A-Z]', pw))
    result['has_digit'] = bool(re.search(r'\d', pw))
    result['has_symbol'] = bool(re.search(r'[^A-Za-z0-9]', pw))
    result['common'] = pw.lower() in COMMON or any(c in pw.lower() for c in ["password", "1234", "qwerty"])
    result['entropy_bits'] = simple_entropy_estimate(pw)

    # friendly rating
    e = result['entropy_bits']
    if HAVE_ZXCVBN:
        zx = zxcvbn(pw)
        result['zxcvbn_score'] = zx.get('score')  # 0-4
        result['zxcvbn_match'] = zx.get('sequence')[:3] if zx.get('sequence') else []
    else:
        result['zxcvbn_score'] = None

    # simple label
    if result['common'] or e < 20:
        label = "Very Weak"
    elif e < 40:
        label = "Weak"
    elif e < 60:
        label = "Medium"
    elif e < 80:
        label = "Strong"
    else:
        label = "Very Strong"
    result['label'] = label
    # suggestions
    suggestions = []
    if result['length'] < 12:
        suggestions.append("Make it at least 12 characters.")
    if not result['has_upper']:
        suggestions.append("Add uppercase letters.")
    if not result['has_digit']:
        suggestions.append("Add digits (0-9).")
    if not result['has_symbol']:
        suggestions.append("Add symbols like !@#$%.")
    if result['common']:
        suggestions.append("Avoid common passwords or patterns.")
    result['suggestions'] = suggestions
    return result

def print_analysis(pw: str, analysis: dict):
    print("\nPassword analysis:")
    print(f"  Length: {analysis['length']}")
    print(f"  Has lower: {analysis['has_lower']}, upper: {analysis['has_upper']}, digit: {analysis['has_digit']}, symbol: {analysis['has_symbol']}")
    print(f"  Entropy estimate (bits): {analysis['entropy_bits']:.1f}")
    if analysis['zxcvbn_score'] is not None:
        print(f"  (zxcvbn score: {analysis['zxcvbn_score']} / 4)")
    print(f"  Label: {analysis['label']}")
    if analysis['suggestions']:
        print("  Suggestions:")
        for s in analysis['suggestions']:
            print(f"   - {s}")
    else:
        print("  Looks good!")

# ---------------------
# Wordlist generator
# ---------------------
def generate_wordlist(elements: dict, max_len=3):
    """
    elements: dict of lists, e.g. {"name": ["anas"], "year":["1999"], "pet":["tom"]}
    max_len: number of elements to combine per word (1..max_len)
    """
    lists = []
    # flatten values
    keys = list(elements.keys())
    for k in keys:
        vals = [v.strip() for v in elements[k] if v.strip()]
        if vals:
            lists.append(vals)
    out = set()

    # 1) single items
    for lst in lists:
        for v in lst:
            out.add(v)

    # 2) combine up to max_len (cartesian product)
    for r in range(2, max_len+1):
        for combo in itertools.product(lists, repeat=r):
            # combo is tuple of lists; choose one element from each list index
            for choice in itertools.product(*combo):
                cand = "".join(choice)
                out.add(cand)
                # add leet variants simple: replace a->@, o->0, i->1
                leet = cand.replace("a","@").replace("o","0").replace("i","1")
                if leet != cand: out.add(leet)
                # append years commonly
                if len(cand) < 20:
                    for y in ["", "123", "2023", "2024", "99", "01"]:
                        out.add(cand + y)

    return sorted(out)

def save_wordlist(words, filename="wordlist.txt"):
    with open(filename, "w", encoding="utf8") as f:
        for w in words:
            f.write(w + "\n")
    print(f"\nSaved {len(words)} words to {filename}")

# ---------------------
# CLI
# ---------------------
def main_menu():
    print("=== Password Strength Analyzer + Custom Wordlist Generator ===")
    print("1) Analyze a password")
    print("2) Generate a custom wordlist")
    print("3) Quit")
    choice = input("Choose (1/2/3): ").strip()
    if choice == "1":
        pw = input("Enter password to analyze (will be visible): ")
        a = score_password(pw)
        print_analysis(pw, a)
    elif choice == "2":
        print("\nEnter user details to generate wordlist. Press Enter to skip a field.")
        name = input("Name (first): ").strip()
        lastname = input("Last name: ").strip()
        pet = input("Pet name: ").strip()
        hobby = input("Hobby/interest: ").strip()
        year = input("Important years (comma separated like 1999,2001): ").strip()

        elements = {}
        if name: elements['name'] = [name, name.lower(), name.capitalize()]
        if lastname: elements['lastname'] = [lastname, lastname.lower()]
        if pet: elements['pet'] = [pet, pet.lower()]
        if hobby: elements['hobby'] = [hobby.lower()]
        if year:
            years = [y.strip() for y in year.split(",") if y.strip()]
            elements['year'] = years

        # ask how many combos
        max_len = input("Max items to combine (1-3) [default 2]: ").strip()
        try:
            max_len = int(max_len)
            if max_len < 1: max_len = 1
            if max_len > 3: max_len = 3
        except:
            max_len = 2

        words = generate_wordlist(elements, max_len=max_len)
        save_wordlist(words)
    else:
        print("Bye.")
        sys.exit(0)

if __name__ == "__main__":
    while True:
        try:
            main_menu()
            input("\nPress Enter to return to menu...")
        except KeyboardInterrupt:
            print("\nInterrupted. Bye.")
            break
