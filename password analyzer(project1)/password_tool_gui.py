#!/usr/bin/env python3
"""
password_tool_gui.py
GUI version for Password Strength Analyzer + Custom Wordlist Generator
Run: python password_tool_gui.py
"""

import re
import itertools
import math
import os
import sys
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

# Optional zxcvbn
try:
    from zxcvbn import zxcvbn
    HAVE_ZXCVBN = True
except Exception:
    HAVE_ZXCVBN = False

COMMON = {
    "password", "123456", "123456789", "qwerty", "abc123", "iloveyou", "admin",
    "welcome", "letmein", "monkey", "dragon"
}

# ---------- Core logic (same as CLI) ----------
def simple_entropy_estimate(pw: str) -> float:
    pool = 0
    if re.search(r'[a-z]', pw): pool += 26
    if re.search(r'[A-Z]', pw): pool += 26
    if re.search(r'\d', pw): pool += 10
    if re.search(r'[^A-Za-z0-9]', pw): pool += 32
    if pool == 0: return 0.0
    return len(pw) * math.log2(pool)

def score_password(pw: str) -> dict:
    result = {}
    result['length'] = len(pw)
    result['has_lower'] = bool(re.search(r'[a-z]', pw))
    result['has_upper'] = bool(re.search(r'[A-Z]', pw))
    result['has_digit'] = bool(re.search(r'\d', pw))
    result['has_symbol'] = bool(re.search(r'[^A-Za-z0-9]', pw))
    result['common'] = pw.lower() in COMMON or any(c in pw.lower() for c in ["password", "1234", "qwerty"])
    result['entropy_bits'] = simple_entropy_estimate(pw)

    if HAVE_ZXCVBN:
        try:
            z = zxcvbn(pw)
            result['z_score'] = z.get('score')
            result['z_guesses'] = z.get('guesses')
            result['z_crack_times'] = z.get('crack_times_display', {})
            result['z_feedback'] = z.get('feedback', {})
            seq = z.get('sequence', [])
            result['z_sequence'] = seq[:3] if seq else []
        except Exception as e:
            result['z_score'] = None
            result['z_feedback'] = {'warning': f'zxcvbn error: {e}', 'suggestions': []}
    else:
        result['z_score'] = None
        result['z_feedback'] = {'warning': None, 'suggestions': []}
        result['z_crack_times'] = {}

    e = result['entropy_bits']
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
    if result.get('z_feedback'):
        zf = result['z_feedback']
        if zf.get('warning'):
            suggestions.insert(0, f"Warning: {zf.get('warning')}")
        for s in zf.get('suggestions', []):
            if s not in suggestions:
                suggestions.append(s)

    result['suggestions'] = suggestions
    return result

def generate_wordlist(elements: dict, max_len=2):
    lists = []
    for k in list(elements.keys()):
        vals = [v.strip() for v in elements[k] if v.strip()]
        if vals:
            lists.append(vals)
    out = set()
    for lst in lists:
        for v in lst:
            out.add(v)
    for r in range(2, max_len+1):
        for combo in itertools.product(lists, repeat=r):
            for choice in itertools.product(*combo):
                cand = "".join(choice)
                out.add(cand)
                leet = cand.replace("a","@").replace("o","0").replace("i","1")
                if leet != cand: out.add(leet)
                if len(cand) < 20:
                    for y in ["", "123", "2023", "2024", "99", "01"]:
                        out.add(cand + y)
    return sorted(out)

def save_wordlist_to_path(words, path):
    try:
        with open(path, "w", encoding="utf8") as f:
            for w in words:
                f.write(w + "\n")
        return True, None
    except Exception as e:
        return False, str(e)

# ---------- GUI ----------
class PasswordToolGUI:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Analyzer & Wordlist Generator")
        root.geometry("820x520")

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        # ---- Analyze tab ----
        tab1 = ttk.Frame(nb)
        nb.add(tab1, text="Analyze Password")

        frm = ttk.Frame(tab1, padding=10)
        frm.pack(fill="both", expand=True)

        lbl = ttk.Label(frm, text="Enter password to analyze:")
        lbl.grid(row=0, column=0, sticky="w")
        self.pw_entry = ttk.Entry(frm, width=40, show="")  # visible by default
        self.pw_entry.grid(row=0, column=1, sticky="w", padx=6)

        self.show_var = tk.BooleanVar(value=True)
        cb = ttk.Checkbutton(frm, text="Show password", variable=self.show_var, command=self.toggle_show)
        cb.grid(row=0, column=2, sticky="w", padx=6)

        btn_analyze = ttk.Button(frm, text="Analyze", command=self.analyze_password)
        btn_analyze.grid(row=1, column=1, sticky="w", pady=8)

        self.analyze_out = scrolledtext.ScrolledText(frm, height=12, wrap="word")
        self.analyze_out.grid(row=2, column=0, columnspan=3, sticky="nsew", pady=6)
        frm.rowconfigure(2, weight=1)

        # ---- Wordlist tab ----
        tab2 = ttk.Frame(nb)
        nb.add(tab2, text="Generate Wordlist")

        f2 = ttk.Frame(tab2, padding=10)
        f2.pack(fill="both", expand=True)

        # Inputs
        ttk.Label(f2, text="First name:").grid(row=0, column=0, sticky="w")
        self.in_name = ttk.Entry(f2, width=20); self.in_name.grid(row=0, column=1, sticky="w", padx=6)
        ttk.Label(f2, text="Last name:").grid(row=0, column=2, sticky="w")
        self.in_last = ttk.Entry(f2, width=20); self.in_last.grid(row=0, column=3, sticky="w", padx=6)

        ttk.Label(f2, text="Pet name:").grid(row=1, column=0, sticky="w")
        self.in_pet = ttk.Entry(f2, width=20); self.in_pet.grid(row=1, column=1, sticky="w", padx=6)
        ttk.Label(f2, text="Hobby:").grid(row=1, column=2, sticky="w")
        self.in_hobby = ttk.Entry(f2, width=20); self.in_hobby.grid(row=1, column=3, sticky="w", padx=6)

        ttk.Label(f2, text="Years (comma):").grid(row=2, column=0, sticky="w")
        self.in_years = ttk.Entry(f2, width=20); self.in_years.grid(row=2, column=1, sticky="w", padx=6)

        ttk.Label(f2, text="Max combo length (1-3):").grid(row=2, column=2, sticky="w")
        self.in_maxlen = ttk.Entry(f2, width=5); self.in_maxlen.grid(row=2, column=3, sticky="w", padx=6)
        self.in_maxlen.insert(0, "2")

        btn_gen = ttk.Button(f2, text="Generate & Save", command=self.generate_and_save)
        btn_gen.grid(row=3, column=1, sticky="w", pady=8)

        self.wordlist_out = scrolledtext.ScrolledText(f2, height=12, wrap="word")
        self.wordlist_out.grid(row=4, column=0, columnspan=4, sticky="nsew", pady=6)
        f2.rowconfigure(4, weight=1)

        # bottom status
        self.status = ttk.Label(root, text="zxcvbn: " + ("available" if HAVE_ZXCVBN else "not installed"))
        self.status.pack(side="bottom", fill="x")

    def toggle_show(self):
        if self.show_var.get():
            self.pw_entry.config(show="")
        else:
            self.pw_entry.config(show="*")

    def analyze_password(self):
        pw = self.pw_entry.get().strip()
        if not pw:
            messagebox.showinfo("Info", "Please enter a password to analyze.")
            return
        a = score_password(pw)
        self.analyze_out.delete("1.0", tk.END)
        out_lines = []
        out_lines.append(f"Length: {a['length']}")
        out_lines.append(f"Has lower: {a['has_lower']}, upper: {a['has_upper']}, digit: {a['has_digit']}, symbol: {a['has_symbol']}")
        out_lines.append(f"Entropy estimate (bits): {a['entropy_bits']:.1f}")
        if a.get('z_score') is not None:
            out_lines.append(f"zxcvbn score: {a['z_score']} / 4")
            ct = a.get('z_crack_times', {})
            # print couple of possible keys if present
            for k in ['offline_slow_hashing_1e4_per_second', 'online_no_throttling_10_per_second', 'offline_fast_hashing_1e10_per_second']:
                if k in ct:
                    out_lines.append(f"Crack time ({k}): {ct[k]}")
            if not any(k in ct for k in ct):
                if ct:
                    out_lines.append(f"Crack times: {ct}")
        out_lines.append(f"Label: {a['label']}")
        if a['suggestions']:
            out_lines.append("Suggestions:")
            for s in a['suggestions']:
                out_lines.append(" - " + s)
        if a.get('z_sequence'):
            out_lines.append("\nzxcvbn matched patterns:")
            for m in a['z_sequence']:
                token = m.get('token', '')
                pat = m.get('pattern', '')
                out_lines.append(f" - {token} (pattern: {pat})")
        self.analyze_out.insert(tk.END, "\n".join(out_lines))
        # also copy suggestions to system clipboard (optional)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(out_lines))
        except Exception:
            pass

    def generate_and_save(self):
        name = self.in_name.get().strip()
        last = self.in_last.get().strip()
        pet = self.in_pet.get().strip()
        hobby = self.in_hobby.get().strip()
        years_raw = self.in_years.get().strip()
        years = [y.strip() for y in years_raw.split(",") if y.strip()]
        kids = {}
        if name: kids['name'] = [name, name.lower(), name.capitalize()]
        if last: kids['lastname'] = [last, last.lower()]
        if pet: kids['pet'] = [pet, pet.lower()]
        if hobby: kids['hobby'] = [hobby.lower()]
        if years: kids['year'] = years

        try:
            max_len = int(self.in_maxlen.get().strip())
            if max_len < 1: max_len = 1
            if max_len > 3: max_len = 3
        except:
            max_len = 2

        if not kids:
            messagebox.showinfo("Info", "Please enter at least one field (name/pet/hobby/year).")
            return

        words = generate_wordlist(kids, max_len=max_len)
        # show preview in GUI
        self.wordlist_out.delete("1.0", tk.END)
        preview = "\n".join(words[:500])  # show first 500 lines so GUI doesn't freeze
        self.wordlist_out.insert(tk.END, preview)
        # Ask where to save
        default_name = "wordlist.txt"
        path = filedialog.asksaveasfilename(title="Save wordlist as", defaultextension=".txt",
                                            initialfile=default_name,
                                            filetypes=[("Text files","*.txt"), ("All files","*.*")])
        if not path:
            messagebox.showinfo("Cancelled", "Save cancelled. Wordlist not saved.")
            return
        ok, err = save_wordlist_to_path(words, path)
        if ok:
            messagebox.showinfo("Saved", f"Saved {len(words)} words to\n{path}")
        else:
            messagebox.showerror("Error", f"Failed to save file:\n{err}")

def main():
    root = tk.Tk()
    app = PasswordToolGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()

