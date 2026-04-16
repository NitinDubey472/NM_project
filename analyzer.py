"""
analyzer.py - Password Analysis Module.

Analyses a plaintext password to extract:
  - Length
  - Character set composition (lowercase, uppercase, digits, symbols)
  - Effective charset size
  - Shannon entropy (bits)
  - Qualitative strength rating

This module does NOT store, transmit, or validate real credentials.
"""

import math
import string
from utils import strength_rating, safe_log2


# ─────────────────────────────────────────────────────────────────────────────
# Character Set Definitions
# ─────────────────────────────────────────────────────────────────────────────

CHARSET_LOWERCASE = string.ascii_lowercase          # a-z  → 26 chars
CHARSET_UPPERCASE = string.ascii_uppercase          # A-Z  → 26 chars
CHARSET_DIGITS    = string.digits                   # 0-9  → 10 chars
CHARSET_SYMBOLS   = string.punctuation              # !"#$%&... → 32 chars

CHARSET_MAP = {
    "lowercase" : (CHARSET_LOWERCASE, 26,  "a–z"),
    "uppercase" : (CHARSET_UPPERCASE, 26,  "A–Z"),
    "digits"    : (CHARSET_DIGITS,    10,  "0–9"),
    "symbols"   : (CHARSET_SYMBOLS,   32,  "!@#..."),
}


# ─────────────────────────────────────────────────────────────────────────────
# PasswordAnalyzer
# ─────────────────────────────────────────────────────────────────────────────

class PasswordAnalyzer:
    """
    Analyse a password string and expose its statistical properties.

    Attributes
    ----------
    password     : str   – the password being analysed (never logged)
    length       : int   – number of characters
    has_lower    : bool  – contains lowercase letters
    has_upper    : bool  – contains uppercase letters
    has_digits   : bool  – contains decimal digits
    has_symbols  : bool  – contains punctuation / special characters
    charset_size : int   – size of the effective character pool
    entropy      : float – Shannon entropy in bits  (log2(charset_size^length))
    strength     : str   – qualitative label (Very Weak … Very Strong)

    Examples
    --------
    >>> pa = PasswordAnalyzer("Hello@123")
    >>> pa.length
    9
    >>> pa.charset_size
    94
    >>> round(pa.entropy, 2)
    59.08
    """

    def __init__(self, password: str) -> None:
        if not isinstance(password, str) or len(password) == 0:
            raise ValueError("Password must be a non-empty string.")
        self.password = password
        self._analyse()

    # ── Private ────────────────────────────────────────────────────────────

    def _analyse(self) -> None:
        """Perform all analysis steps and populate instance attributes."""
        pwd = self.password

        # Basic properties
        self.length = len(pwd)

        # Character class detection using set intersection
        self.has_lower   = any(c in CHARSET_LOWERCASE for c in pwd)
        self.has_upper   = any(c in CHARSET_UPPERCASE for c in pwd)
        self.has_digits  = any(c in CHARSET_DIGITS    for c in pwd)
        self.has_symbols = any(c in CHARSET_SYMBOLS   for c in pwd)

        # Build effective charset
        self.charset_size = self._compute_charset_size()

        # Shannon entropy:  H = L × log2(N)
        # where L = password length, N = charset size
        if self.charset_size > 1:
            self.entropy = self.length * safe_log2(self.charset_size)
        else:
            self.entropy = 0.0

        # Strength label
        self.strength, self._colour = strength_rating(self.entropy)

        # Unique character ratio (bonus metric)
        self.unique_ratio = len(set(pwd)) / self.length if self.length else 0.0

    def _compute_charset_size(self) -> int:
        """Sum charset pool sizes for every character class present."""
        size = 0
        if self.has_lower:   size += 26
        if self.has_upper:   size += 26
        if self.has_digits:  size += 10
        if self.has_symbols: size += 32
        return max(size, 1)  # guard against empty result

    # ── Public API ─────────────────────────────────────────────────────────

    def total_combinations(self) -> float:
        """
        Return the total number of brute-force combinations.

        Formula: N^L  (charset_size ^ password_length)

        Returns
        -------
        float
            Total combination count (can be astronomically large).
        """
        return float(self.charset_size ** self.length)

    def summary_dict(self) -> dict:
        """
        Return a dictionary summary of all analysis results.

        Useful for downstream modules and the Streamlit UI.
        """
        return {
            "length"        : self.length,
            "has_lower"     : self.has_lower,
            "has_upper"     : self.has_upper,
            "has_digits"    : self.has_digits,
            "has_symbols"   : self.has_symbols,
            "charset_size"  : self.charset_size,
            "entropy"       : round(self.entropy, 2),
            "strength"      : self.strength,
            "combinations"  : self.total_combinations(),
            "unique_ratio"  : round(self.unique_ratio, 3),
        }

    def charset_breakdown(self) -> list[dict]:
        """
        Return per-character-class details (name, included, size, example).

        Returns
        -------
        list of dict
        """
        result = []
        for key, (chars, size, example) in CHARSET_MAP.items():
            included = getattr(self, f"has_{key.replace('lowercase','lower').replace('uppercase','upper')}", False)
            result.append({
                "class"    : key.capitalize(),
                "included" : included,
                "size"     : size if included else 0,
                "example"  : example,
            })
        return result

    def print_report(self) -> None:
        """Pretty-print the full analysis report to stdout."""
        from utils import cprint, section_header, CYAN, GREEN, RED, YELLOW, BOLD, WHITE, RESET

        section_header("PASSWORD ANALYSIS")

        def yesno(flag: bool) -> str:
            return f"{GREEN}✔ Yes{RESET}" if flag else f"{RED}✘ No {RESET}"

        print(f"\n  {'Password Length':<22}: {BOLD}{self.length} characters{RESET}")
        print(f"  {'Lowercase (a–z)':<22}: {yesno(self.has_lower)}")
        print(f"  {'Uppercase (A–Z)':<22}: {yesno(self.has_upper)}")
        print(f"  {'Digits (0–9)':<22}: {yesno(self.has_digits)}")
        print(f"  {'Symbols (!@#…)':<22}: {yesno(self.has_symbols)}")
        print(f"  {'Charset Size':<22}: {CYAN}{self.charset_size}{RESET}")
        print(f"  {'Unique Char Ratio':<22}: {self.unique_ratio:.1%}")
        print()

        entropy_str = f"{self.entropy:.2f} bits"
        combos = self.total_combinations()
        from utils import format_combinations
        print(f"  {'Total Combinations':<22}: {format_combinations(combos)}")
        print(f"  {'Shannon Entropy':<22}: {CYAN}{entropy_str}{RESET}")

        colour = self._colour
        print(f"\n  {'Strength Rating':<22}: {colour}{BOLD}{self.strength}{RESET}")
        print()
