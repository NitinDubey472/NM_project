"""
attacks.py - Attack Simulation Module.

Models three types of password attack strategies:
  1. Brute Force  – Systematically tries every combination of characters.
  2. Dictionary   – Checks passwords from a predefined wordlist.
  3. Hybrid       – Combines dictionary words with brute-force suffixes/prefixes.

All numbers are SIMULATED estimates for educational purposes only.
No real cracking is performed.
"""

import math
import os
from pathlib import Path
from utils import format_time, format_combinations


# ─────────────────────────────────────────────────────────────────────────────
# Default wordlist path (relative to this file)
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_WORDLIST = Path(__file__).parent / "wordlist.txt"


# ─────────────────────────────────────────────────────────────────────────────
# Base Attack
# ─────────────────────────────────────────────────────────────────────────────

class BaseAttack:
    """
    Abstract base for all attack simulators.

    Sub-classes must implement:
      estimate(password, guesses_per_second) -> dict
    """

    name: str = "Base Attack"

    def estimate(self, password: str, guesses_per_second: float) -> dict:
        raise NotImplementedError("Subclasses must implement estimate().")

    @staticmethod
    def _build_result(attack_name: str,
                      combinations: float,
                      guesses_per_second: float,
                      extra: dict | None = None) -> dict:
        """
        Build a standardised result dictionary.

        Parameters
        ----------
        attack_name        : str   – label for this attack type
        combinations       : float – number of attempts in worst case
        guesses_per_second : float – cracking speed
        extra              : dict  – any additional fields

        Returns
        -------
        dict with keys: attack, combinations, guesses_per_second,
                        time_seconds, time_human, worst_case_time_seconds
        """
        # Worst-case time (all combinations exhausted)
        time_sec = combinations / guesses_per_second
        result = {
            "attack"              : attack_name,
            "combinations"        : combinations,
            "combinations_fmt"    : format_combinations(combinations),
            "guesses_per_second"  : guesses_per_second,
            "time_seconds"        : time_sec,
            "time_human"          : format_time(time_sec),
            # Average case is 50 % of worst case
            "avg_time_seconds"    : time_sec / 2,
            "avg_time_human"      : format_time(time_sec / 2),
        }
        if extra:
            result.update(extra)
        return result


# ─────────────────────────────────────────────────────────────────────────────
# Brute Force Attack
# ─────────────────────────────────────────────────────────────────────────────

class BruteForceAttack(BaseAttack):
    """
    Brute Force Attack Simulator.

    Assumes the attacker exhaustively tries every possible string of the
    same length as the target password, drawing from the detected charset.

    Formula
    -------
    combinations = charset_size ^ password_length
    time         = combinations / guesses_per_second
    """

    name = "Brute Force"

    def estimate(self, password: str, guesses_per_second: float,
                 charset_size: int | None = None) -> dict:
        """
        Estimate brute-force cracking time.

        Parameters
        ----------
        password           : str   – target password (used for length)
        guesses_per_second : float – attacker's speed
        charset_size       : int   – override charset size (optional)

        Returns
        -------
        dict – standardised result (see BaseAttack._build_result)
        """
        from analyzer import PasswordAnalyzer
        pa = PasswordAnalyzer(password)
        cs = charset_size if charset_size else pa.charset_size
        L  = pa.length

        # Core formula
        combinations = float(cs ** L)

        extra = {
            "charset_size"  : cs,
            "length"        : L,
            "description"   : (
                f"Tries all {cs}^{L} = {format_combinations(combinations)} "
                f"combinations for a {L}-character password from a pool of {cs}."
            ),
        }
        return self._build_result(self.name, combinations, guesses_per_second, extra)


# ─────────────────────────────────────────────────────────────────────────────
# Dictionary Attack
# ─────────────────────────────────────────────────────────────────────────────

class DictionaryAttack(BaseAttack):
    """
    Dictionary Attack Simulator.

    Loads a wordlist file and checks whether the target password appears in it.
    The cracking time is the position of the password (or list size if absent)
    divided by the guessing speed.

    If the password is NOT in the wordlist, the attacker exhausts the entire
    list before giving up (worst-case scenario modelled here).
    """

    name = "Dictionary"

    def __init__(self, wordlist_path: str | Path = DEFAULT_WORDLIST) -> None:
        """
        Parameters
        ----------
        wordlist_path : str or Path – path to a plaintext wordlist (one word/line)
        """
        self.wordlist_path = Path(wordlist_path)
        self._words: list[str] = []
        self._load_wordlist()

    def _load_wordlist(self) -> None:
        """Load words from the wordlist file, stripping whitespace."""
        if not self.wordlist_path.exists():
            # Fallback: empty list (simulates zero-entry wordlist)
            self._words = []
            return
        with open(self.wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            self._words = [line.strip().lower() for line in f if line.strip()]

    @property
    def wordlist_size(self) -> int:
        """Number of words in the loaded wordlist."""
        return len(self._words)

    def estimate(self, password: str, guesses_per_second: float) -> dict:
        """
        Estimate dictionary-attack cracking time.

        Parameters
        ----------
        password           : str   – target password
        guesses_per_second : float – attacker's speed

        Returns
        -------
        dict – standardised result
        """
        pwd_lower = password.strip().lower()
        found     = pwd_lower in self._words
        position  = (self._words.index(pwd_lower) + 1) if found else self.wordlist_size

        # Combinations = number of guesses required
        combinations = float(position)

        extra = {
            "wordlist_size" : self.wordlist_size,
            "in_wordlist"   : found,
            "position"      : position,
            "description"   : (
                f"{'✔ Password FOUND in wordlist' if found else '✘ Password NOT in wordlist'} "
                f"(checked {position:,} of {self.wordlist_size:,} words)."
            ),
        }
        return self._build_result(self.name, combinations, guesses_per_second, extra)


# ─────────────────────────────────────────────────────────────────────────────
# Hybrid Attack
# ─────────────────────────────────────────────────────────────────────────────

class HybridAttack(BaseAttack):
    """
    Hybrid Attack Simulator.

    Combines dictionary words with brute-force suffix/prefix appending.
    For each dictionary word the attacker appends or prepends a sequence
    of digits/symbols up to *extra_chars* length.

    Strategy modelled
    -----------------
    For each word W in dictionary (size D):
      - Append sequences of length 1..extra_chars from a small charset C'
      - Total guesses = D × (C' ^ extra_chars)

    This is a common real-world approach (e.g., "password123", "dragon!").
    """

    name = "Hybrid"

    # Charset used for brute-force suffixes/prefixes in the hybrid model
    _SUFFIX_CHARSET_SIZE = 36  # digits (10) + lowercase (26)

    def __init__(self,
                 wordlist_path: str | Path = DEFAULT_WORDLIST,
                 extra_chars: int = 4) -> None:
        """
        Parameters
        ----------
        wordlist_path : str or Path – path to plaintext wordlist
        extra_chars   : int         – max suffix/prefix length to brute-force
        """
        self._dict_attack = DictionaryAttack(wordlist_path)
        self.extra_chars  = extra_chars

    def estimate(self, password: str, guesses_per_second: float) -> dict:
        """
        Estimate hybrid-attack cracking time.

        Parameters
        ----------
        password           : str   – target password
        guesses_per_second : float – attacker's speed

        Returns
        -------
        dict – standardised result
        """
        D  = self._dict_attack.wordlist_size or 1
        C  = self._SUFFIX_CHARSET_SIZE
        EC = self.extra_chars

        # Total combinations: dictionary words × suffix search space
        # Suffixes of exactly EC characters: C^EC possibilities
        suffix_combinations = sum(C ** k for k in range(1, EC + 1))
        combinations        = float(D * suffix_combinations)

        extra = {
            "wordlist_size"      : D,
            "extra_chars"        : EC,
            "suffix_charset_size": C,
            "suffix_combinations": suffix_combinations,
            "description"        : (
                f"Tries {D:,} dictionary words each combined with up to "
                f"{EC}-character suffixes (charset={C}) → "
                f"{format_combinations(combinations)} total guesses."
            ),
        }
        return self._build_result(self.name, combinations, guesses_per_second, extra)


# ─────────────────────────────────────────────────────────────────────────────
# Convenience runner
# ─────────────────────────────────────────────────────────────────────────────

def run_all_attacks(password: str,
                    guesses_per_second: float,
                    wordlist_path: str | Path = DEFAULT_WORDLIST) -> dict:
    """
    Run all three attack simulations and return consolidated results.

    Parameters
    ----------
    password           : str   – target password
    guesses_per_second : float – attacker's cracking speed (guesses/sec)
    wordlist_path      : path  – custom wordlist location (optional)

    Returns
    -------
    dict with keys 'brute_force', 'dictionary', 'hybrid'
    each containing the standardised result dict for that attack.
    """
    bf  = BruteForceAttack()
    da  = DictionaryAttack(wordlist_path)
    hyb = HybridAttack(wordlist_path)

    return {
        "brute_force" : bf.estimate(password, guesses_per_second),
        "dictionary"  : da.estimate(password, guesses_per_second),
        "hybrid"      : hyb.estimate(password, guesses_per_second),
    }
