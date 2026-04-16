"""
utils.py - Utility functions for the Password Cracking Time Predictor.

Provides helper functions for time formatting, strength rating,
benchmark speed definitions, and general-purpose reusable logic.
"""

import math


# ─────────────────────────────────────────────────────────────────────────────
# Benchmark Speeds (guesses per second)
# Source: real-world hash-cracking benchmarks (MD5/SHA1 approximations)
# ─────────────────────────────────────────────────────────────────────────────

BENCHMARK_SPEEDS = {
    "Online Attack (throttled)"   : 1_000,           # ~1 K/s
    "Online Attack (no throttle)" : 100_000,          # ~100 K/s
    "Offline CPU Attack"          : 1_000_000,        # ~1 M/s
    "Offline GPU Attack (mid)"    : 1_000_000_000,    # ~1 B/s
    "Offline GPU Attack (high)"   : 100_000_000_000,  # ~100 B/s
    "Supercomputer / Cluster"     : 1_000_000_000_000 # ~1 T/s
}


# ─────────────────────────────────────────────────────────────────────────────
# Time Formatting
# ─────────────────────────────────────────────────────────────────────────────

def format_time(seconds: float) -> str:
    """
    Convert a raw number of seconds into a human-readable string.

    Examples
    --------
    >>> format_time(45)
    '45.00 seconds'
    >>> format_time(3700)
    '1.03 hours'
    >>> format_time(1e15)
    '31.71 million years'

    Parameters
    ----------
    seconds : float
        Non-negative number of seconds.

    Returns
    -------
    str
        Formatted time string with appropriate unit.
    """
    if seconds < 0:
        return "instantaneous"
    if seconds == 0:
        return "0 seconds"

    # Define unit thresholds from smallest to largest
    units = [
        (1,                    "second"),
        (60,                   "minute"),
        (3_600,                "hour"),
        (86_400,               "day"),
        (604_800,              "week"),
        (2_592_000,            "month"),      # ~30 days
        (31_536_000,           "year"),
        (31_536_000 * 1e3,     "thousand years"),
        (31_536_000 * 1e6,     "million years"),
        (31_536_000 * 1e9,     "billion years"),
        (31_536_000 * 1e12,    "trillion years"),
        (31_536_000 * 1e15,    "quadrillion years"),
        (math.inf,             "longer than the universe's age"),
    ]

    for i, (threshold, label) in enumerate(units[:-1]):
        next_threshold = units[i + 1][0]
        if seconds < next_threshold:
            value = seconds / threshold
            plural = "s" if (label[-1] != "s" and value != 1) else ""
            return f"{value:,.2f} {label}{plural}"

    return "longer than the universe's age"


def format_combinations(n: float) -> str:
    """
    Format a large number of combinations into a readable string.

    Parameters
    ----------
    n : float
        Total combination count.

    Returns
    -------
    str
        Compact scientific or plain representation.
    """
    if n < 1e6:
        return f"{n:,.0f}"
    exponent = int(math.floor(math.log10(n)))
    mantissa = n / (10 ** exponent)
    return f"{mantissa:.2f} × 10^{exponent}"


# ─────────────────────────────────────────────────────────────────────────────
# Password Strength Rating
# ─────────────────────────────────────────────────────────────────────────────

def strength_rating(entropy: float) -> tuple[str, str]:
    """
    Map entropy (bits) to a qualitative strength label and colour code.

    Thresholds (industry approximate):
    - < 28 bits  → Very Weak   (crackable in seconds on GPU)
    - < 36 bits  → Weak
    - < 60 bits  → Moderate
    - < 128 bits → Strong
    - ≥ 128 bits → Very Strong

    Parameters
    ----------
    entropy : float
        Shannon entropy in bits.

    Returns
    -------
    tuple[str, str]
        (label, ANSI colour code)
    """
    if entropy < 28:
        return "Very Weak",   "\033[91m"   # bright red
    elif entropy < 36:
        return "Weak",        "\033[31m"   # red
    elif entropy < 60:
        return "Moderate",    "\033[33m"   # yellow
    elif entropy < 128:
        return "Strong",      "\033[32m"   # green
    else:
        return "Very Strong", "\033[92m"   # bright green


# ─────────────────────────────────────────────────────────────────────────────
# Coloured Console Output
# ─────────────────────────────────────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
CYAN   = "\033[96m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
RED    = "\033[91m"
MAGENTA= "\033[95m"
BLUE   = "\033[94m"
WHITE  = "\033[97m"


def cprint(text: str, colour: str = "", bold: bool = False) -> None:
    """
    Print text with optional ANSI colour and bold formatting.

    Parameters
    ----------
    text   : str   – text to print
    colour : str   – ANSI escape code (use constants above)
    bold   : bool  – whether to apply bold formatting
    """
    prefix = (BOLD if bold else "") + colour
    print(f"{prefix}{text}{RESET}")


def section_header(title: str) -> None:
    """Print a visually distinct section header to the console."""
    width = 60
    bar = "═" * width
    cprint(f"\n╔{bar}╗", CYAN)
    cprint(f"║  {title:<{width - 2}}║", CYAN, bold=True)
    cprint(f"╚{bar}╝", CYAN)


def print_table(rows: list[tuple], headers: list[str]) -> None:
    """
    Print a simple padded table in the console.

    Parameters
    ----------
    rows    : list of tuples  – data rows
    headers : list of str     – column header names
    """
    # Compute column widths
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], len(str(cell)))

    sep = "  ".join("─" * w for w in col_widths)
    header_line = "  ".join(h.ljust(w) for h, w in zip(headers, col_widths))

    cprint(f"  {header_line}", BOLD + WHITE)
    cprint(f"  {sep}", CYAN)
    for row in rows:
        line = "  ".join(str(c).ljust(w) for c, w in zip(row, col_widths))
        print(f"  {line}")


# ─────────────────────────────────────────────────────────────────────────────
# Miscellaneous helpers
# ─────────────────────────────────────────────────────────────────────────────

def safe_log2(x: float) -> float:
    """Return log2(x) safely; returns 0 for non-positive inputs."""
    return math.log2(x) if x > 0 else 0.0


def clamp(value: float, lo: float, hi: float) -> float:
    """Clamp *value* between *lo* and *hi*."""
    return max(lo, min(hi, value))
