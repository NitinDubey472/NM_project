"""
probability.py - Probability Modelling Module.

Provides:
  - High-level probability queries ("time to reach X% success")
  - Progressive probability timeline (list of (time, probability) pairs)
  - Comparison of weak vs strong passwords across all metrics
  - Integration with numerical_methods for accurate results
"""

import math
from utils import format_time, strength_rating
from numerical_methods import (
    cdf,
    pdf,
    lambda_from_params,
    analytical_time_for_probability,
    iterative_probability_estimation,
    newton_raphson,
)


# ─────────────────────────────────────────────────────────────────────────────
# ProbabilityModel
# ─────────────────────────────────────────────────────────────────────────────

class ProbabilityModel:
    """
    Models the cumulative probability of cracking a password over time.

    Based on a Poisson (exponential) process:
      P(t) = 1 - exp(-λ · t)      where λ = gps / N

    Parameters
    ----------
    total_combinations   : float – search space size  (N = charset^length)
    guesses_per_second   : float – attacker's speed   (gps)

    Attributes
    ----------
    lam : float – the computed Poisson rate parameter λ
    """

    def __init__(self, total_combinations: float, guesses_per_second: float) -> None:
        if total_combinations <= 0:
            raise ValueError("total_combinations must be > 0.")
        if guesses_per_second <= 0:
            raise ValueError("guesses_per_second must be > 0.")

        self.total_combinations  = total_combinations
        self.guesses_per_second  = guesses_per_second
        self.lam                 = lambda_from_params(guesses_per_second, total_combinations)

    # ── Core queries ───────────────────────────────────────────────────────

    def probability_at_time(self, t: float) -> float:
        """
        Return P(t): probability of cracking by time t seconds.

        Parameters
        ----------
        t : float – elapsed time in seconds

        Returns
        -------
        float in [0, 1]
        """
        return cdf(t, self.lam)

    def time_for_probability(self,
                              target: float,
                              method: str = "analytical") -> dict:
        """
        Find the time T* such that P(T*) = target.

        Parameters
        ----------
        target : float – desired success probability, e.g. 0.50
        method : str   – 'analytical' | 'newton_raphson' | 'bisection'

        Returns
        -------
        dict with 'time_seconds', 'time_human', 'method', and method details
        """
        if not (0 < target < 1):
            raise ValueError("target must be strictly between 0 and 1.")

        if method == "newton_raphson":
            nr = newton_raphson(target, self.lam)
            t  = nr["root"]
            extra = {"nr_details": nr}
        elif method == "bisection":
            results = iterative_probability_estimation(self.lam, [target])
            t       = results[0]["time_found"]
            extra   = {"bisection_details": results[0]}
        else:
            # Default: analytical (closed-form)
            t     = analytical_time_for_probability(target, self.lam)
            extra = {}

        return {
            "target"       : target,
            "time_seconds" : t,
            "time_human"   : format_time(t),
            "method"       : method,
            **extra,
        }

    # ── Timeline generation ────────────────────────────────────────────────

    def probability_timeline(self,
                              n_points: int = 300,
                              max_probability: float = 0.9999) -> list[dict]:
        """
        Generate a series of (time, probability) data points.

        The time axis is logarithmically spaced between near-zero and T* for
        max_probability, giving good resolution across many orders of magnitude.

        Parameters
        ----------
        n_points        : int   – number of (t, P) pairs to generate
        max_probability : float – upper bound for the probability axis

        Returns
        -------
        list of dict, each with keys: 'time_seconds', 'probability', 'time_human'
        """
        t_max = analytical_time_for_probability(max_probability, self.lam)

        # Logarithmic spacing avoids early-time compression
        t_min_log = math.log10(max(t_max * 1e-6, 1e-12))
        t_max_log = math.log10(t_max)

        step = (t_max_log - t_min_log) / (n_points - 1)
        times = [10 ** (t_min_log + i * step) for i in range(n_points)]

        return [
            {
                "time_seconds" : t,
                "probability"  : cdf(t, self.lam),
                "time_human"   : format_time(t),
            }
            for t in times
        ]

    def key_milestones(self) -> list[dict]:
        """
        Compute cracking time for commonly cited probability milestones.

        Returns
        -------
        list of dict, sorted by probability, each with:
          probability, time_seconds, time_human, newton_raphson_iters
        """
        milestones = [0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 0.99]
        results    = []

        for p in milestones:
            # Use Newton-Raphson (most rigorous numerical method here)
            nr = newton_raphson(p, self.lam)
            results.append({
                "probability"          : p,
                "percent"              : f"{p * 100:.0f}%",
                "time_seconds"         : nr["root"],
                "time_human"           : format_time(nr["root"]),
                "method"               : "Newton-Raphson",
                "nr_iterations"        : nr["iterations"],
                "nr_converged"         : nr["converged"],
                "analytical_reference" : nr["analytical"],
            })

        return results

    # ── Password-length sensitivity ────────────────────────────────────────

    def length_vs_time(self,
                       charset_size: int,
                       lengths: list[int] | None = None,
                       probability: float = 0.50) -> list[dict]:
        """
        Compute cracking time for a range of password lengths at fixed charset.

        Useful for generating the 'Password Length vs Cracking Time' chart.

        Parameters
        ----------
        charset_size : int         – assumed charset size (e.g., 94)
        lengths      : list[int]   – password lengths to evaluate (default 4–24)
        probability  : float       – target success probability

        Returns
        -------
        list of dict, one per length, with time_seconds and time_human
        """
        if lengths is None:
            lengths = list(range(4, 25))

        results = []
        for L in lengths:
            combos = float(charset_size ** L)
            lam_L  = lambda_from_params(self.guesses_per_second, combos)
            t      = analytical_time_for_probability(probability, lam_L)
            results.append({
                "length"       : L,
                "combinations" : combos,
                "time_seconds" : t,
                "time_human"   : format_time(t),
            })
        return results


# ─────────────────────────────────────────────────────────────────────────────
# Password Comparison
# ─────────────────────────────────────────────────────────────────────────────

def compare_passwords(passwords: list[str],
                      guesses_per_second: float) -> list[dict]:
    """
    Compare multiple passwords side-by-side across key security metrics.

    Parameters
    ----------
    passwords          : list of str – passwords to compare
    guesses_per_second : float       – attacker's speed

    Returns
    -------
    list of dict, one per password, containing analysis and
    time-to-crack at 50% and 90% probability.
    """
    from analyzer import PasswordAnalyzer

    comparison = []
    for pwd in passwords:
        pa    = PasswordAnalyzer(pwd)
        combos = pa.total_combinations()
        model  = ProbabilityModel(combos, guesses_per_second)

        t50 = model.time_for_probability(0.50)
        t90 = model.time_for_probability(0.90)

        strength, _ = strength_rating(pa.entropy)

        comparison.append({
            "password"        : "*" * len(pwd),   # never echo plaintext
            "length"          : pa.length,
            "charset_size"    : pa.charset_size,
            "entropy_bits"    : pa.entropy,
            "strength"        : strength,
            "combinations"    : combos,
            "time_50pct"      : t50["time_human"],
            "time_50pct_sec"  : t50["time_seconds"],
            "time_90pct"      : t90["time_human"],
            "time_90pct_sec"  : t90["time_seconds"],
        })

    return comparison
