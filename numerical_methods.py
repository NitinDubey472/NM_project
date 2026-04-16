"""
numerical_methods.py - Numerical Methods Module.

Implements three numerical techniques applied to password-cracking probability:

  1. Newton-Raphson Method
     Finds the time T at which the cracking probability equals a target value p*.
     Solves:  f(T) = P(T) - p*  = 0
     where P(T) is the cumulative cracking probability function.

  2. Numerical Integration (Trapezoidal Rule)
     Computes the cumulative probability P(T) by integrating the probability
     density function (PDF) of the cracking event over [0, T]:
       P(T) = ∫₀ᵀ p(t) dt   (approximated via trapezoids)

  3. Iterative / Progressive Probability Estimation
     Builds a series of (time, probability) points without closed-form
     inversion, using a simple iterative bisection-like approach.

All methods operate on the exponential cracking model derived from the
Poisson process assumption: an attacker making λ guesses/sec encounters
a uniform random password of N total combinations.

Model
-----
  Rate parameter : λ = guesses_per_second / total_combinations
  CDF            : P(T) = 1 − exp(−λ · T)   [probability cracked by time T]
  PDF            : p(t) = λ · exp(−λ · t)

This is mathematically equivalent to the first-success distribution of a
Bernoulli process with success rate λ/N.
"""

import math
from typing import Callable


# ─────────────────────────────────────────────────────────────────────────────
# Core probability model
# ─────────────────────────────────────────────────────────────────────────────

def cdf(t: float, lam: float) -> float:
    """
    Cumulative Distribution Function – probability cracked by time t.

    P(T ≤ t) = 1 − exp(−λ · t)

    Parameters
    ----------
    t   : float – elapsed time in seconds (t ≥ 0)
    lam : float – rate parameter = guesses_per_second / total_combinations

    Returns
    -------
    float in [0, 1]
    """
    if t < 0 or lam <= 0:
        return 0.0
    return 1.0 - math.exp(-lam * t)


def pdf(t: float, lam: float) -> float:
    """
    Probability Density Function – instantaneous cracking rate at time t.

    p(t) = λ · exp(−λ · t)

    Parameters
    ----------
    t   : float – elapsed time in seconds
    lam : float – rate parameter

    Returns
    -------
    float ≥ 0
    """
    if t < 0 or lam <= 0:
        return 0.0
    return lam * math.exp(-lam * t)


def lambda_from_params(guesses_per_second: float,
                       total_combinations: float) -> float:
    """
    Compute the Poisson rate parameter λ.

    λ = guesses_per_second / total_combinations

    Parameters
    ----------
    guesses_per_second : float
    total_combinations : float

    Returns
    -------
    float – λ (s⁻¹)
    """
    if total_combinations <= 0:
        raise ValueError("total_combinations must be positive.")
    return guesses_per_second / total_combinations


def analytical_time_for_probability(probability: float, lam: float) -> float:
    """
    Closed-form inversion of P(T) = p*:
      T* = −ln(1 − p*) / λ

    Used as a reference / starting guess for Newton-Raphson.

    Parameters
    ----------
    probability : float – target probability in (0, 1)
    lam         : float – rate parameter

    Returns
    -------
    float – time in seconds
    """
    if not (0 < probability < 1):
        raise ValueError("probability must be strictly between 0 and 1.")
    if lam <= 0:
        raise ValueError("lam must be positive.")
    return -math.log(1.0 - probability) / lam


# ─────────────────────────────────────────────────────────────────────────────
# 1. Newton-Raphson Method
# ─────────────────────────────────────────────────────────────────────────────

def newton_raphson(target_probability: float,
                   lam: float,
                   t0: float | None = None,
                   tol: float = 1e-10,
                   max_iter: int = 200) -> dict:
    """
    Newton-Raphson root-finding applied to the cracking probability equation.

    Goal
    ----
    Find T* such that  f(T) = P(T) - p* = 0

    Where
    -----
    P(T)  = 1 - exp(-λT)          (CDF)
    f'(T) = dP/dT = λ · exp(-λT)  (= PDF)

    Update rule (Newton step)
    -------------------------
    T_{n+1} = T_n  -  f(T_n) / f'(T_n)
            = T_n  -  [P(T_n) - p*] / [λ · exp(-λ T_n)]

    Parameters
    ----------
    target_probability : float        – desired cracking probability p* ∈ (0,1)
    lam                : float        – Poisson rate parameter λ
    t0                 : float | None – initial guess (auto if None)
    tol                : float        – convergence tolerance on |f(T)|
    max_iter           : int          – maximum iterations

    Returns
    -------
    dict with keys:
      root          : float – converged T* (seconds)
      iterations    : int   – iterations taken
      converged     : bool  – whether tolerance was met
      history       : list  – [(iteration, t, f_t, error)] for each step
      analytical    : float – closed-form solution (reference)
    """
    if not (0 < target_probability < 1):
        raise ValueError("target_probability must be in (0, 1).")

    # Analytical solution as reference and optional starting point
    t_exact = analytical_time_for_probability(target_probability, lam)

    # Initial guess: use 50% of exact solution to give Newton-Raphson real work
    t = t0 if t0 is not None else t_exact * 0.5

    history = []
    converged = False

    for i in range(max_iter):
        f_t  = cdf(t, lam) - target_probability   # f(T)  = P(T) - p*
        df_t = pdf(t, lam)                         # f'(T) = p(t) = λe^{-λt}

        if abs(df_t) < 1e-300:                     # avoid division by zero
            break

        error = abs(f_t)
        history.append((i + 1, t, f_t, error))

        if error < tol:
            converged = True
            break

        # Newton step
        t = t - f_t / df_t

        # Guard: keep t positive
        if t <= 0:
            t = t_exact * 0.1

    return {
        "root"       : t,
        "iterations" : len(history),
        "converged"  : converged,
        "history"    : history,
        "analytical" : t_exact,
        "tolerance"  : tol,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 2. Numerical Integration (Trapezoidal Rule)
# ─────────────────────────────────────────────────────────────────────────────

def trapezoidal_integration(lam: float,
                            t_end: float,
                            n_steps: int = 1000) -> dict:
    """
    Numerically integrate the PDF over [0, t_end] to approximate P(t_end).

    Uses the composite trapezoidal rule:
      ∫ₐᵇ f(x) dx ≈ h/2 · [f(x₀) + 2f(x₁) + … + 2f(x_{n-1}) + f(x_n)]
    where h = (b-a)/n_steps.

    This verifies that our area under the PDF equals the CDF value.

    Parameters
    ----------
    lam     : float – rate parameter λ
    t_end   : float – upper integration limit (seconds)
    n_steps : int   – number of sub-intervals (higher → more accurate)

    Returns
    -------
    dict with keys:
      integral        : float – ∫₀^{t_end} p(t) dt  (numerical)
      analytical      : float – P(t_end)              (closed-form reference)
      absolute_error  : float – |numerical − analytical|
      relative_error  : float – error / analytical × 100  (%)
      step_size       : float – h
      n_steps         : int
      time_points     : list[float] – sampled time values
      pdf_values      : list[float] – corresponding PDF values
    """
    if t_end <= 0 or lam <= 0 or n_steps < 2:
        raise ValueError("t_end and lam must be positive; n_steps ≥ 2.")

    h = t_end / n_steps
    t_points  = [i * h for i in range(n_steps + 1)]
    pdf_vals  = [pdf(t, lam) for t in t_points]

    # Trapezoidal sum
    integral = h * (0.5 * pdf_vals[0] + sum(pdf_vals[1:-1]) + 0.5 * pdf_vals[-1])

    analytical = cdf(t_end, lam)
    abs_err    = abs(integral - analytical)
    rel_err    = (abs_err / analytical * 100) if analytical > 0 else 0.0

    return {
        "integral"       : integral,
        "analytical"     : analytical,
        "absolute_error" : abs_err,
        "relative_error" : rel_err,
        "step_size"      : h,
        "n_steps"        : n_steps,
        "time_points"    : t_points,
        "pdf_values"     : pdf_vals,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 3. Iterative Probability Estimation
# ─────────────────────────────────────────────────────────────────────────────

def iterative_probability_estimation(lam: float,
                                     target_probabilities: list[float],
                                     max_iter: int = 500,
                                     tol: float = 1e-9) -> list[dict]:
    """
    Estimate the time-to-crack for each target probability using iterative
    bisection (a simple bracketed root-finding alternative to Newton-Raphson).

    This method does NOT rely on knowledge of the analytical inverse; it finds
    T* by progressively shrinking an interval [lo, hi] until convergence.

    Algorithm (Bisection)
    ---------------------
    1. Choose bracket  lo = 0,  hi = T_max  such that P(hi) ≥ p*
    2. Midpoint m = (lo + hi) / 2
    3. If P(m) < p* → new lo = m
       Else          → new hi = m
    4. Repeat until |hi - lo| < tol

    Parameters
    ----------
    lam                  : float       – rate parameter λ
    target_probabilities : list[float] – list of target p* values in (0,1)
    max_iter             : int         – max bisection iterations
    tol                  : float       – convergence tolerance on interval width

    Returns
    -------
    list of dict, one per target probability:
      target      : float – the requested probability
      time_found  : float – estimated seconds to reach it
      iterations  : int   – bisection steps used
      converged   : bool
      analytical  : float – exact answer for comparison
    """
    results = []

    for p_star in target_probabilities:
        if not (0 < p_star < 1):
            results.append({"target": p_star, "error": "probability out of range"})
            continue

        analytical = analytical_time_for_probability(p_star, lam)

        # Bracketing: hi = 2 × analytical so P(hi) > p*
        lo, hi = 0.0, analytical * 2.0

        # Safety: ensure P(hi) >= p_star
        safety = 0
        while cdf(hi, lam) < p_star and safety < 100:
            hi *= 2.0
            safety += 1

        iterations = 0
        converged  = False

        for _ in range(max_iter):
            iterations += 1
            mid = (lo + hi) / 2.0
            if cdf(mid, lam) < p_star:
                lo = mid
            else:
                hi = mid
            if (hi - lo) < tol:
                converged = True
                break

        results.append({
            "target"     : p_star,
            "time_found" : (lo + hi) / 2.0,
            "iterations" : iterations,
            "converged"  : converged,
            "analytical" : analytical,
        })

    return results


# ─────────────────────────────────────────────────────────────────────────────
# High-level convenience wrapper
# ─────────────────────────────────────────────────────────────────────────────

def compute_all_numerical(guesses_per_second: float,
                          total_combinations: float,
                          target_probabilities: list[float] | None = None) -> dict:
    """
    Run all three numerical methods and return a consolidated result dict.

    Parameters
    ----------
    guesses_per_second   : float
    total_combinations   : float
    target_probabilities : list of float – defaults to [0.25, 0.50, 0.75, 0.90, 0.99]

    Returns
    -------
    dict with sub-keys: 'lambda', 'newton_raphson', 'integration', 'iterative'
    """
    if target_probabilities is None:
        target_probabilities = [0.25, 0.50, 0.75, 0.90, 0.99]

    lam = lambda_from_params(guesses_per_second, total_combinations)

    # Use 50% as the primary Newton-Raphson target
    nr_result = newton_raphson(0.50, lam)

    # Integration: integrate up to the 99% mark
    t_99 = analytical_time_for_probability(0.99, lam)
    integ_result = trapezoidal_integration(lam, t_99, n_steps=2000)

    # Iterative for all targets
    iter_results = iterative_probability_estimation(lam, target_probabilities)

    return {
        "lambda"          : lam,
        "newton_raphson"  : nr_result,
        "integration"     : integ_result,
        "iterative"       : iter_results,
    }
