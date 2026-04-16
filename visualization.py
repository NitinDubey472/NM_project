"""
visualization.py - Visualization Module.

Generates publication-quality charts using matplotlib:

  1. Time vs Probability curve for the analysed password
  2. Password Length vs Cracking Time (for varying lengths)
  3. Attack Method Comparison bar chart
  4. Newton-Raphson convergence plot (numerical method visualisation)
  5. PDF (probability density) curve

All charts use a dark cyberpunk / terminal aesthetic matching the project theme.
"""

import math
import os
import matplotlib
matplotlib.use("Agg")           # non-interactive backend (safe for all systems)
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np

# ── Global style ─────────────────────────────────────────────────────────────
ACCENT       = "#00FF9F"        # neon green
ACCENT2      = "#00BFFF"        # cyber blue
ACCENT3      = "#FF6B6B"        # coral red
ACCENT4      = "#FFD700"        # gold
BG_DARK      = "#0D0D0D"        # near-black background
BG_PANEL     = "#141414"        # slightly lighter panel
GRID_COLOUR  = "#2A2A2A"        # subtle grid
TEXT_COLOUR  = "#E0E0E0"        # soft white text

_STYLE = {
    "figure.facecolor" : BG_DARK,
    "axes.facecolor"   : BG_PANEL,
    "axes.edgecolor"   : "#333333",
    "axes.labelcolor"  : TEXT_COLOUR,
    "xtick.color"      : TEXT_COLOUR,
    "ytick.color"      : TEXT_COLOUR,
    "text.color"       : TEXT_COLOUR,
    "grid.color"       : GRID_COLOUR,
    "grid.linestyle"   : "--",
    "grid.alpha"       : 0.5,
    "lines.linewidth"  : 2.0,
    "font.family"      : "monospace",
}

plt.rcParams.update(_STYLE)

# Output directory (same folder as this file)
OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))


def _save(fig: plt.Figure, filename: str) -> str:
    """Save figure to OUTPUT_DIR and return its full path."""
    path = os.path.join(OUTPUT_DIR, filename)
    fig.savefig(path, dpi=130, bbox_inches="tight", facecolor=BG_DARK)
    plt.close(fig)
    return path


# ─────────────────────────────────────────────────────────────────────────────
# 1. Time vs Probability Curve
# ─────────────────────────────────────────────────────────────────────────────

def plot_time_vs_probability(timeline: list[dict],
                              milestones: list[dict],
                              title: str = "Time vs Probability of Cracking") -> str:
    """
    Plot the cumulative cracking probability P(t) over time.

    Parameters
    ----------
    timeline   : list of dict  – from ProbabilityModel.probability_timeline()
    milestones : list of dict  – from ProbabilityModel.key_milestones()
    title      : str           – chart title

    Returns
    -------
    str – absolute path to saved PNG file
    """
    times  = [d["time_seconds"]  for d in timeline]
    probs  = [d["probability"]   for d in timeline]

    fig, ax = plt.subplots(figsize=(10, 5))

    # Main curve with gradient fill
    ax.plot(times, probs, color=ACCENT, linewidth=2.5, label="P(t) – CDF")
    ax.fill_between(times, probs, alpha=0.12, color=ACCENT)

    # Milestone markers
    milestone_probs = [0.50, 0.90, 0.99]
    milestone_colours = [ACCENT4, ACCENT2, ACCENT3]
    for m_dict in milestones:
        p = m_dict["probability"]
        if p not in milestone_probs:
            continue
        colour = milestone_colours[milestone_probs.index(p)]
        t_star = m_dict["time_seconds"]
        ax.axhline(y=p, color=colour, linestyle=":", linewidth=1.0, alpha=0.6)
        ax.axvline(x=t_star, color=colour, linestyle=":", linewidth=1.0, alpha=0.6)
        ax.scatter([t_star], [p], color=colour, s=60, zorder=5)
        ax.annotate(
            f" {int(p*100)}% → {format_time_short(t_star)}",
            xy=(t_star, p),
            color=colour,
            fontsize=8,
            va="bottom",
        )

    # Axis formatting
    ax.set_xscale("log")
    ax.set_xlabel("Time (seconds, log scale)", fontsize=10)
    ax.set_ylabel("Probability of Cracking", fontsize=10)
    ax.set_title(title, fontsize=13, fontweight="bold", color=ACCENT, pad=12)
    ax.set_ylim(0, 1.05)
    ax.yaxis.set_major_formatter(ticker.PercentFormatter(xmax=1, decimals=0))
    ax.grid(True)
    ax.legend(loc="upper left", fontsize=9, framealpha=0.2)

    fig.tight_layout()
    return _save(fig, "chart_time_vs_probability.png")


# ─────────────────────────────────────────────────────────────────────────────
# 2. Password Length vs Cracking Time
# ─────────────────────────────────────────────────────────────────────────────

def plot_length_vs_time(length_data: list[dict],
                         highlight_length: int | None = None) -> str:
    """
    Bar chart of cracking time (log seconds) for different password lengths.

    Parameters
    ----------
    length_data      : list of dict – from ProbabilityModel.length_vs_time()
    highlight_length : int          – bar to highlight (user's password length)

    Returns
    -------
    str – absolute path to saved PNG file
    """
    lengths = [d["length"]       for d in length_data]
    times   = [max(d["time_seconds"], 1e-3) for d in length_data]  # guard log(0)
    colours = [
        ACCENT3 if L == highlight_length else ACCENT2
        for L in lengths
    ]

    fig, ax = plt.subplots(figsize=(12, 5))

    bars = ax.bar(lengths, [math.log10(t) for t in times],
                  color=colours, width=0.7, edgecolor=BG_DARK, linewidth=0.5)

    # Annotate each bar with human-readable time
    for bar, d in zip(bars, length_data):
        label = d["time_human"]
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.3,
            label,
            ha="center", va="bottom",
            fontsize=6.5, color=TEXT_COLOUR, rotation=45,
        )

    ax.set_xlabel("Password Length (characters)", fontsize=10)
    ax.set_ylabel("log₁₀(Cracking Time in seconds)", fontsize=10)
    ax.set_title("Password Length vs Cracking Time (50% probability, GPU speed)",
                 fontsize=12, fontweight="bold", color=ACCENT, pad=12)
    ax.set_xticks(lengths)
    ax.grid(True, axis="y")

    if highlight_length:
        from matplotlib.patches import Patch
        legend_elements = [
            Patch(facecolor=ACCENT3, label=f"Your password (length={highlight_length})"),
            Patch(facecolor=ACCENT2, label="Other lengths"),
        ]
        ax.legend(handles=legend_elements, fontsize=9, framealpha=0.2)

    fig.tight_layout()
    return _save(fig, "chart_length_vs_time.png")


# ─────────────────────────────────────────────────────────────────────────────
# 3. Attack Method Comparison Bar Chart
# ─────────────────────────────────────────────────────────────────────────────

def plot_attack_comparison(attack_results: dict) -> str:
    """
    Horizontal bar chart comparing cracking times for different attack types.

    Parameters
    ----------
    attack_results : dict – from attacks.run_all_attacks()
                            Keys: 'brute_force', 'dictionary', 'hybrid'

    Returns
    -------
    str – absolute path to saved PNG file
    """
    labels = []
    times  = []
    combos = []
    colours_list = [ACCENT, ACCENT2, ACCENT4]

    for key, colour in zip(["brute_force", "dictionary", "hybrid"], colours_list):
        r = attack_results[key]
        labels.append(r["attack"])
        raw = max(r["avg_time_seconds"], 1e-3)
        times.append(math.log10(raw))
        combos.append(r["combinations_fmt"])

    fig, ax = plt.subplots(figsize=(9, 4))
    bars = ax.barh(labels, times, color=colours_list,
                   edgecolor=BG_DARK, linewidth=0.5, height=0.5)

    # Annotate bars with combination counts
    for bar, combo, t_log in zip(bars, combos, times):
        ax.text(
            bar.get_width() + 0.1,
            bar.get_y() + bar.get_height() / 2,
            f"  {combo} combos",
            va="center", fontsize=8.5, color=TEXT_COLOUR,
        )

    ax.set_xlabel("log₁₀(Average Cracking Time in seconds)", fontsize=10)
    ax.set_title("Attack Method Comparison", fontsize=13,
                 fontweight="bold", color=ACCENT, pad=12)
    ax.grid(True, axis="x")
    ax.set_xlim(0, max(times) * 1.35)

    fig.tight_layout()
    return _save(fig, "chart_attack_comparison.png")


# ─────────────────────────────────────────────────────────────────────────────
# 4. Newton-Raphson Convergence Plot
# ─────────────────────────────────────────────────────────────────────────────

def plot_newton_raphson_convergence(nr_result: dict) -> str:
    """
    Visualise how the Newton-Raphson method converges toward the root.

    Parameters
    ----------
    nr_result : dict – from numerical_methods.newton_raphson()
                       Must contain 'history' list of (iter, t, f_t, error)

    Returns
    -------
    str – absolute path to saved PNG file
    """
    history = nr_result.get("history", [])
    if not history:
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.text(0.5, 0.5, "No convergence history available",
                ha="center", va="center", transform=ax.transAxes,
                fontsize=12, color=TEXT_COLOUR)
        return _save(fig, "chart_newton_raphson.png")

    iters  = [h[0] for h in history]
    errors = [max(h[3], 1e-300) for h in history]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))

    # Left: error vs iteration (log scale)
    ax1.semilogy(iters, errors, "o-", color=ACCENT, markersize=4)
    ax1.set_xlabel("Iteration", fontsize=10)
    ax1.set_ylabel("|f(Tₙ)| – Residual Error (log scale)", fontsize=9)
    ax1.set_title("Newton-Raphson Convergence", fontsize=11,
                  fontweight="bold", color=ACCENT)
    ax1.grid(True)
    ax1.axhline(y=nr_result.get("tolerance", 1e-10),
                color=ACCENT3, linestyle="--", linewidth=1.2,
                label=f"tol = {nr_result['tolerance']:.0e}")
    ax1.legend(fontsize=8, framealpha=0.2)

    # Right: t estimates per iteration
    t_vals = [h[1] for h in history]
    analytical = nr_result.get("analytical", t_vals[-1])
    ax2.plot(iters, t_vals, "s-", color=ACCENT2, markersize=4, label="Tₙ estimate")
    ax2.axhline(y=analytical, color=ACCENT4, linestyle="--",
                linewidth=1.2, label=f"Exact T* = {analytical:.4g} s")
    ax2.set_xlabel("Iteration", fontsize=10)
    ax2.set_ylabel("Time estimate T (seconds)", fontsize=10)
    ax2.set_title("Convergence of T Estimate", fontsize=11,
                  fontweight="bold", color=ACCENT2)
    ax2.grid(True)
    ax2.legend(fontsize=8, framealpha=0.2)

    fig.suptitle("Numerical Method: Newton-Raphson (50% probability target)",
                 fontsize=12, color=TEXT_COLOUR, y=1.02)
    fig.tight_layout()
    return _save(fig, "chart_newton_raphson.png")


# ─────────────────────────────────────────────────────────────────────────────
# 5. Probability Density Function Plot
# ─────────────────────────────────────────────────────────────────────────────

def plot_pdf_curve(integ_result: dict, lam: float) -> str:
    """
    Plot the PDF p(t) = λ·exp(−λt) and shade the integrated area.

    Parameters
    ----------
    integ_result : dict  – from numerical_methods.trapezoidal_integration()
    lam          : float – rate parameter λ

    Returns
    -------
    str – absolute path to saved PNG file
    """
    t_pts   = integ_result["time_points"]
    pdf_pts = integ_result["pdf_values"]
    integral = integ_result["integral"]
    analytic = integ_result["analytical"]

    fig, ax = plt.subplots(figsize=(10, 4))

    ax.plot(t_pts, pdf_pts, color=ACCENT, linewidth=2.0, label="PDF: p(t) = λe^{-λt}")
    ax.fill_between(t_pts, pdf_pts, alpha=0.20, color=ACCENT,
                    label=f"Area = {integral:.6f}  (analytical = {analytic:.6f})")

    ax.set_xlabel("Time (seconds)", fontsize=10)
    ax.set_ylabel("Probability Density", fontsize=10)
    ax.set_title("Probability Density Function of Cracking Event\n"
                 f"(λ = {lam:.3e} s⁻¹ | Numerical Integration via Trapezoidal Rule)",
                 fontsize=11, fontweight="bold", color=ACCENT, pad=10)
    ax.grid(True)
    ax.legend(fontsize=9, framealpha=0.2)

    # Annotation box
    info = (f"Numerical integral : {integral:.8f}\n"
            f"Analytical CDF     : {analytic:.8f}\n"
            f"Absolute error     : {integ_result['absolute_error']:.2e}\n"
            f"Steps              : {integ_result['n_steps']}")
    ax.text(0.97, 0.95, info, transform=ax.transAxes,
            va="top", ha="right", fontsize=8,
            color=TEXT_COLOUR, family="monospace",
            bbox=dict(boxstyle="round,pad=0.4", facecolor=BG_PANEL,
                      edgecolor=ACCENT2, alpha=0.8))

    fig.tight_layout()
    return _save(fig, "chart_pdf_integration.png")


# ─────────────────────────────────────────────────────────────────────────────
# 6. Multi-password comparison radar / bar
# ─────────────────────────────────────────────────────────────────────────────

def plot_password_comparison(comparison_data: list[dict]) -> str:
    """
    Side-by-side grouped bar chart comparing multiple passwords.

    Parameters
    ----------
    comparison_data : list of dict – from probability.compare_passwords()

    Returns
    -------
    str – absolute path to saved PNG file
    """
    if not comparison_data:
        fig, ax = plt.subplots()
        ax.text(0.5, 0.5, "No data", ha="center", va="center",
                transform=ax.transAxes)
        return _save(fig, "chart_comparison.png")

    x      = np.arange(len(comparison_data))
    labels = [f"Pwd {i+1}\n(len={d['length']})" for i, d in enumerate(comparison_data)]
    t50    = [max(d["time_50pct_sec"], 1e-3) for d in comparison_data]
    t90    = [max(d["time_90pct_sec"], 1e-3) for d in comparison_data]

    width = 0.35
    fig, ax = plt.subplots(figsize=(10, 5))
    b1 = ax.bar(x - width/2, [math.log10(t) for t in t50],
                width, label="Time to 50%", color=ACCENT2, alpha=0.85)
    b2 = ax.bar(x + width/2, [math.log10(t) for t in t90],
                width, label="Time to 90%", color=ACCENT,  alpha=0.85)

    def annotate_bars(bars, times_raw):
        from utils import format_time as ft
        for bar, t in zip(bars, times_raw):
            ax.text(bar.get_x() + bar.get_width()/2,
                    bar.get_height() + 0.05,
                    ft(t), ha="center", va="bottom",
                    fontsize=7, color=TEXT_COLOUR, rotation=30)

    annotate_bars(b1, t50)
    annotate_bars(b2, t90)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel("log₁₀(Time in seconds)", fontsize=10)
    ax.set_title("Password Strength Comparison", fontsize=13,
                 fontweight="bold", color=ACCENT, pad=12)
    ax.legend(fontsize=9, framealpha=0.2)
    ax.grid(True, axis="y")

    fig.tight_layout()
    return _save(fig, "chart_comparison.png")


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def format_time_short(seconds: float) -> str:
    """Compact time label for chart annotations."""
    from utils import format_time
    full = format_time(seconds)
    # Truncate to first two words for brevity
    parts = full.split()
    return " ".join(parts[:2]) if len(parts) >= 2 else full
