"""
main.py - Entry Point for the Password Cracking Time Predictor.

Provides a rich CLI interface that walks the user through:
  1. Password input and analysis
  2. Attack simulation (Brute Force, Dictionary, Hybrid)
  3. Numerical methods (Newton-Raphson, Integration, Bisection)
  4. Probability milestones
  5. Graph generation
  6. Optional comparison with a second password

Run with:
  python main.py
  python main.py --help
  python main.py --password "MyP@ssw0rd" --speed gpu_high --no-graphs

Educational / Simulation tool ONLY. No real cracking is performed.
"""

import argparse
import sys
import os
import math

# ── Local imports ─────────────────────────────────────────────────────────────
from analyzer          import PasswordAnalyzer
from attacks           import run_all_attacks
from numerical_methods import compute_all_numerical, newton_raphson, lambda_from_params
from probability       import ProbabilityModel, compare_passwords
from visualization     import (
    plot_time_vs_probability,
    plot_length_vs_time,
    plot_attack_comparison,
    plot_newton_raphson_convergence,
    plot_pdf_curve,
    plot_password_comparison,
)
from utils import (
    BENCHMARK_SPEEDS,
    format_time,
    format_combinations,
    cprint,
    section_header,
    print_table,
    CYAN, GREEN, RED, YELLOW, BOLD, WHITE, RESET, MAGENTA, BLUE,
)


# ─────────────────────────────────────────────────────────────────────────────
# CLI argument parser
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="Password Cracking Time Predictor",
        description=(
            "🔐 Estimate how long it takes to crack a password using mathematical\n"
            "   modelling and numerical methods. SIMULATION ONLY."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--password", "-p",
        type=str, default=None,
        help="Password to analyse (prompted interactively if omitted)",
    )
    parser.add_argument(
        "--speed", "-s",
        type=str, default=None,
        choices=list(BENCHMARK_SPEEDS.keys()) + ["custom"],
        help="Attack speed preset (see --list-speeds). Default: prompted.",
    )
    parser.add_argument(
        "--custom-speed",
        type=float, default=None,
        help="Custom guesses-per-second value (requires --speed custom)",
    )
    parser.add_argument(
        "--compare", "-c",
        type=str, default=None, nargs="+",
        help="Additional passwords to compare alongside the main one (masked)",
    )
    parser.add_argument(
        "--no-graphs",
        action="store_true",
        help="Skip graph generation (faster for quick runs)",
    )
    parser.add_argument(
        "--list-speeds",
        action="store_true",
        help="Print available speed presets and exit",
    )
    return parser


# ─────────────────────────────────────────────────────────────────────────────
# Banner
# ─────────────────────────────────────────────────────────────────────────────

def print_banner() -> None:
    banner = r"""
  ██████╗  █████╗ ███████╗███████╗███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗
  ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗
  ██████╔╝███████║███████╗███████╗█████╗  ██║ █╗ ██║██║   ██║██████╔╝██║  ██║
  ██╔═══╝ ██╔══██║╚════██║╚════██║██╔══╝  ██║███╗██║██║   ██║██╔══██╗██║  ██║
  ██║     ██║  ██║███████║███████║███████╗╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝
  ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝

          🔐  Password Cracking Time Predictor  v1.0
          ─────── Educational Simulation Tool ───────
    """
    cprint(banner, CYAN, bold=True)
    cprint("  ⚠  This is a SIMULATION tool for educational purposes only.", YELLOW)
    cprint("  ⚠  No actual cracking or unethical activity is performed.\n", YELLOW)


# ─────────────────────────────────────────────────────────────────────────────
# Interactive prompts
# ─────────────────────────────────────────────────────────────────────────────

def prompt_password() -> str:
    """Securely prompt for a password (not echoed)."""
    import getpass
    try:
        pwd = getpass.getpass(f"  {CYAN}Enter password to analyse:{RESET} ")
    except Exception:
        # Fallback: visible input (some Windows terminals)
        pwd = input(f"  {CYAN}Enter password to analyse:{RESET} ")
    if not pwd:
        cprint("  Password cannot be empty.", RED)
        sys.exit(1)
    return pwd


def prompt_speed() -> tuple[str, float]:
    """Let the user choose a speed preset interactively."""
    section_header("SELECT ATTACK SPEED")
    speeds_list = list(BENCHMARK_SPEEDS.items())
    for idx, (name, gps) in enumerate(speeds_list, 1):
        cprint(f"  [{idx}] {name:<35} {gps:>20,.0f} guesses/sec", WHITE)
    cprint(f"  [{len(speeds_list)+1}] Custom speed (enter your own value)", YELLOW)
    print()

    while True:
        try:
            choice = int(input(f"  {CYAN}Choose [1–{len(speeds_list)+1}]:{RESET} "))
        except ValueError:
            cprint("  Please enter a number.", RED)
            continue

        if 1 <= choice <= len(speeds_list):
            name, gps = speeds_list[choice - 1]
            cprint(f"\n  ✔ Selected: {name} ({gps:,.0f} gps)\n", GREEN)
            return name, float(gps)
        elif choice == len(speeds_list) + 1:
            try:
                gps = float(input(f"  {CYAN}Enter guesses per second:{RESET} "))
                if gps <= 0:
                    raise ValueError
                return "Custom", gps
            except ValueError:
                cprint("  Invalid speed. Try again.", RED)
        else:
            cprint("  Choice out of range.", RED)


# ─────────────────────────────────────────────────────────────────────────────
# Report sections
# ─────────────────────────────────────────────────────────────────────────────

def report_analysis(pa: PasswordAnalyzer) -> None:
    pa.print_report()


def report_attacks(results: dict) -> None:
    section_header("ATTACK SIMULATION RESULTS")
    rows = []
    for key in ["brute_force", "dictionary", "hybrid"]:
        r = results[key]
        rows.append((
            r["attack"],
            r["combinations_fmt"],
            r["avg_time_human"],
            r["time_human"],
        ))
    print_table(rows, ["Attack Type", "Combinations", "Avg Crack Time", "Worst-Case Time"])

    # Extra detail for each attack
    for key in ["brute_force", "dictionary", "hybrid"]:
        r = results[key]
        cprint(f"\n  [{r['attack']}]", CYAN, bold=True)
        cprint(f"  {r.get('description', '')}", WHITE)

    print()


def report_numerical_methods(num: dict) -> None:
    section_header("NUMERICAL METHODS")

    # ── Newton-Raphson ──────────────────────────────────────────────────────
    nr = num["newton_raphson"]
    cprint("\n  ① Newton-Raphson Method  (target: 50% probability)", CYAN, bold=True)
    cprint("  ─" * 28, CYAN)
    cprint(f"  Formula: f(T) = P(T) - 0.50 = 0  →  T_{{n+1}} = T_n - f(T_n)/f'(T_n)", WHITE)
    print(f"  {'Root (T*)':<30}: {BOLD}{format_time(nr['root'])}{RESET}  ({nr['root']:.6g} s)")
    print(f"  {'Analytical reference':<30}: {format_time(nr['analytical'])} ({nr['analytical']:.6g} s)")
    print(f"  {'Iterations':<30}: {nr['iterations']}")
    conv_str = f"{GREEN}✔ YES{RESET}" if nr['converged'] else f"{RED}✘ NO{RESET}"
    print(f"  {'Converged':<30}: {conv_str}")

    if nr["history"]:
        cprint("\n  Convergence trace (first 8 steps):", YELLOW)
        rows = [
            (h[0], f"{h[1]:.6e}", f"{h[2]:+.4e}", f"{h[3]:.3e}")
            for h in nr["history"][:8]
        ]
        print_table(rows, ["Iter", "T_n (s)", "f(T_n)", "|Error|"])

    # ── Trapezoidal Integration ─────────────────────────────────────────────
    integ = num["integration"]
    cprint("\n  ② Numerical Integration  (Trapezoidal Rule)", CYAN, bold=True)
    cprint("  ─" * 28, CYAN)
    cprint("  Formula: ∫₀^{T₀.₉₉} λ·e^{-λt} dt  ≈  (h/2)[f₀ + 2f₁ + … + fₙ]", WHITE)
    print(f"  {'Numerical integral':<30}: {integ['integral']:.10f}")
    print(f"  {'Analytical CDF value':<30}: {integ['analytical']:.10f}")
    print(f"  {'Absolute error':<30}: {integ['absolute_error']:.3e}")
    print(f"  {'Relative error':<30}: {integ['relative_error']:.4f}%")
    print(f"  {'Number of steps':<30}: {integ['n_steps']:,}")
    print(f"  {'Step size h':<30}: {integ['step_size']:.4e} s")

    # ── Iterative Bisection ─────────────────────────────────────────────────
    iters = num["iterative"]
    cprint("\n  ③ Iterative Bisection  (Progressive Probability Targets)", CYAN, bold=True)
    cprint("  ─" * 28, CYAN)
    cprint("  Finds T* via bracket shrinking: [lo, hi] → |hi-lo| < tol", WHITE)
    rows = []
    for r in iters:
        if "error" in r:
            continue
        rows.append((
            f"{int(r['target']*100):>4}%",
            format_time(r["time_found"]),
            format_time(r["analytical"]),
            f"{r['iterations']:>3}",
            "✔" if r["converged"] else "✘",
        ))
    print_table(rows, ["Target", "Bisection Result", "Analytical Ref", "Iters", "Conv"])
    print()


def report_probability_milestones(milestones: list[dict]) -> None:
    section_header("PROBABILITY MILESTONES")
    cprint("  Time required to reach each cracking probability (Newton-Raphson):", WHITE)
    print()
    rows = [
        (
            m["percent"],
            m["time_human"],
            f"{m['time_seconds']:.4e} s",
            m["nr_iterations"],
            "✔" if m["nr_converged"] else "✘",
        )
        for m in milestones
    ]
    print_table(rows, ["Probability", "Human-Readable", "Seconds (sci)", "NR Iters", "Converged"])
    print()


# ─────────────────────────────────────────────────────────────────────────────
# Main orchestrator
# ─────────────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:
    """Execute the full analysis pipeline."""

    print_banner()

    # ── 0. List speeds and exit ─────────────────────────────────────────────
    if args.list_speeds:
        section_header("AVAILABLE SPEED PRESETS")
        rows = [(name, f"{gps:,.0f}") for name, gps in BENCHMARK_SPEEDS.items()]
        print_table(rows, ["Preset Name", "Guesses / Second"])
        sys.exit(0)

    # ── 1. Get password ─────────────────────────────────────────────────────
    if args.password:
        password = args.password
    else:
        password = prompt_password()

    # ── 2. Get speed ────────────────────────────────────────────────────────
    if args.speed == "custom" and args.custom_speed:
        speed_name = "Custom"
        gps        = args.custom_speed
    elif args.speed and args.speed in BENCHMARK_SPEEDS:
        speed_name = args.speed
        gps        = BENCHMARK_SPEEDS[args.speed]
    else:
        speed_name, gps = prompt_speed()

    cprint(f"  ✔ Speed: {speed_name}  →  {gps:,.0f} guesses/second\n", GREEN)

    # ── 3. Analyse password ─────────────────────────────────────────────────
    pa = PasswordAnalyzer(password)
    report_analysis(pa)

    combos = pa.total_combinations()

    # ── 4. Attack simulations ───────────────────────────────────────────────
    attack_results = run_all_attacks(password, gps)
    report_attacks(attack_results)

    # ── 5. Numerical methods ─────────────────────────────────────────────────
    num = compute_all_numerical(gps, combos)
    report_numerical_methods(num)

    # ── 6. Probability milestones ────────────────────────────────────────────
    model      = ProbabilityModel(combos, gps)
    milestones = model.key_milestones()
    report_probability_milestones(milestones)

    # ── 7. Optional comparison ──────────────────────────────────────────────
    compare_list = []
    if args.compare:
        compare_list = [password] + list(args.compare)
        section_header("PASSWORD COMPARISON")
        comp_data = compare_passwords(compare_list, gps)
        rows = [
            (
                f"Password {i+1}",
                d["length"],
                d["charset_size"],
                f"{d['entropy_bits']:.1f} bits",
                d["strength"],
                d["time_50pct"],
                d["time_90pct"],
            )
            for i, d in enumerate(comp_data)
        ]
        print_table(rows, [
            "#", "Length", "Charset", "Entropy", "Strength",
            "50% crack time", "90% crack time",
        ])
        cprint("\n  (Password values are masked for security)\n", YELLOW)
    else:
        comp_data = [compare_passwords([password], gps)[0]]

    # ── 8. Visualization ────────────────────────────────────────────────────
    if not args.no_graphs:
        section_header("GENERATING CHARTS")
        charts_saved = []

        try:
            # Chart 1: Time vs Probability
            timeline = model.probability_timeline()
            path = plot_time_vs_probability(timeline, milestones,
                                            title=f"Time vs Probability — {pa.strength} Password")
            charts_saved.append(("Time vs Probability",    path))
            cprint(f"  ✔ Chart 1 saved: {os.path.basename(path)}", GREEN)

            # Chart 2: Length vs Time
            length_data = model.length_vs_time(pa.charset_size,
                                               probability=0.50)
            path = plot_length_vs_time(length_data, highlight_length=pa.length)
            charts_saved.append(("Length vs Cracking Time", path))
            cprint(f"  ✔ Chart 2 saved: {os.path.basename(path)}", GREEN)

            # Chart 3: Attack comparison
            path = plot_attack_comparison(attack_results)
            charts_saved.append(("Attack Comparison",      path))
            cprint(f"  ✔ Chart 3 saved: {os.path.basename(path)}", GREEN)

            # Chart 4: Newton-Raphson convergence
            path = plot_newton_raphson_convergence(num["newton_raphson"])
            charts_saved.append(("Newton-Raphson",         path))
            cprint(f"  ✔ Chart 4 saved: {os.path.basename(path)}", GREEN)

            # Chart 5: PDF / integration
            path = plot_pdf_curve(num["integration"], num["lambda"])
            charts_saved.append(("PDF Integration",        path))
            cprint(f"  ✔ Chart 5 saved: {os.path.basename(path)}", GREEN)

            # Chart 6: Password comparison (if multiple passwords)
            if args.compare:
                path = plot_password_comparison(comp_data)
                charts_saved.append(("Password Comparison", path))
                cprint(f"  ✔ Chart 6 saved: {os.path.basename(path)}", GREEN)

        except Exception as e:
            cprint(f"  ⚠ Chart generation error: {e}", YELLOW)

        if charts_saved:
            cprint(f"\n  📊 All charts saved to: {OUTPUT_DIR}\n", CYAN)

    # ── 9. Final summary ─────────────────────────────────────────────────────
    section_header("SUMMARY")
    bf_avg = attack_results["brute_force"]["avg_time_human"]
    m50    = next((m for m in milestones if m["probability"] == 0.50), None)
    m90    = next((m for m in milestones if m["probability"] == 0.90), None)

    colour = pa._colour
    cprint(f"\n  Password Strength  : {colour}{BOLD}{pa.strength}{RESET}", "")
    cprint(f"  Entropy            : {pa.entropy:.2f} bits", CYAN)
    cprint(f"  Brute-Force (avg)  : {bf_avg}", WHITE)
    if m50:
        cprint(f"  Time to 50% crack  : {m50['time_human']}", WHITE)
    if m90:
        cprint(f"  Time to 90% crack  : {m90['time_human']}", WHITE)

    cprint("\n  ✅ Analysis complete. Stay safe! 🛡\n", GREEN, bold=True)


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = build_parser()
    args   = parser.parse_args()
    try:
        run(args)
    except KeyboardInterrupt:
        cprint("\n\n  Interrupted by user. Goodbye!\n", YELLOW)
        sys.exit(0)
