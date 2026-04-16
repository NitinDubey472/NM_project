"""
app.py - Streamlit Web UI for the Password Cracking Time Predictor.

Run with:
  streamlit run app.py

Features
--------
• Interactive password input with live analysis
• Speed selector (presets + custom)
• Attack simulation results
• Numerical methods panel (Newton-Raphson, Integration, Bisection)
• Probability milestones table
• All matplotlib charts embedded in the page
• Password comparison tool
• Dark cyberpunk theme via injected CSS

⚠ Educational / Simulation tool — no real cracking is performed.
"""

import sys
import os
import math
import io

# Ensure imports work from this directory
sys.path.insert(0, os.path.dirname(__file__))

import streamlit as st
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from analyzer          import PasswordAnalyzer
from attacks           import run_all_attacks
from numerical_methods import compute_all_numerical
from probability       import ProbabilityModel, compare_passwords
from visualization     import (
    plot_time_vs_probability,
    plot_length_vs_time,
    plot_attack_comparison,
    plot_newton_raphson_convergence,
    plot_pdf_curve,
    plot_password_comparison,
)
from utils import BENCHMARK_SPEEDS, format_time, format_combinations, strength_rating

# ─────────────────────────────────────────────────────────────────────────────
# Page configuration
# ─────────────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="🔐 Password Cracking Time Predictor",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# Custom CSS — dark cyberpunk theme
# ─────────────────────────────────────────────────────────────────────────────

st.markdown("""
<style>
/* ── Base ── */
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Rajdhani', sans-serif;
    background-color: #0a0a0f;
    color: #e0e0e0;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0d0d1a 0%, #111120 100%);
    border-right: 1px solid #00ff9f33;
}

/* Metric cards */
div[data-testid="metric-container"] {
    background: #111120;
    border: 1px solid #00ff9f44;
    border-radius: 8px;
    padding: 12px;
    box-shadow: 0 0 12px #00ff9f22;
}
div[data-testid="metric-container"] label {
    color: #00ff9f !important;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
}
div[data-testid="metric-container"] div[data-testid="stMetricValue"] {
    color: #ffffff !important;
    font-weight: 700;
    font-size: 1.4rem;
}

/* Tabs */
button[data-baseweb="tab"] {
    font-family: 'Rajdhani', sans-serif;
    font-weight: 600;
    font-size: 1rem;
    color: #aaaaaa;
}
button[data-baseweb="tab"][aria-selected="true"] {
    color: #00ff9f;
    border-bottom: 3px solid #00ff9f;
}

/* Headers */
h1, h2, h3 {
    font-family: 'Rajdhani', sans-serif;
    color: #00ff9f;
    letter-spacing: 1px;
}

/* Buttons */
div.stButton > button {
    background: linear-gradient(135deg, #00ff9f22, #00bfff11);
    border: 1px solid #00ff9f;
    color: #00ff9f;
    border-radius: 6px;
    font-family: 'Share Tech Mono', monospace;
    font-weight: bold;
    transition: all 0.2s;
}
div.stButton > button:hover {
    background: #00ff9f;
    color: #0a0a0f;
    box-shadow: 0 0 16px #00ff9f66;
}

/* Input fields */
input, textarea, select {
    background-color: #111120 !important;
    color: #e0e0e0 !important;
    border: 1px solid #00ff9f44 !important;
    border-radius: 4px !important;
    font-family: 'Share Tech Mono', monospace !important;
}

/* Tables */
table { border-collapse: collapse; width: 100%; }
thead tr { background: #111120; }
thead th { color: #00ff9f; padding: 8px 12px; font-size: 0.85rem; }
tbody tr:nth-child(even)  { background: #0f0f1e; }
tbody tr:nth-child(odd)   { background: #111120; }
tbody td { padding: 6px 12px; font-size: 0.85rem; }

/* Code blocks */
code { color: #00ff9f; background: #111120; border-radius: 4px; padding: 1px 4px; }

/* Progress bar */
div[data-testid="stProgress"] > div { background: #00ff9f !important; }

/* Expander */
details summary { color: #00bfff; font-weight: 600; }

/* Divider */
hr { border-color: #00ff9f33; }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

@st.cache_data(show_spinner=False)
def analyse_password(password: str, gps: float):
    """Run full analysis pipeline (cached so re-runs don't recompute)."""
    pa             = PasswordAnalyzer(password)
    combos         = pa.total_combinations()
    attack_results = run_all_attacks(password, gps)
    num            = compute_all_numerical(gps, combos)
    model          = ProbabilityModel(combos, gps)
    milestones     = model.key_milestones()
    timeline       = model.probability_timeline()
    length_data    = model.length_vs_time(pa.charset_size)
    return pa, combos, attack_results, num, model, milestones, timeline, length_data


def fig_to_image(path: str):
    """Read a saved chart PNG and return as bytes for st.image."""
    with open(path, "rb") as f:
        return f.read()


def strength_colour(label: str) -> str:
    """Map strength label to a hex colour."""
    return {
        "Very Weak"  : "#ff4444",
        "Weak"       : "#ff7700",
        "Moderate"   : "#ffcc00",
        "Strong"     : "#44cc44",
        "Very Strong": "#00ff9f",
    }.get(label, "#aaaaaa")


def bool_icon(v: bool) -> str:
    return "✅" if v else "❌"


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🔐 Password Input")
    password_input = st.text_input(
        "Enter password to analyse",
        type="password",
        placeholder="Type here…",
        key="pw_input",
        help="Your password is never stored or transmitted.",
    )

    st.divider()
    st.markdown("## ⚡ Attack Speed")
    speed_labels  = list(BENCHMARK_SPEEDS.keys()) + ["⚙ Custom speed"]
    speed_choice  = st.selectbox("Select speed preset", speed_labels, index=3)

    if speed_choice == "⚙ Custom speed":
        custom_gps = st.number_input(
            "Guesses per second",
            min_value=1.0, max_value=1e16,
            value=1_000_000_000.0,
            format="%e",
        )
        gps = custom_gps
        speed_name = "Custom"
    else:
        gps = BENCHMARK_SPEEDS[speed_choice]
        speed_name = speed_choice

    st.caption(f"**Speed:** `{gps:,.0f}` guesses/sec")

    st.divider()
    st.markdown("## 🆚 Compare Passwords")
    compare_raw = st.text_area(
        "Additional passwords (one per line)",
        placeholder="secret123\nP@ssw0rd!\nautumn2024",
        height=110,
        help="These are compared to the main password above.",
    )

    st.divider()
    st.markdown(
        "📘 **About:** Pure-Python educational tool. Uses exponential "
        "Poisson model, Newton-Raphson, trapezoidal integration, and "
        "bisection methods.",
        unsafe_allow_html=False,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Main area
# ─────────────────────────────────────────────────────────────────────────────

st.markdown("# 🔐 Password Cracking Time Predictor")
st.markdown(
    "Estimates how long it would take to crack your password using "
    "mathematical modelling and numerical methods. **Simulation only.**"
)

if not password_input:
    st.info("👈 Enter a password in the sidebar to begin analysis.")
    st.stop()

# ── Run analysis ──────────────────────────────────────────────────────────────
with st.spinner("Analysing password…"):
    try:
        pa, combos, attack_results, num, model, milestones, timeline, length_data = \
            analyse_password(password_input, gps)
    except Exception as e:
        st.error(f"Analysis error: {e}")
        st.stop()


# ─────────────────────────────────────────────────────────────────────────────
# KPI cards — top row
# ─────────────────────────────────────────────────────────────────────────────

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric("🔢 Length", f"{pa.length} chars")
with col2:
    st.metric("🎭 Charset Size", pa.charset_size)
with col3:
    st.metric("⚡ Entropy", f"{pa.entropy:.1f} bits")
with col4:
    st.metric("🔣 Combinations", format_combinations(combos))
with col5:
    colour = strength_colour(pa.strength)
    st.markdown(
        f"<div style='background:#111120;border:1px solid {colour}44;"
        f"border-radius:8px;padding:12px;box-shadow:0 0 12px {colour}33'>"
        f"<span style='color:{colour};font-size:0.75rem;font-family:monospace'>STRENGTH</span><br>"
        f"<span style='color:{colour};font-size:1.6rem;font-weight:700'>{pa.strength}</span>"
        f"</div>",
        unsafe_allow_html=True,
    )

# Strength progress bar
entropy_max = 128
pct = min(pa.entropy / entropy_max, 1.0)
bar_colour = strength_colour(pa.strength)
st.markdown(
    f"<div style='margin:12px 0 4px'>"
    f"<div style='background:#111120;border-radius:4px;height:8px;overflow:hidden;"
    f"border:1px solid #333'>"
    f"<div style='background:{bar_colour};width:{pct*100:.1f}%;height:8px;"
    f"border-radius:4px;box-shadow:0 0 8px {bar_colour}'></div>"
    f"</div></div>",
    unsafe_allow_html=True,
)
st.caption(f"Entropy: `{pa.entropy:.2f}` / `{entropy_max}` bits shown on scale")

st.divider()


# ─────────────────────────────────────────────────────────────────────────────
# Tabs
# ─────────────────────────────────────────────────────────────────────────────

tab_analysis, tab_attacks, tab_numerical, tab_probability, tab_charts, tab_compare = \
    st.tabs(["🔬 Analysis", "⚔ Attacks", "🔢 Numerical Methods",
             "📊 Probability", "📈 Charts", "🆚 Compare"])


# ─────────────────────────────────────────────────────────────────────────────
# Tab 1: Password Analysis
# ─────────────────────────────────────────────────────────────────────────────

with tab_analysis:
    st.subheader("🔬 Password Analysis")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Character Classes")
        data = [
            ("Lowercase (a–z)",  bool_icon(pa.has_lower),  "26"),
            ("Uppercase (A–Z)",  bool_icon(pa.has_upper),  "26"),
            ("Digits (0–9)",     bool_icon(pa.has_digits), "10"),
            ("Symbols (!@#…)",   bool_icon(pa.has_symbols),"32"),
        ]
        st.markdown(
            "<table><thead><tr><th>Class</th><th>Present</th><th>Pool size</th></tr></thead>"
            "<tbody>" +
            "".join(f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>" for r in data) +
            "</tbody></table>",
            unsafe_allow_html=True,
        )

    with c2:
        st.markdown("#### Key Metrics")
        st.markdown(f"""
| Metric | Value |
|--------|-------|
| Password Length | `{pa.length}` chars |
| Charset Size | `{pa.charset_size}` |
| Total Combinations | `{format_combinations(combos)}` |
| Shannon Entropy | `{pa.entropy:.2f}` bits |
| Unique Char Ratio | `{pa.unique_ratio:.1%}` |
| Strength Rating | **{pa.strength}** |
""")

    with st.expander("📖 How Entropy is Calculated"):
        st.markdown(r"""
**Shannon Entropy Formula:**
$$H = L \times \log_2(N)$$

Where:
- $H$ = entropy in bits
- $L$ = password length
- $N$ = charset size (number of possible characters)

**Why it matters:** Every additional bit of entropy doubles the search space.
A password with 128 bits of entropy has $2^{128}$ combinations — computationally infeasible to brute-force.
""")


# ─────────────────────────────────────────────────────────────────────────────
# Tab 2: Attack Simulation
# ─────────────────────────────────────────────────────────────────────────────

with tab_attacks:
    st.subheader("⚔ Attack Simulation")
    st.caption(f"Speed: **{speed_name}** — `{gps:,.0f}` guesses/second")

    for key, icon, col_accent in [
        ("brute_force", "💥", "#ff6b6b"),
        ("dictionary",  "📖", "#00bfff"),
        ("hybrid",      "🔀", "#ffd700"),
    ]:
        r = attack_results[key]
        with st.expander(f"{icon} {r['attack']} Attack", expanded=True):
            c1, c2, c3 = st.columns(3)
            c1.metric("Combinations", r["combinations_fmt"])
            c2.metric("Avg. Crack Time", r["avg_time_human"])
            c3.metric("Worst-Case Time", r["time_human"])
            st.info(r.get("description", ""))

            if key == "dictionary":
                found = r.get("in_wordlist", False)
                if found:
                    st.error(
                        f"⚠ **Password found in dictionary!** Position {r['position']:,} "
                        f"of {r['wordlist_size']:,} words."
                    )
                else:
                    st.success(
                        f"✅ Password **not** in the sample wordlist "
                        f"({r['wordlist_size']:,} words checked)."
                    )


# ─────────────────────────────────────────────────────────────────────────────
# Tab 3: Numerical Methods
# ─────────────────────────────────────────────────────────────────────────────

with tab_numerical:
    st.subheader("🔢 Numerical Methods")

    # Newton-Raphson
    nr = num["newton_raphson"]
    with st.expander("① Newton-Raphson Method  (50% probability target)", expanded=True):
        st.markdown(r"""
**Goal:** Find $T^*$ such that $f(T) = P(T) - 0.50 = 0$

**Update rule:**
$$T_{n+1} = T_n - \frac{f(T_n)}{f'(T_n)},\quad f'(T) = \lambda e^{-\lambda T}$$
""")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Root T*",    format_time(nr["root"]))
        c2.metric("Analytical", format_time(nr["analytical"]))
        c3.metric("Iterations", nr["iterations"])
        c4.metric("Converged",  "✅ Yes" if nr["converged"] else "❌ No")

        if nr["history"]:
            st.markdown("**Convergence trace (first 10 steps):**")
            rows = [
                {"Iter": h[0], "T_n (s)": f"{h[1]:.6e}",
                 "f(T_n)": f"{h[2]:+.4e}", "|Error|": f"{h[3]:.3e}"}
                for h in nr["history"][:10]
            ]
            st.table(rows)

    # Numerical Integration
    integ = num["integration"]
    with st.expander("② Numerical Integration (Trapezoidal Rule)", expanded=True):
        st.markdown(r"""
**Formula:**
$$\int_0^{T_{0.99}} \lambda e^{-\lambda t}\,dt \;\approx\; \frac{h}{2}\bigl[f_0 + 2f_1 + \cdots + 2f_{n-1} + f_n\bigr]$$
""")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Numerical Integral", f"{integ['integral']:.8f}")
        c2.metric("Analytical CDF",     f"{integ['analytical']:.8f}")
        c3.metric("Absolute Error",     f"{integ['absolute_error']:.2e}")
        c4.metric("Relative Error",     f"{integ['relative_error']:.4f}%")
        st.caption(f"Steps: `{integ['n_steps']:,}`  |  Step size h: `{integ['step_size']:.4e}` s")

    # Iterative Bisection
    iters = num["iterative"]
    with st.expander("③ Iterative Bisection (Progressive Targets)", expanded=True):
        st.markdown(r"""
**Method:** Shrink bracket $[lo, hi]$ until $|hi - lo| < \text{tol}$, without needing the analytical inverse.
""")
        rows = []
        for r in iters:
            if "error" in r:
                continue
            rows.append({
                "Target"          : f"{int(r['target']*100)}%",
                "Bisection Result": format_time(r["time_found"]),
                "Analytical Ref"  : format_time(r["analytical"]),
                "Iterations"      : r["iterations"],
                "Converged"       : "✅" if r["converged"] else "❌",
            })
        st.table(rows)


# ─────────────────────────────────────────────────────────────────────────────
# Tab 4: Probability Milestones
# ─────────────────────────────────────────────────────────────────────────────

with tab_probability:
    st.subheader("📊 Probability Milestones")
    st.markdown(
        "Time required to reach each probability of successful cracking "
        "(computed via Newton-Raphson):"
    )

    milestone_rows = [
        {
            "Probability" : m["percent"],
            "Time (Human)": m["time_human"],
            "Time (s)"    : f"{m['time_seconds']:.4e}",
            "NR Iters"    : m["nr_iterations"],
            "Converged"   : "✅" if m["nr_converged"] else "❌",
        }
        for m in milestones
    ]
    st.table(milestone_rows)

    # Highlight 50% and 90%
    m50 = next((m for m in milestones if m["probability"] == 0.50), None)
    m90 = next((m for m in milestones if m["probability"] == 0.90), None)

    col1, col2 = st.columns(2)
    if m50:
        col1.success(f"**50% crack probability:** {m50['time_human']}")
    if m90:
        col2.warning(f"**90% crack probability:** {m90['time_human']}")

    with st.expander("📖 Model Explanation"):
        st.markdown(r"""
**Exponential (Poisson) Cracking Model**

Assumes the attacker makes guesses uniformly at random with rate $\lambda = \text{gps}/N$:
$$P(t) = 1 - e^{-\lambda t}$$

**Find time for probability p:**
$$T^* = \frac{-\ln(1-p)}{\lambda}$$

This is the **median** ($p=0.5$) and **90th percentile** ($p=0.9$) of the exponential distribution.
""")


# ─────────────────────────────────────────────────────────────────────────────
# Tab 5: Charts
# ─────────────────────────────────────────────────────────────────────────────

with tab_charts:
    st.subheader("📈 Visualizations")
    st.caption("All charts generated with matplotlib using a dark cyberpunk theme.")

    import tempfile

    def show_chart(path: str, caption: str):
        try:
            img_bytes = fig_to_image(path)
            st.image(img_bytes, caption=caption, use_container_width=True)
        except Exception as e:
            st.warning(f"Could not load chart: {e}")

    with st.spinner("Generating charts…"):
        try:
            p1 = plot_time_vs_probability(timeline, milestones,
                                          title=f"Time vs Probability — {pa.strength} Password")
            p2 = plot_length_vs_time(length_data, pa.length)
            p3 = plot_attack_comparison(attack_results)
            p4 = plot_newton_raphson_convergence(num["newton_raphson"])
            p5 = plot_pdf_curve(num["integration"], num["lambda"])
        except Exception as e:
            st.error(f"Chart error: {e}")
            st.stop()

    c1, c2 = st.columns(2)
    with c1:
        show_chart(p1, "Chart 1: Time vs Probability (CDF)")
    with c2:
        show_chart(p2, "Chart 2: Password Length vs Cracking Time")

    c1, c2 = st.columns(2)
    with c1:
        show_chart(p3, "Chart 3: Attack Method Comparison")
    with c2:
        show_chart(p4, "Chart 4: Newton-Raphson Convergence")

    show_chart(p5, "Chart 5: PDF and Trapezoidal Integration")


# ─────────────────────────────────────────────────────────────────────────────
# Tab 6: Compare Passwords
# ─────────────────────────────────────────────────────────────────────────────

with tab_compare:
    st.subheader("🆚 Password Comparison")

    extra_passwords = [p.strip() for p in compare_raw.splitlines() if p.strip()]
    all_passwords   = [password_input] + extra_passwords

    if len(all_passwords) < 2:
        st.info("Enter additional passwords in the sidebar to compare.")
    else:
        with st.spinner("Comparing…"):
            try:
                comp_data = compare_passwords(all_passwords, gps)
                p6        = plot_password_comparison(comp_data)
            except Exception as e:
                st.error(f"Comparison error: {e}")
                st.stop()

        rows = []
        for i, d in enumerate(comp_data):
            label  = "Your Password" if i == 0 else f"Password {i+1}"
            colour = strength_colour(d["strength"])
            rows.append({
                "Password"      : label,
                "Length"        : d["length"],
                "Charset"       : d["charset_size"],
                "Entropy (bits)": f"{d['entropy_bits']:.1f}",
                "Strength"      : d["strength"],
                "50% Crack Time": d["time_50pct"],
                "90% Crack Time": d["time_90pct"],
            })

        st.table(rows)
        st.caption("Password values are masked (never displayed).")

        try:
            img_bytes = fig_to_image(p6)
            st.image(img_bytes, caption="Password Strength Comparison",
                     use_container_width=True)
        except Exception as e:
            st.warning(f"Comparison chart unavailable: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# Footer
# ─────────────────────────────────────────────────────────────────────────────

st.divider()
st.markdown(
    "<div style='text-align:center;color:#555;font-size:0.8rem;font-family:monospace'>"
    "🔐 Password Cracking Time Predictor — Educational Simulation Tool — "
    "No real cracking performed"
    "</div>",
    unsafe_allow_html=True,
)
