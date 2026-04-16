# 🔐 Password Cracking Time Predictor

> **Educational simulation tool** – Estimates how long it would take to crack a
> password using mathematical modelling and numerical methods.
> **No real cracking is performed.**

---

## 📁 Project Structure

```
password-cracking-predictor/
│
├── main.py              # CLI entry point
├── app.py               # Streamlit web UI
├── analyzer.py          # Password analysis (entropy, charset, strength)
├── attacks.py           # Attack simulations (Brute Force, Dictionary, Hybrid)
├── numerical_methods.py # Newton-Raphson, Trapezoidal Integration, Bisection
├── probability.py       # Probability model (Poisson CDF/PDF, milestones)
├── visualization.py     # Matplotlib chart generation (6 chart types)
├── utils.py             # Helpers: time formatting, colours, strength rating
├── wordlist.txt         # Sample dictionary (~150 common passwords)
├── requirements.txt     # Python dependencies
└── README.md            # This file
```

---

## 🚀 Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the CLI

```bash
# Interactive (prompts for password and speed)
python main.py

# Non-interactive
python main.py --password "Hello@123" --speed "Offline GPU Attack (mid)"

# Custom speed
python main.py --password "mypassword" --speed custom --custom-speed 5000000000

# Compare multiple passwords
python main.py --password "weak" --compare "Str0ng!Pass" "Ultra$ecure#2024"

# Skip graph generation
python main.py --password "test" --no-graphs

# List available speed presets
python main.py --list-speeds
```

### 3. Run the Streamlit UI

```bash
streamlit run app.py
```

Then open **http://localhost:8501** in your browser.

---

## ⚙ Functional Modules

### `analyzer.py` — Password Analyzer
- Detects lowercase, uppercase, digits, symbols
- Computes charset size and Shannon entropy: `H = L × log₂(N)`
- Returns strength rating: *Very Weak → Very Strong*

### `attacks.py` — Attack Simulation
| Attack | Description |
|--------|-------------|
| **Brute Force** | Tries all `charset^length` combinations |
| **Dictionary** | Checks a wordlist of ~150 common passwords |
| **Hybrid** | Dictionary words + brute-force suffixes up to 4 chars |

### `numerical_methods.py` — Numerical Methods
Three methods implemented from scratch:

1. **Newton-Raphson** — Root-finding to solve `P(T) = p*`
   ```
   T_{n+1} = T_n - f(T_n) / f'(T_n)
   ```
2. **Trapezoidal Integration** — Numerically integrates the PDF:
   ```
   ∫₀ᵀ λe^{-λt} dt ≈ (h/2)[f₀ + 2f₁ + … + fₙ]
   ```
3. **Iterative Bisection** — Bracket shrinking to find T* without analytical inversion

### `probability.py` — Probability Model
Uses the **exponential (Poisson) CDF**:
```
P(t) = 1 − exp(−λ · t)      where λ = gps / total_combinations
```
- Reports "time to reach 50% / 90% / 99% probability"
- Generates timeline data for plotting
- Supports password length sensitivity analysis

### `visualization.py` — Charts
Six matplotlib charts with dark cyberpunk theme:
1. `chart_time_vs_probability.png`  — CDF curve with milestone markers
2. `chart_length_vs_time.png`       — Bar chart: length vs crack time
3. `chart_attack_comparison.png`    — Horizontal bars: attack methods
4. `chart_newton_raphson.png`       — Convergence plots (2 panels)
5. `chart_pdf_integration.png`      — PDF with shaded integrated area
6. `chart_comparison.png`           — Multi-password grouped bar chart

---

## 🌡 Speed Presets

| Preset | Guesses / Second |
|--------|-----------------|
| Online Attack (throttled) | 1,000 |
| Online Attack (no throttle) | 100,000 |
| Offline CPU Attack | 1,000,000 |
| Offline GPU Attack (mid) | 1,000,000,000 |
| Offline GPU Attack (high) | 100,000,000,000 |
| Supercomputer / Cluster | 1,000,000,000,000 |

---

## 📊 Example Output

```
Password: "Hello@123"  (9 chars, all 4 classes → 94 charset)
Entropy : 59.08 bits
Strength: Moderate

Attack Results (Offline GPU mid – 1B gps):
  Brute Force  → 1.17 × 10^17 combos → avg: 58.73 days
  Dictionary   → NOT in wordlist
  Hybrid       → 5.96 × 10^07 combos → avg: 0.03 seconds

Probability Milestones:
   10%  → 6.20 days
   50%  → 40.63 days
   90%  → 93.78 days
   99%  → 135.57 days
```

---

## 🧮 Mathematical Background

### Entropy
```
H = L × log₂(N)
```
Every extra bit of entropy doubles the search space.

### Brute-Force Combinations
```
C = N^L
Time = C / guesses_per_second
```

### Poisson CDF (cracking probability)
```
P(t) = 1 − exp(−λ · t)    λ = gps / C
```

### Newton-Raphson Step
```
f(T)  = P(T) − p* = 1 − exp(−λT) − p*
f'(T) = λ exp(−λT)
T_{n+1} = T_n − f(T_n) / f'(T_n)
```

### Trapezoidal Rule
```
∫_a^b f(x)dx ≈ h/2 · [f(a) + 2f(x₁) + … + 2f(x_{n-1}) + f(b)]
```

---

## 🚫 Restrictions

- Does **NOT** implement real password cracking
- Does **NOT** use any unethical or illegal methods
- Passwords are **never stored, logged, or transmitted**
- This is strictly a **simulation and educational tool**

---

## 📦 Dependencies

| Library | Purpose |
|---------|---------|
| `numpy` | Array operations for chart data |
| `matplotlib` | Chart generation |
| `streamlit` | Web UI (optional) |
| `math` | Core mathematical functions (stdlib) |
| `string` | Character set definitions (stdlib) |

---

*🔐 Stay safe. Use strong, unique passwords and a password manager.*
