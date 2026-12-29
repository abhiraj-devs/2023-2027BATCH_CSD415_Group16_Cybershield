# CyberShield AI — Reproducible Phishing ML Pipeline

Zero-cost, deterministic offline training, domain-disjoint evaluation, calibration, baseline comparison, and Python-vs-TypeScript parity verification for the 15-feature lexical URL classifier.

## Pipeline Overview

1. **`ml/psl.py`** — Dependency-free Mozilla Public Suffix List (`eTLD+1`) extractor and URL canonicalizer (handles multi-label ccTLDs like `.co.uk`, `.co.in`, `.gov.in`, cloud tenant suffixes like `.pages.dev` / `.blogspot.com`, wildcard/exception rules, and IPv4/IPv6 hosts).
2. **`ml/build_dataset.py`** — Builds a balanced, deduplicated, leakage-free benchmark dataset (`ml/artifacts/benchmark_dataset.json` + `ml/artifacts/dataset_manifest.json`) grouped strictly by `eTLD+1`:
   - **Phishing URLs (`label = 1`)**: Public feed snapshots (OpenPhish, PhishTank, PhishStats) capped per `eTLD+1` domain and preserving both `http://` and modern `https://` phishing URLs. Strictly offline parsing (never visits target URLs).
   - **Benign URLs (`label = 0`)**: Tranco Top-1M ranked domains **disjoint from all phishing `eTLD+1` domains**, augmented with realistic **benign hard negatives** (deep docs paths, OAuth/account queries, hyphens, subdomains, mixed `http://` and `https://`) so models cannot cheat on `is_https` or raw URL length alone.
   - **Splitting**: Domain-disjoint held-out test split (25% of `eTLD+1` groups) + 5-fold `StratifiedGroupKFold` (grouped by `eTLD+1`) on the training partition. Assertions guarantee **0 exact URL overlap** and **0 `eTLD+1` domain overlap**.
3. **`ml/metrics_lib.py`** — Exact rank/tie-aware ROC-AUC, Average Precision (`PR-AUC`), properly anchored `Precision-Recall` (`(recall=0, precision=1)`), `MCC`, `Brier Score`, `Log Loss`, 10-bin `ECE` + calibration reliability curve, Wilson 95% CIs, stratified bootstrap 95% CIs (1,000 resamples, seed=42), and `0.05..0.95` threshold sweep.
4. **`ml/models_lib.py` & `ml/evaluate_models.py`** — Runs 5-fold `StratifiedGroupKFold` CV + held-out evaluation across:
   - `DummyClassifier` (majority chance baseline)
   - `LogisticRegression` (L2-regularized standardized features)
   - `DecisionTreeClassifier` (`max_depth=6`)
   - `RandomForestClassifier` (CyberShield active 51-tree RF, plus **`no is_https` ablation**)
   - `GradientBoostedTrees` (50 boosted shallow trees)
   Computes **Permutation Importance** (held-out test, 10 repeats) alongside **Gini/MDI Importance**, warm-batch `p50`/`p95` inference latency, defanged FP/FN/low-margin error analysis, and exports `ml/artifacts/eval_report.json` + `ml/artifacts/phishing_rf_model.json`.

## Usage

```bash
# Refresh dataset from public feeds (or supply --phish-csv / --benign-csv for airgapped CSVs)
python3 ml/build_dataset.py --fetch-public --target-size 2400

# Train active 51-tree RF + baselines, run 5-fold StratifiedGroupKFold CV & parity checks
python3 ml/evaluate_models.py

# Run unit tests (metric invariants, eTLD+1 disjointness, parity, drift gate)
python3 -m unittest discover -s tests -p "*.test.py" -v
```
