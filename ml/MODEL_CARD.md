# CyberShield AI URL Phishing Classifier — Model Card (`cybershield-ml-v3.0`)

## 1. Model Overview & Selection
- **Active Model:** `RandomForestClassifier` (51 trees, max depth 8, `selectedThreshold = 0.50`)
- **Selection Rule:** Selected strictly on **5-fold `StratifiedGroupKFold` (`eTLD+1`-grouped) Cross-Validation** on the training set (`n = 1,800`, 900 phishing / 900 benign) without touching any holdout or external test set:
  - `RandomForestClassifier (51 trees)`: **CV F1 = `0.9071 ± 0.0076`**, CV PR-AUC = `0.9702` (**Selected**)
  - `GradientBoostedTrees (50 trees)`: CV F1 = `0.9062 ± 0.0096`
  - `DecisionTreeClassifier (depth=6)`: CV F1 = `0.8848 ± 0.0258`
  - `LogisticRegression (L2 Scaled, fold-only scaler)`: CV F1 = `0.8093 ± 0.0149`
  - `DummyClassifier (Majority)`: CV F1 = `0.6667 ± 0.0000`
- **Features (15 Canonical Lexical/Structural Signals):** Exact offline parity between `/python/features.py` (`extract_url_features`) and `/server/services/localMlModel.ts` (`extractUrlFeatures`), covering URL/domain/path/query lengths, dot/hyphen/`@`/slash/digit counts, subdomain depth, `is_https`, `has_ip_address`, `is_shortened`, Shannon entropy, and `keyword_count`. Never resolves DNS or visits URLs.
- **Intended Use:** Offline real-time URL risk scoring in `/api/phishing/analyze`, `/api/email/analyze` (`server/services/emailAnalyzer.ts`), and drop-in FastAPI patch (`ml/email_analyzer_patch.py`).

## 2. Dataset Provenance, Cleaning & Leakage Controls
- **Primary Train + Fresh Holdout (`benchmark_dataset.json`, `n = 2,400`, balanced 1,200/1,200):**
  - **Phishing:** PhishTank Verified Online CSV (`https://data.phishtank.com/data/online-valid.csv`, snapshot `2026-12-29T18:04:19Z`, PhishTank ToS free non-commercial data).
  - **Benign:** Tranco Top-1M Domain Ranking (`https://tranco-list.eu/top-1m.csv.zip`, snapshot `2026-12-29T18:04:22Z`, Pochat et al. NDSS 2019 research license) paired with realistic navigation + 15% auth/support templates.
- **External Newer-Source Evaluation (`external_test_dataset.json`, `n = 792`, balanced 396/396):**
  - **Phishing:** OpenPhish Live Community Feed (`https://openphish.com/feed.txt`, snapshot `2026-12-29T18:41:37Z`, non-commercial feed) + PhishStats Public API (`https://phishstats.info:2096/api/phishing`, latest record `2025-11-23T00:03:46Z`).
  - **Benign:** Majestic Million (`https://downloads.majestic.com/majestic_million.csv`, `Last-Modified: 2026-12-29 06:00:22 GMT`, **CC BY 3.0**) using separate URL templates never seen in training.
- **Deduplication & Conflict Removal:** Removed 75 intra-class duplicates & 31 cross-class domain conflicts in Train/Holdout, plus 112 duplicates & 13 domain conflicts in External.
- **Zero Domain Overlap:** Enforced 0 exact-URL and 0 `eTLD+1` overlap across **Train**, **Fresh Holdout (`n=600`)**, **Quarantined Seen `v2` Test (`n=601`, `ml/data/seen_v2_benchmark.json`)**, and **External Newer-Source (`n=792`)**.

## 3. Before vs. After Benchmark Comparison

| Metric | BEFORE (`v2.0` Seen Test, `n=601`) | AFTER (`v3.0` Fresh Holdout, `n=600`) | AFTER (`v3.0` External Newer-Source, `n=792`) |
| --- | ---: | ---: | ---: |
| **Accuracy** | 0.9434 | **0.9117** (95% CI: 0.886–0.932) | **0.8346** (95% CI: 0.807–0.859) |
| **Precision** | 0.9751 | **0.9244** (95% CI: 0.888–0.950) | **0.7755** (95% CI: 0.736–0.811) |
| **Recall** | 0.9103 | **0.8967** (95% CI: 0.857–0.926) | **0.9419** (95% CI: 0.914–0.961) |
| **F1-Score** | 0.9416 | **0.9103** (95% CI: 0.885–0.933) | **0.8506** (95% CI: 0.825–0.875) |
| **FPR** | 0.0233 | **0.0733** (95% CI: 0.049–0.109) | **0.2727** (95% CI: 0.231–0.319) |
| **ROC-AUC** | 0.9914 | **0.9644** (95% CI: 0.949–0.978) | **0.9574** (95% CI: 0.942–0.971) |
| **PR-AUC (AP)** | 0.9913 | **0.9699** (95% CI: 0.954–0.982) | **0.9649** (95% CI: 0.951–0.976) |
| **Brier Score** | 0.0424 | **0.0718** (ECE: 0.0391) | **0.1131** (ECE: 0.1283) |
| **Confusion Matrix (TP/FP/TN/FN)** | 274 / 7 / 293 / 27 | **269 / 22 / 278 / 31** | **373 / 108 / 288 / 23** |
| **Est. Precision @ 1% Prevalence** | — | **0.1100** (Low-FPR `τ=0.90`: **0.3567**) | **0.0337** (Low-FPR `τ=0.85`: **0.1607**) |

## 4. Shortcut & Bias Audit Summary
- **HTTPS Balance:** Train HTTPS share is `82.11%` phishing vs `84.00%` benign; Holdout HTTPS share is `82.00%` vs `84.00%` (`2.0%` gap vs `31.8%` in `v2.0`).
- **Single-Feature Shortcut Check (Holdout ROC-AUC):** `is_https = 0.510`, `keyword_count = 0.513`, `path_length = 0.653`, `url_length = 0.751`, `domain_length = 0.853`.
- **No-HTTPS Ablation:** Dropping `is_https` changes Random Forest CV F1 by only `0.0078` (`0.9071 -> 0.8993`) and Holdout F1 by `0.0006` (`0.9103 -> 0.9097`).
- **Distribution Shift & Low-Prevalence Caveat:** At 1% real-world phishing base rate (`99:1` benign:phish), balanced-test FPR directly drives false-positive alert fatigue (`7.33%` FPR yields `11.0%` PPV; raising the operating threshold to the CV low-FPR preset `0.90` boosts Holdout 1% PPV to `35.7%`). External testing on Majestic Million + OpenPhish/PhishStats preserves `0.9574` ROC-AUC / `0.9419` Recall, while higher FPR (`27.3%`) highlights domain-template shift in lexical-only features—motivating pairing ML scores with DNS/SPF/DKIM/DMARC rules in email triage.

## 5. Reproducibility
Run the entire dataset build, conflict cleaning, CV model/threshold selection, bias audit, external evaluation, parity vectors, and LaTeX/CSV/JSON report generation from `/app/applet`:
```bash
python3 ml/build_dataset.py --target-size 2400 --seed 42
python3 ml/evaluate_models.py
```
