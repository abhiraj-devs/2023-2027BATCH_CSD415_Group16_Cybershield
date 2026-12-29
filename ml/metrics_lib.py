"""
Standardized, auditable ML evaluation math — exact parity with scikit-learn definitions:
  - Rank/tie-aware roc_auc_score
  - Exact step-function average_precision_score + properly anchored PR curve [(recall=0, prec=1)...]
  - Classification metrics + MCC + Balanced Accuracy + Wilson 95% CIs
  - Probability calibration: Brier score, Log Loss, 10-bin ECE, reliability bins
  - Stratified bootstrap 95% CIs (fixed seed=42)
  - Threshold sweep & validation-only operating-point selection
  - Defanged error-analysis URL helper (safe plain text only)
"""

from __future__ import annotations

import math
import random
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> Tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def confusion_counts(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    threshold: float = 0.5,
) -> Dict[str, int]:
    tp = fp = tn = fn = 0
    for y, p in zip(y_true, y_prob):
        pred = 1 if p >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def classification_metrics(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    threshold: float = 0.5,
    include_wilson: bool = True,
) -> Dict[str, Any]:
    cm = confusion_counts(y_true, y_prob, threshold)
    tp, fp, tn, fn = cm["tp"], cm["fp"], cm["tn"], cm["fn"]
    total = tp + fp + tn + fn
    pos_actual = tp + fn
    neg_actual = tn + fp
    pos_pred = tp + fp

    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / pos_pred if pos_pred else 0.0
    recall = tp / pos_actual if pos_actual else 0.0
    specificity = tn / neg_actual if neg_actual else 0.0
    fpr = fp / neg_actual if neg_actual else 0.0
    fnr = fn / pos_actual if pos_actual else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    balanced_acc = 0.5 * (recall + specificity)

    mcc_denom = math.sqrt(float((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)))
    mcc = ((tp * tn - fp * fn) / mcc_denom) if mcc_denom > 0 else 0.0

    out: Dict[str, Any] = {
        "threshold": round(threshold, 4),
        "confusionMatrix": cm,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1Score": round(f1, 4),
        "specificity": round(specificity, 4),
        "falsePositiveRate": round(fpr, 4),
        "falseNegativeRate": round(fnr, 4),
        "balancedAccuracy": round(balanced_acc, 4),
        "mcc": round(mcc, 4),
        "totalSamples": total,
    }
    if include_wilson:
        out["confidenceIntervals"] = {
            "accuracy": list(wilson_ci(tp + tn, total)),
            "precision": list(wilson_ci(tp, pos_pred)),
            "recall": list(wilson_ci(tp, pos_actual)),
            "specificity": list(wilson_ci(tn, neg_actual)),
            "falsePositiveRate": list(wilson_ci(fp, neg_actual)),
            "falseNegativeRate": list(wilson_ci(fn, pos_actual)),
        }
    return out


def compute_roc_and_auc(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    max_curve_points: int = 85,
) -> Tuple[float, List[Dict[str, float]]]:
    """
    Exact tie-aware ROC curve and Wilcoxon-Mann-Whitney trapezoidal ROC-AUC
    (equivalent to sklearn.metrics.roc_auc_score).
    """
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5, [{"threshold": 1.0, "fpr": 0.0, "tpr": 0.0}, {"threshold": 0.0, "fpr": 1.0, "tpr": 1.0}]

    pairs = sorted(zip(y_prob, y_true), key=lambda x: x[0], reverse=True)
    full_points: List[Dict[str, float]] = [{"threshold": 1.01, "fpr": 0.0, "tpr": 0.0}]

    cum_tp = 0
    cum_fp = 0
    i = 0
    n = len(pairs)
    while i < n:
        score = pairs[i][0]
        while i < n and pairs[i][0] == score:
            if pairs[i][1] == 1:
                cum_tp += 1
            else:
                cum_fp += 1
            i += 1
        full_points.append({
            "threshold": round(float(score), 4),
            "fpr": round(cum_fp / n_neg, 6),
            "tpr": round(cum_tp / n_pos, 6),
        })

    if full_points[-1]["fpr"] < 1.0 or full_points[-1]["tpr"] < 1.0:
        full_points.append({"threshold": 0.0, "fpr": 1.0, "tpr": 1.0})

    auc = 0.0
    for k in range(1, len(full_points)):
        dx = full_points[k]["fpr"] - full_points[k - 1]["fpr"]
        avg_y = 0.5 * (full_points[k]["tpr"] + full_points[k - 1]["tpr"])
        auc += dx * avg_y
    auc = round(max(0.0, min(1.0, auc)), 4)

    # Compact representation keeping start, end, and evenly strided inflection points
    if len(full_points) <= max_curve_points:
        compact = [
            {"threshold": min(1.0, max(0.0, round(p["threshold"], 3))), "fpr": round(p["fpr"], 4), "tpr": round(p["tpr"], 4)}
            for p in full_points
        ]
    else:
        idxs = sorted({0, len(full_points) - 1} | {int(j * (len(full_points) - 1) / (max_curve_points - 1)) for j in range(max_curve_points)})
        compact = [
            {"threshold": min(1.0, max(0.0, round(full_points[j]["threshold"], 3))), "fpr": round(full_points[j]["fpr"], 4), "tpr": round(full_points[j]["tpr"], 4)}
            for j in idxs
        ]
    return auc, compact


def compute_pr_and_ap(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    max_curve_points: int = 85,
) -> Tuple[float, float, List[Dict[str, float]]]:
    """
    Exact step-function Average Precision (sklearn.metrics.average_precision_score)
    plus properly anchored (recall=0.0, precision=1.0) precision-recall curve & trapezoid PR-AUC.
    """
    n_pos = sum(1 for y in y_true if y == 1)
    if n_pos == 0:
        return 0.0, 0.0, [{"threshold": 1.0, "recall": 0.0, "precision": 1.0}]

    pairs = sorted(zip(y_prob, y_true), key=lambda x: x[0], reverse=True)
    # Anchored at (recall=0.0, precision=1.0)
    full_points: List[Dict[str, float]] = [{"threshold": 1.0, "recall": 0.0, "precision": 1.0}]

    cum_tp = 0
    cum_fp = 0
    prev_recall = 0.0
    ap = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        score = pairs[i][0]
        while i < n and pairs[i][0] == score:
            if pairs[i][1] == 1:
                cum_tp += 1
            else:
                cum_fp += 1
            i += 1
        recall = cum_tp / n_pos
        precision = cum_tp / (cum_tp + cum_fp) if (cum_tp + cum_fp) > 0 else 1.0
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        full_points.append({
            "threshold": round(float(score), 4),
            "recall": round(recall, 6),
            "precision": round(precision, 6),
        })

    # Trapezoidal PR-AUC along ascending recall (properly anchored at (0, 1))
    trap_auc = 0.0
    for k in range(1, len(full_points)):
        dx = full_points[k]["recall"] - full_points[k - 1]["recall"]
        avg_y = 0.5 * (full_points[k]["precision"] + full_points[k - 1]["precision"])
        trap_auc += dx * avg_y

    if len(full_points) <= max_curve_points:
        compact = [
            {"threshold": min(1.0, max(0.0, round(p["threshold"], 3))), "recall": round(p["recall"], 4), "precision": round(p["precision"], 4)}
            for p in full_points
        ]
    else:
        idxs = sorted({0, len(full_points) - 1} | {int(j * (len(full_points) - 1) / (max_curve_points - 1)) for j in range(max_curve_points)})
        compact = [
            {"threshold": min(1.0, max(0.0, round(full_points[j]["threshold"], 3))), "recall": round(full_points[j]["recall"], 4), "precision": round(full_points[j]["precision"], 4)}
            for j in idxs
        ]

    return round(max(0.0, min(1.0, ap)), 4), round(max(0.0, min(1.0, trap_auc)), 4), compact


def compute_calibration(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    n_bins: int = 10,
) -> Dict[str, Any]:
    n = len(y_true)
    if n == 0:
        return {"brierScore": 0.0, "logLoss": 0.0, "ece": 0.0, "bins": []}

    eps = 1e-15
    brier_sum = 0.0
    logloss_sum = 0.0
    bin_sums_p = [0.0] * n_bins
    bin_sums_y = [0] * n_bins
    bin_counts = [0] * n_bins

    for y, raw_p in zip(y_true, y_prob):
        p = max(0.0, min(1.0, float(raw_p)))
        brier_sum += (p - y) ** 2
        pc = max(eps, min(1.0 - eps, p))
        logloss_sum += -(y * math.log(pc) + (1 - y) * math.log(1.0 - pc))
        b = min(n_bins - 1, int(p * n_bins))
        bin_sums_p[b] += p
        bin_sums_y[b] += y
        bin_counts[b] += 1

    ece = 0.0
    bins: List[Dict[str, Any]] = []
    for b in range(n_bins):
        low = round(b / n_bins, 2)
        high = round((b + 1) / n_bins, 2)
        cnt = bin_counts[b]
        if cnt > 0:
            mean_p = bin_sums_p[b] / cnt
            obs_frac = bin_sums_y[b] / cnt
            ece += (cnt / n) * abs(obs_frac - mean_p)
            bins.append({
                "binLower": low,
                "binUpper": high,
                "midpoint": round((low + high) / 2, 2),
                "meanPredicted": round(mean_p, 4),
                "observedFraction": round(obs_frac, 4),
                "count": cnt,
            })
        else:
            bins.append({
                "binLower": low,
                "binUpper": high,
                "midpoint": round((low + high) / 2, 2),
                "meanPredicted": None,
                "observedFraction": None,
                "count": 0,
            })

    return {
        "brierScore": round(brier_sum / n, 4),
        "logLoss": round(logloss_sum / n, 4),
        "ece": round(ece, 4),
        "bins": bins,
    }


def stratified_bootstrap_ci(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    metric_fn: Callable[[List[int], List[float]], float],
    n_boot: int = 1000,
    seed: int = 42,
) -> List[float]:
    pos_idx = [i for i, y in enumerate(y_true) if y == 1]
    neg_idx = [i for i, y in enumerate(y_true) if y == 0]
    if not pos_idx or not neg_idx:
        val = round(float(metric_fn(list(y_true), list(y_prob))), 4)
        return [val, val]

    rng = random.Random(seed)
    vals: List[float] = []
    n_pos = len(pos_idx)
    n_neg = len(neg_idx)

    for _ in range(n_boot):
        s_pos = [pos_idx[rng.randrange(n_pos)] for _ in range(n_pos)]
        s_neg = [neg_idx[rng.randrange(n_neg)] for _ in range(n_neg)]
        chosen = s_pos + s_neg
        yb = [y_true[i] for i in chosen]
        pb = [y_prob[i] for i in chosen]
        vals.append(float(metric_fn(yb, pb)))

    vals.sort()
    lo_idx = max(0, int(0.025 * len(vals)))
    hi_idx = min(len(vals) - 1, int(0.975 * len(vals)))
    return [round(vals[lo_idx], 4), round(vals[hi_idx], 4)]


def compute_threshold_sweep(
    y_true: Sequence[int],
    y_prob: Sequence[float],
) -> List[Dict[str, Any]]:
    sweep: List[Dict[str, Any]] = []
    for step in range(5, 100, 5):
        thr = round(step / 100.0, 2)
        m = classification_metrics(y_true, y_prob, threshold=thr, include_wilson=False)
        sweep.append({
            "threshold": thr,
            "accuracy": m["accuracy"],
            "precision": m["precision"],
            "recall": m["recall"],
            "f1Score": m["f1Score"],
            "specificity": m["specificity"],
            "falsePositiveRate": m["falsePositiveRate"],
            "falseNegativeRate": m["falseNegativeRate"],
            "mcc": m["mcc"],
            "confusionMatrix": m["confusionMatrix"],
        })
    return sweep


def select_validation_operating_points(
    y_val: Sequence[int],
    p_val: Sequence[float],
) -> Dict[str, Any]:
    """
    Chooses thresholds strictly on out-of-fold validation predictions (no test peeking!):
      - default: 0.50
      - bestF1: threshold maximizing validation F1 (tie-break closest to 0.50)
      - lowFpr: lowest threshold keeping validation FPR <= 1.0% (or minimal FPR)
    """
    sweep = compute_threshold_sweep(y_val, p_val)
    best_f1_row = max(sweep, key=lambda r: (r["f1Score"], -abs(r["threshold"] - 0.50)))
    low_fpr_candidates = [r for r in sweep if r["falsePositiveRate"] <= 0.01 and r["recall"] > 0]
    if low_fpr_candidates:
        low_fpr_row = max(low_fpr_candidates, key=lambda r: (r["recall"], -r["threshold"]))
    else:
        low_fpr_row = min(sweep, key=lambda r: (r["falsePositiveRate"], -r["recall"]))

    return {
        "defaultThreshold": 0.50,
        "bestF1Threshold": best_f1_row["threshold"],
        "bestF1ValScore": best_f1_row["f1Score"],
        "lowFprThreshold": low_fpr_row["threshold"],
        "lowFprValFpr": low_fpr_row["falsePositiveRate"],
        "lowFprValRecall": low_fpr_row["recall"],
    }


def precision_at_prevalence(recall: float, fpr: float, prevalence: float = 0.01) -> float:
    """
    Bayes-adjusted Positive Predictive Value (Precision) at a realistic base rate pi:
      PPV(pi) = (pi * TPR) / (pi * TPR + (1 - pi) * FPR)
    """
    pi = max(0.0, min(1.0, float(prevalence)))
    tp_mass = pi * float(recall)
    fp_mass = (1.0 - pi) * float(fpr)
    denom = tp_mass + fp_mass
    if denom <= 0.0:
        return 0.0
    return tp_mass / denom


def prevalence_adjusted_metrics(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    threshold: float = 0.50,
    prevalence: float = 0.01,
    n_boot: int = 1000,
    seed: int = 42,
) -> Dict[str, Any]:
    m = classification_metrics(y_true, y_prob, threshold=threshold, include_wilson=False)
    recall = m["recall"]
    fpr = m["falsePositiveRate"]
    ppv = precision_at_prevalence(recall, fpr, prevalence=prevalence)

    def _ppv_fn(yb: List[int], pb: List[float]) -> float:
        bm = classification_metrics(yb, pb, threshold=threshold, include_wilson=False)
        return precision_at_prevalence(bm["recall"], bm["falsePositiveRate"], prevalence=prevalence)

    ppv_ci = stratified_bootstrap_ci(y_true, y_prob, _ppv_fn, n_boot=n_boot, seed=seed)
    return {
        "prevalence": round(float(prevalence), 4),
        "threshold": round(float(threshold), 4),
        "recall": round(float(recall), 4),
        "falsePositiveRate": round(float(fpr), 4),
        "estimatedPrecision": round(float(ppv), 4),
        "estimatedPrecisionCi": ppv_ci,
        "falsePositivesPer1000Benign": round(float(fpr) * 1000.0, 2),
        "truePositivesPer1000TotalAt1Pct": round(float(recall) * float(prevalence) * 1000.0, 2),
    }


def defang_url(raw_url: str) -> str:
    """
    Safely defangs URLs for plain-text analyst review (never clickable, no HTML).
    """
    s = (raw_url or "").strip()
    if not s:
        return ""
    s = s.replace("https://", "hxxps://").replace("http://", "hxxp://")
    s = s.replace("HTTPS://", "hxxps://").replace("HTTP://", "hxxp://")
    try:
        parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        host = parsed.netloc
        if host:
            defanged_host = host.replace(".", "[.]")
            idx = s.find(host)
            if idx >= 0:
                s = s[:idx] + defanged_host + s[idx + len(host):]
    except Exception:
        s = s.replace(".", "[.]")
    return s

