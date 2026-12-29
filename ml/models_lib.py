"""
Deterministic, dependency-free tabular classifiers & permutation importance engine
compatible with CyberShield's serialized 51-tree Random Forest JSON format:
  - DummyClassifier (Majority class baseline)
  - LogisticRegression (L2 regularized on standardized 15 features)
  - DecisionTreeClassifier (single CART Gini tree, O(N log N) presorted split scan)
  - RandomForestClassifier (51-tree bootstrap ensemble with OOB scoring & MDI importance)
  - GradientBoostedTrees (50 additive logistic Newton-step decision trees)
  - Held-out Permutation Importance (fixed seed, mean +/- std over n_repeats)
"""

from __future__ import annotations

import math
import random
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

FEATURE_NAMES: List[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_slash",
    "num_digits",
    "num_subdomains",
    "is_https",
    "has_ip_address",
    "is_shortened",
    "entropy",
    "keyword_count",
]


def _gini_from_counts(ones: int, n: int) -> float:
    if n <= 0:
        return 0.0
    p1 = ones / n
    p0 = 1.0 - p1
    return 1.0 - (p0 * p0 + p1 * p1)


def _fit_cart_tree(
    X: Sequence[Sequence[float]],
    y: Sequence[int],
    indices: List[int],
    depth: int,
    max_depth: int,
    min_samples_leaf: int,
    max_features: int,
    rng: random.Random,
    importance_gain: List[float],
    allowed_features: Optional[List[int]] = None,
) -> Dict[str, Any]:
    n = len(indices)
    ones = sum(y[i] for i in indices)
    prob = (ones / n) if n > 0 else 0.0

    if depth >= max_depth or n < 2 * min_samples_leaf or ones == 0 or ones == n:
        return {"leaf": True, "prob": round(prob, 6)}

    parent_gini = _gini_from_counts(ones, n)
    feat_pool = list(allowed_features) if allowed_features is not None else list(range(len(FEATURE_NAMES)))
    rng.shuffle(feat_pool)
    chosen_features = feat_pool[:max_features]

    best_gain = 0.0
    best_feature = -1
    best_threshold = 0.0

    for f_idx in chosen_features:
        # Presort once per feature -> O(n log n + n) instead of O(n^2)
        ordered = sorted(indices, key=lambda idx: X[idx][f_idx])
        left_n = 0
        left_ones = 0
        for pos in range(n - 1):
            idx = ordered[pos]
            left_n += 1
            left_ones += y[idx]
            val = X[idx][f_idx]
            next_val = X[ordered[pos + 1]][f_idx]
            if val == next_val:
                continue
            right_n = n - left_n
            if left_n < min_samples_leaf or right_n < min_samples_leaf:
                continue
            right_ones = ones - left_ones
            weighted_gini = (left_n / n) * _gini_from_counts(left_ones, left_n) + (right_n / n) * _gini_from_counts(right_ones, right_n)
            gain = parent_gini - weighted_gini
            if gain > best_gain:
                best_gain = gain
                best_feature = f_idx
                best_threshold = (val + next_val) * 0.5

    if best_feature == -1 or best_gain <= 1e-7:
        return {"leaf": True, "prob": round(prob, 6)}

    importance_gain[best_feature] += best_gain * n
    left_idx = [i for i in indices if X[i][best_feature] <= best_threshold]
    right_idx = [i for i in indices if X[i][best_feature] > best_threshold]
    if not left_idx or not right_idx:
        return {"leaf": True, "prob": round(prob, 6)}

    return {
        "leaf": False,
        "featureIdx": best_feature,
        "threshold": round(float(best_threshold), 6),
        "left": _fit_cart_tree(
            X, y, left_idx, depth + 1, max_depth, min_samples_leaf, max_features, rng, importance_gain, allowed_features
        ),
        "right": _fit_cart_tree(
            X, y, right_idx, depth + 1, max_depth, min_samples_leaf, max_features, rng, importance_gain, allowed_features
        ),
    }


def predict_tree(node: Dict[str, Any], vec: Sequence[float]) -> float:
    curr = node
    while not curr["leaf"]:
        if vec[curr["featureIdx"]] <= curr["threshold"]:
            curr = curr["left"]
        else:
            curr = curr["right"]
    return float(curr["prob"])


class RandomForestModel:
    def __init__(
        self,
        n_estimators: int = 51,
        max_depth: int = 8,
        min_samples_leaf: int = 2,
        seed: int = 42,
        exclude_features: Optional[Sequence[str]] = None,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.seed = seed
        self.exclude_features = set(exclude_features or [])
        self.trees: List[Dict[str, Any]] = []
        self.oob_accuracy: float = 0.0
        self.feature_importances: Dict[str, float] = {}

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "RandomForestModel":
        n = len(X)
        rng = random.Random(self.seed)
        allowed = [i for i, name in enumerate(FEATURE_NAMES) if name not in self.exclude_features]
        max_features = max(2, int(math.sqrt(len(allowed))))
        importance_gain = [0.0] * len(FEATURE_NAMES)

        self.trees = []
        oob_sum = [0.0] * n
        oob_cnt = [0] * n

        for _ in range(self.n_estimators):
            sample_indices = [rng.randrange(n) for _ in range(n)]
            in_bag = set(sample_indices)
            tree = _fit_cart_tree(
                X, y, sample_indices, 0, self.max_depth, self.min_samples_leaf, max_features, rng, importance_gain, allowed
            )
            self.trees.append(tree)
            for i in range(n):
                if i not in in_bag:
                    oob_sum[i] += predict_tree(tree, X[i])
                    oob_cnt[i] += 1

        oob_correct = 0
        oob_total = 0
        for i in range(n):
            if oob_cnt[i] > 0:
                pred = 1 if (oob_sum[i] / oob_cnt[i]) >= 0.5 else 0
                if pred == y[i]:
                    oob_correct += 1
                oob_total += 1
        self.oob_accuracy = round((oob_correct / oob_total), 4) if oob_total > 0 else 0.0

        total_imp = sum(importance_gain) or 1.0
        self.feature_importances = {
            name: round(importance_gain[i] / total_imp, 4) for i, name in enumerate(FEATURE_NAMES)
        }
        return self

    def predict_proba_one(self, vec: Sequence[float]) -> float:
        total = 0.0
        for tree in self.trees:
            total += predict_tree(tree, vec)
        return total / len(self.trees) if self.trees else 0.0

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        return [self.predict_proba_one(v) for v in X]


class DecisionTreeBaseline:
    def __init__(self, max_depth: int = 6, min_samples_leaf: int = 4, seed: int = 42) -> None:
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.seed = seed
        self.tree: Optional[Dict[str, Any]] = None

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "DecisionTreeBaseline":
        rng = random.Random(self.seed)
        imp = [0.0] * len(FEATURE_NAMES)
        self.tree = _fit_cart_tree(
            X, y, list(range(len(X))), 0, self.max_depth, self.min_samples_leaf, len(FEATURE_NAMES), rng, imp
        )
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        assert self.tree is not None
        return [predict_tree(self.tree, v) for v in X]


class DummyBaseline:
    def __init__(self) -> None:
        self.prior: float = 0.5

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "DummyBaseline":
        self.prior = (sum(y) / len(y)) if y else 0.5
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        return [self.prior] * len(X)


class LogisticRegressionBaseline:
    """Standardized L2-regularized Logistic Regression trained via deterministic full-batch Adam/GD."""

    def __init__(self, l2: float = 0.01, lr: float = 0.15, epochs: int = 300) -> None:
        self.l2 = l2
        self.lr = lr
        self.epochs = epochs
        self.means: List[float] = []
        self.stds: List[float] = []
        self.weights: List[float] = []
        self.bias: float = 0.0

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z >= 35.0:
            return 1.0 - 1e-15
        if z <= -35.0:
            return 1e-15
        return 1.0 / (1.0 + math.exp(-z))

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "LogisticRegressionBaseline":
        n = len(X)
        d = len(X[0])
        self.means = [sum(X[i][j] for i in range(n)) / n for j in range(d)]
        self.stds = []
        for j in range(d):
            var = sum((X[i][j] - self.means[j]) ** 2 for i in range(n)) / n
            self.stds.append(max(math.sqrt(var), 1e-6))

        Xs = [[(X[i][j] - self.means[j]) / self.stds[j] for j in range(d)] for i in range(n)]
        self.weights = [0.0] * d
        self.bias = 0.0

        # Adam state
        m_w = [0.0] * d
        v_w = [0.0] * d
        m_b = 0.0
        v_b = 0.0
        b1, b2, eps = 0.9, 0.999, 1e-8

        for t in range(1, self.epochs + 1):
            grad_w = [0.0] * d
            grad_b = 0.0
            for i in range(n):
                row = Xs[i]
                z = self.bias + sum(self.weights[j] * row[j] for j in range(d))
                err = self._sigmoid(z) - y[i]
                grad_b += err
                for j in range(d):
                    grad_w[j] += err * row[j]
            grad_b /= n
            for j in range(d):
                grad_w[j] = grad_w[j] / n + self.l2 * self.weights[j]

            lr_t = self.lr * (math.sqrt(1.0 - b2 ** t) / (1.0 - b1 ** t))
            m_b = b1 * m_b + (1.0 - b1) * grad_b
            v_b = b2 * v_b + (1.0 - b2) * (grad_b * grad_b)
            self.bias -= lr_t * m_b / (math.sqrt(v_b) + eps)

            for j in range(d):
                m_w[j] = b1 * m_w[j] + (1.0 - b1) * grad_w[j]
                v_w[j] = b2 * v_w[j] + (1.0 - b2) * (grad_w[j] * grad_w[j])
                self.weights[j] -= lr_t * m_w[j] / (math.sqrt(v_w[j]) + eps)

        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        d = len(self.weights)
        probs: List[float] = []
        for row in X:
            z = self.bias + sum(self.weights[j] * ((row[j] - self.means[j]) / self.stds[j]) for j in range(d))
            probs.append(self._sigmoid(z))
        return probs


class GradientBoostedTreesBaseline:
    """Logistic Gradient-Boosted Decision Trees (50 shallow trees, depth=3)."""

    def __init__(self, n_estimators: int = 50, max_depth: int = 3, lr: float = 0.12, reg_lambda: float = 1.0) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.lr = lr
        self.reg_lambda = reg_lambda
        self.init_score: float = 0.0
        self.trees: List[Dict[str, Any]] = []
        self.feature_importances: Dict[str, float] = {}

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z >= 35.0:
            return 1.0 - 1e-15
        if z <= -35.0:
            return 1e-15
        return 1.0 / (1.0 + math.exp(-z))

    def _fit_reg_tree(
        self,
        X: Sequence[Sequence[float]],
        g: Sequence[float],
        h: Sequence[float],
        indices: List[int],
        depth: int,
        gain_acc: List[float],
    ) -> Dict[str, Any]:
        n = len(indices)
        sum_g = sum(g[i] for i in indices)
        sum_h = sum(h[i] for i in indices)
        leaf_val = sum_g / (sum_h + self.reg_lambda)

        if depth >= self.max_depth or n < 8 or sum_h <= 1e-8:
            return {"leaf": True, "val": round(float(leaf_val), 8)}

        parent_score = (sum_g * sum_g) / (sum_h + self.reg_lambda)
        best_gain = 0.0
        best_feature = -1
        best_threshold = 0.0

        for f_idx in range(len(FEATURE_NAMES)):
            ordered = sorted(indices, key=lambda idx: X[idx][f_idx])
            lg = 0.0
            lh = 0.0
            for pos in range(n - 1):
                idx = ordered[pos]
                lg += g[idx]
                lh += h[idx]
                val = X[idx][f_idx]
                next_val = X[ordered[pos + 1]][f_idx]
                if val == next_val:
                    continue
                if pos + 1 < 4 or (n - pos - 1) < 4:
                    continue
                rg = sum_g - lg
                rh = sum_h - lh
                gain = (lg * lg) / (lh + self.reg_lambda) + (rg * rg) / (rh + self.reg_lambda) - parent_score
                if gain > best_gain:
                    best_gain = gain
                    best_feature = f_idx
                    best_threshold = (val + next_val) * 0.5

        if best_feature == -1 or best_gain <= 1e-6:
            return {"leaf": True, "val": round(float(leaf_val), 8)}

        gain_acc[best_feature] += best_gain
        left_idx = [i for i in indices if X[i][best_feature] <= best_threshold]
        right_idx = [i for i in indices if X[i][best_feature] > best_threshold]
        if not left_idx or not right_idx:
            return {"leaf": True, "val": round(float(leaf_val), 8)}

        return {
            "leaf": False,
            "featureIdx": best_feature,
            "threshold": round(float(best_threshold), 6),
            "left": self._fit_reg_tree(X, g, h, left_idx, depth + 1, gain_acc),
            "right": self._fit_reg_tree(X, g, h, right_idx, depth + 1, gain_acc),
        }

    @staticmethod
    def _predict_reg_tree(node: Dict[str, Any], vec: Sequence[float]) -> float:
        curr = node
        while not curr["leaf"]:
            curr = curr["left"] if vec[curr["featureIdx"]] <= curr["threshold"] else curr["right"]
        return float(curr["val"])

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "GradientBoostedTreesBaseline":
        n = len(X)
        pos_rate = max(1e-4, min(1.0 - 1e-4, sum(y) / n))
        self.init_score = round(math.log(pos_rate / (1.0 - pos_rate)), 8)
        raw_preds = [self.init_score] * n
        self.trees = []
        all_idx = list(range(n))
        gain_acc = [0.0] * len(FEATURE_NAMES)

        for _ in range(self.n_estimators):
            probs = [self._sigmoid(z) for z in raw_preds]
            g = [y[i] - probs[i] for i in range(n)]
            h = [max(1e-6, probs[i] * (1.0 - probs[i])) for i in range(n)]
            tree = self._fit_reg_tree(X, g, h, all_idx, 0, gain_acc)
            self.trees.append(tree)
            for i in range(n):
                raw_preds[i] += self.lr * self._predict_reg_tree(tree, X[i])

        total_gain = sum(gain_acc) or 1.0
        self.feature_importances = {
            name: round(gain_acc[i] / total_gain, 4) for i, name in enumerate(FEATURE_NAMES)
        }
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        out: List[float] = []
        for vec in X:
            z = self.init_score
            for tree in self.trees:
                z += self.lr * self._predict_reg_tree(tree, vec)
            out.append(self._sigmoid(z))
        return out


def compute_permutation_importance(
    predict_fn: Callable[[Sequence[Sequence[float]]], List[float]],
    X_test: Sequence[Sequence[float]],
    y_test: Sequence[int],
    score_fn: Callable[[Sequence[int], Sequence[float]], float],
    n_repeats: int = 10,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """
    Computes permutation importance on the held-out test set:
    drop in scoring metric (e.g. Average Precision / PR-AUC) when column j is shuffled.
    """
    baseline_probs = predict_fn(X_test)
    baseline_score = score_fn(y_test, baseline_probs)
    rng = random.Random(seed)
    n = len(X_test)
    results: List[Dict[str, Any]] = []

    for f_idx, fname in enumerate(FEATURE_NAMES):
        col_vals = [row[f_idx] for row in X_test]
        drops: List[float] = []
        for _ in range(n_repeats):
            perm_col = list(col_vals)
            rng.shuffle(perm_col)
            X_perm = [list(row) for row in X_test]
            for i in range(n):
                X_perm[i][f_idx] = perm_col[i]
            perm_score = score_fn(y_test, predict_fn(X_perm))
            drops.append(baseline_score - perm_score)

        mean_drop = sum(drops) / len(drops)
        var = sum((d - mean_drop) ** 2 for d in drops) / len(drops)
        results.append({
            "feature": fname,
            "importanceMean": round(mean_drop, 4),
            "importanceStd": round(math.sqrt(var), 4),
        })

    # Normalize positive importance shares while keeping raw AP drop & std visible
    pos_total = sum(max(0.0, r["importanceMean"]) for r in results) or 1.0
    for r in results:
        r["importanceShare"] = round(max(0.0, r["importanceMean"]) / pos_total, 4)

    results.sort(key=lambda r: r["importanceMean"], reverse=True)
    return results
