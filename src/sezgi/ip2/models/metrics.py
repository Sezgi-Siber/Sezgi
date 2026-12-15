"""Binary and 9-class multiclass evaluation metrics enforcing D-IP2-4 Heartbleed policy."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)


def compute_ece(y_true_bin: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    """Expected Calibration Error (ECE) with uniform probability bins."""
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true_bin)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        cnt = int(mask.sum())
        if cnt > 0:
            acc = float(y_true_bin[mask].mean())
            conf = float(y_prob[mask].mean())
            ece += (cnt / n) * abs(acc - conf)
    return float(ece)


def compute_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob_pos: np.ndarray,
) -> dict[str, Any]:
    """Compute binary NIDS metrics: macro-F1, weighted-F1, FPR, FNR, AUROC, AUPRC, Brier, ECE."""
    y_t = np.asarray(y_true, dtype=int)
    y_p = np.asarray(y_pred, dtype=int)
    p_pos = np.clip(np.asarray(y_prob_pos, dtype=np.float64), 0.0, 1.0)

    cm = confusion_matrix(y_t, y_p, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    macro_f1 = float(f1_score(y_t, y_p, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_t, y_p, average="weighted", zero_division=0))

    has_both = len(np.unique(y_t)) == 2
    auroc = float(roc_auc_score(y_t, p_pos)) if has_both else float("nan")
    auprc = float(average_precision_score(y_t, p_pos)) if has_both else float("nan")
    brier = float(brier_score_loss(y_t, p_pos))
    ece = compute_ece(y_t, p_pos)

    return {
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "fpr": fpr,
        "fnr": fnr,
        "auroc": auroc,
        "auprc": auprc,
        "brier": brier,
        "ece": ece,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "confusion_matrix": cm.tolist(),
    }


def compute_multiclass_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    class_names: Sequence[str],
    zero_test_support_classes: Sequence[str] = ("Heartbleed",),
) -> dict[str, Any]:
    """Compute multiclass metrics enforcing D-IP2-4: macro_f1_supported (primary) + macro_f1_all9 + weighted_f1."""
    y_t = np.asarray(y_true, dtype=int)
    y_p = np.asarray(y_pred, dtype=int)
    probs = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    n_classes = len(class_names)
    labels = list(range(n_classes))

    prec, rec, f1s, sup = precision_recall_fscore_support(
        y_t, y_p, labels=labels, zero_division=0
    )
    cm = confusion_matrix(y_t, y_p, labels=labels)

    supported_indices = [i for i, s in enumerate(sup) if int(s) > 0]
    macro_f1_supported = (
        float(np.mean([f1s[i] for i in supported_indices])) if supported_indices else 0.0
    )
    # Fixed all-class macro-F1 (zero_division=0 explicitly documented; NOT real Heartbleed performance)
    macro_f1_all9 = float(np.mean(f1s))
    weighted_f1 = float(f1_score(y_t, y_p, labels=labels, average="weighted", zero_division=0))

    # Multiclass Brier & top-class confidence ECE
    y_onehot = np.zeros((len(y_t), n_classes), dtype=np.float64)
    y_onehot[np.arange(len(y_t)), y_t] = 1.0
    brier_mc = float(np.mean(np.sum((probs - y_onehot) ** 2, axis=1)))
    conf = np.max(probs, axis=1)
    correct = (y_p == y_t).astype(int)
    ece_mc = compute_ece(correct, conf)

    per_class: dict[str, dict[str, Any]] = {}
    zero_set = set(zero_test_support_classes)
    for i, name in enumerate(class_names):
        s_val = int(sup[i])
        is_zero = s_val == 0
        per_class[str(name)] = {
            "precision": float(prec[i]),
            "recall": float(rec[i]),
            "f1": float(f1s[i]),
            "support": s_val,
            "zero_test_support": is_zero,
            "declared_zero_test_support": str(name) in zero_set,
            "performance_status": (
                "unmeasurable_zero_test_support" if is_zero else "measured"
            ),
        }

    return {
        "macro_f1_supported": macro_f1_supported,
        "macro_f1_all9": macro_f1_all9,
        "weighted_f1": weighted_f1,
        "supported_class_count": len(supported_indices),
        "total_class_count": n_classes,
        "brier_multiclass": brier_mc,
        "ece": ece_mc,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "macro_f1_all9_policy_note": (
            "Zero-support classes (e.g. Heartbleed) receive F1=0.0 via zero_division=0; "
            "this is a fixed-class arithmetic convention, NOT a measured class performance."
        ),
    }
