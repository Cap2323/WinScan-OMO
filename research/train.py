"""Train only on train; freeze the threshold on validation before opening test."""

import os

for k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(k, "2")
import csv, hashlib, json, time, platform
from pathlib import Path
import numpy as np
import lightgbm as lgb
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    roc_curve,
    precision_recall_curve,
)
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "research/data"
OUT = ROOT / "research/results"
OUT.mkdir(parents=True, exist_ok=True)


def load(name):
    manifest = json.loads((DATA / "manifest.json").read_text())
    p = DATA / (name + ".npz")
    if hashlib.sha256(p.read_bytes()).hexdigest() != manifest["splits"][name]["sha256"]:
        raise ValueError("dataset checksum mismatch")
    return np.load(p, allow_pickle=False)


def wilson(k, n):
    z = 1.959963984540054
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    d = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return [max(0, c - d), min(1, c + d)]


def metrics(y, p, t):
    pred = p >= t
    tn, fp, fn, tp = map(int, confusion_matrix(y, pred, labels=[0, 1]).ravel())
    return {
        "n": len(y),
        "threshold": t,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, p)),
        "average_precision": float(average_precision_score(y, p)),
        "fpr": fp / (fp + tn),
        "fpr_wilson_95": wilson(fp, fp + tn),
        "recall_wilson_95": wilson(tp, tp + fn),
    }


def main():
    train = load("train")
    val = load("validation")
    params = dict(
        objective="binary",
        n_estimators=240,
        learning_rate=0.05,
        num_leaves=31,
        min_child_samples=30,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        random_state=20261211,
        n_jobs=2,
        deterministic=True,
        force_col_wise=True,
        verbosity=-1,
    )
    start = time.perf_counter()
    model = lgb.LGBMClassifier(**params)
    model.fit(train["X"], train["y"])
    train_seconds = time.perf_counter() - start
    modelpath = ROOT / "models/WinScan_PE.model"
    model.booster_.save_model(str(modelpath))
    scores = model.predict_proba(val["X"])[:, 1]
    candidates = np.unique(np.r_[scores, 0.5, np.nextafter(float(max(scores)), 1.0)])
    candidates = candidates[(candidates > 0) & (candidates < 1)]
    choices = []
    for threshold in candidates:
        pred = scores >= threshold
        fpr = float(np.mean(pred[val["y"] == 0]))
        recall = float(np.mean(pred[val["y"] == 1]))
        if fpr <= 0.01:
            choices.append((recall, -fpr, float(threshold)))
    if not choices:
        raise ValueError("no threshold meets validation FPR target")
    threshold = max(choices)[2]
    frozen = {
        "model": "models/WinScan_PE.model",
        "sha256": hashlib.sha256(modelpath.read_bytes()).hexdigest(),
        "threshold": threshold,
        "feature_count": 2568,
        "selection": "maximize validation recall subject to empirical validation FPR <= 0.01; ties: lower FPR then higher threshold",
        "validation": metrics(val["y"], scores, threshold),
        "parameters": params,
        "train_seconds": train_seconds,
        "python": platform.python_version(),
        "lightgbm": lgb.__version__,
    }
    (ROOT / "models/active.json").write_text(
        json.dumps(frozen, indent=2), encoding="utf-8"
    )
    # The model and threshold are now saved. Test has not been loaded above.
    test = load("test")
    p = model.predict_proba(test["X"])[:, 1]
    baseline = lgb.Booster(model_file=str(ROOT / "models/EMBER2024_PE.model"))
    bp = baseline.predict(test["X"], num_threads=2)
    result = {
        "own_validation": frozen["validation"],
        "own_test": metrics(test["y"], p, threshold),
        "author_baseline_test": metrics(test["y"], bp, 0.5),
        "notes": [
            "Metrics apply to this bounded balanced convenience sample only.",
            "Average precision is reported; it is not trapezoidal PR-AUC.",
            "Baseline was trained by EMBER authors on the full training corpus.",
            "Validation is used for threshold selection only; no test tuning.",
        ],
    }
    (OUT / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    with (OUT / "test_predictions.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "label", "own_score", "baseline_score"])
        w.writerows(zip(test["sha256"], test["y"], p, bp))
    plt.rcParams.update(
        {"font.size": 11, "axes.spines.top": False, "axes.spines.right": False}
    )
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.4))
    for name, prob in [("WinScan", p), ("Author baseline", bp)]:
        fpr, tpr, _ = roc_curve(test["y"], prob)
        axes[0].plot(fpr, tpr, label=name)
        precision, recall, _ = precision_recall_curve(test["y"], prob)
        axes[1].plot(recall, precision, label=name)
    axes[0].plot([0, 1], [0, 1], "--", color="gray")
    axes[0].set(
        xlabel="False positive rate", ylabel="Recall", title="ROC / held-out sample"
    )
    axes[0].legend()
    axes[1].set(xlabel="Recall", ylabel="Precision", title="Precision–recall")
    axes[1].legend()
    cm = confusion_matrix(test["y"], p >= threshold, labels=[0, 1])
    axes[2].imshow(cm, cmap="Blues")
    axes[2].set(
        xticks=[0, 1],
        yticks=[0, 1],
        xticklabels=["Benign", "Malware"],
        yticklabels=["Benign", "Malware"],
        xlabel="Predicted",
        ylabel="Actual",
        title=f"WinScan / threshold {threshold:.4f}",
    )
    for (i, j), v in np.ndenumerate(cm):
        axes[2].text(
            j,
            i,
            str(v),
            ha="center",
            va="center",
            color="white" if v > cm.max() / 2 else "black",
            fontsize=15,
        )
    fig.tight_layout()
    fig.savefig(OUT / "evaluation.png", dpi=180)
    fig.savefig(OUT / "evaluation.pdf")
    plt.close(fig)
    gains = model.booster_.feature_importance("gain")
    indices = np.argsort(gains)[-20:][::-1]
    with (OUT / "feature_importance.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["feature_index", "gain"])
        w.writerows((int(i), float(gains[i])) for i in indices)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
