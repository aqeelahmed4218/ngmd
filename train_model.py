"""Model lab: train, COMPARE and save the static (PE header) malware classifier.

Usage
  python train_model.py --goodware                     # default: ensemble profile, data/clean_headers.csv
  python train_model.py data/clean_headers.csv --label Malware --profile full
  python train_model.py data.csv --label legitimate --invert                # if 1 means BENIGN

What it does
  1. Splits the data 80/20 (stratified, fixed seed) -> the 20% test set is never
     used for any choice, only for the final numbers.
  2. Compares four model families with 5-fold stratified cross-validation on the
     training part: Random Forest, Extra Trees, Histogram Gradient Boosting and
     Logistic Regression (scaled, log-transformed).
  3. Picks the best by cross-validated ROC AUC, refits it on the whole training part
     and evaluates every model on the test set: accuracy, precision, recall, F1,
     ROC AUC, PR AUC, confusion matrix, ROC curve and a threshold table.
  4. Saves model.joblib (+ metadata: scikit-learn version, metrics, columns,
     feature medians) and reports/model_comparison.json for the dashboard.

Profiles
  ensemble (default) average of a Gradient Boosting model on all fields and a Random
           Forest on the robust fields: best accuracy, fewest false alarms on unfamiliar
           software, and most of the robust model's tamper resistance
  full     all 51 header fields
  robust   drops 'cosmetic' fields an attacker can change freely without breaking
           the program (timestamps, linker/OS/image versions, checksum, old DOS
           header fields...). Slightly less accurate on this dataset, much harder to
           evade by header tampering (see robustness.py).
"""
import argparse
from pathlib import Path
import json
import time
import warnings
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier,
                              RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.base import clone
from sklearn.model_selection import (GroupShuffleSplit, StratifiedKFold, cross_val_score,
                                     train_test_split)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from config import BASE, MODEL_PATH, REPORTS
from ensemble import AveragedModel, SubsetModel

# Fields an attacker can set to anything without changing what the program does.
COSMETIC = [
    "TimeDateStamp", "MajorLinkerVersion", "MinorLinkerVersion", "MajorImageVersion",
    "MinorImageVersion", "MajorOperatingSystemVersion", "MinorOperatingSystemVersion",
    "CheckSum", "PointerToSymbolTable", "NumberOfSymbols", "LoaderFlags",
    "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp",
    "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo",
]
SEED = 42


def candidates():
    return {
        "Random Forest": RandomForestClassifier(n_estimators=300, n_jobs=-1, class_weight="balanced",
                                                random_state=SEED),
        "Extra Trees": ExtraTreesClassifier(n_estimators=300, n_jobs=-1, class_weight="balanced",
                                            random_state=SEED),
        "Gradient Boosting": HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1,
                                                            class_weight="balanced", random_state=SEED),
        "Logistic Regression": make_pipeline(FunctionTransformer(np.arcsinh), StandardScaler(),
                                             LogisticRegression(max_iter=3000, class_weight="balanced")),
    }


def _rel(path):
    """Dataset path as recorded in reports/model: relative to the project, never machine-specific."""
    p = Path(path).resolve()
    try:
        return p.relative_to(BASE).as_posix()
    except ValueError:
        return p.name


def ensemble_candidates(columns):
    robust_cols = [c for c in columns if c not in COSMETIC]
    c = candidates()
    gb_all = SubsetModel(c["Gradient Boosting"], list(columns))
    rf_rob = SubsetModel(c["Random Forest"], robust_cols)
    return {
        "Ensemble (avg)": AveragedModel([gb_all, rf_rob]),
        "Gradient Boosting, all fields": clone(gb_all),
        "Random Forest, robust fields": clone(rf_rob),
    }


def load(csv, label, invert=False, profile="robust"):
    df = pd.read_csv(csv)
    y = df[label]
    if y.dtype == object:
        y = y.str.lower().isin(["malware", "malicious", "1"]).astype(int)
    if invert:
        y = 1 - y
    X = df.drop(columns=[label]).select_dtypes("number").fillna(0)
    if profile == "robust":
        X = X.drop(columns=[c for c in COSMETIC if c in X.columns])
    return X, y.astype(int)


def split(X, y):
    return train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)


def evaluate(model, X_te, y_te):
    p = model.predict_proba(X_te)[:, 1]
    pred = (p >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_te, pred).ravel()
    fpr, tpr, thr = roc_curve(y_te, p)
    # down-sample the ROC curve to ~200 points for the dashboard
    idx = np.unique(np.linspace(0, len(fpr) - 1, min(200, len(fpr))).astype(int))
    thresholds = []
    for t in np.round(np.arange(0.05, 1.0, 0.05), 2):
        pr = (p >= t).astype(int)
        a, b, c, d = confusion_matrix(y_te, pr, labels=[0, 1]).ravel()
        thresholds.append({"threshold": float(t), "false_positives": int(b), "missed_malware": int(c),
                           "detection_rate": d / max(1, c + d), "false_alarm_rate": b / max(1, a + b)})
    return {
        "accuracy": accuracy_score(y_te, pred), "precision": precision_score(y_te, pred),
        "recall": recall_score(y_te, pred), "f1": f1_score(y_te, pred),
        "roc_auc": roc_auc_score(y_te, p), "pr_auc": average_precision_score(y_te, p),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "roc": {"fpr": fpr[idx].round(5).tolist(), "tpr": tpr[idx].round(5).tolist()},
        "thresholds": thresholds,
    }


def importances(model, cols, X_te=None, y_te=None):
    if hasattr(model, "feature_importances_"):
        imp = model.feature_importances_
    else:
        from sklearn.inspection import permutation_importance
        imp = permutation_importance(model, X_te, y_te, n_repeats=3, random_state=SEED,
                                     scoring="roc_auc", n_jobs=-1).importances_mean
    s = pd.Series(imp, index=cols).sort_values(ascending=False)
    return {k: round(float(v), 5) for k, v in s.head(20).items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=str(BASE / "data" / "clean_headers.csv"))
    ap.add_argument("--label", default="Malware")
    ap.add_argument("--invert", action="store_true", help="use if 1 means BENIGN in your dataset")
    ap.add_argument("--profile", choices=["ensemble", "robust", "full"], default="ensemble")
    ap.add_argument("--model", choices=list(candidates()), help="skip the comparison and use this model")
    ap.add_argument("--quick", action="store_true", help="3-fold CV (faster)")
    ap.add_argument("--goodware", nargs="?", const=str(BASE / "data" / "goodware_features.csv"),
                    help="extra benign programs from goodware.py (vendors are split train/test)")
    args = ap.parse_args()
    warnings.filterwarnings("ignore")
    REPORTS.mkdir(exist_ok=True)

    X, y = load(args.csv, args.label, args.invert, args.profile)
    X_tr, X_te, y_tr, y_te = split(X, y)
    print(f"{len(X):,} files ({int(y.sum()):,} malware / {int((1 - y).sum()):,} benign), "
          f"{X.shape[1]} features, profile '{args.profile}'")
    print(f"train {len(X_tr):,}  |  held-out test {len(X_te):,}")

    gw_te = None
    if args.goodware:
        gw = pd.read_csv(args.goodware)
        gX = gw.reindex(columns=X.columns, fill_value=0)
        # Microsoft is already well represented in the dataset's benign files, so its programs
        # always go to training; THIRD-PARTY publishers are split 50/50 by vendor, so the test
        # measures false alarms on software from publishers the model has never seen.
        signer = gw["signer"].fillna("unknown")
        ms = signer.str.contains("Microsoft|^\\.NET$", regex=True)
        third = gX[~ms]
        gss = GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=SEED)
        tr_i, te_i = next(gss.split(third, groups=signer[~ms]))
        tr_i = list(gX.index[ms]) + list(third.index[tr_i])
        te_i = list(third.index[te_i])
        gw_tr, gw_te = gX.loc[tr_i], gX.loc[te_i]
        n_vendors_te = signer.loc[te_i].nunique()
        X_tr = pd.concat([X_tr, gw_tr], ignore_index=True)
        y_tr = pd.concat([y_tr, pd.Series(0, index=range(len(gw_tr)))], ignore_index=True)
        print(f"+ goodware: {len(gw_tr):,} signed programs added to training; {len(gw_te):,} programs "
              f"from {n_vendors_te} UNSEEN publishers kept for false-positive testing")
    print()

    cv = StratifiedKFold(n_splits=3 if args.quick else 5, shuffle=True, random_state=SEED)
    models = ensemble_candidates(list(X.columns)) if args.profile == "ensemble" else candidates()
    if args.model:
        models = {args.model: models[args.model]}
    results = {}
    for name, model in models.items():
        t0 = time.time()
        cv_auc = cross_val_score(model, X_tr, y_tr, cv=cv, scoring="roc_auc", n_jobs=1)
        model.fit(X_tr, y_tr)
        m = evaluate(model, X_te, y_te)
        m.update({"cv_roc_auc_mean": float(cv_auc.mean()), "cv_roc_auc_std": float(cv_auc.std()),
                  "train_seconds": round(time.time() - t0, 1)})
        if gw_te is not None:
            gp = model.predict_proba(gw_te)[:, 1]
            m["goodware_fp_rate"] = float((gp >= 0.5).mean())
            m["goodware_block_rate"] = float((gp >= 0.8).mean())
        results[name] = {"model": model, "metrics": m}
        c = m["confusion"]
        print(f"{name:<20} CV AUC {cv_auc.mean():.4f} +/-{cv_auc.std():.4f} | test acc {m['accuracy']:.4f} "
              f"F1 {m['f1']:.4f} AUC {m['roc_auc']:.4f} | FP {c['fp']:>3}  missed {c['fn']:>3}"
              + (f" | unseen-vendor goodware flagged {m['goodware_fp_rate']:.1%}" if gw_te is not None else ""))

    best = max(results, key=lambda n: (round(results[n]["metrics"]["cv_roc_auc_mean"], 4),
                                       results[n]["metrics"]["f1"]))
    if args.profile == "ensemble" and not args.model:
        best = "Ensemble (avg)"          # the point of this profile (see ensemble.py)
    model, metrics = results[best]["model"], results[best]["metrics"]
    print(f"\nSelected: {best}")
    c = metrics["confusion"]
    print(f"Test set: accuracy {metrics['accuracy']:.2%}, {c['fp']} false positives, "
          f"{c['fn']} missed malware out of {len(y_te):,} files")

    goodware_eval = None
    if gw_te is not None:          # same model family trained WITHOUT goodware, for comparison
        X_orig, _, y_orig, _ = split(X, y)
        pool = ensemble_candidates(list(X.columns)) if args.profile == "ensemble" else candidates()
        base = clone(pool[best]).fit(X_orig, y_orig)
        bp = base.predict_proba(gw_te)[:, 1]
        goodware_eval = {"n_programs": len(gw_te), "before": float((bp >= 0.5).mean()),
                         "after": metrics["goodware_fp_rate"], "before_block": float((bp >= 0.8).mean()),
                         "after_block": metrics["goodware_block_rate"]}
        print(f"False alarms on software from unseen publishers: {goodware_eval['before']:.1%} without "
              f"goodware -> {goodware_eval['after']:.1%} with goodware")

    imp = importances(model, list(X.columns), X_te, y_te)
    benign_median = X_tr[y_tr == 0].median().to_dict()
    bundle = {
        "model": model, "model_name": best, "columns": list(X.columns), "profile": args.profile,
        "sklearn_version": sklearn.__version__, "trained": datetime.now().isoformat(timespec="seconds"),
        "dataset": _rel(args.csv), "n_train": len(X_tr), "n_test": len(X_te),
        "goodware_used": bool(args.goodware),
        "metrics": {k: v for k, v in metrics.items() if k not in ("roc", "thresholds")},
        "benign_median": benign_median, "importances": imp,
    }
    joblib.dump(bundle, MODEL_PATH)
    print(f"Saved {MODEL_PATH.name} ({best}, {len(X.columns)} features)")

    report = {
        "generated": bundle["trained"], "profile": args.profile, "dataset": _rel(args.csv),
        "goodware_used": bool(args.goodware),
        "n_train": len(X_tr), "n_test": len(X_te), "n_features": X.shape[1], "best": best,
        "dropped_cosmetic": [c for c in COSMETIC] if args.profile == "robust" else [],
        "models": {n: r["metrics"] for n, r in results.items()}, "importances": imp,
        "goodware": goodware_eval,
    }
    bundle["goodware"] = goodware_eval
    joblib.dump(bundle, MODEL_PATH)
    tag = args.profile + ("_goodware" if args.goodware else "")
    out = REPORTS / f"model_comparison_{tag}.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out.relative_to(BASE)}")
    print("\nTop features:\n" + "\n".join(f"  {k:<28} {v:.4f}" for k, v in list(imp.items())[:10]))


if __name__ == "__main__":
    main()
