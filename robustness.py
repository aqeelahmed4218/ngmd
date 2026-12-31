"""Robustness test: can an attacker evade the AI by editing PE header fields?

Many header fields can be rewritten with a hex editor without changing what the
program does (build timestamp, linker version, checksum, old DOS fields...).
We simulate such edits on the malware in the held-out test set and measure how
much of it the model still detects (feature-space simulation: the edited
values are exactly what the scanner would extract from the edited file).

Attacks (each sets the fields to the most common value among BENIGN training files)
  fake_timestamp      TimeDateStamp
  linker_version      Major/MinorLinkerVersion
  os_image_versions   Major/Minor OperatingSystem + Image versions
  checksum            CheckSum
  dos_header          all legacy e_* fields (except e_lfanew)
  all_cosmetic        every cosmetic field at once ("mimicry")
  adaptive_cosmetic   per sample, greedily edits the cosmetic field that lowers the
                      score most, until evaded (a smarter attacker)
  mimicry_plus        all_cosmetic + loader-tolerant fields (security flags, stack/heap
                      sizes, subsystem version) -> also hits the robust model

'full' and 'robust' use the same model family (Random Forest) for a fair comparison;
'ensemble' is the deployed design (average of Gradient Boosting on all fields and
Random Forest on robust fields). All are trained on the original dataset only.

Usage: python robustness.py [data/clean_headers.csv] [--label Malware]
Writes reports/robustness.json (shown in the dashboard's Model lab).
"""
import argparse
import json
import warnings
from datetime import datetime

import numpy as np
import pandas as pd

from config import BASE, REPORTS
from train_model import COSMETIC, candidates, ensemble_candidates, load, split

PLUS = ["DllCharacteristics", "SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve",
        "SizeOfHeapCommit", "MajorSubsystemVersion", "MinorSubsystemVersion"]
ATTACKS = {
    "fake_timestamp": ["TimeDateStamp"],
    "linker_version": ["MajorLinkerVersion", "MinorLinkerVersion"],
    "os_image_versions": ["MajorOperatingSystemVersion", "MinorOperatingSystemVersion",
                          "MajorImageVersion", "MinorImageVersion"],
    "checksum": ["CheckSum"],
    "dos_header": [c for c in COSMETIC if c.startswith("e_")],
    "all_cosmetic": COSMETIC,
    "mimicry_plus": COSMETIC + PLUS,
}
LABELS = {
    "none": "No tampering", "fake_timestamp": "Fake build date", "linker_version": "Copy linker version",
    "os_image_versions": "Fake OS/image versions", "checksum": "Fake checksum",
    "dos_header": "Rewrite DOS header", "all_cosmetic": "All cosmetic fields",
    "adaptive_cosmetic": "Adaptive attacker (greedy)", "mimicry_plus": "Cosmetic + loader fields",
}


def benign_modes(X_tr, y_tr):
    return X_tr[y_tr == 0].mode().iloc[0]


def apply(X, fields, values):
    X = X.copy()
    for f in fields:
        if f in X.columns:
            X[f] = values[f]
    return X


def greedy(model, X, values, fields, limit=300, seed=0):
    """Per-sample greedy attack on a subset of samples. Returns the detection rate."""
    fields = [f for f in fields if f in X.columns]
    if not fields:
        return float((model.predict_proba(X)[:, 1] >= 0.5).mean())
    Xs = X.sample(min(limit, len(X)), random_state=seed)
    detected = 0
    for _, row in Xs.iterrows():
        cur = row.to_frame().T
        p = model.predict_proba(cur)[0, 1]
        remaining = list(fields)
        while p >= 0.5 and remaining:
            trials = []
            for f in remaining:
                t = cur.copy()
                t[f] = values[f]
                trials.append(t)
            probs = model.predict_proba(pd.concat(trials))[:, 1]
            i = int(np.argmin(probs))
            if probs[i] >= p:
                break
            cur, p = trials[i], probs[i]
            remaining.pop(i)
        detected += p >= 0.5
    return detected / len(Xs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=str(BASE / "data" / "clean_headers.csv"))
    ap.add_argument("--label", default="Malware")
    args = ap.parse_args()
    warnings.filterwarnings("ignore")

    report = {"generated": datetime.now().isoformat(timespec="seconds"), "labels": LABELS,
              "attacks": {k: v for k, v in ATTACKS.items()}, "profiles": {}}
    for profile in ("full", "robust", "ensemble"):
        X, y = load(args.csv, args.label, profile="full" if profile == "ensemble" else profile)
        X_tr, X_te, y_tr, y_te = split(X, y)
        model = (ensemble_candidates(list(X.columns))["Ensemble (avg)"] if profile == "ensemble"
                 else candidates()["Random Forest"]).fit(X_tr, y_tr)
        values = benign_modes(X_tr, y_tr)

        mal = X_te[y_te == 1]
        acc = float((model.predict(X_te) == y_te).mean())
        caught = mal[model.predict_proba(mal)[:, 1] >= 0.5]       # attacker starts from detected samples
        res = {"none": 1.0}
        for name, fields in ATTACKS.items():
            res[name] = float((model.predict_proba(apply(caught, fields, values))[:, 1] >= 0.5).mean())
        res["adaptive_cosmetic"] = greedy(model, caught, values, COSMETIC)
        report["profiles"][profile] = {"accuracy": acc, "n_features": X.shape[1],
                                       "n_attacked": len(caught), "detection_after": res}
        print(f"\n== profile '{profile}' ({X.shape[1]} features, clean accuracy {acc:.2%}, "
              f"{len(caught)} detected malware attacked)")
        for k in ["none", *ATTACKS, "adaptive_cosmetic"]:
            print(f"  {LABELS[k]:<30} still detected: {res[k]:6.1%}")

    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / "robustness.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nWrote {out.relative_to(BASE)}")


if __name__ == "__main__":
    main()
