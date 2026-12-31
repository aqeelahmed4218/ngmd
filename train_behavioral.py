"""Train a BEHAVIORAL malware classifier on Malware_dataset.csv.

This dataset is runtime process/memory statistics (Linux task_struct fields),
NOT static PE header features, so it is trained separately from train_model.py
and saved as model_behavioral.joblib (it must not overwrite model.joblib, which
the scanner uses for static PE files).

Usage: python train_behavioral.py Malware_dataset.csv
"""
import sys, joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             confusion_matrix)

df = pd.read_csv(sys.argv[1])

# 1. Label: 'malware' -> 1, 'benign' -> 0
y = (df["classification"] == "malware").astype(int)

# 2. Drop identifiers: 'hash' is the file ID, 'millisecond' is just a time index
groups = df["hash"]
X = df.drop(columns=["hash", "classification", "millisecond"])

# 3. Drop constant columns (carry no information)
X = X.loc[:, X.nunique() > 1]
print(f"{len(df)} rows, {groups.nunique()} unique files, {X.shape[1]} features kept")

# 4. Validate with GroupKFold: all rows of one file stay in the same fold.
#    A random row split gives ~100% accuracy because the model just memorises
#    files it has already seen (each file has 1000 near-identical rows).
oof = np.zeros(len(y), dtype=int)
for fold, (tr, te) in enumerate(GroupKFold(n_splits=5).split(X, y, groups), 1):
    m = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42)
    m.fit(X.iloc[tr], y.iloc[tr])
    oof[te] = m.predict(X.iloc[te])
    print(f"fold {fold}: accuracy {accuracy_score(y.iloc[te], oof[te]):.3f}")

print("\n=== Grouped 5-fold cross-validation (use these in your report) ===")
print(f"accuracy : {accuracy_score(y, oof):.3f}")
print(f"precision: {precision_score(y, oof):.3f}")
print(f"recall   : {recall_score(y, oof):.3f}")
print("confusion matrix [[TN FP] [FN TP]] (rows):\n", confusion_matrix(y, oof))

# 5. Final model on all data + feature importances
final = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42).fit(X, y)
joblib.dump({"model": final, "columns": list(X.columns)}, "model_behavioral.joblib")
print("\nTop features:\n",
      pd.Series(final.feature_importances_, index=X.columns).nlargest(10))
