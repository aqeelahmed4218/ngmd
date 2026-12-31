"""Check how many of your dataset's feature columns the scanner can produce.

Usage: python check_columns.py dataset.csv any_windows_program.exe
(any .exe or .dll works, e.g. notepad.exe from C:\\Windows\\System32)
"""
import sys
import pandas as pd
from scanner import extract_features

label = sys.argv[3] if len(sys.argv) > 3 else None
cols = pd.read_csv(sys.argv[1], nrows=5).select_dtypes("number").columns
cols = [c for c in cols if c != label]
have = set(extract_features(sys.argv[2]))

matched = [c for c in cols if c in have]
missing = [c for c in cols if c not in have]
print(f"{len(matched)}/{len(cols)} dataset features can be extracted")
print("\nMissing (filled with 0 at scan time):")
for c in missing:
    print("  -", c)
print("\nIf many are missing, either add them to extract_features() or "
      "drop them from training (edit train_model.py).")
