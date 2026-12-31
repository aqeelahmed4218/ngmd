"""Clean dataset_malwares.csv for training.

Usage: python prepare_dataset.py dataset_malwares.csv [--drop-timestamp]
Writes data/clean_headers.csv (label column: Malware, 1 = malware, 0 = benign).

What it does:
  1. Drops 'Name' (file identifier: every malware row is 'VirusShare_<md5>',
     which would let a model cheat).
  2. Keeps only raw PE header fields that pefile can reproduce at scan time.
     The dataset's other derived columns use undocumented definitions, so the
     scanner could not compute them the same way.
  3. Drops constant / all-zero columns (e.g. e_magic).
  4. Removes duplicate rows and any feature vectors that appear with both
     labels, so identical files can't land in both train and test.
"""
import argparse
import pandas as pd
import pefile

ap = argparse.ArgumentParser()
ap.add_argument("csv")
ap.add_argument("--label", default="Malware")
ap.add_argument("--out", default="data/clean_headers.csv")
ap.add_argument("--drop-timestamp", action="store_true",
                help="also drop TimeDateStamp (easy to fake / can act as a shortcut)")
args = ap.parse_args()


def fields(fmt):
    items = fmt[1] if isinstance(fmt[1], (tuple, list)) else fmt[1:]
    return [i.split(",")[1] for i in items]


header_names = set()
for fmt in (pefile.PE.__IMAGE_DOS_HEADER_format__,
            pefile.PE.__IMAGE_FILE_HEADER_format__,
            pefile.PE.__IMAGE_OPTIONAL_HEADER_format__):
    header_names |= set(fields(fmt))

df = pd.read_csv(args.csv)
print(f"loaded {len(df)} rows, {df.shape[1]} columns")
print("label counts:", df[args.label].value_counts().to_dict())

cols = [c for c in df.columns if c in header_names]
dropped_derived = [c for c in df.columns
                   if c not in cols and c not in ("Name", args.label)]
print(f"keeping {len(cols)} header columns, dropping {len(dropped_derived)} derived columns")

df = df[cols + [args.label]]
const = [c for c in cols if df[c].nunique() == 1]
df = df.drop(columns=const)
print("dropped constant columns:", const)

if args.drop_timestamp and "TimeDateStamp" in df:
    df = df.drop(columns="TimeDateStamp")

feat = [c for c in df.columns if c != args.label]
n0 = len(df)
df = df.drop_duplicates()
df = df[~df.duplicated(subset=feat, keep=False)]   # same features, different label
print(f"removed {n0 - len(df)} duplicate/conflicting rows -> {len(df)} left")
print("final label counts:", df[args.label].value_counts().to_dict())

df.to_csv(args.out, index=False)
print("wrote", args.out)
