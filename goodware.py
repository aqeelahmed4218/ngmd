"""Collect 'goodware' (known-benign programs) from this computer to fix false positives.

Why: in dataset_malwares.csv the benign files are mostly Windows system programs,
so the model learns "anything that doesn't look like a Windows system file is
suspicious" and flags plenty of normal third-party software (we measured ~16% of
validly signed programs on a normal PC scoring >= 50%).

What: walks the given folders, keeps only PE files whose Authenticode signature
Windows VERIFIES as valid (so we are confident they are benign), extracts the
same header features the scanner uses, and writes them with the signer's name.

  python goodware.py collect [folders...] [--max 4000]   -> data/goodware_features.csv
  python goodware.py fp-rate [csv]                       -> current model's false-positive rate on it

Then: python train_model.py --goodware data/goodware_features.csv
train_model.py keeps whole VENDORS (signers) out of training to measure the
false-positive rate on software from publishers the model has never seen.
"""
import argparse
import os
import random
import sys
import warnings
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd

import authenticode
from config import BASE

OUT = BASE / "data" / "goodware_features.csv"
# C:\Windows is mostly catalog-signed (no embedded signature), so it adds little
DEFAULT_ROOTS = [r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData",
                 os.path.expanduser(r"~\AppData\Local"), os.path.expanduser(r"~\AppData\Roaming")]


def header_features(pe):
    """Only the raw header fields the model uses (much faster than a full parse)."""
    feats = {}
    for hdr in (pe.DOS_HEADER, pe.FILE_HEADER, pe.OPTIONAL_HEADER):
        for name, val in hdr.__dict__.items():
            if isinstance(val, int) and not name.startswith("_"):
                feats[name] = val
    return feats


def candidates(roots):
    files = []
    for r in roots:
        for dp, _, fn in os.walk(r):
            for f in fn:
                if f.lower().endswith((".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl")):
                    files.append(os.path.join(dp, f))
    return files


def one(path):
    import pefile
    try:
        if not 2_000 < os.path.getsize(path) < 60_000_000:
            return None
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return None
        pe = pefile.PE(path, fast_load=True)
        try:
            d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if not (d.Size and d.VirtualAddress):           # no embedded signature: skip cheaply
                return None
            feats = header_features(pe)
            sig = authenticode.check(path, pe)
        finally:
            pe.close()
        if sig["status"] != "valid":
            return None
        feats.update({"signer": sig.get("signer") or "unknown", "path": path})
        return feats
    except Exception:
        return None


def collect(roots, max_files=4000, workers=None):
    files = candidates(roots)
    random.Random(7).shuffle(files)
    print(f"{len(files):,} candidate files; verifying signatures until {max_files:,} are collected...")
    rows, seen = [], set()
    with ProcessPoolExecutor(workers) as ex:
        for i in range(0, len(files), 400):
            for r in ex.map(one, files[i:i + 400], chunksize=8):
                if r is None:
                    continue
                key = tuple(v for k, v in r.items() if k not in ("signer", "path"))
                if key in seen:                       # identical header = duplicate program
                    continue
                seen.add(key)
                rows.append(r)
            print(f"  checked {min(i + 400, len(files)):,}  collected {len(rows):,}", flush=True)
            if len(rows) >= max_files:
                break
    df = pd.DataFrame(rows[:max_files]).drop(columns=["path"])   # don't share local paths / user names
    OUT.parent.mkdir(exist_ok=True)
    df.to_csv(OUT, index=False)
    print(f"Wrote {len(df):,} signed benign programs from {df['signer'].nunique()} publishers to {OUT}")
    return df


def fp_rate(csv=OUT):
    import scanner
    b = scanner.get_bundle()
    df = pd.read_csv(csv)
    X = df.reindex(columns=b["columns"], fill_value=0)
    p = b["model"].predict_proba(X)[:, 1]
    print(f"{len(df):,} signed programs: {(p >= 0.5).mean():.1%} score >= 50% (would be 'suspicious'), "
          f"{(p >= 0.8).mean():.1%} score >= 80% (would be blocked by the AI alone)")


if __name__ == "__main__":
    warnings.filterwarnings("ignore")
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["collect", "fp-rate"])
    ap.add_argument("roots", nargs="*")
    ap.add_argument("--max", type=int, default=4000)
    a = ap.parse_args()
    if a.cmd == "collect":
        collect(a.roots or DEFAULT_ROOTS, a.max)
    else:
        fp_rate(a.roots[0] if a.roots else OUT)
