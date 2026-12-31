"""Central settings shared by the scanner, watcher, dashboard and tests.

Every path is relative to THIS folder, so the command line and the dashboard
always share the same log, allowlist, quarantine vault and model.
"""
from pathlib import Path

BASE = Path(__file__).resolve().parent

# ---- data files
QUARANTINE = BASE / "quarantine"          # encrypted-at-rest quarantine vault
RESTORED = BASE / "restored"              # where restored files go if the original folder is gone
LOG = BASE / "events.jsonl"               # append-only activity log (one JSON object per line)
MODEL_PATH = BASE / "model.joblib"        # trained static (PE header) model
RULES_PATH = BASE / "rules.yar"           # YARA signature rules
HASHES_PATH = BASE / "known_bad_hashes.txt"   # threat-intel hash list (one SHA-256 per line)
REPORTS = BASE / "reports"                # model-lab output: metrics, ROC data, robustness
INTEGRITY_PATH = BASE / "integrity.json"  # self-protection manifest

# ---- verdict thresholds (the dashboard has sliders to try other values)
WARN_THRESHOLD = 0.50      # risk >= this -> suspicious (warn the user, leave file in place)
BLOCK_THRESHOLD = 0.80     # risk >= this -> block (quarantine)
HEUR_WEIGHT = 0.5          # how strongly heuristics can raise the AI score

# Non-PE files have no AI score, so heuristics are the only evidence. They may
# raise a WARNING but never block on their own (too easy to false-positive).

# ---- archive scanning (zip bombs and deep nesting are refused, not unpacked)
ARCHIVE_MAX_DEPTH = 3
ARCHIVE_MAX_MEMBERS = 500
ARCHIVE_MAX_MEMBER_BYTES = 50 * 1024 * 1024
ARCHIVE_MAX_TOTAL_BYTES = 200 * 1024 * 1024
ARCHIVE_MAX_RATIO = 100    # uncompressed/compressed larger than this -> treated as a zip bomb

# ---- behaviour engine (folder watcher)
BURST_WINDOW_S = 5         # sliding window for the modification-burst rule
BURST_COUNT = 30           # this many modifications inside the window -> alert
RENAME_BURST_COUNT = 10    # renames to unknown extensions inside the window -> alert
ENTROPY_JUMP = 7.5         # a modified document now this random looks encrypted
CANARY_PREFIX = "~$ngmd-canary"

# The quarantine vault XORs file contents with this key so a quarantined
# program can't be launched by accident and other AV products don't re-flag it.
# This is obfuscation, not secrecy (real products do the same).
VAULT_KEY = b"NGMD-quarantine-v1"


# ---- public demo mode (e.g. the hosted Streamlit Cloud demo)
# On by default on non-Windows servers, off on a Windows PC; force with NGMD_DEMO=1 / NGMD_DEMO=0.
# In demo mode every visitor only sees their own scans, uploads are deleted right after analysis
# (nothing a visitor uploads is ever kept on the server), and server-wide actions are disabled.
import os as _os
import sys as _sys
DEMO_MODE = {"1": True, "0": False}.get(_os.environ.get("NGMD_DEMO", "").strip(), _sys.platform != "win32")
DEMO_MAX_UPLOAD_MB = 10


def ensure_dirs():
    QUARANTINE.mkdir(exist_ok=True)
    REPORTS.mkdir(exist_ok=True)
