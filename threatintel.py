"""Known-bad hash list (threat intelligence).

known_bad_hashes.txt holds one SHA-256 per line; text after '#' is a comment
(we use it for the threat name / source). The list is re-read automatically
when the file changes.

Updating
  python scanner.py intel update          download recent hashes from MalwareBazaar
                                          (abuse.ch's free malware feed). Needs a free
                                          Auth-Key from https://auth.abuse.ch/ in the
                                          MALWAREBAZAAR_AUTH_KEY environment variable or in
                                          a file named abuse_ch.key next to this script
  python scanner.py intel import <file>   merge hashes from any text/CSV file
  python scanner.py intel add <sha256> [name]

Only hashes are downloaded, never malware samples.
"""
import csv
import io
import json
import os
import re
import urllib.request
from datetime import datetime

from config import BASE, HASHES_PATH

FEED_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"   # last ~48 h of samples
KEY_FILE = BASE / "abuse_ch.key"
_SHA = re.compile(r"\b[0-9a-fA-F]{64}\b")
META_PATH = HASHES_PATH.with_suffix(".meta.json")

_cache, _mtime = {}, None

SEED = """# Known-bad SHA-256 hashes, one per line. Text after '#' is the threat name.
# Update from MalwareBazaar:  python scanner.py intel update
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  # EICAR test file (harmless, demo)
"""


def _ensure():
    if not HASHES_PATH.exists():
        HASHES_PATH.write_text(SEED, encoding="utf-8")


def load():
    """{sha256: label}"""
    global _cache, _mtime
    _ensure()
    m = HASHES_PATH.stat().st_mtime
    if m != _mtime:
        out = {}
        for line in HASHES_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            body, _, comment = line.partition("#")
            found = _SHA.search(body)
            if found:
                out[found.group(0).lower()] = comment.strip() or "known malware"
        _cache, _mtime = out, m
    return _cache


def lookup(sha):
    """Threat label if the hash is known-bad, else None."""
    return load().get(sha.lower())


def count():
    return len(load())


def meta():
    try:
        return json.loads(META_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _append(new, source):
    """Add {sha: label} entries that aren't already listed. Returns how many were added."""
    known = load()
    fresh = {h: l for h, l in new.items() if h not in known}
    if fresh:
        with open(HASHES_PATH, "a", encoding="utf-8") as f:
            f.write(f"\n# ---- {len(fresh)} hashes from {source} on {datetime.now():%Y-%m-%d %H:%M}\n")
            for h, label in fresh.items():
                f.write(f"{h}  # {label}\n")
    m = meta()
    m.update({"last_update": datetime.now().isoformat(timespec="seconds"), "last_source": source,
              "last_added": len(fresh), "total": count()})
    META_PATH.write_text(json.dumps(m, indent=2), encoding="utf-8")
    return len(fresh)


def add(sha, label="added manually"):
    sha = sha.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("A SHA-256 hash is 64 hexadecimal characters.")
    return _append({sha: label}, "manual entry")


def import_file(path, label=None):
    text = open(path, encoding="utf-8", errors="ignore").read()
    hashes = {h.lower(): label or f"imported from {path}" for h in _SHA.findall(text)}
    return _append(hashes, str(path))


def auth_key():
    key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not key and KEY_FILE.exists():
        key = KEY_FILE.read_text(encoding="utf-8").strip()
    return key or None


def _parse_csv(text):
    """{sha256: label} from MalwareBazaar's CSV export (header line starts with '#')."""
    lines = [l.lstrip("# ").strip() if l.startswith("#") and "sha256" in l else l
             for l in text.splitlines() if l.strip() and not (l.startswith("#") and "sha256" not in l)]
    out = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines)), skipinitialspace=True):
        sha = (row.get("sha256_hash") or "").strip().strip('"').lower()
        if _SHA.fullmatch(sha):
            sig = (row.get("signature") or "").strip().strip('"')
            out[sha] = f"MalwareBazaar: {sig}" if sig and sig.lower() != "n/a" else "MalwareBazaar recent"
    if not out:                                   # unknown layout: fall back to any SHA-256 in the text
        out = {h.lower(): "MalwareBazaar recent" for h in _SHA.findall(text)}
    return out


def update(timeout=60):
    """Download recent malware hashes from MalwareBazaar. Returns how many were new."""
    key = auth_key()
    if not key:
        raise RuntimeError("MalwareBazaar needs a free Auth-Key: get one at https://auth.abuse.ch/ and "
                           "put it in the MALWAREBAZAAR_AUTH_KEY environment variable or in abuse_ch.key")
    req = urllib.request.Request(FEED_URL.format(key=key), headers={"User-Agent": "ngmd-scanner/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    if raw[:2] == b"PK":                          # served zipped
        import zipfile
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw = z.read(z.namelist()[0])
    hashes = _parse_csv(raw.decode("utf-8", "ignore"))
    if not hashes:
        raise RuntimeError("The feed returned no hashes.")
    return _append(hashes, "MalwareBazaar")
