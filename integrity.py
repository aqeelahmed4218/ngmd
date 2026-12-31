"""Self-protection: detect tampering with the scanner's own files.

Malware often tries to blind security tools, e.g. by editing their rules or
swapping their model. 'python scanner.py integrity seal' records the SHA-256
of every engine file; afterwards each scan run (and the dashboard) checks
them and raises an alert if anything changed without being re-sealed.

This is a tamper-EVIDENCE check, not tamper-proofing: an attacker with admin
rights could also rewrite integrity.json. Real products protect themselves
from the kernel, which is out of scope here.
"""
import hashlib
import json
from datetime import datetime

from config import BASE, INTEGRITY_PATH

PROTECTED = ["scanner.py", "heuristics.py", "yara_engine.py", "filetype.py", "authenticode.py",
             "archive.py", "vault.py", "threatintel.py", "behavior.py", "allowlist.py", "config.py",
             "explain.py", "rules.yar", "model.joblib"]


def _digest(name):
    p = BASE / name
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def seal():
    manifest = {"sealed": datetime.now().isoformat(timespec="seconds"),
                "files": {n: _digest(n) for n in PROTECTED}}
    INTEGRITY_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify():
    """{'status': 'ok'|'tampered'|'unsealed', 'changed': [...], 'sealed': time}"""
    try:
        manifest = json.loads(INTEGRITY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"status": "unsealed", "changed": [], "sealed": None}
    changed = [n for n, h in manifest.get("files", {}).items() if _digest(n) != h]
    return {"status": "tampered" if changed else "ok", "changed": changed,
            "sealed": manifest.get("sealed")}
