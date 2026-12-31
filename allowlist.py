"""User allowlist: SHA-256 hashes of files you have decided to trust.

Stored in allowlist.json next to this file. The scanner checks it FIRST, so a
trusted hash is never quarantined or warned about, even if a rule matches
(this is how real products handle 'false positive' exceptions).
"""
import json
import os
import re
from datetime import datetime
from pathlib import Path

PATH = Path(__file__).resolve().parent / "allowlist.json"
_SHA = re.compile(r"^[0-9a-f]{64}$")


def load():
    try:
        return json.loads(PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save(data):
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, PATH)               # atomic: readers never see a half-written file


def contains(sha):
    return sha.lower() in load()


def add(sha, name="", note=""):
    sha = sha.strip().lower()
    if not _SHA.match(sha):
        raise ValueError("A SHA-256 hash is 64 hexadecimal characters.")
    data = load()
    data[sha] = {"name": name, "note": note,
                 "added": datetime.now().isoformat(timespec="seconds")}
    _save(data)


def remove(sha):
    data = load()
    if data.pop(sha.strip().lower(), None) is not None:
        _save(data)
        return True
    return False
