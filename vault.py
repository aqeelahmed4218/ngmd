"""Quarantine vault.

A quarantined file is stored as two files in quarantine/:
  <id>.vault   the file's bytes XOR-ed with a key, so it can't be run or opened
               by accident and other antivirus products don't re-detect it
  <id>.json    metadata: original location, SHA-256, reason, verdict details

The vault file is also made read-only. Restoring decodes the bytes, checks the
SHA-256 still matches (integrity), and puts the file back where it came from
(or into restored/ if that folder no longer exists).

Older versions of this project stored files as '<name>.quarantined' (raw
bytes). Those are still listed and can be restored or deleted ("legacy").
"""
import hashlib
import json
import os
import shutil
import stat
import time
import uuid
from datetime import datetime
from pathlib import Path

from config import QUARANTINE, RESTORED, VAULT_KEY


def _xor(data: bytes, key: bytes = VAULT_KEY) -> bytes:
    import numpy as np
    if not data:
        return b""
    arr = np.frombuffer(data, dtype=np.uint8)
    k = np.resize(np.frombuffer(key, dtype=np.uint8), arr.shape)
    return (arr ^ k).tobytes()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_writable(p: Path):
    try:
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def add(path, reason="", **meta):
    """Move a file into the vault. Returns the item dict."""
    QUARANTINE.mkdir(exist_ok=True)
    path = Path(path)
    data = path.read_bytes()
    item_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    blob = QUARANTINE / f"{item_id}.vault"
    blob.write_bytes(_xor(data))
    os.chmod(blob, stat.S_IRUSR)                  # read-only, no execute
    item = {"id": item_id, "name": path.name, "original_path": str(path.resolve()),
            "sha256": _sha(data), "size": len(data), "reason": reason,
            "quarantined": datetime.now().isoformat(timespec="seconds"), **meta}
    (QUARANTINE / f"{item_id}.json").write_text(json.dumps(item, indent=2, default=str), encoding="utf-8")
    _make_writable(path)
    for attempt in range(5):                      # file may still be held open briefly (Windows)
        try:
            path.unlink()
            break
        except PermissionError:
            time.sleep(0.3)
    else:
        item["warning"] = "original could not be removed (in use)"
    return item


def items():
    """All quarantined items, newest first (legacy files included)."""
    out = []
    if not QUARANTINE.exists():
        return out
    for meta in QUARANTINE.glob("*.json"):
        try:
            it = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (QUARANTINE / f"{it['id']}.vault").exists():
            it["legacy"] = False
            out.append(it)
    for f in QUARANTINE.glob("*.quarantined"):
        st = f.stat()
        out.append({"id": f.name, "name": _legacy_name(f.name),
                    "original_path": None, "sha256": None, "size": st.st_size, "reason": "",
                    "quarantined": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                    "legacy": True})
    return sorted(out, key=lambda i: i["quarantined"], reverse=True)


def _legacy_name(fname):
    """'a.exe.quarantined' -> 'a.exe';  'a.exe.1712345678.quarantined' -> 'a.exe'"""
    base = fname[: -len(".quarantined")]
    head, _, tail = base.rpartition(".")
    return head if head and tail.isdigit() and len(tail) >= 9 else base


def get(item_id):
    return next((i for i in items() if i["id"] == item_id), None)


def read_bytes(item_id) -> bytes:
    """Decoded original bytes (for re-scanning or reports). Never written as an executable."""
    it = get(item_id)
    if it is None:
        raise KeyError(item_id)
    if it["legacy"]:
        return (QUARANTINE / item_id).read_bytes()
    return _xor((QUARANTINE / f"{item_id}.vault").read_bytes())


def restore(item_id, dest_dir=None):
    """Put the file back. Returns the restored path."""
    it = get(item_id)
    if it is None:
        raise KeyError(item_id)
    data = read_bytes(item_id)
    if it.get("sha256") and _sha(data) != it["sha256"]:
        raise ValueError("Integrity check failed: the vault copy was altered.")
    if dest_dir:
        dest = Path(dest_dir) / it["name"]
    elif it.get("original_path") and Path(it["original_path"]).parent.is_dir():
        dest = Path(it["original_path"])
    else:
        RESTORED.mkdir(exist_ok=True)
        dest = RESTORED / it["name"]
    if dest.exists():
        dest = dest.with_name(f"{dest.stem}.restored-{int(time.time())}{dest.suffix}")
    dest.write_bytes(data)
    _remove(it)
    return dest


def delete(item_id):
    it = get(item_id)
    if it is None:
        raise KeyError(item_id)
    _remove(it)


def _remove(it):
    if it["legacy"]:
        targets = [QUARANTINE / it["id"]]
    else:
        targets = [QUARANTINE / f"{it['id']}.vault", QUARANTINE / f"{it['id']}.json"]
    for t in targets:
        if t.exists():
            _make_writable(t)
            t.unlink()


def sha256_of(item_id):
    it = get(item_id)
    return it.get("sha256") or _sha(read_bytes(item_id))
