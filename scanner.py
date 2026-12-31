"""Next-Gen Malware Detection & Prevention: layered scanner (ALLOW / SUSPICIOUS / BLOCK).

Pipeline for every file (the file is only READ, never executed)
  0. Allowlist        trusted SHA-256 -> allow immediately
  1. Threat intel     known-bad SHA-256 (known_bad_hashes.txt)      \\ definitive
  2. YARA "block"     signature rules                               / -> block
  3. AI model (PE)    probability 0-1 from PE header features
  4. Heuristics       red-flag score 0-1: structure, imports, verified signature,
                      file-name tricks, script/PDF tricks, YARA "warn" rules
  5. Archives         ZIP members are unpacked to a temp folder and scanned recursively
  => overall risk = AI score, raised (never lowered) by heuristics
  => risk < WARN: allow | WARN <= risk < BLOCK: suspicious | risk >= BLOCK: block
     Heuristics alone can warn but never block. An archive is as bad as its worst member.

Usage
  python scanner.py scan <file|folder> [--json] [--report out.html] [--no-quarantine]
  python scanner.py watch <folder> [--no-canaries]      real-time protection + ransomware canaries
  python scanner.py allow <file> | unallow <file> | allowlist
  python scanner.py quarantine [list | restore <id> | delete <id>]
  python scanner.py intel [status | update | import <file> | add <sha256> [name]]
  python scanner.py integrity [check | seal]
  python scanner.py info                                engine status
"""
import hashlib
import json
import sys
import threading
import time
import warnings
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
import pefile

import allowlist
import archive
import filetype
import heuristics
import integrity
import threatintel
import vault
import yara_engine
from config import (BASE, BLOCK_THRESHOLD, HEUR_WEIGHT, LOG, MODEL_PATH, QUARANTINE,
                    WARN_THRESHOLD, ensure_dirs)

ensure_dirs()
VERSION = "2.0"

_bundle, _bundle_mtime, _bundle_error = None, None, None
_bundle_lock = threading.Lock()


# ------------------------------------------------------------------ model
def get_bundle():
    """Load model.joblib (reloads automatically if you retrain it). None if unavailable.
    Thread-safe: the dashboard serves several sessions at once."""
    global _bundle, _bundle_mtime, _bundle_error
    if not MODEL_PATH.exists():
        _bundle, _bundle_error = None, "model.joblib not found: run train_model.py"
        return None
    mtime = MODEL_PATH.stat().st_mtime
    if mtime == _bundle_mtime:
        return _bundle
    with _bundle_lock:
        if mtime != _bundle_mtime:          # another thread may have loaded it meanwhile
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    _bundle, _bundle_error = joblib.load(MODEL_PATH), None
            except Exception as e:      # e.g. pickled with an incompatible scikit-learn version
                _bundle = None
                _bundle_error = (f"model.joblib could not be loaded ({type(e).__name__}). It was probably "
                                 "trained with another scikit-learn version: re-run train_model.py.")
            _bundle_mtime = mtime       # set only AFTER loading, so readers never see a half-loaded state
    return _bundle


def model_error():
    get_bundle()
    return _bundle_error


# ---------------------------------------------------------------- helpers
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_pe(path):
    with open(path, "rb") as f:
        return f.read(2) == b"MZ"


def extract_features(path):
    """Every numeric PE header field under its pefile name, plus derived stats."""
    pe = pefile.PE(str(path))
    feats = {}
    for hdr in (pe.DOS_HEADER, pe.FILE_HEADER, pe.OPTIONAL_HEADER):
        for name, val in hdr.__dict__.items():
            if isinstance(val, int) and not name.startswith("_"):
                feats[name] = val

    secs = pe.sections
    ent = [s.get_entropy() for s in secs] or [0]
    raw = [s.SizeOfRawData for s in secs] or [0]
    virt = [s.Misc_VirtualSize for s in secs] or [0]
    feats.update({
        "SectionsNb": len(secs),
        "SectionsMeanEntropy": sum(ent) / len(ent),
        "SectionsMinEntropy": min(ent),
        "SectionsMaxEntropy": max(ent),
        "SectionsMeanRawsize": sum(raw) / len(raw),
        "SectionsMinRawsize": min(raw),
        "SectionMaxRawsize": max(raw),
        "SectionsMeanVirtualsize": sum(virt) / len(virt),
        "SectionsMinVirtualsize": min(virt),
        "SectionMaxVirtualsize": max(virt),
    })
    dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    feats["ImportsNbDLL"] = len(dlls)
    feats["ImportsNb"] = sum(len(d.imports) for d in dlls)
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    feats["ExportNb"] = len(exp.symbols) if exp else 0
    pe.close()
    return feats


def ml_score(path):
    """(malicious_probability, feature_row) or (None, None) if not scorable."""
    bundle = get_bundle()
    if bundle is None or not is_pe(path):
        return None, None
    try:
        feats = extract_features(path)
    except Exception:
        return None, None
    row = pd.DataFrame([feats]).reindex(columns=bundle["columns"], fill_value=0)
    return float(bundle["model"].predict_proba(row)[0][1]), row


def combine(ml_prob, heur_score):
    """Overall risk. Heuristics can raise the AI score but never lower it."""
    if ml_prob is None:
        return heur_score
    return 1 - (1 - ml_prob) * (1 - HEUR_WEIGHT * max(0.0, heur_score))


# ------------------------------------------------------------- analysis
def analyze(path, depth=0, display_name=None):
    """Run every layer on a file WITHOUT moving or executing it."""
    t0 = time.perf_counter()
    path = Path(path)
    digest = sha256(path)
    ftype = filetype.detect(path)

    try:
        ymatches = yara_engine.match(path)
    except Exception as e:
        ymatches = []
        print(f"[!] YARA error on {path.name}: {e}", file=sys.stderr)
    y_block = [m for m in ymatches if m.get("action", "block") == "block"]
    y_warn = [m for m in ymatches if m.get("action", "block") != "block"]

    prob, row = ml_score(path) if ftype["kind"] == "pe" else (None, None)
    heur = heuristics.analyze(path, ftype, y_warn)

    children, arch = [], None
    if ftype["kind"] in ("zip", "ooxml"):
        arch = archive.scan(path, analyze, depth)
        children = arch["children"]
        if arch["findings"]:
            heur["findings"] = arch["findings"] + heur["findings"]
            heur["score"] = max(0.0, min(1.0, sum(f["points"] for f in heur["findings"])))

    intel = threatintel.lookup(digest)
    info = {
        "file": display_name or path.name,
        "path": str(path),
        "size": path.stat().st_size,
        "sha256": digest,
        "type": ftype,
        "allowlisted": allowlist.contains(digest),
        "hash_hit": intel is not None,
        "intel_label": intel,
        "yara": [m["rule"] for m in y_block],
        "yara_matches": y_block,
        "yara_warn": [m["rule"] for m in y_warn],
        "is_pe": ftype["kind"] == "pe",
        "model_ready": get_bundle() is not None,
        "ml_prob": prob,
        "row": row,
        "heuristics": heur,
        "heur_score": heur["score"],
        "signature": heur.get("signature"),
        "risk": combine(prob, heur["score"]),
        "children": children,
        "archive": {k: v for k, v in arch.items() if k != "children"} if arch else None,
        "depth": depth,
    }
    if children:                     # an archive is at least as risky as its riskiest member
        info["risk"] = max(info["risk"], max(c["risk"] for c in children))
    info["decision"] = decide(info)
    info["scan_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return info


def decide(info, warn=None, block=None):
    """Turn layer results into a verdict. Returns
    {'verdict': allow|suspicious|block, 'reasons': [...], 'layers': [...], 'trusted': bool}"""
    warn = WARN_THRESHOLD if warn is None else warn
    block = BLOCK_THRESHOLD if block is None else block

    if info["allowlisted"]:
        return {"verdict": "allow", "trusted": True, "layers": [],
                "reasons": ["on your allowlist (trusted)"]}

    reasons, layers, definitive = [], [], False
    if info["hash_hit"]:
        reasons.append(f"known malware hash ({info.get('intel_label') or 'threat list'})")
        layers.append("Threat intel (hash)"); definitive = True
    if info["yara"]:
        reasons.append("YARA: " + ", ".join(info["yara"])); layers.append("YARA signature"); definitive = True

    risk, prob, hs = info["risk"], info["ml_prob"], info["heur_score"]
    if definitive:
        verdict = "block"
    elif risk >= block and prob is not None:     # heuristics alone never block
        verdict = "block"
    elif risk >= warn:
        verdict = "suspicious"
    else:
        verdict = "allow"

    sig = info.get("signature") or {}
    capped = False
    if verdict == "block" and not definitive and sig.get("status") == "valid":
        # Signed-code policy: a signature Windows verified means a known publisher vouches for the
        # file. Statistical evidence alone may warn about it but not auto-quarantine it.
        # (Stolen certificates exist, which is why it still warns; hashes and YARA still block.)
        verdict, capped = "suspicious", True

    if verdict != "allow" and not definitive:
        detail = (f"AI {prob:.0%}, heuristics {hs:.0%}" if prob is not None
                  else f"heuristics only, {hs:.0%}")
        reasons.append(f"overall risk {risk:.0%} ({detail})")
        if capped:
            reasons.append(f"not blocked: validly signed by {sig.get('signer') or 'a trusted publisher'}")
        if prob is not None and prob >= warn:
            layers.append("Machine learning")
        if hs >= 0.25:
            layers.append("Heuristics")
        if not layers:
            layers.append("Combined score")

    # an archive is as dangerous as its worst member
    rank = {"allow": 0, "suspicious": 1, "block": 2}
    for child in info.get("children") or []:
        cd = decide(child, warn, block)
        child["decision"] = cd
        if rank[cd["verdict"]] > 0:
            reasons.append(f"inside archive: {child['file']} is {cd['verdict']} ({'; '.join(cd['reasons'])})")
            for l in cd["layers"]:
                if l not in layers:
                    layers.append(l)
            if "Archive inspection" not in layers:
                layers.append("Archive inspection")
            if rank[cd["verdict"]] > rank[verdict]:
                verdict = cd["verdict"]
    return {"verdict": verdict, "trusted": False, "reasons": reasons, "layers": layers}


# --------------------------------------------------------------- logging
def log(event):
    event["time"] = datetime.now().isoformat(timespec="seconds")
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, default=str) + "\n")


def result_fields(info):
    """Numbers worth recording with every scan event."""
    out = {"sha256": info["sha256"], "risk": round(info["risk"], 4),
           "heuristic_score": round(info["heur_score"], 4), "file_type": info["type"]["label"]}
    if info["ml_prob"] is not None:
        out["ml_probability"] = round(info["ml_prob"], 4)
    if info.get("intel_label"):
        out["threat"] = info["intel_label"]
    return out


def summary(info):
    """JSON-safe summary of a scan (for --json, reports and the dashboard)."""
    d = info["decision"]
    return {
        "file": info["file"], "path": info.get("path"), "size": info["size"], "sha256": info["sha256"],
        "type": info["type"], "verdict": d["verdict"], "trusted": d["trusted"],
        "reasons": d["reasons"], "layers": d["layers"], "risk": round(info["risk"], 4),
        "ml_probability": None if info["ml_prob"] is None else round(info["ml_prob"], 4),
        "heuristic_score": round(info["heur_score"], 4), "threat_intel": info.get("intel_label"),
        "yara_block": info["yara"], "yara_warn": info.get("yara_warn", []),
        "signature": info.get("signature"),
        "findings": info["heuristics"]["findings"],
        "archive": info.get("archive"),
        "children": [summary(c) for c in info.get("children") or []],
        "scan_ms": info.get("scan_ms"),
    }


# ------------------------------------------------------------ prevention
def quarantine(path, reason, **extra):
    """Move a file into the encrypted quarantine vault and log it."""
    path = Path(path)
    item = vault.add(path, reason, **extra)
    log({"action": "quarantined", "file": path.name, "reason": reason, "vault_id": item["id"], **extra})
    print(f"[!] BLOCKED + QUARANTINED {path.name}  ({reason})")
    return item


def scan(path, do_quarantine=True, quiet=False, thresholds=None):
    path = Path(path)
    warn, block = thresholds or (None, None)
    info = analyze(path)
    d = decide(info, warn, block)
    info["decision"] = d
    reason = "; ".join(d["reasons"])
    fields = result_fields(info)
    if d["verdict"] == "block":
        if do_quarantine:
            quarantine(path, reason, layers=d["layers"], original_path=str(path.resolve()), **fields)
        else:
            log({"action": "flagged", "file": path.name, "reason": reason, "layers": d["layers"], **fields})
            if not quiet:
                print(f"[!] BLOCK {path.name}  ({reason})  (left in place: --no-quarantine)")
    elif d["verdict"] == "suspicious":
        log({"action": "suspicious", "file": path.name, "reason": reason, "layers": d["layers"], **fields})
        if not quiet:
            print(f"[?] SUSPICIOUS {path.name}  ({reason}). Left in place; review it.")
    else:
        log({"action": "clean", "file": path.name, "reason": reason, **fields})
        if not quiet:
            print(f"[ok] {path.name}" + ("  (allowlisted)" if d["trusted"] else "")
                  + f"  risk {info['risk']:.0%}")
    return info


def scan_tree(folder, do_quarantine=True, quiet=False):
    files = [p for p in Path(folder).rglob("*") if p.is_file()
             and QUARANTINE not in p.resolve().parents]
    results = []
    for p in files:
        try:
            results.append(scan(p, do_quarantine, quiet))
        except Exception as e:
            print(f"[!] could not scan {p}: {e}")
    counts = {v: sum(r["decision"]["verdict"] == v for r in results) for v in ("allow", "suspicious", "block")}
    print(f"\n{len(results)} files: {counts['allow']} allowed, {counts['suspicious']} suspicious, "
          f"{counts['block']} blocked")
    return results


def engine_status():
    b = get_bundle()
    return {
        "version": VERSION,
        "yara_backend": yara_engine.backend_name(),
        "yara_rules": yara_engine.rule_count(),
        "known_bad_hashes": threatintel.count(),
        "intel_updated": threatintel.meta().get("last_update"),
        "model": (b.get("model_name", type(b["model"]).__name__) if b else None),
        "model_features": len(b["columns"]) if b else 0,
        "model_metrics": b.get("metrics") if b else None,
        "model_error": _bundle_error,
        "allowlist": len(allowlist.load()),
        "quarantined": len(vault.items()),
        "integrity": integrity.verify(),
    }


# ------------------------------------------------------------------- CLI
def _print_info(info, indent=""):
    d = info["decision"]
    icon = {"allow": "ok ", "suspicious": "?? ", "block": "!! "}[d["verdict"]]
    print(f"{indent}[{icon}] {info['file']}  ->  {d['verdict'].upper()}   risk {info['risk']:.0%}"
          f"  ({info['type']['label']})")
    for r in d["reasons"]:
        print(f"{indent}      reason: {r}")
    for f in info["heuristics"]["findings"]:
        if f["points"]:
            print(f"{indent}      - [{f['severity']}] {f['title']}  (+{f['points']:.2f})")
    for c in info.get("children") or []:
        _print_info(c, indent + "    ")


def main(argv):
    cmds = {"scan", "watch", "allow", "unallow", "allowlist", "quarantine", "intel", "integrity", "info"}
    if len(argv) < 2 or argv[1] not in cmds:
        print(__doc__)
        return 0
    mode, args = argv[1], argv[2:]
    flags = {a for a in args if a.startswith("--")}
    pos = [a for a in args if not a.startswith("--")]

    if mode == "info":
        print(json.dumps(engine_status(), indent=2, default=str))
        return 0

    if mode == "integrity":
        if pos and pos[0] == "seal":
            m = integrity.seal()
            print(f"Sealed {sum(v is not None for v in m['files'].values())} engine files.")
            log({"action": "integrity_sealed"})
        else:
            r = integrity.verify()
            print({"ok": "OK: engine files unchanged since " + str(r["sealed"]),
                   "unsealed": "Not sealed yet: run 'python scanner.py integrity seal'",
                   "tampered": "TAMPERED: " + ", ".join(r["changed"])}[r["status"]])
            return 1 if r["status"] == "tampered" else 0
        return 0

    if mode == "allowlist":
        entries = allowlist.load()
        print(f"{len(entries)} trusted file(s)")
        for sha, e in entries.items():
            print(f"  {sha[:16]}...  {e.get('name', '')}  (added {e.get('added', '?')})")
        return 0

    if mode == "quarantine":
        sub = pos[0] if pos else "list"
        if sub == "list":
            items = vault.items()
            print(f"{len(items)} item(s) in quarantine")
            for it in items:
                print(f"  {it['id']:<32} {it['name']:<30} {it['quarantined']}  {it.get('reason', '')[:60]}")
        elif sub in ("restore", "delete") and len(pos) > 1:
            it = vault.get(pos[1])
            if it is None:
                print("No such item. Use 'python scanner.py quarantine list'.")
                return 1
            if sub == "restore":
                digest = vault.sha256_of(pos[1])
                dest = vault.restore(pos[1])
                log({"action": "restored", "file": it["name"], "sha256": digest, "restored_to": str(dest)})
                print(f"Restored to {dest}")
            else:
                vault.delete(pos[1])
                log({"action": "deleted", "file": it["name"], "sha256": it.get("sha256")})
                print("Deleted permanently.")
        else:
            print("usage: python scanner.py quarantine [list | restore <id> | delete <id>]")
        return 0

    if mode == "intel":
        sub = pos[0] if pos else "status"
        if sub == "update":
            try:
                n = threatintel.update()
                print(f"Added {n} new hashes. {threatintel.count():,} known-bad hashes in total.")
                log({"action": "intel_updated", "reason": f"{n} new hashes from MalwareBazaar"})
            except Exception as e:
                print(f"Update failed: {e}")
                return 1
        elif sub == "import" and len(pos) > 1:
            print(f"Imported {threatintel.import_file(pos[1])} new hashes.")
        elif sub == "add" and len(pos) > 1:
            threatintel.add(pos[1], " ".join(pos[2:]) or "added manually")
            print("Added.")
        else:
            m = threatintel.meta()
            print(f"{threatintel.count():,} known-bad hashes; last update: {m.get('last_update', 'never')}")
        return 0

    if not pos:
        print(f"usage: python scanner.py {mode} <path>")
        return 1
    target = pos[0]

    if mode == "scan":
        integ = integrity.verify()
        if integ["status"] == "tampered":
            print(f"[!!] WARNING: engine files changed since sealing: {', '.join(integ['changed'])}")
            log({"action": "alert", "reason": "engine files modified: " + ", ".join(integ["changed"])})
        do_q = "--no-quarantine" not in flags
        quiet = "--json" in flags
        if Path(target).is_dir():
            results = scan_tree(target, do_q, quiet)
        else:
            results = [scan(target, do_q, quiet)]
            if not quiet:
                _print_info(results[0])
        if "--json" in flags:
            print(json.dumps([summary(r) for r in results], indent=2, default=str))
        rep = next((a.split("=", 1)[1] for a in args if a.startswith("--report=")), None)
        if "--report" in args:
            i = args.index("--report")
            rep = args[i + 1] if i + 1 < len(args) else "scan_report.html"
        if rep:
            import report
            Path(rep).write_text(report.html_report([summary(r) for r in results]), encoding="utf-8")
            print(f"Report written to {rep}")
        return max(({"allow": 0, "suspicious": 1, "block": 2}[r["decision"]["verdict"]] for r in results),
                   default=0)
    if mode == "allow":
        digest = sha256(target)
        allowlist.add(digest, Path(target).name, "added from command line")
        log({"action": "allowlisted", "file": Path(target).name, "sha256": digest})
        print(f"Trusted {Path(target).name} ({digest[:16]}...)")
    elif mode == "unallow":
        digest = sha256(target)
        if allowlist.remove(digest):
            log({"action": "allowlist_removed", "file": Path(target).name, "sha256": digest})
            print("Removed from allowlist")
        else:
            print("That file was not on the allowlist")
    elif mode == "watch":
        import behavior
        behavior.watch(target, canaries="--no-canaries" not in flags)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
