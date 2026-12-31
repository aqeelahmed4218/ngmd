"""Look inside ZIP archives (and Office .docx/.xlsx files, which are ZIPs).

Malware is very often delivered inside archives, so each member is unpacked
into a private temporary folder (never next to the user's files, never run)
and scanned with the full pipeline, recursively up to ARCHIVE_MAX_DEPTH.

Safety limits: zip bombs (huge compression ratio or size), too many members
and deep nesting are refused rather than unpacked. Member paths are reduced to
their base name, so a crafted '../../evil.exe' can't escape the temp folder
("zip slip").
"""
import shutil
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from config import (ARCHIVE_MAX_DEPTH, ARCHIVE_MAX_MEMBER_BYTES, ARCHIVE_MAX_MEMBERS,
                    ARCHIVE_MAX_RATIO, ARCHIVE_MAX_TOTAL_BYTES)
from filetype import EXECUTABLE_EXT, SCRIPT_EXT


def _f(title, detail, severity, points, category="Archive"):
    return {"title": title, "detail": detail, "severity": severity, "points": points,
            "category": category}


def scan(path, analyze_fn, depth=0):
    """Returns {'members': int, 'children': [info...], 'findings': [...], 'skipped': [...]}.
    analyze_fn(member_path, depth=..., display_name=...) is the scanner's analyze()."""
    out = {"members": 0, "children": [], "findings": [], "skipped": []}
    if depth >= ARCHIVE_MAX_DEPTH:
        out["findings"].append(_f("Archive nested too deeply",
                                  f"Archives inside archives more than {ARCHIVE_MAX_DEPTH} levels deep "
                                  "were not opened. Deep nesting is a scanner-evasion trick.",
                                  "medium", 0.15))
        return out
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        out["findings"].append(_f("Damaged archive", f"Could not open the archive ({e}).", "low", 0.05))
        return out

    tmpdir = Path(tempfile.mkdtemp(prefix="ngmd-zip-"))
    try:
        infos = [i for i in z.infolist() if not i.is_dir()]
        out["members"] = len(infos)
        if len(infos) > ARCHIVE_MAX_MEMBERS:
            out["findings"].append(_f("Archive has too many files",
                                      f"{len(infos):,} files; only the first {ARCHIVE_MAX_MEMBERS} were checked.",
                                      "low", 0.05))
            infos = infos[:ARCHIVE_MAX_MEMBERS]

        total = sum(i.file_size for i in infos)
        packed = sum(i.compress_size for i in infos) or 1
        if total > ARCHIVE_MAX_TOTAL_BYTES or total / packed > ARCHIVE_MAX_RATIO:
            out["findings"].append(_f("Possible zip bomb",
                                      f"Unpacks to {total / 1e6:,.0f} MB from {packed / 1e6:,.1f} MB "
                                      f"(ratio {total / packed:,.0f}:1). Not unpacked. Zip bombs crash "
                                      "or blind scanners.", "high", 0.40))
            return out

        risky_encrypted = []
        for i, info in enumerate(infos):
            name = PurePosixPath(info.filename.replace("\\", "/")).name or f"member{i}"
            ext = Path(name).suffix.lower()
            if info.flag_bits & 0x1:
                out["skipped"].append(f"{info.filename} (password-protected)")
                if ext in EXECUTABLE_EXT or ext in SCRIPT_EXT:
                    risky_encrypted.append(info.filename)
                continue
            if info.file_size > ARCHIVE_MAX_MEMBER_BYTES:
                out["skipped"].append(f"{info.filename} (too large)")
                continue
            target = tmpdir / f"{i:04d}_{name}"
            try:
                with z.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
            except Exception as e:
                out["skipped"].append(f"{info.filename} ({e})")
                continue
            child = analyze_fn(target, depth=depth + 1, display_name=info.filename)
            out["children"].append(child)

        if risky_encrypted:
            out["findings"].append(_f(
                "Password-protected archive hiding a program",
                f"Contains {', '.join(risky_encrypted[:3])} behind a password, so no scanner can see "
                "inside. Emailing malware as an encrypted ZIP with the password in the message is a "
                "very common trick.", "high", 0.30))
        exes = [c["file"] for c in out["children"] if Path(c["file"]).suffix.lower() in EXECUTABLE_EXT | SCRIPT_EXT]
        if exes and len(infos) <= 3:
            out["findings"].append(_f(
                "Archive whose main content is a program or script",
                f"Holds {', '.join(exes[:3])}. Archives sent as 'documents' that really contain a "
                "program or script are a common delivery method.", "low", 0.10))
    finally:
        z.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    return out
