"""What is this file really? (magic bytes, not the file name)

Attackers rename files ("invoice.pdf.exe", "photo.jpg" that is really a
program). We identify the type from the first bytes and compare it with the
extension, and we flag classic file-name tricks.
"""
import math
import zipfile
from collections import Counter
from pathlib import Path

EXECUTABLE_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".ocx", ".drv"}
SCRIPT_EXT = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd",
              ".hta", ".py", ".sh", ".php", ".pl", ".rb", ".jar", ".lnk", ".reg", ".scf", ".iso", ".img"}
DOC_EXT = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm",
           ".rtf", ".txt", ".csv", ".odt", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3",
           ".mp4", ".avi", ".mov", ".wav", ".zip", ".rar", ".7z"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}

KIND_LABEL = {
    "pe": "Windows program (PE)", "elf": "Linux program (ELF)", "macho": "macOS program (Mach-O)",
    "zip": "ZIP archive", "ooxml": "Office document (Word/Excel/PowerPoint)",
    "ole": "Legacy Office document (OLE)", "pdf": "PDF document", "lnk": "Windows shortcut (.lnk)",
    "rar": "RAR archive", "7z": "7-Zip archive", "gzip": "GZIP archive", "png": "PNG image",
    "jpeg": "JPEG image", "gif": "GIF image", "rtf": "RTF document", "script": "Script",
    "text": "Text file", "empty": "Empty file", "binary": "Unknown binary data",
}
_SIGNATURES = [
    (b"MZ", "pe"), (b"\x7fELF", "elf"), (b"\xcf\xfa\xed\xfe", "macho"), (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xca\xfe\xba\xbe", "macho"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"%PDF", "pdf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gzip"), (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"{\\rtf", "rtf"),
]
# extension -> kinds that are a legitimate match for it
_EXPECTED = {
    ".pdf": {"pdf"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".png": {"png"}, ".gif": {"gif"},
    ".docx": {"ooxml", "zip"}, ".xlsx": {"ooxml", "zip"}, ".pptx": {"ooxml", "zip"},
    ".docm": {"ooxml", "zip"}, ".xlsm": {"ooxml", "zip"}, ".pptm": {"ooxml", "zip"},
    ".doc": {"ole", "rtf"}, ".xls": {"ole"}, ".ppt": {"ole"}, ".zip": {"zip", "ooxml"},
    ".rar": {"rar"}, ".7z": {"7z"}, ".txt": {"text", "empty"}, ".csv": {"text", "empty"},
    ".rtf": {"rtf"},
}
RTLO = "\u202e"


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte: 0 = all the same byte, 8 = perfectly random."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path, limit=8 * 1024 * 1024) -> float:
    with open(path, "rb") as f:
        return entropy(f.read(limit))


def _looks_text(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in head)
    return printable / len(head) > 0.95


def detect(path) -> dict:
    """{'kind', 'label', 'ext', 'entropy'} for a file on disk."""
    path = Path(path)
    with open(path, "rb") as f:
        head = f.read(8192)
    kind = None
    if not head:
        kind = "empty"
    for sig, k in _SIGNATURES:
        if head.startswith(sig):
            kind = k
            break
    if kind == "zip":
        try:
            with zipfile.ZipFile(path) as z:
                if "[Content_Types].xml" in z.namelist():
                    kind = "ooxml"
        except Exception:
            pass
    ext = path.suffix.lower()
    if kind is None:
        if ext in SCRIPT_EXT and _looks_text(head):
            kind = "script"
        elif _looks_text(head):
            kind = "script" if head.lstrip().startswith((b"#!", b"<?php", b"@echo")) else "text"
        else:
            kind = "binary"
    return {"kind": kind, "label": KIND_LABEL.get(kind, kind), "ext": ext,
            "entropy": round(file_entropy(path), 3)}


def name_findings(name: str, kind: str):
    """Red flags in the file NAME and its match with the content.
    Returns heuristic findings in the same format as heuristics.py."""
    out = []
    lower = name.lower()
    suffixes = [s.lower() for s in Path(lower).suffixes]
    ext = suffixes[-1] if suffixes else ""

    if RTLO in name:
        out.append(("File name hides its real extension",
                    "The name contains an invisible right-to-left character, a trick that makes "
                    "'invoice\u202egpj.exe' display as 'invoiceexe.jpg'.", "high", 0.40, "File name"))
    if len(suffixes) >= 2 and suffixes[-2] in DOC_EXT and (ext in EXECUTABLE_EXT or ext in SCRIPT_EXT):
        out.append((f"Double extension ({suffixes[-2]}{ext})",
                    f"The name pretends to be a {suffixes[-2]} file but really ends in {ext}. "
                    "Windows hides known extensions, so users see only the harmless-looking part.",
                    "high", 0.35, "File name"))
    if " " * 6 in name:
        out.append(("File name padded with spaces",
                    "Long runs of spaces push the real extension out of view.", "medium", 0.15, "File name"))

    exe_kinds = {"pe", "elf", "macho"}
    if kind in exe_kinds and ext and ext not in EXECUTABLE_EXT and ext not in {".bin", ".dat", ".tmp", ".quarantined"}:
        out.append(("Program disguised as another file type",
                    f"The name ends in {ext} but the content is a {KIND_LABEL[kind]}. "
                    "Disguising programs as documents or pictures is a classic malware trick.",
                    "high", 0.40, "File name"))
    elif ext in _EXPECTED and kind not in _EXPECTED[ext] and kind not in {"text", "binary", "empty"}:
        out.append(("Content doesn't match the extension",
                    f"Named {ext} but the content is a {KIND_LABEL.get(kind, kind)}.",
                    "low", 0.10, "File name"))
    if ext in MACRO_EXT:
        out.append(("Macro-enabled Office format",
                    f"{ext} files can contain macros (small programs). Most everyday documents don't need them.",
                    "low", 0.05, "File name"))
    return out
