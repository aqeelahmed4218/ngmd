"""Explainability: why did the AI give this score?

explain(model, row, bundle)
  Tree models (Random Forest, Extra Trees, Gradient Boosting) -> SHAP TreeExplainer:
  exact contribution of each feature to this one prediction.
  Any other model -> "what-if" attribution: for each feature, how much the score
  would change if that value were typical of benign software instead
  (uses the benign medians stored in model.joblib).

Also plain-English descriptions of PE header features.
"""
import datetime as dt

import numpy as np
import pandas as pd

_explainer = None


def _shap(model, row):
    global _explainer
    import shap
    if _explainer is None or getattr(_explainer, "_model_ref", None) is not model:
        _explainer = shap.TreeExplainer(model)
        _explainer._model_ref = model
    sv = _explainer.shap_values(row)
    # SHAP's output shape differs across versions/models; normalise to 1-D for class 1
    if isinstance(sv, list):
        return np.array(sv[1])[0]
    sv = np.array(sv)
    return sv[0, :, 1] if sv.ndim == 3 else sv[0]


def _what_if(model, row, benign_median):
    base = model.predict_proba(row)[0, 1]
    trials = []
    for c in row.columns:
        t = row.copy()
        t[c] = benign_median.get(c, 0)
        trials.append(t)
    probs = model.predict_proba(pd.concat(trials))[:, 1]
    return base - probs           # positive: this value made it look MORE malicious


def explain(model, row: pd.DataFrame, top=8, bundle=None) -> pd.Series:
    """Top features by absolute contribution for the 'malicious' class.
    Positive = pushed toward malicious, negative = toward benign."""
    try:
        vals = _shap(model, row)
        method = "SHAP"
    except Exception:
        vals = _what_if(model, row, (bundle or {}).get("benign_median", {}))
        method = "what-if"
    s = pd.Series(vals, index=row.columns)
    s = s.reindex(s.abs().sort_values(ascending=False).index).head(top)
    s.attrs["method"] = method
    return s


# name -> (friendly label, why it matters). Wording is deliberately cautious:
# these are tendencies seen in data, not proof of anything.
FRIENDLY = {
    "TimeDateStamp": ("Build date", "When the program says it was built. Missing, fake or odd dates are more common in malware."),
    "MajorLinkerVersion": ("Build tool version", "Which version of the build tool created the file. Different groups use different tools, and the model has learned which versions are more common in each class."),
    "MinorLinkerVersion": ("Build tool minor version", "Minor version of the tool that built the file."),
    "MajorSubsystemVersion": ("Required Windows version", "The minimum Windows version the program says it needs."),
    "MinorSubsystemVersion": ("Required Windows minor version", "Minor part of the Windows version the program asks for."),
    "MajorOperatingSystemVersion": ("Target OS version", "The Windows version the program was built for."),
    "MinorOperatingSystemVersion": ("Target OS minor version", "Minor part of the OS version the program was built for."),
    "MajorImageVersion": ("Program version tag", "A version number embedded in the file by its author."),
    "MinorImageVersion": ("Program minor version tag", "Minor part of the embedded version number."),
    "Subsystem": ("Program type", "Whether it is a window app, a console app, a driver, etc."),
    "ImageBase": ("Preferred memory address", "Where the program asks to be loaded in memory. Unusual values can hint at unusual build tools."),
    "Characteristics": ("File flags", "Basic properties such as 'is an executable' or 'is a library (DLL)'."),
    "DllCharacteristics": ("Security flags", "Protections the file asks Windows to switch on (like ASLR and DEP). Some malware leaves these off."),
    "SizeOfStackReserve": ("Reserved stack memory", "How much working memory the program reserves up front."),
    "SizeOfStackCommit": ("Committed stack memory", "How much stack memory is set aside immediately."),
    "SizeOfHeapReserve": ("Reserved heap memory", "How much dynamic memory the program reserves up front."),
    "SizeOfHeapCommit": ("Committed heap memory", "How much dynamic memory is set aside immediately."),
    "NumberOfSections": ("Number of sections", "Programs are split into sections (code, data...). Unusual counts can point to packing or tampering."),
    "SizeOfCode": ("Size of code", "Total size of the program's executable instructions."),
    "SizeOfInitializedData": ("Size of data", "Total size of pre-filled data inside the file."),
    "SizeOfUninitializedData": ("Size of empty data space", "Memory the program reserves but starts empty."),
    "SizeOfImage": ("Size once loaded", "How much memory the file takes after Windows loads it."),
    "SizeOfHeaders": ("Size of headers", "Size of the 'table of contents' at the start of the file."),
    "AddressOfEntryPoint": ("Starting point", "Where the program begins running. Odd starting points can hint at packing."),
    "BaseOfCode": ("Code start offset", "Where the program's code begins inside the file."),
    "CheckSum": ("Integrity checksum", "Many legitimate programs have a valid checksum; many malware samples leave it as 0."),
    "SectionAlignment": ("Section alignment", "How the file's sections are lined up in memory."),
    "FileAlignment": ("File alignment", "How the file's sections are lined up on disk."),
    "Machine": ("Target processor", "Which kind of computer chip the program is built for."),
    "Magic": ("32/64-bit format", "Whether the file uses the 32-bit or 64-bit layout."),
    "NumberOfRvaAndSizes": ("Header table entries", "How many entries are in the file's directory table."),
    "LoaderFlags": ("Loader flags", "A rarely used field. Non-zero values are unusual."),
    "PointerToSymbolTable": ("Debug symbol pointer", "Points to debugging info. Usually 0 in released programs."),
    "NumberOfSymbols": ("Debug symbol count", "How many debugging symbols are included."),
    "SizeOfOptionalHeader": ("Optional header size", "Size of one part of the file header."),
    "e_lfanew": ("Offset to main header", "Where the main Windows header starts in the file."),
}

_SUBSYSTEM = {1: "Native (driver)", 2: "Windows window app", 3: "Windows console app",
              5: "OS/2 console", 7: "POSIX console", 9: "Windows CE", 10: "EFI application"}
_MACHINE = {0x14C: "Intel 32-bit", 0x8664: "Intel/AMD 64-bit", 0x1C0: "ARM", 0xAA64: "ARM 64-bit"}
_HEX = {"ImageBase", "AddressOfEntryPoint", "BaseOfCode", "Characteristics", "DllCharacteristics"}


def friendly(name):
    """Return (label, explanation) for a feature name."""
    if name in FRIENDLY:
        return FRIENDLY[name]
    if name.startswith("e_"):
        return (f"Old DOS header field ({name})",
                "Legacy data left over from the DOS era. Unusual values can hint at tampering or odd build tools.")
    label = "".join(" " + c if c.isupper() and i else c for i, c in enumerate(name)).strip()
    return (label, "A technical value from the file's structure.")


def _bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024


def fmt_value(name, v):
    """Human-friendly display of a raw feature value."""
    try:
        if name == "TimeDateStamp":
            v = int(v)
            if v == 0:
                return "not set (0)"
            d = dt.datetime.fromtimestamp(v, dt.timezone.utc)
            s = d.strftime("%Y-%m-%d")
            return s + (" (in the future!)" if d > dt.datetime.now(dt.timezone.utc) else "")
        if name == "Machine":
            return _MACHINE.get(int(v), f"0x{int(v):X}")
        if name == "Subsystem":
            return _SUBSYSTEM.get(int(v), str(int(v)))
        if name in _HEX:
            return f"0x{int(v):X}"
        if name.startswith("SizeOf") and name != "SizeOfOptionalHeader":
            return _bytes(v)
        if float(v) == int(v):
            return f"{int(v):,}"
        return f"{float(v):.2f}"
    except Exception:
        return str(v)


def describe_contributions(row: pd.DataFrame, contrib: pd.Series) -> pd.DataFrame:
    """One row per top feature, with friendly label/value/explanation."""
    out = []
    for name, val in contrib.items():
        label, why = friendly(name)
        v = row.iloc[0][name]
        out.append({
            "feature": name, "label": label, "value": v,
            "value_str": fmt_value(name, v), "impact": float(val),
            "direction": "toward malicious" if val > 0 else "toward safe",
            "explanation": why,
        })
    return pd.DataFrame(out)
