"""YARA signature layer with three interchangeable back ends.

1. yara-python  (the classic C engine)          -> pip install yara-python
2. yara-x       (VirusTotal's newer Rust engine) -> pip install yara-x
3. built-in     a tiny pure-Python matcher for the simple rules in rules.yar
                (plain/nocase text strings, hex strings without jumps,
                 "any of them", "all of them", "N of them", "$a and $b" ...)

The first one that imports is used, so the project runs on any Python version
(yara-python has no prebuilt wheel for some new Python releases on Windows).

match(path) -> list of {"rule": name, "description": ..., "severity": ...}
"""
import re
from pathlib import Path

from config import RULES_PATH

MAX_BYTES = 64 * 1024 * 1024       # never feed more than this to the fallback matcher


def _meta_dict(meta):
    if isinstance(meta, dict):
        return meta
    return {k: v for k, v in meta}


class _YaraPython:
    name = "yara-python"

    def __init__(self, source_path):
        import yara
        self._rules = yara.compile(filepath=str(source_path))

    def match_bytes(self, data):
        return [{"rule": m.rule, **_meta_dict(m.meta)} for m in self._rules.match(data=data)]

    def match_file(self, path):
        return [{"rule": m.rule, **_meta_dict(m.meta)} for m in self._rules.match(str(path))]


class _YaraX:
    name = "yara-x"

    def __init__(self, source_path):
        import yara_x
        self._rules = yara_x.compile(Path(source_path).read_text(encoding="utf-8"))
        self._yx = yara_x

    def match_bytes(self, data):
        res = self._yx.Scanner(self._rules).scan(data)
        return [{"rule": m.identifier, **_meta_dict(m.metadata)} for m in res.matching_rules]

    def match_file(self, path):
        res = self._yx.Scanner(self._rules).scan_file(str(path))
        return [{"rule": m.identifier, **_meta_dict(m.metadata)} for m in res.matching_rules]


# ------------------------------------------------------------- fallback engine
_RULE_RE = re.compile(r"rule\s+(\w+)(?:\s*:\s*[\w ]+)?\s*\{(.*?)\n\}", re.S)
_SECTION_RE = re.compile(r"(meta|strings|condition)\s*:", re.S)
_STR_RE = re.compile(r'(\$\w*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"([^\n]*)|\{([0-9A-Fa-f?\s]+)\}([^\n]*))')
_META_RE = re.compile(r'(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(\S+))')


def _unescape(s):
    return (s.replace(r"\\", "\x00BS\x00").replace(r"\"", '"').replace(r"\n", "\n")
             .replace(r"\t", "\t").replace("\x00BS\x00", "\\"))


class _Builtin:
    name = "built-in (pure Python)"

    def __init__(self, source_path):
        text = Path(source_path).read_text(encoding="utf-8")
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        text = re.sub(r"(?m)//[^\n]*$", "", text)
        self.rules = []
        for name, body in _RULE_RE.findall(text):
            parts = _SECTION_RE.split(body)
            sec = {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}
            meta = {m[0]: (m[1] if m[1] else m[2]) for m in _META_RE.findall(sec.get("meta", ""))}
            strings = {}
            for ident, txt, mods, hexs, hmods in _STR_RE.findall(sec.get("strings", "")):
                mods = (mods or hmods).lower()
                if hexs:
                    pat = b"".join(b"." if t == "??" else re.escape(bytes.fromhex(t))
                                   for t in hexs.split())
                    strings[ident] = [re.compile(pat, re.S)]
                    continue
                raw = _unescape(txt)
                flags = re.I | re.S if "nocase" in mods else re.S
                pats = []
                if "wide" not in mods or "ascii" in mods:
                    pats.append(re.compile(re.escape(raw.encode("latin-1", "ignore")), flags))
                if "wide" in mods:
                    pats.append(re.compile(re.escape(raw.encode("utf-16le")), flags))
                strings[ident] = pats
            cond = " ".join(sec.get("condition", "").split())
            self.rules.append((name, meta, strings, cond))

    @staticmethod
    def _eval(cond, hits, at0=None):
        c = cond
        at0 = at0 or {}
        c = re.sub(r"(\$\w*) at 0\b", lambda m: str(at0.get(m.group(1), False)), c)
        n_hit = sum(hits.values())
        c = re.sub(r"\bany of them\b", str(n_hit >= 1), c)
        c = re.sub(r"\ball of them\b", str(n_hit == len(hits)), c)
        c = re.sub(r"\b(\d+) of them\b", lambda m: str(n_hit >= int(m.group(1))), c)
        c = re.sub(r"\b(\d+|any|all) of \(([^)]*)\)",
                   lambda m: _of_group(m.group(1), m.group(2), hits), c)
        c = re.sub(r"\$\w*", lambda m: str(hits.get(m.group(0), False)), c)
        if not re.fullmatch(r"[\sTrueFalsandotr()]*", c):
            return False                  # unsupported syntax: never invent a match
        try:
            return bool(eval(c, {"__builtins__": {}}, {}))   # only True/False/and/or/not/()
        except Exception:
            return False

    def match_bytes(self, data):
        out = []
        for name, meta, strings, cond in self.rules:
            hits = {k: any(p.search(data) for p in pats) for k, pats in strings.items()}
            at0 = {k: any(p.match(data) for p in pats) for k, pats in strings.items()}
            if self._eval(cond, hits, at0):
                out.append({"rule": name, **meta})
        return out

    def match_file(self, path):
        with open(path, "rb") as f:
            return self.match_bytes(f.read(MAX_BYTES))


def _of_group(n, group, hits):
    names = [g.strip() for g in group.split(",") if g.strip()]
    sel = []
    for g in names:
        if g.endswith("*"):
            sel += [v for k, v in hits.items() if k.startswith(g[:-1])]
        else:
            sel.append(hits.get(g, False))
    k = sum(sel)
    if n == "any":
        return str(k >= 1)
    if n == "all":
        return str(k == len(sel))
    return str(k >= int(n))


_engine = None
_engine_mtime = None


def engine():
    """Load (and hot-reload after edits) the rules with the best available back end."""
    global _engine, _engine_mtime
    mtime = RULES_PATH.stat().st_mtime
    if _engine is None or mtime != _engine_mtime:
        last_err = None
        for cls in (_YaraPython, _YaraX, _Builtin):
            try:
                _engine = cls(RULES_PATH)
                break
            except ImportError:
                continue
            except Exception as e:          # a syntax error should surface, not be hidden
                last_err = e
                if cls is _Builtin:
                    raise
        _engine_mtime = mtime
        if _engine is None and last_err:
            raise last_err
    return _engine


def backend_name():
    return engine().name


def rule_count():
    return len(re.findall(r"(?m)^\s*rule\s+\w+", RULES_PATH.read_text(encoding="utf-8")))


def match(path):
    return engine().match_file(path)


def match_bytes(data):
    return engine().match_bytes(data)
