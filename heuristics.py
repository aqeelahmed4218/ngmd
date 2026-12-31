"""Static heuristic layer: rule-of-thumb red flags that real engines also use.

Each check adds a few 'points' to a 0-1 heuristic score and produces a
plain-English finding. The weights below are hand-picked starting values, NOT
learned from data: tune them against your own test files and say so in your
report. Heuristics are weak evidence on their own, so scanner.py lets them
RAISE the AI score but never lower it, and they can warn but never block alone.

Checks
  PE files : packer section names, compressed/encrypted code, writable+executable
             sections, odd entry point, almost no imports, API combinations
             typical of malware (injection, keylogging, download+run, ...)
             verified digital signature (Windows WinVerifyTrust, see authenticode.py)
  any file : suspicious domains (webhooks, Tor, dynamic DNS), raw IP addresses,
             commands that delete backups / clear logs, switch off Defender,
             abuse built-in Windows tools (LOLBins), add start-up persistence
  scripts  : large encoded blobs, hidden windows, execution-policy bypass, heavy
             character-code obfuscation
  PDFs     : auto-run JavaScript, launch actions, embedded files
  names    : double extensions, right-to-left override, program disguised as a document
  YARA     : 'warn'-level hunting rules (packers, stealer traits, miners, macros)
"""
import ipaddress
import re
import textwrap
from pathlib import Path

import pefile

import authenticode
import filetype

MAX_READ = 16 * 1024 * 1024          # only the first 16 MB are string-scanned
EXEC, WRITE = 0x20000000, 0x80000000  # section characteristic flags

PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", "upx!", ".aspack", ".adata", ".nsp0", ".nsp1", ".nsp2",
    ".themida", ".vmp0", ".vmp1", ".vmp2", ".petite", ".mpress1", ".mpress2",
    ".enigma1", ".enigma2", ".packed", ".taz", ".perplex", "pec1", "pec2",
    "pecompact2", "kkrunchy",
}

# API groups. A finding needs BOTH halves of a pair, because single APIs are
# imported by plenty of harmless programs.
INJ_WRITE = {"writeprocessmemory", "ntwritevirtualmemory", "ntmapviewofsection"}
INJ_RUN = {"createremotethread", "createremotethreadex", "queueuserapc",
           "setthreadcontext", "rtlcreateuserthread"}
HOOK = {"setwindowshookexa", "setwindowshookexw"}
KEYS = {"getasynckeystate", "getkeyboardstate", "getrawinputdata"}
DOWNLOAD = {"urldownloadtofilea", "urldownloadtofilew",
            "urldownloadtocachefilea", "urldownloadtocachefilew"}
EXECUTE = {"shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
           "winexec", "createprocessa", "createprocessw"}
ANTIDEBUG = {"checkremotedebuggerpresent", "ntqueryinformationprocess",
             "ntsetinformationthread", "zwqueryinformationprocess",
             "outputdebugstringa", "outputdebugstringw"}
ENCRYPT = {"cryptencrypt", "bcryptencrypt", "cryptgenkey", "bcryptgeneratesymmetrickey"}
ENUMERATE = {"findfirstfilea", "findfirstfilew", "findfirstfileexa", "findfirstfileexw"}
MODIFY = {"movefileexa", "movefileexw", "deletefilea", "deletefilew"}

SUSPICIOUS_TEXT = [
    (r"discord(?:app)?\.com/api/webhooks", "a Discord webhook (often used to send stolen data out)"),
    (r"api\.telegram\.org/bot", "a Telegram bot address (often used for remote control or data theft)"),
    (r"pastebin\.com/raw|hastebin\.com|paste\.ee/r", "a raw paste-site link (often hosts payloads)"),
    (r"[a-z2-7]{16,56}\.onion\b", "a Tor hidden-service address"),
    (r"duckdns\.org|ddns\.net|no-ip\.(?:org|com)|hopto\.org|zapto\.org", "a dynamic-DNS domain (often used for command servers)"),
    (r"ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com", "a tunnelling-service domain"),
]
DESTRUCTIVE_TEXT = [
    r"vssadmin(?:\.exe)?\s+delete\s+shadows", r"wmic\s+shadowcopy\s+delete",
    r"wbadmin\s+delete\s+(?:catalog|backup)", r"bcdedit[^\r\n]{0,40}recoveryenabled\s+no",
    r"wevtutil(?:\.exe)?\s+cl\b",
]
# (regex, title, detail, severity, points, applies to PE files too?)
COMMAND_TEXT = [
    (r"(?:Set-MpPreference\s+-Disable(?:RealtimeMonitoring|IOAVProtection|BehaviorMonitoring)"
     r"|Add-MpPreference\s+-Exclusion(?:Path|Process|Extension)"
     r"|DisableAntiSpyware[^\r\n]{0,40}\b1\b)",
     "Tries to switch off or blind Microsoft Defender",
     "Found “{m}”. Disabling antivirus or adding exclusions is a typical first step of an attack.",
     "high", 0.45, True),
    (r"certutil(?:\.exe)?[^\r\n]{0,30}-(?:urlcache|decode)\b",
     "Abuses certutil to download or decode files",
     "Found “{m}”. certutil is a built-in Windows tool attackers misuse to fetch payloads (a 'LOLBin').",
     "medium", 0.25, True),
    (r"bitsadmin(?:\.exe)?[^\r\n]{0,30}/transfer",
     "Abuses bitsadmin to download files",
     "Found “{m}”. A built-in Windows downloader often misused by malware.", "medium", 0.20, True),
    (r"regsvr32[^\r\n]{0,40}/i:https?:|mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)"
     r"|rundll32[^\r\n]{0,40}javascript:",
     "Runs remote code through a built-in Windows tool",
     "Found “{m}”, a known technique (e.g. 'Squiblydoo') for running code fetched from the internet.",
     "high", 0.35, True),
    (r"-(?:w|win|window|windowstyle)\s+hidden",
     "Starts PowerShell with a hidden window",
     "Found “{m}”. Hiding the window keeps the user from noticing what runs.", "medium", 0.15, False),
    (r"-(?:ep|exec|executionpolicy)\s+bypass",
     "Bypasses PowerShell's script-safety setting",
     "Found “{m}”. Common in both admin scripts and malware.", "low", 0.10, False),
    (r"(?:CurrentVersion\\Run(?:Once)?\b|schtasks(?:\.exe)?\s+/create|\\Start Menu\\Programs\\Startup)",
     "Sets itself up to run at every start-up",
     "Found “{m}”. Persistence lets malware survive a reboot.", "medium", 0.15, False),
    (r"(?:\[char\]\s*\d{2,3}\s*\+?\s*){8,}|(?:chr\(\s*\d{2,3}\s*\)\s*[&+.]\s*){8,}"
     r"|(?:String\.fromCharCode\((?:\s*\d{2,3}\s*,){8,})",
     "Builds text from character codes (obfuscation)",
     "Long chains of character codes are used to hide commands from scanners.", "medium", 0.20, False),
]
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{800,}={0,2}")

KNOWN_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                   "208.67.222.222", "208.67.220.220"}

_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_URL = re.compile(r"https?://[^\s\"'<>\\]{4,200}", re.I)
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _finding(title, detail, severity, points, category):
    return {"title": title, "detail": detail, "severity": severity,
            "points": points, "category": category}


# ------------------------------------------------------------------ PE checks
def _import_names(pe):
    names = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name:
                names.add(imp.name.decode("latin-1").lower())
    return names


def check_pe(path, info=None):
    info = {} if info is None else info
    findings = []
    try:
        pe = pefile.PE(str(path))
    except Exception:
        return [_finding("Damaged Windows program header",
                         "The file says it is a Windows program but its internal structure is broken. "
                         "Malware sometimes does this to confuse scanners.",
                         "low", 0.15, "Structure")]
    try:
        sections = pe.sections
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        size = pe.__data__.__len__() if hasattr(pe, "__data__") else 0

        # --- section based checks
        for s in sections:
            raw = s.Name.rstrip(b"\x00")
            name = raw.decode("latin-1").strip()
            ent, ch = s.get_entropy(), s.Characteristics
            is_exec, is_write = bool(ch & EXEC), bool(ch & WRITE)

            if name.lower() in PACKER_SECTIONS:
                findings.append(_finding(
                    f"Packer section name: {name}",
                    "Packers compress or scramble a program so scanners can't see inside. Common in "
                    "malware, but a few legitimate programs use them too.", "high", 0.35, "Packing"))
            elif not name or any(not 32 <= b < 127 for b in raw):
                findings.append(_finding(
                    "Section with an unreadable name",
                    "Normal build tools give sections readable names like .text or .data.",
                    "low", 0.10, "Structure"))
            if is_exec and ent > 7.0 and s.SizeOfRawData >= 1024:
                findings.append(_finding(
                    f"Program code looks scrambled (section {name or '?'})",
                    f"The code section's randomness score is {ent:.2f} out of 8. Real code is rarely "
                    "this random. It usually means the code is compressed or encrypted.",
                    "high", 0.30, "Packing"))
            elif (not is_exec and ent > 7.3 and s.SizeOfRawData >= 4096
                  and name.lower() not in {".rsrc", ".reloc"}):
                findings.append(_finding(
                    f"Very random data in section {name or '?'}",
                    f"Randomness score {ent:.2f} out of 8, which suggests hidden or encrypted data.",
                    "low", 0.10, "Packing"))
            if is_exec and is_write:
                findings.append(_finding(
                    f"Section {name or '?'} is both writable and executable",
                    "Code that can rewrite itself is typical of packers and some malware.",
                    "medium", 0.20, "Structure"))

        # --- entry point
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep and not is_dll:
            ep_sec = pe.get_section_by_rva(ep)
            if ep_sec is None:
                findings.append(_finding(
                    "Program starts outside all of its sections",
                    "The first instruction lives in an unusual place, a trick used by packers and "
                    "file infectors.", "medium", 0.25, "Structure"))
            elif not ep_sec.Characteristics & EXEC:
                findings.append(_finding(
                    "Program starts in a non-code section",
                    "Execution begins in a section that isn't marked as code.",
                    "medium", 0.20, "Structure"))
            elif len(sections) > 1 and ep_sec is sections[-1]:
                findings.append(_finding(
                    "Program starts in its last section",
                    "Packers and file infectors often hide their startup code at the end.",
                    "low", 0.10, "Structure"))

        # --- imports
        names = _import_names(pe)
        dlls = {e.dll.decode("latin-1").lower() for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}
        managed = "mscoree.dll" in dlls
        if managed:
            findings.append(_finding(
                ".NET program", "Written in .NET, so the usual import checks don't apply.",
                "info", 0.0, "Imports"))
        elif len(names) <= 5 and size > 50_000 and not is_dll:
            findings.append(_finding(
                f"Almost no imported functions ({len(names)})",
                "Normal programs ask Windows for dozens of functions. A big file with almost none "
                "usually hides them (packed or self-loading).", "medium", 0.25, "Imports"))

        if names & INJ_WRITE and names & INJ_RUN:
            findings.append(_finding(
                "Can inject code into other programs",
                "Imports functions to write into another program's memory and start code there "
                "(process injection).", "high", 0.35, "Imports"))
        if names & HOOK and names & KEYS:
            findings.append(_finding(
                "Can capture keystrokes",
                "Imports functions for system-wide keyboard hooks and key-state reading, "
                "as keyloggers do.", "high", 0.30, "Imports"))
        if names & DOWNLOAD and names & EXECUTE:
            findings.append(_finding(
                "Can download and run files",
                "Imports functions to fetch a file from the internet and launch a program.",
                "medium", 0.25, "Imports"))
        if len(names & ANTIDEBUG) >= 2:
            findings.append(_finding(
                "Checks whether it is being analysed",
                "Imports several anti-debugging functions, which malware uses to evade researchers.",
                "medium", 0.20, "Imports"))
        if names & ENCRYPT and names & ENUMERATE and names & MODIFY:
            findings.append(_finding(
                "Has ransomware-style abilities",
                "Imports functions to search for files, encrypt data, and delete or rename files.",
                "medium", 0.25, "Imports"))

        # --- digital signature (verified by Windows, not just "present")
        sig = authenticode.check(path, pe)
        signer = sig.get("signer") or "unknown signer"
        if sig["status"] == "valid":
            findings.append(_finding(
                f"Valid digital signature ({signer})",
                "Windows confirmed the signature: the file is unchanged since the publisher signed it. "
                "Signed malware exists (stolen certificates), so this only lowers the score.",
                "info", -0.15, "Reputation"))
        elif sig["status"] == "invalid":
            findings.append(_finding(
                "Broken digital signature",
                sig["message"] + " Legitimate software is never shipped like this; it suggests the "
                "file was tampered with (e.g. a trojanised installer).", "high", 0.35, "Reputation"))
        elif sig["status"] == "untrusted":
            findings.append(_finding(
                f"Untrusted signature ({signer})", sig["message"], "low", 0.10, "Reputation"))
        elif sig["status"] == "present":
            findings.append(_finding(
                "Carries a digital signature block", sig["message"], "info", -0.05, "Reputation"))
        info["signature"] = sig
    finally:
        pe.close()
    return findings


# ------------------------------------------------------------ string checks
def _text_of(path):
    with open(path, "rb") as f:
        data = f.read(MAX_READ)
    parts = [m.decode("ascii", "ignore") for m in _ASCII.findall(data)]
    parts += [m.decode("utf-16le", "ignore") for m in _WIDE.findall(data)]
    return "\n".join(parts)[:8_000_000]


def check_strings(path, is_pe=False, kind=None):
    findings, text = [], _text_of(path)

    for pattern, title, detail, sev, pts, pe_too in COMMAND_TEXT:
        if is_pe and not pe_too:
            continue
        m = re.search(pattern, text, re.I)
        if m:
            findings.append(_finding(title, detail.format(m=m.group(0)[:60]), sev, pts, "Commands"))

    if not is_pe and kind in ("script", "text", "rtf", None):
        blob = _B64_BLOB.search(text)
        if blob:
            findings.append(_finding(
                f"Contains a large encoded blob ({len(blob.group(0)):,} characters)",
                "A long Base64 block inside a script usually hides a second program or payload.",
                "medium", 0.20, "Obfuscation"))

    for pattern, label in SUSPICIOUS_TEXT:
        m = re.search(pattern, text, re.I)
        if m:
            findings.append(_finding(
                "Contains a suspicious internet address",
                f"The file contains {label}: “{m.group(0)[:60]}”.", "high", 0.30, "Strings"))
            break

    for pattern in DESTRUCTIVE_TEXT:
        m = re.search(pattern, text, re.I)
        if m:
            findings.append(_finding(
                "Contains commands that destroy backups or logs",
                f"Found “{m.group(0)[:50]}”, a command ransomware uses to stop recovery.",
                "high", 0.50, "Strings"))
            break

    ips = []
    for m in _IP.finditer(text):
        ip = m.group(0)
        if ip in KNOWN_RESOLVERS or ip in ips:
            continue
        if "version" in text[max(0, m.start() - 40):m.start()].lower():
            continue                      # e.g. 'FileVersion 1.1.0.14' is not an address
        try:
            if ipaddress.ip_address(ip).is_global:
                ips.append(ip)
        except ValueError:
            pass
        if len(ips) >= 50:
            break
    if ips:
        findings.append(_finding(
            f"Contains {len(ips)} hard-coded internet address(es)",
            "Examples: " + ", ".join(ips[:3]) + ". Malware often talks to servers by raw IP; "
            "some legitimate software does too.", "low", 0.10, "Strings"))

    urls = list(dict.fromkeys(_URL.findall(text)))
    if urls:
        findings.append(_finding(
            f"Contains {len(urls)} web address(es)",
            "Examples: " + ", ".join(u[:50] for u in urls[:3]) + ". Very common in normal software, "
            "so this adds no risk by itself.", "info", 0.0, "Strings"))
    return findings


# ---------------------------------------------------------------------- main
YARA_POINTS = {"Packer": 0.10, "Macro": 0.30, "Info stealer": 0.30, "Miner": 0.35,
               "Obfuscation": 0.30, "Phishing": 0.30}


def check_pdf(path):
    """Risky PDF features: JavaScript that runs on open, launch actions, embedded files."""
    with open(path, "rb") as f:
        data = f.read(MAX_READ)
    has = lambda *keys: any(re.search(rb"/" + k + rb"(?![A-Za-z])", data) for k in keys)
    out = []
    js, auto = has(rb"JavaScript", rb"JS"), has(rb"OpenAction", rb"AA")
    if js and auto:
        out.append(_finding("PDF runs JavaScript automatically",
                            "The PDF contains JavaScript and an action that fires when it is opened, "
                            "a common way to exploit PDF readers.", "medium", 0.30, "Document"))
    elif js:
        out.append(_finding("PDF contains JavaScript", "Most ordinary PDFs don't need scripts.",
                            "low", 0.10, "Document"))
    if has(rb"Launch"):
        out.append(_finding("PDF can launch programs",
                            "A /Launch action asks the reader to start another program.",
                            "high", 0.35, "Document"))
    if has(rb"EmbeddedFile"):
        out.append(_finding("PDF carries an embedded file",
                            "Files hidden inside PDFs are sometimes used to deliver malware.",
                            "low", 0.10, "Document"))
    return out


def analyze(path, ftype=None, yara_warn=()):
    """Return {'score': 0-1, 'findings': [...], 'is_pe': bool, 'signature': {...} or None}.

    ftype      result of filetype.detect() (computed here if not given)
    yara_warn  'warn'-level YARA matches to fold in as heuristic evidence
    """
    path = Path(path)
    ftype = ftype or filetype.detect(path)
    is_pe = ftype["kind"] == "pe"
    info = {}
    findings = (check_pe(path, info) if is_pe else [])
    findings += check_strings(path, is_pe, ftype["kind"])
    if ftype["kind"] == "pdf":
        findings += check_pdf(path)
    for title, detail, sev, pts, cat in filetype.name_findings(path.name, ftype["kind"]):
        findings.append(_finding(title, detail, sev, pts, cat))
    for m in yara_warn:
        fam = m.get("family", "")
        pts = YARA_POINTS.get(fam, 0.25)
        findings.append(_finding(
            f"Signature hint: {m['rule'].replace('_', ' ')}",
            m.get("description", "Matched a hunting rule.") +
            " (A 'warn' rule: suspicious, but also seen in legitimate files.)",
            "medium" if pts >= 0.25 else "low", pts, "Signatures"))

    score = max(0.0, min(1.0, sum(f["points"] for f in findings)))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (order[f["severity"]], -f["points"]))
    return {"score": score, "findings": findings, "is_pe": is_pe,
            "signature": info.get("signature")}


def wrap(text, width=60):
    """Line-wrap for chart hover text."""
    return "<br>".join(textwrap.wrap(text, width))
