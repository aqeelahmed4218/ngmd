"""Real-time protection: folder watcher + behaviour engine.

Scanning
  Every new or replaced file in the watched folder is scanned as soon as it has
  finished being written (its size stops changing).

Behaviour indicators (ransomware-style activity)
  1. Canary files   decoy documents planted in the folder. No real user or program
                    has a reason to touch them; any change, rename or delete is a
                    strong signal that something is walking through files and
                    encrypting them.                                   -> CRITICAL
  2. Entropy jump   a document that was ordinary text/data becomes almost perfectly
                    random after a write: it was most likely just encrypted. -> HIGH
  3. Rename burst   many files renamed to unknown extensions within seconds
                    (e.g. report.docx -> report.docx.locked).           -> HIGH
  4. Write burst    an unusually large number of modifications in a few seconds. -> MEDIUM

Response
  Every indicator is logged as an 'alert' event (the dashboard shows them).
  A CRITICAL or HIGH alert switches the watcher into LOCKDOWN for 10 minutes:
  anything that would normally only be 'suspicious' is quarantined instead.
  (A real product would also suspend the offending process from kernel mode;
  user-mode Python can't reliably tell which process wrote a file.)
"""
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config
import filetype
import scanner

LOCKDOWN_SECONDS = 600
DOC_LIKE = {".txt", ".csv", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".odt",
            ".rtf", ".md", ".json", ".xml", ".html", ".jpg", ".jpeg", ".png", ".bmp", ".sql", ".py"}
KNOWN_EXT = DOC_LIKE | filetype.EXECUTABLE_EXT | filetype.SCRIPT_EXT | {
    ".zip", ".rar", ".7z", ".gz", ".tmp", ".log", ".bak", ".ini", ".cfg", ".dat", ".crdownload", ".part"}

CANARY_FILES = {
    "budget_2026.xlsx.txt": "Quarter,Revenue,Costs\nQ1,120000,80000\nQ2,135000,82000\nQ3,128000,79000\n",
    "passwords_backup.txt": "This is a decoy file planted by the malware scanner.\n"
                            "If it changes, something is modifying files it has no reason to touch.\n",
    "family_photos_index.csv": "file,date,album\nimg_0001.jpg,2025-07-01,Holiday\nimg_0002.jpg,2025-07-02,Holiday\n",
}


def canary_names():
    return {f"{config.CANARY_PREFIX}-{n}" for n in CANARY_FILES}


def plant_canaries(folder):
    """Create decoy files (hidden on Windows). Returns their paths."""
    paths = []
    for name, body in CANARY_FILES.items():
        p = Path(folder) / f"{config.CANARY_PREFIX}-{name}"
        if not p.exists():
            p.write_text(body * 20, encoding="utf-8")
            if sys.platform == "win32":
                try:
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x2)   # FILE_ATTRIBUTE_HIDDEN
                except Exception:
                    pass
        paths.append(p)
    return paths


def remove_canaries(folder):
    for name in canary_names():
        p = Path(folder) / name
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass


class BehaviorEngine(FileSystemEventHandler):
    def __init__(self, folder, canaries=True, verbose=True):
        self.folder = Path(folder).resolve()
        self.verbose = verbose
        self.canaries = set()
        if canaries:
            self.canaries = {p.resolve() for p in plant_canaries(self.folder)}
        self.mods = deque()
        self.renames = deque()
        self.entropy = {}                    # path -> entropy when first seen
        self.lockdown_until = 0.0
        self.alerts = []
        self._pending = {}
        self._last_alert = {}
        self._lock = threading.Lock()
        self._snapshot()

    # ---------------------------------------------------------------- utils
    def _say(self, msg):
        if self.verbose:
            print(msg, flush=True)

    def _snapshot(self):
        """Remember how random existing documents are, to spot them being encrypted later."""
        for p in self.folder.rglob("*"):
            if p.is_file() and p.suffix.lower() in DOC_LIKE and p.resolve() not in self.canaries:
                try:
                    self.entropy[p.resolve()] = filetype.file_entropy(p, 1 << 20)
                except OSError:
                    pass

    def _skip(self, p):
        p = Path(p).resolve()
        return (config.QUARANTINE in p.parents or p.name in {
            config.LOG.name, "allowlist.json", "allowlist.tmp", config.HASHES_PATH.name}
            or p.suffix in {".vault"})

    @property
    def in_lockdown(self):
        return time.time() < self.lockdown_until

    def alert(self, severity, reason, path=None, indicator=None):
        # one alert per indicator every 30 s; repeats are counted, not re-logged
        now = time.time()
        last = self._last_alert.get(indicator)
        if indicator and last and now - last[0] < 30:
            last[1] += 1
            return
        if indicator and last and last[1]:
            reason += f" (+{last[1]} similar events since the previous alert)"
        self._last_alert[indicator] = [now, 0]
        event = {"action": "alert", "severity": severity, "reason": reason, "indicator": indicator,
                 "file": Path(path).name if path else None, "folder": str(self.folder)}
        self.alerts.append(event)
        scanner.log(dict(event))
        self._say(f"[!!] {severity.upper()} ALERT: {reason}")
        if severity in ("critical", "high"):
            first = not self.in_lockdown
            self.lockdown_until = time.time() + LOCKDOWN_SECONDS
            if first:
                scanner.log({"action": "lockdown", "severity": severity,
                             "reason": f"lockdown for {LOCKDOWN_SECONDS // 60} min after: {reason}"})
                self._say(f"[!!] LOCKDOWN: suspicious files will be quarantined for the next "
                          f"{LOCKDOWN_SECONDS // 60} minutes")

    # ------------------------------------------------------------- scanning
    def _scan_when_ready(self, path):
        """Wait until the file stops growing, then scan it (debounced per path)."""
        path = Path(path)
        with self._lock:
            if path in self._pending:
                return
            self._pending[path] = True
        try:
            last = -1
            for _ in range(40):                  # up to ~10 s
                try:
                    size = path.stat().st_size
                except FileNotFoundError:
                    return
                if size == last:
                    break
                last = size
                time.sleep(0.25)
            if not path.exists():
                return
            info = scanner.scan(path, quiet=not self.verbose)
            if info["decision"]["verdict"] == "suspicious" and self.in_lockdown and path.exists():
                scanner.quarantine(path, "lockdown: suspicious file during ransomware-like activity; "
                                   + "; ".join(info["decision"]["reasons"]),
                                   layers=info["decision"]["layers"] + ["Behaviour lockdown"],
                                   **scanner.result_fields(info))
            if path.suffix.lower() in DOC_LIKE and path.exists():
                self.entropy[path.resolve()] = filetype.file_entropy(path, 1 << 20)
        except Exception as e:
            self._say(f"[!] could not scan {path}: {e}")
        finally:
            with self._lock:
                self._pending.pop(path, None)

    # ------------------------------------------------------------- indicators
    def _canary_hit(self, path, what):
        if Path(path).resolve() in self.canaries:
            self.alert("critical", f"canary file {what}: {Path(path).name}. Something is tampering "
                       "with files it has no reason to touch (ransomware-like)", path, "canary")
            return True
        return False

    def _burst(self, q, limit):
        now = time.time()
        q.append(now)
        while q and now - q[0] > config.BURST_WINDOW_S:
            q.popleft()
        if len(q) >= limit:
            q.clear()
            return True
        return False

    def _check_entropy(self, path):
        p = Path(path).resolve()
        if p.suffix.lower() not in DOC_LIKE or not p.exists():
            return
        try:
            now = filetype.file_entropy(p, 1 << 20)
        except OSError:
            return
        before = self.entropy.get(p)
        self.entropy[p] = now
        compressed = p.suffix.lower() in {".docx", ".xlsx", ".pptx", ".jpg", ".jpeg", ".png", ".pdf"}
        # already-compressed formats are naturally random, so only plain documents are judged
        if before is not None and not compressed and before < 7.0 and now >= config.ENTROPY_JUMP:
            self.alert("high", f"{p.name} suddenly became random-looking (entropy {before:.1f} -> {now:.1f} "
                       "bits/byte): it was probably just encrypted", p, "entropy")

    # --------------------------------------------------------------- events
    def on_created(self, event):
        if event.is_directory or self._skip(event.src_path):
            return
        threading.Thread(target=self._scan_when_ready, args=(event.src_path,), daemon=True).start()

    def on_modified(self, event):
        if event.is_directory or self._skip(event.src_path):
            return
        if self._canary_hit(event.src_path, "was modified"):
            return
        self._check_entropy(event.src_path)
        if self._burst(self.mods, config.BURST_COUNT):
            self.alert("medium", f"burst of {config.BURST_COUNT}+ file modifications within "
                       f"{config.BURST_WINDOW_S} s", event.src_path, "write-burst")

    def on_deleted(self, event):
        if not event.is_directory:
            self._canary_hit(event.src_path, "was deleted")

    def on_moved(self, event):
        if event.is_directory:
            return
        if self._canary_hit(event.src_path, f"was renamed to {Path(event.dest_path).name}"):
            return
        # encrypted-then-renamed: compare the old document's entropy with the renamed file's
        src, dst = Path(event.src_path).resolve(), Path(event.dest_path).resolve()
        before = self.entropy.pop(src, None)
        if before is not None and before < 7.0 and dst.exists():
            try:
                now = filetype.file_entropy(dst, 1 << 20)
            except OSError:
                now = 0
            if now >= config.ENTROPY_JUMP:
                self.alert("high", f"{src.name} was overwritten with random-looking data and renamed to "
                           f"{dst.name} (entropy {before:.1f} -> {now:.1f}): looks encrypted", dst, "entropy")
        new_ext = Path(event.dest_path).suffix.lower()
        if new_ext and new_ext not in KNOWN_EXT:
            if self._burst(self.renames, config.RENAME_BURST_COUNT):
                self.alert("high", f"{config.RENAME_BURST_COUNT}+ files renamed to an unknown extension "
                           f"('{new_ext}') within {config.BURST_WINDOW_S} s, like ransomware "
                           "marking encrypted files", event.dest_path, "rename-burst")
        if not self._skip(event.dest_path):
            threading.Thread(target=self._scan_when_ready, args=(event.dest_path,), daemon=True).start()


def start(folder, canaries=True, verbose=True):
    """Start watching in the background. Returns (observer, engine)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    engine = BehaviorEngine(folder, canaries, verbose)
    obs = Observer()
    obs.schedule(engine, str(folder), recursive=True)
    obs.start()
    return obs, engine


PID_FILE = config.BASE / "watcher.pid"


def watch(folder, canaries=True):
    obs, engine = start(folder, canaries)
    PID_FILE.write_text(f"{os.getpid()}\n{Path(folder).resolve()}", encoding="utf-8")
    scanner.log({"action": "watch_started", "folder": str(Path(folder).resolve()),
                 "reason": f"real-time protection on ({len(engine.canaries)} canary files)"})
    print(f"Watching {folder} ({len(engine.canaries)} canary files planted). Ctrl+C to stop")
    try:
        while obs.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        obs.stop()
        obs.join()
        if canaries:
            remove_canaries(folder)
        scanner.log({"action": "watch_stopped", "folder": str(Path(folder).resolve())})
        try:
            PID_FILE.unlink()
        except OSError:
            pass


# ------------------------------------------------------------ safe demo
DEMO_DIR = config.BASE / "demo_sandbox"


def prepare_demo(n=25):
    """Fill demo_sandbox/ with harmless dummy documents for the ransomware simulation."""
    DEMO_DIR.mkdir(exist_ok=True)
    for i in range(n):
        (DEMO_DIR / f"report_{i:02d}.txt").write_text(
            f"Quarterly report {i}\n" + "Sales were steady this quarter. " * 60, encoding="utf-8")
    return DEMO_DIR


def simulate_ransomware(delay=0.05):
    """SAFE simulation of ransomware behaviour, for demonstrating the behaviour engine.

    It only touches files inside demo_sandbox/ (never anything else): it overwrites
    the dummy reports with random bytes ("encrypts" them), renames them to .locked,
    then touches a canary file, exactly the pattern real ransomware produces.
    """
    if not DEMO_DIR.exists():
        prepare_demo()
    touched = 0
    for p in sorted(DEMO_DIR.glob("report_*.txt")):
        if DEMO_DIR.resolve() not in p.resolve().parents:      # paranoia: stay in the sandbox
            continue
        p.write_bytes(os.urandom(max(256, p.stat().st_size)))
        os.replace(p, p.with_name(p.name + ".locked"))      # overwrite leftovers of an earlier run
        touched += 1
        time.sleep(delay)
    for c in canary_names():
        cp = DEMO_DIR / c
        if cp.exists():
            with open(cp, "ab") as f:
                f.write(os.urandom(64))
            break
    return touched


def reset_demo():
    """Delete the sandbox's .locked files and recreate clean dummy documents."""
    if DEMO_DIR.exists():
        for p in DEMO_DIR.glob("*.locked"):
            p.unlink()
    return prepare_demo()
