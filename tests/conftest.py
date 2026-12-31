"""Shared fixtures. Every test runs in a sandbox: its own log, quarantine vault and
allowlist in a temp folder, so the real events.jsonl / quarantine are never touched.
All samples are harmless text or copies of legitimate programs."""
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import allowlist  # noqa: E402
import behavior  # noqa: E402
import config  # noqa: E402
import scanner  # noqa: E402
import vault  # noqa: E402

# Only the identifier: matches our YARA rule but isn't the real 68-byte EICAR file,
# so the OS antivirus doesn't delete it mid-test.
EICAR_ID = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
SIGNED_EXE = Path(sys.executable)          # python.exe is Authenticode-signed on Windows


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    q, r = tmp_path / "quarantine", tmp_path / "restored"
    q.mkdir()
    monkeypatch.setattr(config, "LOG", tmp_path / "events.jsonl")
    monkeypatch.setattr(scanner, "LOG", tmp_path / "events.jsonl")
    monkeypatch.setattr(vault, "QUARANTINE", q)
    monkeypatch.setattr(vault, "RESTORED", r)
    monkeypatch.setattr(allowlist, "PATH", tmp_path / "allowlist.json")
    monkeypatch.setattr(behavior, "DEMO_DIR", tmp_path / "demo")
    monkeypatch.setattr(behavior, "PID_FILE", tmp_path / "watcher.pid")
    return tmp_path


@pytest.fixture
def write(tmp_path):
    def _w(name, content):
        p = tmp_path / "files" / name
        p.parent.mkdir(exist_ok=True)
        if isinstance(content, str):
            content = content.encode("utf-8")
        p.write_bytes(content)
        return p
    return _w


@pytest.fixture
def signed_copy(tmp_path):
    def _c(name="app.exe"):
        p = tmp_path / "bin" / name
        p.parent.mkdir(exist_ok=True)
        shutil.copy(SIGNED_EXE, p)
        return p
    return _c
