import json
import time

import pytest

import behavior
import integrity
import vault
from conftest import EICAR_ID


def test_vault_roundtrip(write, sandbox):
    p = write("a.txt", f"payload {EICAR_ID}")
    original = p.read_bytes()
    item = vault.add(p, "test")
    assert not p.exists()
    stored = (sandbox / "quarantine" / f"{item['id']}.vault").read_bytes()
    assert stored != original and EICAR_ID.encode() not in stored      # scrambled at rest
    dest = vault.restore(item["id"])
    assert dest.read_bytes() == original and dest == p                  # back where it came from
    assert vault.items() == []


def test_vault_detects_tampering(write, sandbox):
    item = vault.add(write("b.txt", "important"), "test")
    blob = sandbox / "quarantine" / f"{item['id']}.vault"
    blob.chmod(0o600)
    blob.write_bytes(b"\x00" + blob.read_bytes()[1:])
    with pytest.raises(ValueError):
        vault.restore(item["id"])


def test_legacy_quarantine_files_listed(sandbox):
    (sandbox / "quarantine" / "old.exe.1712345678.quarantined").write_bytes(b"MZ")
    items = vault.items()
    assert items[0]["legacy"] and items[0]["name"] == "old.exe"


def test_ransomware_simulation_triggers_behaviour_engine(sandbox):
    behavior.prepare_demo(15)
    obs, eng = behavior.start(behavior.DEMO_DIR, canaries=True, verbose=False)
    try:
        time.sleep(0.8)
        behavior.simulate_ransomware(delay=0.02)
        deadline = time.time() + 8
        while time.time() < deadline and {"canary", "rename-burst", "entropy"} - {a["indicator"] for a in eng.alerts}:
            time.sleep(0.2)
    finally:
        obs.stop(); obs.join()
        behavior.remove_canaries(behavior.DEMO_DIR)
    indicators = {a["indicator"] for a in eng.alerts}
    assert {"canary", "rename-burst", "entropy"} <= indicators
    assert eng.in_lockdown
    events = [json.loads(l) for l in (sandbox / "events.jsonl").read_text().splitlines()]
    assert any(e["action"] == "lockdown" for e in events)


def test_simulation_never_leaves_sandbox(sandbox):
    outside = sandbox / "precious.txt"
    outside.write_text("do not touch")
    behavior.simulate_ransomware(delay=0)
    assert outside.read_text() == "do not touch"


def test_integrity_detects_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(integrity, "BASE", tmp_path)
    monkeypatch.setattr(integrity, "INTEGRITY_PATH", tmp_path / "integrity.json")
    monkeypatch.setattr(integrity, "PROTECTED", ["rules.yar"])
    (tmp_path / "rules.yar").write_text("rule a { condition: true }")
    assert integrity.verify()["status"] == "unsealed"
    integrity.seal()
    assert integrity.verify()["status"] == "ok"
    (tmp_path / "rules.yar").write_text("rule a { condition: false }")
    assert integrity.verify() == {"status": "tampered", "changed": ["rules.yar"],
                                  "sealed": integrity.verify()["sealed"]}
