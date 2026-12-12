"""The demo loader fills the case, Knowledge and Hunter stores and refuses to double-load."""
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("load_demo_data", ROOT / "scripts" / "load_demo_data.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_loader_round_trip(tmp_path, monkeypatch):
    for var in ("SAMIGPT_CASES_DIR", "SAMIGPT_KNOWLEDGE_FILE", "SAMIGPT_HUNTER_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SAMIGPT_DATA_DIR", str(tmp_path))
    mod = _load()

    monkeypatch.setattr(sys, "argv", ["load_demo_data.py", "--user", "analyst"])
    assert mod.main() == 0
    cases = sorted((tmp_path / "cases").glob("CASE-*.json"))
    assert len(cases) == 7
    statuses = {json.loads(p.read_text())["status"] for p in cases}
    assert {"queued", "waiting_on_analyst", "error", "completed"} <= statuses
    assert (tmp_path / "knowledge.json").exists()
    chats = [json.loads(p.read_text()) for p in (tmp_path / "hunter").glob("H-*.json")]
    assert chats and all(c["owner"] == "analyst" for c in chats)

    assert mod.main() == 1  # already loaded, no --force

    monkeypatch.setattr(sys, "argv", ["load_demo_data.py", "--remove"])
    assert mod.main() == 0
    assert not (tmp_path / "cases").exists()
    assert not (tmp_path / "knowledge.json").exists()
