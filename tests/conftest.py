"""Shared fixtures that keep the suite hermetic.

Every test gets its own config.json in a temp folder, with a known console
password, so no test reads or writes the developer's real config.json or
depends on whether that file has a password set. Tests that need a specific
config still monkeypatch ``CONFIG_FILE`` themselves; their patch runs after
this fixture and wins.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TEST_PASSWORD = "test-password"


@pytest.fixture(scope="session")
def _hashed_test_password() -> str:
    from src.ai_controller.web.auth import hash_password

    return hash_password(TEST_PASSWORD)


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch, _hashed_test_password):
    """Point config storage at a per-test copy of config.json.example."""
    example = json.loads((ROOT / "config.json.example").read_text(encoding="utf-8"))
    example.setdefault("web", {})
    example["web"]["password"] = _hashed_test_password
    example["web"]["session_secret"] = "test-session-secret-value-minimum-32-chars-long"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(example, indent=2), encoding="utf-8")

    monkeypatch.setenv("SAMIGPT_CONFIG_FILE", str(config_path))
    monkeypatch.setenv("SAMIGPT_USAGE_DIR", str(tmp_path / "usage"))
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    monkeypatch.setattr(
        "src.core.config_storage.STARTING_CONFIG_FILE", str(ROOT / "config.json.example")
    )
    yield config_path


@pytest.fixture(autouse=True)
def _no_live_approval_clients(monkeypatch):
    """Approval-queue enrichment builds real SIEM clients from config by default.

    With the example config that means HTTP calls to elastic.example.com, which
    the socket guard blocks and the code then swallows. Default every test to an
    empty client bundle; tests that need clients patch ``resolve_clients``
    themselves and win.
    """
    from src.ai_controller.approval_queue.clients import ClientBundle

    empty = lambda cluster_id=None: ClientBundle()  # noqa: E731
    for target in (
        "src.ai_controller.approval_queue.clients.resolve_clients",
        "src.ai_controller.approval_queue.enrichment.resolve_clients",
        "src.ai_controller.approval_queue.service.resolve_clients",
    ):
        monkeypatch.setattr(target, empty)


@pytest.fixture(autouse=True)
def _fast_resilience(monkeypatch):
    """No real sleeping between retries, and fresh circuit breakers per test."""
    from src.core import resilience

    monkeypatch.setattr(resilience, "_sleep", lambda _seconds: None)
    resilience.reset_breakers()
    yield
    resilience.reset_breakers()
