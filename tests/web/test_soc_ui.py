"""Command Center, Case, Hunter and Knowledge pages are in the shell and render text safely."""

from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
INDEX = (WEB / "templates" / "index.html").read_text(encoding="utf-8")
APP = (WEB / "static" / "app.js").read_text(encoding="utf-8")
FILES = ["soc_common.js", "command_center.js", "case_view.js", "hunter.js", "knowledge.js"]


def test_nav_and_pages_present():
    for nav in ("nav-queue", "nav-hunter", "nav-knowledge"):
        assert f'id="{nav}"' in INDEX
    for page in ("queue-content", "case-content", "hunter-content", "knowledge-content"):
        assert f'id="{page}"' in INDEX
    for name in FILES:
        assert f"/static/{name}" in INDEX
    assert "/static/css/soc.css" in INDEX
    for section in ("'queue'", "'case'", "'hunter'", "'knowledge'"):
        assert section in APP
    assert "openCase(caseId)" in APP and "openHunterForCase" in APP


def test_status_and_verdict_vocabulary():
    common = (WEB / "static" / "soc_common.js").read_text(encoding="utf-8")
    for status in ("queued", "investigating", "waiting_on_analyst", "error", "completed"):
        assert status in common
    for verdict in ("true_positive", "false_positive", "benign_true_positive"):
        assert verdict in common


@pytest.mark.parametrize("name", FILES)
def test_no_html_injection_sinks(name):
    text = (WEB / "static" / name).read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in text, f"{name} uses {sink}"


def test_external_links_are_restricted():
    case_js = (WEB / "static" / "case_view.js").read_text(encoding="utf-8")
    assert "noopener noreferrer" in case_js
    assert "^https:\\/\\/" in case_js
