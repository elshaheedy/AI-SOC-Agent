import json
import os
import stat

import pytest

from src.core import fsutil
from src.core.config_storage import load_raw_config, save_raw_config


def test_atomic_write_creates_file_with_mode(tmp_path):
    target = tmp_path / "nested" / "config.json"
    fsutil.atomic_write_json(target, {"a": 1}, mode=0o600)
    assert json.loads(target.read_text()) == {"a": 1}
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_keeps_existing_mode(tmp_path):
    target = tmp_path / "state.json"
    target.write_text("{}")
    os.chmod(target, 0o640)
    fsutil.atomic_write_text(target, '{"b": 2}')
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert target.read_text() == '{"b": 2}'


def test_failed_write_leaves_old_file_and_no_temp(tmp_path, monkeypatch):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}')

    def boom(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(fsutil.os, "replace", boom)
    with pytest.raises(OSError):
        fsutil.atomic_write_text(target, '{"new": true}')
    assert target.read_text() == '{"old": true}'
    assert [p.name for p in tmp_path.iterdir()] == ["config.json"]


def test_save_raw_config_new_file_is_owner_only(tmp_path):
    # Not tmp_path/config.json: the autouse conftest fixture already wrote that one.
    target = tmp_path / "fresh" / "config.json"
    save_raw_config({"web": {"password": "x"}}, str(target))
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert load_raw_config(str(target)) == {"web": {"password": "x"}}
