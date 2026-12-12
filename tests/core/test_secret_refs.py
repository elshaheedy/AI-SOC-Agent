"""Secret references in config.json: resolution, write-back protection, local store."""

from __future__ import annotations

import json
import stat
from unittest.mock import Mock, patch

import pytest

from src.core import secret_refs
from src.core.config_storage import get_section, load_config_from_file, load_raw_config, update_raw_section
from src.core.secret_refs import (
    SecretRefError,
    plaintext_secret_paths,
    resolve_ref,
    resolve_refs,
    restore_refs,
    unresolved_refs,
)
from src.core.secret_store import LocalSecretStore, SecretStoreError, migrate_config


@pytest.fixture(autouse=True)
def _clean(tmp_path, monkeypatch):
    secret_refs.clear_cache()
    monkeypatch.setenv("SAMIGPT_SECRETS_FILE", str(tmp_path / "secrets.enc"))
    monkeypatch.setenv("SAMIGPT_SECRETS_KEY_FILE", str(tmp_path / "secrets.key"))
    monkeypatch.delenv("SAMIGPT_SECRETS_KEY", raising=False)
    LocalSecretStore.reset_default()
    yield
    LocalSecretStore.reset_default()
    secret_refs.clear_cache()


def _write_config(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def test_env_and_file_refs(tmp_path, monkeypatch):
    monkeypatch.setenv("SPLUNK_TOKEN", "tok-123")
    secret_file = tmp_path / "token"
    secret_file.write_text("from-file\n")
    assert resolve_ref("env:SPLUNK_TOKEN") == "tok-123"
    assert resolve_ref(f"file:{secret_file}") == "from-file"


def test_missing_env_ref_raises_without_leaking():
    with pytest.raises(SecretRefError) as excinfo:
        resolve_ref("env:DOES_NOT_EXIST_123")
    assert "DOES_NOT_EXIST_123" in str(excinfo.value)


def test_resolve_refs_only_touches_secret_keys(monkeypatch):
    monkeypatch.setenv("K", "secret-value")
    data = {"thehive": {"api_key": "env:K", "base_url": "env:K"}, "list": [{"password": "env:K"}]}
    out = resolve_refs(data)
    assert out["thehive"]["api_key"] == "secret-value"
    assert out["thehive"]["base_url"] == "env:K"  # not a secret field
    assert out["list"][0]["password"] == "secret-value"
    assert data["thehive"]["api_key"] == "env:K"  # input not mutated


def test_unresolvable_ref_becomes_empty_and_is_reported():
    out = resolve_refs({"iris": {"api_key": "env:NOPE_NOT_SET"}})
    assert out["iris"]["api_key"] == ""
    assert "iris.api_key" in unresolved_refs()


def test_vault_kv2(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    monkeypatch.setenv("VAULT_TOKEN", "vt")
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"data": {"token": "from-vault"}, "metadata": {}}}
    with patch("requests.get", return_value=response) as get:
        assert resolve_ref("vault:secret/data/soc/splunk#token") == "from-vault"
        assert resolve_ref("vault:secret/data/soc/splunk#token") == "from-vault"  # cached
    assert get.call_count == 1
    assert get.call_args.kwargs["headers"]["X-Vault-Token"] == "vt"


def test_vault_requires_key_and_env(monkeypatch):
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    with pytest.raises(SecretRefError):
        resolve_ref("vault:secret/data/x")
    with pytest.raises(SecretRefError):
        resolve_ref("vault:secret/data/x#k")


def test_local_store_roundtrip_and_permissions(tmp_path):
    store = LocalSecretStore.default()
    store.set("splunk_prod", "abc")
    assert resolve_ref("local:splunk_prod") == "abc"
    assert store.names() == ["splunk_prod"]
    assert stat.S_IMODE((tmp_path / "secrets.key").stat().st_mode) == 0o600
    assert b"abc" not in (tmp_path / "secrets.enc").read_bytes()
    assert store.delete("splunk_prod")
    with pytest.raises(SecretRefError):
        resolve_ref("local:splunk_prod")


def test_local_store_wrong_key(tmp_path):
    LocalSecretStore.default().set("a", "b")
    other = LocalSecretStore(tmp_path / "secrets.enc", key=b"0" * 43 + b"=")
    with pytest.raises(SecretStoreError):
        other.get("a")


def test_local_store_rejects_bad_names():
    with pytest.raises(SecretStoreError):
        LocalSecretStore.default().set("../etc/passwd", "x")


def test_restore_refs_keeps_reference_on_roundtrip(monkeypatch):
    monkeypatch.setenv("K", "real")
    old = {"api_key": "env:K", "timeout_seconds": 30}
    assert restore_refs({"api_key": "real", "timeout_seconds": 60}, old) == {"api_key": "env:K", "timeout_seconds": 60}
    assert restore_refs({"api_key": "real...real"}, old) == {"api_key": "env:K"}  # masked
    assert restore_refs({"api_key": ""}, old) == {"api_key": "env:K"}
    assert restore_refs({"api_key": "new-plaintext"}, old) == {"api_key": "new-plaintext"}  # deliberate change


def test_restore_refs_matches_list_items_by_id(monkeypatch):
    monkeypatch.setenv("A", "a-key")
    old = {"clusters": [{"id": "a", "api_key": "env:A"}, {"id": "b", "api_key": "plain"}]}
    new = {"clusters": [{"id": "b", "api_key": "plain"}, {"id": "a", "api_key": "a-key"}]}
    assert restore_refs(new, old)["clusters"][1]["api_key"] == "env:A"


def test_get_section_resolves_and_save_keeps_ref(_isolated_config, monkeypatch):
    monkeypatch.setenv("IRIS_KEY", "iris-secret")
    raw = load_raw_config()
    raw["iris"] = {"base_url": "https://iris.example.test", "api_key": "env:IRIS_KEY", "timeout_seconds": 30}
    _write_config(_isolated_config, raw)

    section = get_section("iris")
    assert section["api_key"] == "iris-secret"

    section["timeout_seconds"] = 45
    update_raw_section("iris", section)

    on_disk = json.loads(_isolated_config.read_text())
    assert on_disk["iris"]["api_key"] == "env:IRIS_KEY"
    assert on_disk["iris"]["timeout_seconds"] == 45
    assert "iris-secret" not in _isolated_config.read_text()


def test_load_config_from_file_resolves_for_clients(_isolated_config, monkeypatch):
    monkeypatch.setenv("TH_KEY", "hive-secret")
    raw = load_raw_config()
    raw["thehive"] = {"base_url": "https://hive.example.test", "api_key": "env:TH_KEY", "timeout_seconds": 30}
    _write_config(_isolated_config, raw)
    config = load_config_from_file(str(_isolated_config), env_path=str(_isolated_config.parent / "none.env"))
    assert config.thehive.api_key == "hive-secret"


def test_plaintext_audit_skips_placeholders_refs_and_hash():
    data = {
        "thehive": {"api_key": "your-thehive-api-key-here"},
        "iris": {"api_key": "env:IRIS"},
        "web": {"password": "$argon2id$v=19$...", "session_secret": "realsecretvalue1234567890"},
        "elastic": {"clusters": [{"api_key": "AbCdEf123456"}]},  # gitleaks:allow (fake test value)
    }
    assert plaintext_secret_paths(data) == ["web.session_secret", "elastic.clusters[0].api_key"]


def test_migrate_moves_plaintext_into_store(_isolated_config):
    raw = load_raw_config()
    raw["iris"] = {"base_url": "https://iris.example.test", "api_key": "iris-plain-key"}
    _write_config(_isolated_config, raw)

    store = LocalSecretStore.default()
    moved = migrate_config(str(_isolated_config), store)
    assert "iris.api_key" in moved

    on_disk = json.loads(_isolated_config.read_text())
    assert on_disk["iris"]["api_key"] == "local:iris.api_key"
    assert "iris-plain-key" not in _isolated_config.read_text()
    assert get_section("iris")["api_key"] == "iris-plain-key"
