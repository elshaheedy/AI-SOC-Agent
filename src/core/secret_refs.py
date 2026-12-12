"""Secret references: keep API keys out of config.json.

Any secret field in config.json (``api_key``, ``api_token``, ``password``,
``secret``, ``session_secret``, ...) may hold a reference instead of the
value itself:

=====================  ======================================================
``env:NAME``           the environment variable ``NAME``
``file:/run/secrets/x`` the file's contents, trailing newline stripped
                       (Docker and Kubernetes secrets)
``vault:PATH#KEY``     HashiCorp Vault, KV v2 or v1, read with ``VAULT_ADDR``
                       and ``VAULT_TOKEN`` (or ``VAULT_TOKEN_FILE``)
``local:NAME``         the encrypted local store (``src.core.secret_store``)
=====================  ======================================================

Readers (``get_section``, ``load_config_from_file``, the MCP factory) see
resolved values. Writers put the reference back: when a section read with
resolved secrets is saved again, :func:`restore_refs` swaps any value that
still equals what its reference resolves to for the reference itself, so a
round trip through the UI never writes a plaintext secret to disk.
"""

from __future__ import annotations

import copy
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .logging import get_logger
from .secrets import _SECRET_KEYS, is_masked_secret

logger = get_logger("sami.core.secret_refs")

REF_PREFIXES = ("env:", "file:", "vault:", "local:")
_VAULT_TTL_S = 300.0

_cache: Dict[str, Tuple[float, str]] = {}
_cache_lock = threading.Lock()
_unresolved: Dict[str, str] = {}


class SecretRefError(Exception):
    """A reference could not be resolved. The message never contains the secret."""


def is_secret_key(key: str) -> bool:
    return str(key).lower() in _SECRET_KEYS


def is_ref(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith(REF_PREFIXES)


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #


def resolve_ref(ref: str) -> str:
    """Return the secret a reference points to, or raise :class:`SecretRefError`."""
    ref = ref.strip()
    scheme, _, target = ref.partition(":")
    scheme = scheme.lower()
    target = target.strip()
    if not target:
        raise SecretRefError(f"Empty secret reference '{scheme}:'")

    if scheme == "env":
        value = os.environ.get(target)
        if value is None:
            raise SecretRefError(f"Environment variable {target} is not set")
        return value

    if scheme == "file":
        path = Path(target).expanduser()
        try:
            return path.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise SecretRefError(f"Cannot read secret file {path}: {exc.strerror or exc}") from None

    if scheme == "vault":
        return _cached(ref, lambda: _read_vault(target))

    if scheme == "local":
        from .secret_store import LocalSecretStore

        value = LocalSecretStore.default().get(target)
        if value is None:
            raise SecretRefError(f"No secret named {target} in the local secret store")
        return value

    raise SecretRefError(f"Unknown secret reference scheme '{scheme}'")


def _cached(key: str, load) -> str:
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < _VAULT_TTL_S:
            return hit[1]
    value = load()
    with _cache_lock:
        _cache[key] = (now, value)
    return value


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()
    _unresolved.clear()


def _read_vault(target: str) -> str:
    import requests

    path, _, key = target.partition("#")
    if not key:
        raise SecretRefError("vault: references need a key, e.g. vault:secret/data/soc/splunk#token")
    addr = os.environ.get("VAULT_ADDR", "").rstrip("/")
    token = os.environ.get("VAULT_TOKEN", "")
    token_file = os.environ.get("VAULT_TOKEN_FILE")
    if not token and token_file:
        try:
            token = Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SecretRefError(f"Cannot read VAULT_TOKEN_FILE: {exc.strerror or exc}") from None
    if not addr or not token:
        raise SecretRefError("vault: references need VAULT_ADDR and VAULT_TOKEN (or VAULT_TOKEN_FILE)")

    headers = {"X-Vault-Token": token}
    namespace = os.environ.get("VAULT_NAMESPACE")
    if namespace:
        headers["X-Vault-Namespace"] = namespace
    verify: Any = os.environ.get("VAULT_CACERT") or True
    try:
        response = requests.get(f"{addr}/v1/{path.lstrip('/')}", headers=headers, timeout=10, verify=verify)
    except requests.RequestException as exc:
        raise SecretRefError(f"Vault request for {path} failed: {type(exc).__name__}") from None
    if response.status_code != 200:
        raise SecretRefError(f"Vault returned HTTP {response.status_code} for {path}")
    body = response.json().get("data") or {}
    data = body.get("data") if isinstance(body.get("data"), dict) else body  # KV v2 nests once more
    if key not in data:
        raise SecretRefError(f"Vault secret {path} has no key {key}")
    return str(data[key])


def resolve_refs(data: Any, _path: str = "") -> Any:
    """Return a deep copy of ``data`` with every secret reference resolved.

    An unresolvable reference becomes ``""`` (the integration then shows as not
    configured) and is logged and recorded in :func:`unresolved_refs`.
    """
    if isinstance(data, dict):
        out: Dict[str, Any] = {}
        for key, value in data.items():
            path = f"{_path}.{key}" if _path else str(key)
            if is_secret_key(key) and is_ref(value):
                try:
                    out[key] = resolve_ref(value)
                    _unresolved.pop(path, None)
                except SecretRefError as exc:
                    if _unresolved.get(path) != str(exc):
                        logger.error("Secret %s could not be resolved: %s", path, exc)
                    _unresolved[path] = str(exc)
                    out[key] = ""
            else:
                out[key] = resolve_refs(value, path)
        return out
    if isinstance(data, list):
        return [resolve_refs(item, f"{_path}[{i}]") for i, item in enumerate(data)]
    return data


def unresolved_refs() -> Dict[str, str]:
    """Config paths whose reference failed on the last read, with the reason."""
    return dict(_unresolved)


# --------------------------------------------------------------------------- #
# Write-back protection
# --------------------------------------------------------------------------- #


def restore_refs(new: Any, old: Any) -> Any:
    """Put references from ``old`` (on disk) back into ``new`` (about to be written).

    A secret field keeps its reference when the incoming value is empty, masked,
    or equal to what the reference resolves to. Any other value is a deliberate
    change by the operator and is written as given.
    """
    if isinstance(new, dict) and isinstance(old, dict):
        out = {}
        for key, value in new.items():
            previous = old.get(key)
            if is_secret_key(key) and is_ref(previous) and not is_ref(value):
                out[key] = previous if _same_secret(value, previous) else value
            else:
                out[key] = restore_refs(value, previous)
        return out
    if isinstance(new, list) and isinstance(old, list):
        old_by_id = {item.get("id"): item for item in old if isinstance(item, dict) and item.get("id")}
        restored = []
        for index, item in enumerate(new):
            match = None
            if isinstance(item, dict) and item.get("id") in old_by_id:
                match = old_by_id[item.get("id")]
            elif index < len(old):
                match = old[index]
            restored.append(restore_refs(item, match))
        return restored
    return copy.deepcopy(new) if isinstance(new, (dict, list)) else new


def _same_secret(value: Any, ref: str) -> bool:
    if value is None or (isinstance(value, str) and (not value.strip() or is_masked_secret(value))):
        return True
    try:
        return resolve_ref(ref) == value
    except SecretRefError:
        # Cannot tell; keep the reference rather than risk writing a secret.
        return value == ""


# --------------------------------------------------------------------------- #
# Plaintext audit
# --------------------------------------------------------------------------- #

_PLACEHOLDER_MARKERS = ("your-", "-here", "example", "changeme", "generate-a-random")


def plaintext_secret_paths(data: Any, _path: str = "") -> List[str]:
    """Config paths that hold a real-looking secret in plain text.

    Skips empty values, references, placeholders from config.json.example and
    the console password, which is stored as an Argon2id hash.
    """
    found: List[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{_path}.{key}" if _path else str(key)
            if is_secret_key(key) and isinstance(value, str):
                text = value.strip()
                if not text or is_ref(text):
                    continue
                if any(marker in text.lower() for marker in _PLACEHOLDER_MARKERS):
                    continue
                if path == "web.password" and text.startswith("$argon2"):
                    continue
                found.append(path)
            else:
                found.extend(plaintext_secret_paths(value, path))
    elif isinstance(data, list):
        for index, item in enumerate(data):
            found.extend(plaintext_secret_paths(item, f"{_path}[{index}]"))
    return found


def warn_plaintext_secrets(data: Dict[str, Any]) -> List[str]:
    paths = plaintext_secret_paths(data)
    if paths:
        logger.warning(
            "config.json holds %d secret(s) in plain text (%s). Move them to env:, file:, "
            "vault: or local: references; see `python -m src.core.secret_store --help`.",
            len(paths),
            ", ".join(paths[:8]) + (" ..." if len(paths) > 8 else ""),
        )
    return paths
