"""Encrypted local secret store for ``local:NAME`` references.

Secrets live in one Fernet-encrypted JSON file (default
``data/secrets.enc``). The key comes from ``SAMIGPT_SECRETS_KEY`` (a Fernet
key) or from a key file (``SAMIGPT_SECRETS_KEY_FILE``, default
``data/secrets.key``), created owner-only on first use. Keep the key file off
backups that also hold ``secrets.enc``, or put the key in an env var.

Command line::

    python -m src.core.secret_store set splunk_prod_token      # value read from stdin
    python -m src.core.secret_store list
    python -m src.core.secret_store delete splunk_prod_token
    python -m src.core.secret_store migrate                     # move plaintext secrets
                                                                # out of config.json
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.fernet import Fernet, InvalidToken

from .fsutil import atomic_write_text

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class SecretStoreError(Exception):
    pass


class LocalSecretStore:
    _default: Optional["LocalSecretStore"] = None
    _default_lock = threading.Lock()

    def __init__(self, path: Path, key: Optional[bytes] = None, key_file: Optional[Path] = None) -> None:
        self.path = Path(path)
        self._key = key
        self.key_file = Path(key_file) if key_file else None
        self._lock = threading.Lock()

    # -- construction ------------------------------------------------------ #

    @classmethod
    def default(cls) -> "LocalSecretStore":
        with cls._default_lock:
            if cls._default is None:
                base = Path(os.environ.get("SAMIGPT_DATA_DIR", "data"))
                path = Path(os.environ.get("SAMIGPT_SECRETS_FILE", base / "secrets.enc"))
                env_key = os.environ.get("SAMIGPT_SECRETS_KEY")
                key_file = Path(os.environ.get("SAMIGPT_SECRETS_KEY_FILE", base / "secrets.key"))
                cls._default = cls(path, key=env_key.encode() if env_key else None, key_file=key_file)
            return cls._default

    @classmethod
    def reset_default(cls) -> None:
        with cls._default_lock:
            cls._default = None

    # -- key and file handling --------------------------------------------- #

    def _fernet(self, create: bool) -> Fernet:
        if self._key is None:
            if self.key_file is None:
                raise SecretStoreError("No key: set SAMIGPT_SECRETS_KEY or SAMIGPT_SECRETS_KEY_FILE")
            if self.key_file.exists():
                self._key = self.key_file.read_bytes().strip()
            elif create:
                self._key = Fernet.generate_key()
                atomic_write_text(self.key_file, self._key.decode() + "\n", mode=0o600)
            else:
                raise SecretStoreError(f"Secret store key file {self.key_file} does not exist")
        try:
            return Fernet(self._key)
        except (ValueError, TypeError) as exc:
            raise SecretStoreError("Secret store key is not a valid Fernet key") from exc

    def _load(self) -> Dict[str, str]:
        if not self.path.exists():
            return {}
        token = self.path.read_bytes()
        try:
            raw = self._fernet(create=False).decrypt(token)
        except InvalidToken as exc:
            raise SecretStoreError("Cannot decrypt the secret store: wrong key or corrupted file") from exc
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def _save(self, data: Dict[str, str]) -> None:
        token = self._fernet(create=True).encrypt(json.dumps(data, sort_keys=True).encode("utf-8"))
        atomic_write_text(self.path, token.decode("ascii"), mode=0o600)

    # -- public API -------------------------------------------------------- #

    def get(self, name: str) -> Optional[str]:
        with self._lock:
            return self._load().get(name)

    def set(self, name: str, value: str) -> None:
        if not _NAME_RE.match(name or ""):
            raise SecretStoreError("Secret names use letters, digits, '.', '_' and '-' (max 128)")
        with self._lock:
            data = self._load()
            data[name] = value
            self._save(data)

    def delete(self, name: str) -> bool:
        with self._lock:
            data = self._load()
            if name not in data:
                return False
            del data[name]
            self._save(data)
            return True

    def names(self) -> List[str]:
        with self._lock:
            return sorted(self._load())


# --------------------------------------------------------------------------- #
# Migration of plaintext secrets
# --------------------------------------------------------------------------- #


def _slug(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", path).strip("_")[:128]


def migrate_config(config_path: str, store: LocalSecretStore, *, dry_run: bool = False) -> List[str]:
    """Move every plaintext secret in ``config_path`` into ``store``; return the paths moved."""
    from .config_storage import load_raw_config, save_raw_config
    from .secret_refs import plaintext_secret_paths

    raw = load_raw_config(config_path)
    paths = plaintext_secret_paths(raw)
    if dry_run or not paths:
        return paths

    def walk(node, prefix=""):
        if isinstance(node, dict):
            for key in list(node):
                path = f"{prefix}.{key}" if prefix else str(key)
                if path in paths and isinstance(node[key], str):
                    name = _slug(path)
                    store.set(name, node[key])
                    node[key] = f"local:{name}"
                else:
                    walk(node[key], path)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, f"{prefix}[{index}]")

    walk(raw)
    save_raw_config(raw, config_path)
    return paths


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.core.secret_store", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_set = sub.add_parser("set", help="store a secret (value read from stdin or prompted)")
    p_set.add_argument("name")
    sub.add_parser("list", help="list secret names (never values)")
    p_del = sub.add_parser("delete", help="delete a secret")
    p_del.add_argument("name")
    p_mig = sub.add_parser("migrate", help="move plaintext secrets from config.json into the store")
    p_mig.add_argument("--config", default=os.environ.get("SAMIGPT_CONFIG_FILE", "config.json"))
    p_mig.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    store = LocalSecretStore.default()
    try:
        if args.cmd == "set":
            value = getpass.getpass(f"Value for {args.name}: ") if sys.stdin.isatty() else sys.stdin.read().rstrip("\r\n")
            if not value:
                print("Empty value; nothing stored.", file=sys.stderr)
                return 1
            store.set(args.name, value)
            print(f"Stored. Reference it in config.json as \"local:{args.name}\".")
        elif args.cmd == "list":
            for name in store.names():
                print(name)
        elif args.cmd == "delete":
            print("Deleted." if store.delete(args.name) else "No such secret.")
        elif args.cmd == "migrate":
            moved = migrate_config(args.config, store, dry_run=args.dry_run)
            verb = "Would move" if args.dry_run else "Moved"
            print(f"{verb} {len(moved)} secret(s)" + (": " + ", ".join(moved) if moved else "."))
    except SecretStoreError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
