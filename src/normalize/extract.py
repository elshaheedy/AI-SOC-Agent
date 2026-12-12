"""Entity classification and fallback extraction from free text.

Used when mapped fields are empty (a custom rule that only fills ``message``)
and to type values from fields that may hold either a host or an IP (Splunk
``dest``, ``src``, ``dvc``). Every candidate is validated: IPs through
``ipaddress``, hashes by length and alphabet, domains by label syntax and a
non-numeric TLD, so a file name like ``invoice.pdf`` or a version string
like ``1.2.3`` is not reported as a domain.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional, Tuple

from .model import Entity, EntityType

_HEX = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![:\w])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![:\w])")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_WIN_USER = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9_.-]{0,62})\\([A-Za-z0-9][A-Za-z0-9_.$-]{0,63})\b")
_MITRE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Extensions that look like TLDs in file names but are almost never domains here.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "msi", "lnk", "scr",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "txt", "log", "csv",
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "jpg", "jpeg", "png", "gif", "html", "htm", "xml",
    "json", "yaml", "yml", "ini", "cfg", "conf", "tmp", "dat", "bin", "py", "sh", "so", "jar", "class",
}


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
        return True
    except ValueError:
        return False


def is_hash(value: str) -> bool:
    text = value.strip()
    return len(text) in (32, 40, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in text)


def is_domain(value: str) -> bool:
    text = value.strip().rstrip(".").lower()
    if len(text) > 253 or not _DOMAIN.fullmatch(text):
        return False
    tld = text.rsplit(".", 1)[-1]
    return tld not in _FILE_EXTENSIONS


def classify_host_or_ip(value: str) -> EntityType:
    return EntityType.IP if is_ip(value) else EntityType.HOST


def extract_from_text(text: str, source: str = "text") -> List[Entity]:
    """Pull IPs, hashes, URLs, emails, domains and DOMAIN\\user accounts out of free text."""
    if not text:
        return []
    text = text[:20000]
    found: List[Entity] = []
    for match in _URL.findall(text):
        found.append(Entity(EntityType.URL, match.rstrip(".,);]"), source=source))
    for match in _EMAIL.findall(text):
        found.append(Entity(EntityType.EMAIL, match, source=source))
    for match in _IPV4.findall(text):
        if is_ip(match):
            found.append(Entity(EntityType.IP, match, source=source))
    for match in _IPV6.findall(text):
        if match.count(":") >= 2 and is_ip(match):
            found.append(Entity(EntityType.IP, match, source=source))
    for match in _HEX.findall(text):
        found.append(Entity(EntityType.HASH, match.lower(), source=source))
    for domain_user in _WIN_USER.findall(text):
        found.append(Entity(EntityType.USER, f"{domain_user[0]}\\{domain_user[1]}", source=source))
    emails = {e.value.lower() for e in found if e.type == EntityType.EMAIL}
    urls = " ".join(e.value.lower() for e in found if e.type == EntityType.URL)
    for match in _DOMAIN.findall(text):
        lowered = match.lower()
        if is_ip(match) or not is_domain(match):
            continue
        if any(lowered in email for email in emails):
            continue
        if lowered in urls:
            # Keep the URL's host as its own domain entity, once.
            pass
        found.append(Entity(EntityType.DOMAIN, lowered, source=source))
    return found


def extract_mitre(text: str) -> List[str]:
    return sorted(set(_MITRE.findall(text or "")))


def dedupe(entities: Iterable[Entity]) -> List[Entity]:
    """Keep the first entity per (type, value), preferring mapped fields over text."""
    best: dict = {}
    for entity in entities:
        key = entity.key()
        current = best.get(key)
        if current is None or (current.source == "text" and entity.source != "text"):
            best[key] = entity
    return list(best.values())


def coerce_entity(kind: str, value: object, role: Optional[str], source: str) -> Optional[Entity]:
    """Turn one mapped field value into a validated entity, or ``None``."""
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    text = str(value).strip()
    if not text or text in {"-", "unknown", "null", "None", "N/A"}:
        return None
    if kind == "host_or_ip":
        return Entity(classify_host_or_ip(text), text, role, source)
    try:
        etype = EntityType(kind)
    except ValueError:
        return None
    if etype == EntityType.IP and not is_ip(text):
        return None
    if etype == EntityType.HASH:
        if not is_hash(text):
            return None
        text = text.lower()
    if etype == EntityType.DOMAIN:
        if not is_domain(text):
            return None
        text = text.rstrip(".").lower()
    return Entity(etype, text, role, source)
