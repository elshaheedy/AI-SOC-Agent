"""Safe SPL construction and a guard against state-changing commands.

The agent writes SPL, and alert content (attacker-controlled) can end up in
it. :func:`check_spl` refuses searches that would write, delete, send data
out, or run scripts unless the connector explicitly allows write commands.
:func:`spl_quote` makes any value safe to use as a literal.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Optional

# Commands that change data, send it somewhere, or run code.
DENIED_COMMANDS = frozenset({
    "delete", "collect", "mcollect", "meventcollect", "tscollect", "outputlookup", "outputcsv",
    "outputtext", "sendemail", "sendalert", "script", "run", "runshellscript", "dump", "map",
    "summaryindex", "sichart", "sirare", "sistats", "sitimechart", "sitop", "rest_write",
})
# Generating commands that are allowed at the start of a search.
_GENERATING_OK = frozenset({"search", "tstats", "makeresults", "inputlookup", "rest", "metadata", "datamodel",
                            "from", "pivot", "mstats", "eventcount", "dbinspect", "loadjob", "savedsearch"})

_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_MACRO = re.compile(r"`[^`]*`")


class SPLRejected(ValueError):
    """The search uses a command that is not allowed on this connector."""


def spl_quote(value: object) -> str:
    """Quote a value as an SPL string literal."""
    text = str(value)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def commands_in(spl: str) -> List[str]:
    """The command name at the start of every pipeline segment, subsearches included."""
    stripped = _STRING.sub('""', spl or "")
    stripped = _MACRO.sub(" macro ", stripped)
    segments = re.split(r"[|\[]", stripped)
    names = []
    for index, segment in enumerate(segments):
        words = segment.strip().split()
        if not words:
            continue
        name = words[0].lower()
        if index == 0 and not stripped.lstrip().startswith(("|", "[")):
            # A search that does not start with a pipe begins with an implicit "search".
            name = "search" if name != "search" else name
        names.append(name)
    return names


def check_spl(spl: str, *, allow_write_commands: bool = False, extra_denied: Optional[Iterable[str]] = None) -> None:
    if not spl or not spl.strip():
        raise SPLRejected("Empty search")
    if allow_write_commands:
        return
    denied = DENIED_COMMANDS | {c.lower() for c in (extra_denied or ())}
    bad = sorted({name for name in commands_in(spl) if name in denied})
    if bad:
        raise SPLRejected(
            f"SPL command(s) {', '.join(bad)} are not allowed: they change data, send it out, or run code. "
            "An administrator can enable write commands on this connector."
        )


def as_search(spl: str) -> str:
    """Splunk's search API needs a leading 'search' or '|'."""
    text = (spl or "").strip()
    if text.startswith("|") or re.match(r"^search\b", text, re.IGNORECASE):
        return text
    return f"search {text}"


def time_args(earliest: Optional[str], latest: Optional[str]) -> dict:
    args = {}
    if earliest:
        args["earliest_time"] = earliest
    if latest:
        args["latest_time"] = latest
    return args
