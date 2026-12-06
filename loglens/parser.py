"""Parse web-server access logs in the Apache/Nginx "combined" format.

Example line::

    203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, List, Optional, Tuple

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

_LOG_RE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<protocol>[^"]*))?" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?\s*$'
)


@dataclass(frozen=True)
class LogEntry:
    """One parsed request line."""

    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int
    agent: str


def parse_line(line: str) -> Optional[LogEntry]:
    """Parse a single log line.

    Returns ``None`` when the line does not look like a valid combined-format
    entry (wrong shape, impossible date, ...), so callers can count and skip it.
    """
    match = _LOG_RE.match(line.strip())
    if match is None:
        return None

    try:
        timestamp = datetime.strptime(match["time"], TIME_FORMAT)
    except ValueError:
        return None

    size = match["size"]
    return LogEntry(
        ip=match["ip"],
        time=timestamp,
        method=match["method"],
        path=match["path"],
        status=int(match["status"]),
        size=0 if size == "-" else int(size),
        agent=match["agent"] or "",
    )


def parse_lines(lines: Iterable[str]) -> Tuple[List[LogEntry], int]:
    """Parse many lines. Returns ``(entries, malformed_count)``.

    Blank lines are ignored and are not counted as malformed.
    """
    entries: List[LogEntry] = []
    malformed = 0
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            malformed += 1
        else:
            entries.append(entry)
    return entries, malformed
