"""Turn parsed log entries into a report with simple security heuristics."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Set, Tuple

from loglens.parser import LogEntry

# Status codes that mean "you are not allowed" - many of them from one IP
# in one log is a typical sign of a password-guessing (brute force) attempt.
AUTH_FAIL_STATUSES = frozenset({401, 403})

# Paths that normal visitors rarely request, but scanners and bots do.
SENSITIVE_PATH_PREFIXES = (
    "/.env",
    "/.git",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/etc/passwd",
    "/admin",
)


@dataclass
class Report:
    """Result of analyzing a log."""

    total_requests: int = 0
    malformed_lines: int = 0
    unique_ips: int = 0
    status_classes: Dict[str, int] = field(default_factory=dict)
    error_rate_percent: float = 0.0
    top_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_paths: List[Tuple[str, int]] = field(default_factory=list)
    # IPs with at least `threshold` failed-auth (401/403) responses.
    suspicious_ips: List[Tuple[str, int]] = field(default_factory=list)
    # IPs that requested sensitive paths -> the paths they tried.
    probing_ips: List[Tuple[str, List[str]]] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Plain dict, ready for ``json.dumps``."""
        return {
            "total_requests": self.total_requests,
            "malformed_lines": self.malformed_lines,
            "unique_ips": self.unique_ips,
            "status_classes": self.status_classes,
            "error_rate_percent": self.error_rate_percent,
            "top_ips": [{"ip": ip, "requests": n} for ip, n in self.top_ips],
            "top_paths": [{"path": p, "requests": n} for p, n in self.top_paths],
            "suspicious_ips": [
                {"ip": ip, "failed_auth": n} for ip, n in self.suspicious_ips
            ],
            "probing_ips": [
                {"ip": ip, "paths": paths} for ip, paths in self.probing_ips
            ],
        }


def _clean_path(path: str) -> str:
    """Drop the query string so /a?x=1 and /a?x=2 count as the same page."""
    return path.split("?", 1)[0]


def _is_sensitive(path: str) -> bool:
    lowered = _clean_path(path).lower()
    return lowered.startswith(SENSITIVE_PATH_PREFIXES)


def analyze(
    entries: Sequence[LogEntry],
    malformed: int = 0,
    top: int = 5,
    threshold: int = 5,
) -> Report:
    """Build a :class:`Report`.

    ``top``        how many rows to keep in the "top" lists.
    ``threshold``  failed-auth responses from one IP before it is flagged.
    """
    ips: Counter = Counter()
    paths: Counter = Counter()
    classes: Counter = Counter()
    auth_failures: Counter = Counter()
    probes: Dict[str, Set[str]] = defaultdict(set)

    for entry in entries:
        ips[entry.ip] += 1
        clean = _clean_path(entry.path)
        paths[clean] += 1
        classes[f"{entry.status // 100}xx"] += 1

        if entry.status in AUTH_FAIL_STATUSES:
            auth_failures[entry.ip] += 1
        if _is_sensitive(entry.path):
            probes[entry.ip].add(clean)

    total = len(entries)
    errors = classes["4xx"] + classes["5xx"]
    error_rate = round(errors / total * 100, 1) if total else 0.0

    suspicious = sorted(
        ((ip, n) for ip, n in auth_failures.items() if n >= threshold),
        key=lambda item: (-item[1], item[0]),
    )
    probing = sorted(
        ((ip, sorted(found)) for ip, found in probes.items()),
        key=lambda item: (-len(item[1]), item[0]),
    )

    return Report(
        total_requests=total,
        malformed_lines=malformed,
        unique_ips=len(ips),
        status_classes=dict(sorted(classes.items())),
        error_rate_percent=error_rate,
        top_ips=_top(ips, top),
        top_paths=_top(paths, top),
        suspicious_ips=suspicious,
        probing_ips=probing,
    )


def _top(counter: Counter, n: int) -> List[Tuple[str, int]]:
    """Most common items; ties are broken alphabetically so output is stable."""
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:n]
