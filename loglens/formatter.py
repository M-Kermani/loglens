"""Human-readable text output for a Report."""

from __future__ import annotations

from loglens.analyzer import Report


def format_text(report: Report, threshold: int = 5) -> str:
    """Render the report as plain text for the terminal."""
    lines = [
        "=== loglens report ===",
        f"Requests analyzed : {report.total_requests}",
        f"Malformed lines   : {report.malformed_lines}",
        f"Unique IPs        : {report.unique_ips}",
        f"Error rate (4xx+5xx): {report.error_rate_percent}%",
        "",
        "Status codes:",
    ]
    if report.status_classes:
        lines += [f"  {name}: {count}" for name, count in report.status_classes.items()]
    else:
        lines.append("  (none)")

    lines += ["", "Top IPs:"]
    lines += [f"  {ip:<18} {count}" for ip, count in report.top_ips] or ["  (none)"]

    lines += ["", "Top paths:"]
    lines += [f"  {path:<30} {count}" for path, count in report.top_paths] or ["  (none)"]

    lines += ["", f"Suspicious IPs (>= {threshold} failed logins, 401/403):"]
    lines += [
        f"  {ip:<18} {count} failed attempts" for ip, count in report.suspicious_ips
    ] or ["  none found"]

    lines += ["", "IPs probing sensitive paths:"]
    if report.probing_ips:
        for ip, found in report.probing_ips:
            lines.append(f"  {ip:<18} {', '.join(found)}")
    else:
        lines.append("  none found")

    return "\n".join(lines)
