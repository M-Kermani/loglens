from loglens.analyzer import analyze
from loglens.parser import parse_lines


def make_log(rows):
    """rows: list of (ip, method, path, status)."""
    lines = [
        f'{ip} - - [10/Oct/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" {status} 100 "-" "test"'
        for ip, method, path, status in rows
    ]
    entries, malformed = parse_lines(lines)
    assert malformed == 0
    return entries


def test_basic_counts_and_error_rate():
    entries = make_log(
        [
            ("1.1.1.1", "GET", "/", 200),
            ("1.1.1.1", "GET", "/a?x=1", 200),
            ("2.2.2.2", "GET", "/a?x=2", 404),
            ("3.3.3.3", "GET", "/b", 500),
        ]
    )
    report = analyze(entries)
    assert report.total_requests == 4
    assert report.unique_ips == 3
    assert report.status_classes == {"2xx": 2, "4xx": 1, "5xx": 1}
    assert report.error_rate_percent == 50.0
    # query strings are ignored when counting paths
    assert ("/a", 2) in report.top_paths


def test_top_lists_are_sorted_and_limited():
    entries = make_log(
        [("9.9.9.9", "GET", "/", 200)] * 3
        + [("8.8.8.8", "GET", "/", 200)] * 2
        + [("7.7.7.7", "GET", "/", 200)]
    )
    report = analyze(entries, top=2)
    assert report.top_ips == [("9.9.9.9", 3), ("8.8.8.8", 2)]


def test_brute_force_detection_respects_threshold():
    rows = [("6.6.6.6", "POST", "/login", 401)] * 5 + [("5.5.5.5", "POST", "/login", 403)] * 4
    report = analyze(make_log(rows), threshold=5)
    assert report.suspicious_ips == [("6.6.6.6", 5)]

    relaxed = analyze(make_log(rows), threshold=4)
    assert [ip for ip, _ in relaxed.suspicious_ips] == ["6.6.6.6", "5.5.5.5"]


def test_probing_sensitive_paths_is_detected():
    rows = [
        ("4.4.4.4", "GET", "/.env", 404),
        ("4.4.4.4", "GET", "/WP-LOGIN.PHP?a=b", 404),
        ("1.1.1.1", "GET", "/about", 200),
    ]
    report = analyze(make_log(rows))
    assert report.probing_ips == [("4.4.4.4", ["/.env", "/WP-LOGIN.PHP"])]


def test_empty_input_is_safe():
    report = analyze([], malformed=3)
    assert report.total_requests == 0
    assert report.error_rate_percent == 0.0
    assert report.malformed_lines == 3
    assert report.top_ips == []


def test_to_dict_is_json_friendly():
    import json

    report = analyze(make_log([("1.1.1.1", "GET", "/", 200)]))
    data = json.loads(json.dumps(report.to_dict()))
    assert data["total_requests"] == 1
    assert data["top_ips"] == [{"ip": "1.1.1.1", "requests": 1}]
