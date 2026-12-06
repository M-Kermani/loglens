from loglens.parser import parse_line, parse_lines

GOOD = (
    '203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html?x=1 HTTP/1.1" '
    '200 2326 "-" "Mozilla/5.0"'
)


def test_parse_valid_line():
    entry = parse_line(GOOD)
    assert entry is not None
    assert entry.ip == "203.0.113.5"
    assert entry.method == "GET"
    assert entry.path == "/index.html?x=1"
    assert entry.status == 200
    assert entry.size == 2326
    assert entry.agent == "Mozilla/5.0"
    assert entry.time.year == 2026 and entry.time.month == 10


def test_dash_size_becomes_zero():
    line = '203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 304 - "-" "curl/8"'
    assert parse_line(line).size == 0


def test_line_without_referer_and_agent_is_ok():
    line = '203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 10'
    entry = parse_line(line)
    assert entry is not None
    assert entry.agent == ""


def test_garbage_returns_none():
    assert parse_line("this is not a log line") is None
    assert parse_line("") is None


def test_impossible_date_returns_none():
    line = '203.0.113.5 - - [31/Feb/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "x"'
    assert parse_line(line) is None


def test_parse_lines_counts_malformed_and_skips_blank():
    entries, malformed = parse_lines([GOOD, "", "garbage", GOOD, "   "])
    assert len(entries) == 2
    assert malformed == 1
