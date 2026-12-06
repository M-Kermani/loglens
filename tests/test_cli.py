import io
import json
from pathlib import Path

from loglens.cli import main

SAMPLE = Path(__file__).resolve().parent.parent / "sample_data" / "access.log"


def test_text_report_on_sample_log(capsys):
    code = main([str(SAMPLE)])
    out = capsys.readouterr().out
    assert code == 0
    assert "loglens report" in out
    assert "198.51.100.23" in out  # the brute-force IP in the sample data


def test_json_output_is_valid_and_flags_attackers(capsys):
    code = main([str(SAMPLE), "--json", "--top", "3"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert len(data["top_ips"]) == 3
    assert data["malformed_lines"] == 2
    assert data["suspicious_ips"][0]["ip"] == "198.51.100.23"
    assert any(p["ip"] == "203.0.113.66" for p in data["probing_ips"])


def test_normal_user_with_two_typos_is_not_flagged(capsys):
    main([str(SAMPLE), "--json"])
    data = json.loads(capsys.readouterr().out)
    flagged = {item["ip"] for item in data["suspicious_ips"]}
    assert "203.0.113.14" not in flagged


def test_missing_file_returns_exit_code_2(capsys):
    code = main(["does-not-exist.log"])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot read" in captured.err


def test_fail_on_suspicious_returns_1(capsys):
    assert main([str(SAMPLE), "--fail-on-suspicious"]) == 1
    capsys.readouterr()


def test_fail_on_suspicious_is_0_when_clean(tmp_path, capsys):
    log = tmp_path / "clean.log"
    log.write_text(
        '203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 10 "-" "x"\n'
    )
    assert main([str(log), "--fail-on-suspicious"]) == 0
    capsys.readouterr()


def test_reads_from_stdin(monkeypatch, capsys):
    line = '203.0.113.5 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 10 "-" "x"\n'
    monkeypatch.setattr("sys.stdin", io.StringIO(line))
    code = main(["-", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["total_requests"] == 1
