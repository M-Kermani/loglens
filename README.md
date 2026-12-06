# loglens

A small command-line tool that analyzes web-server access logs (Apache / Nginx
"combined" format) and flags suspicious activity: password-guessing attempts and
scanners probing for sensitive files.

Pure Python standard library - no dependencies. Tested with `pytest`, checked on every push by GitHub Actions.

> Part 1 of a 4-step Cloud/DevOps learning series: **Python tool** → Docker → AWS + Terraform + CI/CD → security hardening.

## What it reports

- total requests, unique IPs, malformed lines
- status-code groups (2xx / 3xx / 4xx / 5xx) and the error rate
- top IP addresses and top requested paths
- **suspicious IPs**: many failed logins (HTTP 401/403) from one address (brute-force pattern)
- **probing IPs**: addresses requesting paths like `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin`

## Quick start

```bash
git clone https://github.com/M-Kermani/loglens.git
cd loglens

python -m venv .venv
source .venv/bin/activate        # Windows (Git Bash): source .venv/Scripts/activate
pip install -e ".[dev]"

loglens sample_data/access.log
```

## Usage

```bash
loglens access.log                      # text report
loglens access.log --top 10             # longer top lists
loglens access.log --threshold 3        # flag IPs after 3 failed logins
loglens access.log --json               # machine-readable output
loglens access.log --fail-on-suspicious # exit code 1 if something suspicious is found
cat access.log | loglens -              # read from stdin
python -m loglens access.log            # without installing the command
```

Exit codes: `0` ok · `1` suspicious IPs found (only with `--fail-on-suspicious`) · `2` file could not be read.

## Example output

```text
=== loglens report ===
Requests analyzed : 197
Malformed lines   : 2
Unique IPs        : 20
Error rate (4xx+5xx): 14.7%

Status codes:
  2xx: 159
  3xx: 9
  4xx: 28
  5xx: 1

Top IPs:
  192.0.2.34         15
  198.51.100.23      15
  ...

Suspicious IPs (>= 5 failed logins, 401/403):
  198.51.100.23      14 failed attempts

IPs probing sensitive paths:
  203.0.113.66       /.env, /.git/config, /admin, /phpmyadmin/, /wp-login.php
```

`sample_data/access.log` is synthetic: it only uses reserved documentation IP ranges
(RFC 5737) and contains one brute-force attacker, one scanner, one user who mistypes
a password twice (correctly *not* flagged), and two malformed lines.

## How it works

| File | Job |
|---|---|
| `loglens/parser.py` | Regex-based parser: one line → `LogEntry`; bad lines are counted, never crash the run |
| `loglens/analyzer.py` | Counts, top lists, and the two detection heuristics → `Report` |
| `loglens/formatter.py` | Plain-text rendering |
| `loglens/cli.py` | Argument handling, exit codes, JSON/text switch |
| `tests/` | 19 tests: parser, analyzer, CLI (including stdin and error cases) |
| `.github/workflows/ci.yml` | Runs the tests on Python 3.10 and 3.12 for every push |

## Run the tests

```bash
pytest -q
```

## Limitations (honest notes)

- Heuristics, not a security product: a legitimate admin using `/admin` will show up as "probing".
- Only the combined log format is supported. Lines in other formats are counted as malformed.
- The whole file is read into memory, which is fine for typical log files but not for many-GB logs.

## Roadmap

1. ~~Python CLI with tests and CI~~
2. Dockerfile so it runs the same everywhere
3. Run it on AWS (container + scheduled job) with infrastructure defined in Terraform
4. Security review of that setup (least-privilege IAM, no secrets in the repo)

---

## Kurzfassung (Deutsch)

`loglens` ist ein Kommandozeilen-Werkzeug in Python, das Webserver-Zugriffslogs (Apache/Nginx)
auswertet: Statuscodes, Fehlerrate, häufigste IPs und Pfade. Es erkennt verdächtige Muster wie
wiederholte fehlgeschlagene Logins (mögliche Brute-Force-Angriffe) und Zugriffe auf sensible
Pfade wie `/.env`. Das Projekt hat automatisierte Tests und eine CI-Pipeline (GitHub Actions).

## License

MIT
