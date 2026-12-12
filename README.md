# SentinelPipe

**AI-Assisted Secret Leak & Software Supply-Chain Scanner for CI/CD Pipelines**

SentinelPipe checks every commit / build *before it ships* for two risks:

1. **Hardcoded secrets** - regex signatures (AWS, GCP, GitHub, Slack, JWT, DB strings, private keys, passwords) **plus Shannon-entropy analysis** for random-looking strings that match no known format.
2. **Risky dependencies** - known vulnerabilities via the [OSV.dev](https://osv.dev) API, and **typosquatted** package names (`reqeusts` vs `requests`).

Both feed one **risk score** -> **PASS / WARNING / BLOCK**. BLOCK exits with code 1, which stops the commit or CI build. Every scan is stored in SQLite and shown on a Flask dashboard. Open-source, no GPU.

Read **`docs/PROJECT_EXPLANATION.md`** for the full explanation, report mapping and viva Q&A.

## Install (Windows PowerShell or Linux/macOS)

```powershell
pip install -r requirements.txt
pip install -e .
```

Use `python -m sentinelpipe ...` for every command (works even when `sentinelpipe` is not on PATH).

## Use

```powershell
python -m sentinelpipe scan demo                # see every detector fire on fake data  (exit code 1 = BLOCK)
python -m sentinelpipe scan .                   # scan a whole project (CI mode)
python -m sentinelpipe scan --no-network demo   # offline: skips OSV.dev, typosquat check still runs
python -m sentinelpipe scan --changed-only --base main  # scan only files changed versus main
git init
python -m sentinelpipe install-hook             # pre-commit hook: scans only the lines a commit ADDS
python -m sentinelpipe history                  # audit log
python -m sentinelpipe export 1 --format csv    # report export (csv or json)
python -m sentinelpipe dashboard                # http://127.0.0.1:5000
```

## Configuration - `sentinelpipe.config.json`

Entropy threshold (4.5), severity weights (critical 10 / high 7 / medium 4 / low 1), block threshold (10), ignore patterns, typosquat similarity (0.85) and extra popular-package names. Missing keys fall back to defaults. Add `# sentinelpipe:ignore` to a line to skip a known-safe value.

## Tests

```powershell
python -m pytest tests -v                       # 35 tests (includes report test cases T1-T7)
python scripts/run_test_cases.py                # prints report Table 6.1 with ACTUAL results (T4 needs internet)
```

## CI/CD

`ci/github-actions-sentinelpipe.yml` is a ready GitHub Actions workflow. The job fails when the verdict is BLOCK.
Remove `demo/` (it contains deliberately fake secrets) before enabling it on this repo.

## Layout

```
sentinelpipe/
  cli.py  gitutils.py        Module 1  Git / CI integration
  secret_scanner.py          Module 2  regex + entropy
  dependency_scanner.py      Module 3  OSV.dev + typosquat
  risk_engine.py             Module 4  score + verdict
  database.py dashboard.py reports.py  templates/   Module 5  audit log, dashboard, export
demo/  tests/  scripts/  ci/  docs/
```
