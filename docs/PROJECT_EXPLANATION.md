# SentinelPipe - Project Explanation

## 1. What it is, in plain words

When developers push code, two dangerous things slip through easily:

1. **A secret** typed into the code (an AWS key, a database password, a token). Once pushed, it lives in Git history forever.
2. **A bad dependency**: a package with a known security hole, or a fake package with a name one letter away from a famous one (`reqeusts` instead of `requests`).

SentinelPipe is a checkpoint that runs **before** the commit or build is accepted. It looks for both problems, gives a score, and answers **PASS**, **WARNING** or **BLOCK**. On BLOCK the commit (or CI build) is stopped.

## 2. One commit, step by step

```
git commit  ->  pre-commit hook runs  ->  python -m sentinelpipe scan --staged
```

1. **Module 1** asks Git (through GitPython) for the staged diff and keeps only the lines the commit *adds*.
2. **Module 2** checks each added line against the regex signatures, then checks leftover long tokens with Shannon entropy.
3. **Module 3** finds staged `requirements.txt` / `package.json`, asks OSV.dev about each package version, and compares each package *name* with popular names.
4. **Module 4** adds up severity weights and decides the verdict.
5. **Module 5** saves the scan and every finding to SQLite; the dashboard reads it.
6. The program exits with `1` on BLOCK (Git cancels the commit) or `0` otherwise.

Secrets are **redacted** (`AKIA************MPLE`) before printing or saving, so the audit log is never a second leak.

## 3. Modules and files (matches report Chapter 4)

| Report module | File(s) | What it does |
|---|---|---|
| M1 Git / CI Integration | `cli.py`, `gitutils.py` | CLI commands, staged-diff extraction (GitPython), hook installer, exit codes |
| M2 Secret Detection | `secret_scanner.py`, `entropy.py` | 11 regex signatures + entropy layer, redaction, ignore rules |
| M3 Supply-Chain Scanner | `dependency_scanner.py`, `data/popular_packages.py` | manifest parsing, OSV.dev query, typosquat similarity |
| M4 Risk Scoring | `risk_engine.py` | weights, thresholds, verdict |
| M5 Audit Dashboard | `database.py`, `dashboard.py`, `reports.py`, `templates/` | SQLite log, Flask UI, CSV/JSON export |
| Shared | `config.py`, `sentinelpipe.config.json` | thresholds, weights, ignore patterns, extra popular packages |

## 4. The algorithms

### 4.1 Signature (regex) layer
Each rule is a regular expression with a severity. Examples: `AKIA[0-9A-Z]{16}` (AWS access key id, critical), `AIza[0-9A-Za-z_\-]{35}` (GCP API key, critical), `-----BEGIN ... PRIVATE KEY-----` (critical), `postgres://user:pass@host` (high), `password = '...'` (medium).

### 4.2 Entropy layer (catches secrets with no known format)
Shannon entropy: `H = -sum( p(x) * log2 p(x) )` bits per character.

| String | H |
|---|---|
| `aabb` | 1.00 (two symbols, 50/50 = exactly 1 bit) |
| `password` | 2.75 |
| `MAX_RETRY_COUNT_FOR_REQUESTS` | 3.68 |
| `Zx9k2Qm8Lp4Rv7Wn1Yt6Bs3Hc5Jd0Fg8Mk2Xq7T` | **5.08** (random-looking) |

Rule: a token of **20+ characters** with **H >= 4.5** that no signature already explained is flagged as *"High-Entropy String (possible secret)"*, severity medium. Both numbers are in the config file.

### 4.3 Typosquat detection
Python's `difflib.SequenceMatcher` gives a similarity ratio (0 to 1) between a package name and each popular name. If the name is **not exactly** a popular package but scores **>= 0.85** against one, it is flagged.

`reqeusts` vs `requests` = 0.875 (flagged) | `expresss` vs `express` = 0.933 (flagged) | `requests` = exact match (safe) | `my-internal-tool` vs anything = low (safe)

### 4.4 Vulnerability lookup
`POST https://api.osv.dev/v1/query` with the package name, version and ecosystem (PyPI / npm). No API key. The reply lists advisories (GHSA / PYSEC / CVE ids). If an advisory carries a severity label (LOW / MODERATE / HIGH / CRITICAL) it is used (worst one wins); if not, the finding is treated as **high** (the cautious choice). If the network call fails, a **low** "could not verify" finding is recorded instead of failing silently.

### 4.5 Risk scoring (report section 3.8, step 6)

| Severity | Weight |
|---|---|
| critical | 10 |
| high | 7 |
| medium | 4 |
| low | 1 |

**BLOCK** if there is *any* critical finding **or** the total is **>= 10**; **WARNING** if the total is 1-9; **PASS** if 0.
Examples: one medium token = 4 = WARNING. One typosquat (high) = 7 = WARNING. A typosquat plus a medium = 11 = BLOCK. One AWS key = BLOCK.

## 5. Database design (report Table 3.1, implemented exactly)

`scans(id, repo, commit_hash, timestamp, score, verdict)`
`findings(id, scan_id, category, type, file, line, severity, detail)` - one scan has many findings.
Dependency findings store `<package> (<ecosystem>) - <message>` in `detail`; the dashboard reads the package name back from it.

## 6. Running it on Windows (your setup)

```powershell
cd sentinelpipe_project
pip install -r requirements.txt
pip install -e .

python -m sentinelpipe scan demo               # BLOCK, exit code 1
python -m sentinelpipe scan setup.py           # PASS
python -m pytest tests -v                      # 35 passed
python scripts/run_test_cases.py               # prints report Table 6.1 (T4 uses live OSV.dev)

git init
python -m sentinelpipe install-hook            # hook now stores the full path of YOUR python
git add demo\vulnerable_app.py
git commit -m "test"                           # REJECTED
git reset
git add setup.py
git commit -m "clean"                          # accepted

python -m sentinelpipe dashboard               # open http://127.0.0.1:5000 in a browser
```

The dashboard only *reads* the audit log; run some scans first or it will correctly show 0.

### Suggested 3-minute viva demo
1. `scan demo` - show the BLOCK, point at one critical secret, the entropy finding, and the typosquat.
2. `install-hook`, then the rejected commit and the accepted commit.
3. `dashboard` - scan history, leak-type table, vulnerable packages, click a scan, press **Export CSV**.
4. `python scripts/run_test_cases.py` - all seven test cases with expected vs actual.

## 7. Filling in the report

| Report item | Where to get it |
|---|---|
| Figure 3.1 architecture | redraw from the diagram in report 3.1, or reuse your PPT architecture slide |
| Figures 3.2 / 3.3 (DFD, use case) | draw from report 3.2 / 3.3 text (draw.io / PowerPoint) |
| Figure 4.1 and 7.1 / Appendix A screenshots | take your own on your laptop; samples are in `docs/screenshots/` (these were made offline, so they show no CVE rows - yours will, because OSV.dev works on your machine) |
| 6.2 Table 6.1 "Actual Result" | `python scripts/run_test_cases.py`, paste the table |
| 6.3 Results of testing | `python -m pytest tests -v` -> "35 passed"; plus the false-positive check on a clean repo (T6) |
| 7.2 Discussion | entropy threshold effect: change `entropy_threshold` in the config, re-run, compare; OSV results on `demo/requirements.txt` |
| Appendix B code | `entropy.py` (`shannon_entropy`), `secret_scanner.py` (`SECRET_PATTERNS`, `scan_line`), `dependency_scanner.py` (`query_osv`, `check_typosquat`), `risk_engine.py` (`compute_risk`) |

## 8. Where the report and the code need the same wording

- Table 3.1 and section 3.8 numbers (4.5 threshold, weights 10/7/4/1, block at 10) are exactly what the code uses.
- Report 4.5 says the dashboard shows "dependency trends": the implemented view is a *vulnerable / suspicious packages* table (counts per package across scans), not a time-series chart. Word it that way, or list a chart as future work.
- Report 3.6 mentions a configuration file: it is `sentinelpipe.config.json`.

## 9. Limitations (state these yourself in the viva - it reads as maturity)

- **Hooks can be skipped** with `git commit --no-verify`. A pre-commit hook is a developer convenience; the **CI step is the enforcement point** that cannot be bypassed.
- Entropy detection can flag long hashes / encoded blobs (false positives); it can be tuned or silenced per line with `sentinelpipe:ignore`.
- It scans **new** commits, not old Git history (listed as future work in the report).
- Unpinned dependencies (`flask>=3.0`) are checked at the stated minimum version.
- OSV.dev needs internet; offline runs still do secrets + typosquat (`--no-network`).
- The popular-package list is a small built-in set (extendable in config), not a live top-N feed.
- Staged scans read manifests from the working tree, not from the Git index.

## 10. Likely viva questions

**Why entropy as well as regex?** Regex only finds secrets whose format you already know. Entropy catches custom tokens and generated passwords because random strings have measurably higher entropy than words or code.

**Why 4.5 and 20 characters?** Random base64/alphanumeric text scores about 4.5-6 bits/char; English words and identifiers about 2.5-4. 20 characters avoids flagging short constants. Both are configurable.

**How do you reduce false positives?** Higher threshold, ignore patterns, per-line ignore marker, and signature matches are not re-counted as entropy hits.

**How does typosquat detection work, and can it be wrong?** String similarity against popular names. It can miss a squat of an unpopular package and can flag a legitimate package with a similar name; the list is extendable.

**Where does vulnerability data come from?** OSV.dev, Google's open, free, keyless database covering PyPI, npm and more; it aggregates GHSA / PYSEC / CVE advisories.

**Why is it a "pre-commit" tool and not a cloud scanner?** Prevention at the source: once a secret is pushed it is in history; checking before the commit means it never leaves the machine.

**Can a developer bypass it?** Locally yes (`--no-verify`), which is why the same command runs as a mandatory CI job.

**Is it really AI?** The "AI-assisted" part is statistical anomaly detection (entropy) and similarity scoring; there is no trained model, which keeps it fast, explainable and free. A machine-learning classifier to reduce false positives is listed as future work.

**Why is a secret never shown in full?** Findings are redacted before printing or storing, so the audit log cannot become a leak.
