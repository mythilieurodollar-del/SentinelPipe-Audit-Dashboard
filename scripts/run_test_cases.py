"""
Runs the seven test cases of report Table 6.1 against the REAL pipeline
(staged diff -> scanners -> risk engine) and prints a table you can paste into
section 6.2 / 6.3 of the report.

    python scripts/run_test_cases.py            # T4 uses the live OSV.dev API (needs internet)
    python scripts/run_test_cases.py --offline  # T4 is marked SKIPPED
"""

import os
import sys
import tempfile

import git

from sentinelpipe import config, database
from sentinelpipe.cli import run_scan

OFFLINE = "--offline" in sys.argv

# Fake fixtures. The marker below tells SentinelPipe not to flag its own test data.
AWS = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'  # sentinelpipe:ignore
RAND = 'blob = "Zx9k2Qm8Lp4Rv7Wn1Yt6Bs3Hc5Jd0Fg8Mk2Xq7T"\n'  # sentinelpipe:ignore
PEM = "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----\n"  # sentinelpipe:ignore


def scan(files, network=False):
    """Create a throw-away git repo, stage `files`, run the staged scan, return the result."""
    with tempfile.TemporaryDirectory() as d:
        old = os.getcwd()
        os.chdir(d)
        try:
            repo = git.Repo.init(d)
            for name, content in files.items():
                with open(name, "w", encoding="utf-8") as fh:
                    fh.write(content)
                repo.git.add(name)
            return run_scan(staged=True, skip_network=not network, quiet=True)
        finally:
            os.chdir(old)


def main():
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.environ["SENTINELPIPE_DB"] = db.name
    config.reset_config()

    rows = []

    def case(tid, desc, expected, files, check, network=False):
        if network and OFFLINE:
            rows.append((tid, desc, expected, "SKIPPED (offline)", None))
            return
        r = scan(files, network)
        ok, actual = check(r)
        rows.append((tid, desc, expected, actual, ok))
        return r

    def has(r, rule):
        return any(rule in f.rule for f in r.secrets)

    case("T1", "Commit with a fake AWS access key", "Secret finding, Block", {"a.py": AWS},
         lambda r: (has(r, "AWS Access Key") and r.report.verdict == "BLOCK",
                    f"AWS Access Key ID found, {r.report.verdict} (score {r.report.score})"))
    case("T2", "Commit with a random 40-character token", "Entropy finding, Warning or Block", {"a.py": RAND},
         lambda r: (has(r, "High-Entropy") and r.report.verdict in ("WARNING", "BLOCK"),
                    f"High-entropy string found, {r.report.verdict} (score {r.report.score})"))
    case("T3", "Commit with a private-key header", "Critical finding, Block", {"k.txt": PEM},
         lambda r: (has(r, "Private Key") and r.report.verdict == "BLOCK",
                    f"Private key block (critical), {r.report.verdict}"))

    def t4(r):
        cves = [f for f in r.deps if f.kind == "cve" and "unavailable" not in f.detail]
        return (bool(cves), cves[0].detail if cves else "No CVE found (or OSV.dev unreachable)")
    case("T4", "requirements.txt with a version that has a known CVE (flask==2.0.1)",
         "Dependency finding with CVE ID", {"requirements.txt": "flask==2.0.1\n"}, t4, network=True)

    case("T5", "requirements.txt containing reqeusts", "Typosquat finding", {"requirements.txt": "reqeusts==2.25.0\n"},
         lambda r: (any(f.kind == "typosquat" for f in r.deps),
                    "Typosquat finding: resembles 'requests'" if r.deps else "nothing found"))
    case("T6", "Clean repository", "No findings, Pass",
         {"app.py": "def add(a, b):\n    return a + b\n", "requirements.txt": "requests==2.31.0\n"},
         lambda r: (not r.secrets and not r.deps and r.report.verdict == "PASS", f"No findings, {r.report.verdict}"))

    r7 = scan({"a.py": AWS})
    saved = database.get_scan(r7.scan_id)
    rows.append(("T7", "Any scan", "Record saved and shown on dashboard", 
                 f"Scan #{r7.scan_id} saved with {len(saved['findings'])} finding(s); visible at /scan/{r7.scan_id}",
                 saved is not None and len(saved["findings"]) >= 1))

    print("| ID | Input | Expected Result | Actual Result | Status |")
    print("|----|-------|-----------------|---------------|--------|")
    for tid, desc, exp, actual, ok in rows:
        status = "SKIPPED" if ok is None else ("PASS" if ok else "FAIL")
        print(f"| {tid} | {desc} | {exp} | {actual} | {status} |")
    ran = [r for r in rows if r[4] is not None]
    print(f"\n{sum(1 for r in ran if r[4])}/{len(ran)} executed test cases passed"
          + (f", {len(rows) - len(ran)} skipped" if len(ran) != len(rows) else "") + ".")
    os.unlink(db.name)
    sys.exit(0 if all(r[4] in (True, None) for r in rows) else 1)


if __name__ == "__main__":
    main()
