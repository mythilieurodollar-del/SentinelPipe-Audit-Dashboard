"""
SentinelPipe test-suite.

Tests named test_T1 ... test_T7 are the seven test cases of report Table 6.1.
The rest are unit tests for each module. Run:   python -m pytest tests -v
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from sentinelpipe import config, database, gitutils, reports
from sentinelpipe.cli import HOOK_TEMPLATE, cmd_install_hook, run_scan
from sentinelpipe.dependency_scanner import (DependencyFinding, check_typosquat, parse_package_json,
                                             parse_requirements_txt, query_osv, scan_dependencies, worst_severity)
from sentinelpipe.entropy import looks_random, shannon_entropy
from sentinelpipe.risk_engine import compute_risk
from sentinelpipe.secret_scanner import SecretFinding, is_ignored, scan_line, scan_paths

FAKE_AWS = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
RANDOM_40 = 'blob = "Zx9k2Qm8Lp4Rv7Wn1Yt6Bs3Hc5Jd0Fg8Mk2Xq7T"\n'
PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n"


def osv_response(vulns):
    m = MagicMock()
    m.json.return_value = {"vulns": vulns}
    m.raise_for_status.return_value = None
    return m


# =============================================================== Table 6.1
def test_T1_fake_aws_key_blocks(repo):
    repo.stage({"app.py": FAKE_AWS})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    assert any(f.rule == "AWS Access Key ID" for f in r.secrets)
    assert r.report.verdict == "BLOCK"


def test_T2_random_40_char_token_entropy_finding(repo):
    repo.stage({"app.py": RANDOM_40})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    assert any("High-Entropy" in f.rule for f in r.secrets)
    assert r.report.verdict in ("WARNING", "BLOCK")


def test_T3_private_key_header_blocks(repo):
    repo.stage({"id_rsa.txt": PRIVATE_KEY})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    assert any(f.rule == "Private Key Block" and f.severity == "critical" for f in r.secrets)
    assert r.report.verdict == "BLOCK"


def test_T4_known_cve_gives_dependency_finding_with_id(repo):
    repo.stage({"requirements.txt": "flask==2.0.1\n"})
    fake = osv_response([{"id": "GHSA-xxxx-yyyy-zzzz", "summary": "bad", "database_specific": {"severity": "HIGH"}}])
    with patch("sentinelpipe.dependency_scanner.requests.post", return_value=fake):
        r = run_scan(staged=True, quiet=True)
    cve = [f for f in r.deps if f.kind == "cve"]
    assert cve and "GHSA-xxxx-yyyy-zzzz" in cve[0].detail
    assert cve[0].severity == "high"


def test_T5_typosquat_reqeusts_flagged(repo):
    repo.stage({"requirements.txt": "reqeusts==2.25.0\n"})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    assert any(f.kind == "typosquat" and f.package == "reqeusts" for f in r.deps)


def test_T6_clean_repository_passes(repo):
    repo.stage({"app.py": "def add(a, b):\n    return a + b\n",
                "requirements.txt": "requests==2.31.0\nflask==3.0.0\n"})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    assert r.secrets == [] and r.deps == []
    assert r.report.verdict == "PASS" and r.report.score == 0


def test_T7_scan_saved_and_visible_on_dashboard(repo):
    repo.stage({"app.py": FAKE_AWS})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    saved = database.get_scan(r.scan_id)
    assert saved["scan"]["verdict"] == "BLOCK" and len(saved["findings"]) == 1

    from sentinelpipe.dashboard import app
    client = app.test_client()
    home = client.get("/")
    assert home.status_code == 200 and b"AWS Access Key ID" in home.data
    detail = client.get(f"/scan/{r.scan_id}")
    assert detail.status_code == 200 and b"AKIA" in detail.data
    assert b"AKIAIOSFODNN7EXAMPLE" not in detail.data          # stored REDACTED, never in full


# =============================================================== entropy
def test_entropy_low_for_words_high_for_random():
    assert shannon_entropy("password") < 3.0
    assert shannon_entropy("Zx9k2Qm8Lp4Rv7Wn1Yt6Bs3Hc5Jd0Fg8Mk2Xq7T") > 4.5
    assert shannon_entropy("") == 0.0


def test_entropy_known_value():
    assert shannon_entropy("aabb") == pytest.approx(1.0)       # two symbols, 50/50 -> 1 bit


def test_looks_random_needs_minimum_length():
    assert looks_random("Ab3F9x") is False


# =============================================================== secret scanner
@pytest.mark.parametrize("line,rule", [
    ('k = "AKIAIOSFODNN7EXAMPLE"', "AWS Access Key ID"),
    ('k = "AIzaSyA1234567890abcdefghijklmnopqrstuv"', "GCP API Key"),
    ('t = "ghp_1234567890ABCDEFGHIJKLMNOPQRSTUVWX12"', "GitHub Token"),
    ('u = "postgresql://admin:hunter2pass@db.example.com:5432/prod"', "Database Connection String"),
    ('-----BEGIN OPENSSH PRIVATE KEY-----', "Private Key Block"),
    ("password = 'SuperSecretPass123'", "Hardcoded Password Assignment"),
    ('j = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"', "JWT Token"),
    ('{"type": "service_account"}', "GCP Service Account Key"),
])
def test_signature_rules(line, rule):
    assert rule in [f[0] for f in scan_line(line)]


def test_normal_code_has_no_findings():
    assert scan_line("def add(a, b):\n    return a + b") == []
    assert scan_line("MAX_RETRY_COUNT_FOR_REQUESTS = 5") == []


def test_signature_match_is_not_double_counted_as_entropy():
    rules = [f[0] for f in scan_line('k = "AKIAIOSFODNN7EXAMPLE"')]
    assert not any("High-Entropy" in r for r in rules)


def test_ignore_marker_skips_line():
    assert scan_line('k = "AKIAIOSFODNN7EXAMPLE"  # sentinelpipe:ignore') == []


def test_findings_are_redacted():
    from sentinelpipe.secret_scanner import scan_file
    Path("x.py").write_text(FAKE_AWS)
    f = scan_file(Path("x.py"))[0]
    assert "IOSFODNN7EXAMP" not in f.redacted and f.redacted.startswith("AKIA")


def test_directory_walk_respects_ignore_patterns(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "a.js").write_text(FAKE_AWS)
    (tmp_path / "real.py").write_text(FAKE_AWS)
    found = scan_paths(["."])
    assert len(found) == 1 and found[0].file.endswith("real.py")      # node_modules was skipped


def test_config_changes_entropy_threshold(tmp_path):
    (tmp_path / "c.json").write_text(json.dumps({"entropy_threshold": 9.0}))
    config.load_config(str(tmp_path / "c.json"))
    assert scan_line(RANDOM_40) == []                           # threshold too high to trigger


# =============================================================== dependency scanner
def test_typosquat_logic():
    assert check_typosquat("reqeusts", "PyPI") == "requests"
    assert check_typosquat("expresss", "npm") == "express"
    assert check_typosquat("requests", "PyPI") is None          # the real one
    assert check_typosquat("my-internal-tool", "PyPI") is None


def test_manifest_parsers(tmp_path):
    (tmp_path / "requirements.txt").write_text("# c\nflask==3.0.0\nrequests>=2.0\n-r other.txt\n")
    deps = parse_requirements_txt(tmp_path / "requirements.txt")
    assert [(d.name, d.version, d.line) for d in deps] == [("flask", "3.0.0", 2), ("requests", "2.0", 3)]
    (tmp_path / "package.json").write_text('{"dependencies":{"lodash":"^4.17.15"},"devDependencies":{"jest":"29.0.0"}}')
    assert {(d.name, d.version) for d in parse_package_json(tmp_path / "package.json")} == {("lodash", "4.17.15"), ("jest", "29.0.0")}


def test_osv_parsing_and_severity_mapping():
    fake = osv_response([{"id": "A", "database_specific": {"severity": "MODERATE"}},
                         {"id": "B", "database_specific": {"severity": "CRITICAL"}},
                         {"id": "PYSEC-1"}])
    with patch("sentinelpipe.dependency_scanner.requests.post", return_value=fake):
        vulns = query_osv("x", "1.0", "PyPI")
    assert [v["id"] for v in vulns] == ["A", "B", "PYSEC-1"]
    assert worst_severity(vulns) == "critical"
    assert worst_severity([{"id": "PYSEC-1", "severity": None}]) == "high"      # conservative default


def test_osv_network_failure_is_not_silent(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")
    with patch("sentinelpipe.dependency_scanner.requests.post", side_effect=requests.ConnectionError):
        assert query_osv("flask", "3.0", "PyPI") is None
        findings = scan_dependencies(["requirements.txt"])
    assert findings and findings[0].severity == "low" and "unavailable" in findings[0].detail


# =============================================================== risk engine
def sf(sev):
    return SecretFinding("f", 1, "r", sev, "x")


def test_risk_weights_and_verdicts():
    assert compute_risk([], []).verdict == "PASS"
    assert compute_risk([sf("low")], []).score == 1
    assert compute_risk([sf("medium")], []).verdict == "WARNING"               # 4
    assert compute_risk([sf("high")], []).verdict == "WARNING"                 # 7
    assert compute_risk([sf("high"), sf("low"), sf("low"), sf("low")], []).verdict == "BLOCK"   # 10
    assert compute_risk([sf("critical")], []).verdict == "BLOCK"               # any critical
    d = DependencyFinding("p", "PyPI", "cve", "medium", "x")
    assert compute_risk([sf("medium")], [d]).score == 8


# =============================================================== git layer
def test_only_added_lines_of_the_diff_are_scanned(repo):
    repo.stage({"a.py": "x = 1\n"})
    repo.git.execute(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"])
    repo.stage({"a.py": "x = 1\n" + FAKE_AWS})          # commit 2 adds ONE new line
    added = gitutils.staged_added_lines(repo)
    assert added == {"a.py": [(2, FAKE_AWS.rstrip("\n"))]}                    # only the new line, right number


def test_staged_scan_works_before_first_commit(repo):
    repo.stage({"a.py": FAKE_AWS})
    assert run_scan(staged=True, skip_network=True, quiet=True).report.verdict == "BLOCK"


def test_staged_scan_outside_git_repo_returns_none():
    assert run_scan(staged=True, quiet=True) is None


def test_install_hook_writes_lf_script_with_absolute_python(repo):
    assert cmd_install_hook(None) == 0
    raw = (Path(repo.git_dir) / "hooks" / "pre-commit").read_bytes()
    assert b"\r" not in raw and raw.startswith(b"#!/bin/sh")
    assert b"-m sentinelpipe scan --staged" in raw and b"exit $?" in raw


# =============================================================== database / export
def test_schema_matches_report_table_3_1():
    with database.connect() as conn:
        scans = [r["name"] for r in conn.execute("PRAGMA table_info(scans)")]
        finds = [r["name"] for r in conn.execute("PRAGMA table_info(findings)")]
    assert scans == ["id", "repo", "commit_hash", "timestamp", "score", "verdict"]
    assert finds == ["id", "scan_id", "category", "type", "file", "line", "severity", "detail"]


def test_exports_and_stats(repo):
    repo.stage({"app.py": FAKE_AWS, "requirements.txt": "reqeusts==1.0\n"})
    r = run_scan(staged=True, skip_network=True, quiet=True)
    result = database.get_scan(r.scan_id)
    assert "AWS Access Key ID" in reports.scan_to_csv(result)
    assert json.loads(reports.scan_to_json(result))["scan"]["verdict"] == "BLOCK"
    assert database.vulnerable_packages()[0]["package"] == "reqeusts"
    assert database.leak_type_stats()
    from sentinelpipe.dashboard import app
    c = app.test_client()
    assert c.get(f"/scan/{r.scan_id}/export.csv").status_code == 200
    assert c.get(f"/scan/{r.scan_id}/export.json").status_code == 200
    assert c.get("/scan/999").status_code == 404


def test_demo_paths_are_ignored_by_default():
    root = Path(__file__).resolve().parent.parent
    config.load_config(str(root / "sentinelpipe.config.json"))
    assert is_ignored("demo/vulnerable_app.py")


def test_osv_outage_is_one_low_warning_not_scored(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n")
    with patch("sentinelpipe.dependency_scanner.requests.post", side_effect=requests.ConnectionError):
        findings = scan_dependencies(["requirements.txt"])
    assert len([f for f in findings if f.kind == "osv_unavailable"]) == 1
    warning = next(f for f in findings if f.kind == "osv_unavailable")
    assert warning.severity == "low"
    assert compute_risk([], findings).score == 0


def test_changed_only_scans_only_changed_files(repo):
    repo.stage({"clean.py": "def clean():\n    return 1\n", "old.py": "x = 1\n"})
    repo.git.execute(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base"])
    repo.stage({"changed.py": FAKE_AWS})
    r = run_scan(staged=False, skip_network=True, quiet=True, changed_only=True, base="HEAD~1")
    names = {Path(f.file).name for f in r.secrets}
    assert "changed.py" in names
    assert not ({"clean.py", "old.py"} & names)


def test_ci_template_pins_python_and_uploads_json_artifact():
    root = Path(__file__).resolve().parent.parent
    text = (root / "ci/github-actions-sentinelpipe.yml").read_text(encoding="utf-8")
    assert 'python-version: "3.11"' in text
    assert "actions/upload-artifact@v4" in text
    assert "sentinelpipe-report.json" in text


def test_readme_does_not_use_free_label():
    root = Path(__file__).resolve().parent.parent
    assert "Free" not in (root / "README.md").read_text(encoding="utf-8")
