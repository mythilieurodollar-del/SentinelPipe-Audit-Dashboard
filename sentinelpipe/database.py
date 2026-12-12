"""
Module 5 (storage) - SQLite audit log.  Schema = report Table 3.1:

    scans    (id, repo, commit_hash, timestamp, score, verdict)
    findings (id, scan_id, category, type, file, line, severity, detail)

One scan has many findings (one-to-many). Counts shown on the dashboard are
computed from the findings table, so nothing is stored twice.
"""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path.home() / ".sentinelpipe" / "sentinelpipe.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    repo        TEXT NOT NULL,
    commit_hash TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    score       INTEGER NOT NULL,
    verdict     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id),
    category  TEXT NOT NULL,      -- 'secret' | 'dependency'
    type      TEXT NOT NULL,      -- rule name, or 'cve' / 'typosquat'
    file      TEXT NOT NULL,
    line      INTEGER NOT NULL,
    severity  TEXT NOT NULL,
    detail    TEXT NOT NULL
);
"""

_SCAN_SELECT = """
SELECT s.*,
  (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.category = 'secret')     AS secret_count,
  (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.category = 'dependency') AS dependency_count
FROM scans s
"""


def get_db_path(db_path=None) -> Path:
    path = Path(db_path or os.environ.get("SENTINELPIPE_DB") or DEFAULT_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def connect(db_path=None):
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    finally:
        conn.close()


def dependency_detail(package: str, ecosystem: str, message: str) -> str:
    """Stable format so the dashboard can recover the package name: '<pkg> (<eco>) - <msg>'."""
    return f"{package} ({ecosystem}) - {message}"


def log_scan(repo, commit_hash, report, secret_findings, dependency_findings, db_path=None) -> int:
    with connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO scans (repo, commit_hash, timestamp, score, verdict) VALUES (?,?,?,?,?)",
            (repo, commit_hash, datetime.now(timezone.utc).isoformat(timespec="seconds"),
             report.score, report.verdict))
        scan_id = cur.lastrowid
        for f in secret_findings:
            conn.execute(
                "INSERT INTO findings (scan_id, category, type, file, line, severity, detail) "
                "VALUES (?, 'secret', ?, ?, ?, ?, ?)",
                (scan_id, f.rule, f.file, f.line, f.severity, f.redacted))
        for f in dependency_findings:
            conn.execute(
                "INSERT INTO findings (scan_id, category, type, file, line, severity, detail) "
                "VALUES (?, 'dependency', ?, ?, ?, ?, ?)",
                (scan_id, f.kind, f.file, f.line, f.severity,
                 dependency_detail(f.package, f.ecosystem, f.detail)))
        return scan_id


def list_scans(limit=50, db_path=None):
    with connect(db_path) as conn:
        rows = conn.execute(_SCAN_SELECT + " ORDER BY s.id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id, db_path=None):
    with connect(db_path) as conn:
        scan = conn.execute(_SCAN_SELECT + " WHERE s.id = ?", (scan_id,)).fetchone()
        if not scan:
            return None
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id",
            (scan_id,)).fetchall()
        return {"scan": dict(scan), "findings": [dict(f) for f in findings]}


def leak_type_stats(db_path=None):
    """Most common leak / issue types across all scans."""
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT type, category, COUNT(*) AS count FROM findings "
            "GROUP BY type, category ORDER BY count DESC, type LIMIT 10").fetchall()
        return [dict(r) for r in rows]


def vulnerable_packages(db_path=None):
    """Dependency trend view: packages with the most CVE / typosquat findings."""
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT substr(detail, 1, instr(detail, ' (') - 1) AS package, "
            "       SUM(type = 'cve') AS cves, SUM(type = 'typosquat') AS typosquats, "
            "       COUNT(DISTINCT scan_id) AS scans_seen "
            "FROM findings WHERE category = 'dependency' AND instr(detail, ' (') > 0 "
            "GROUP BY package ORDER BY (cves + typosquats) DESC, package LIMIT 10").fetchall()
        return [dict(r) for r in rows]
