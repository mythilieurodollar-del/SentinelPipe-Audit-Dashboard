"""
Module 3 - Dependency & Supply-Chain Scanner.

For every dependency declared in requirements.txt (PyPI) or package.json (npm):

  1. Ask the free, keyless OSV.dev API whether that package version has known
     vulnerabilities (CVE / GHSA / PYSEC ids) and how severe they are.
  2. Compare the package NAME with a list of popular packages using a string
     similarity ratio. A name that is *almost but not exactly* a popular one
     (reqeusts vs requests) is flagged as a possible typosquat.
"""

import difflib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import requests

from sentinelpipe.config import get_config
from sentinelpipe.data.popular_packages import POPULAR_NPM, POPULAR_PYPI

OSV_API_URL = "https://api.osv.dev/v1/query"
REQUEST_TIMEOUT = 10

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# GitHub advisories label severities LOW / MODERATE / HIGH / CRITICAL
_OSV_LABELS = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


@dataclass
class DependencyFinding:
    package: str
    ecosystem: str
    kind: str          # "cve" | "typosquat"
    severity: str      # critical | high | medium | low
    detail: str
    file: str = ""     # manifest the dependency was declared in
    line: int = 0

    def to_dict(self):
        return {"package": self.package, "ecosystem": self.ecosystem, "kind": self.kind,
                "severity": self.severity, "detail": self.detail, "file": self.file, "line": self.line}


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int


# ---------------------------------------------------------------- manifests
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(==|>=|<=|~=|>|<)?\s*([A-Za-z0-9.\-_]*)")


def parse_requirements_txt(path: Path):
    deps = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return deps
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            name, _, version = m.groups()
            deps.append(Dependency(name, version or None, "PyPI", str(path), lineno))
    return deps


def parse_package_json(path: Path):
    deps = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return deps
    for section in ("dependencies", "devDependencies"):
        for name, version in data.get(section, {}).items():
            clean = re.sub(r"^[\^~>=<]+", "", version) if version else None
            deps.append(Dependency(name, clean, "npm", str(path), 0))
    return deps


def discover_manifests(paths):
    from sentinelpipe.secret_scanner import is_ignored
    found = []
    for p in map(Path, paths):
        if p.is_file() and p.name in ("requirements.txt", "package.json"):
            found.append(p)
        elif p.is_dir():
            for name in ("requirements.txt", "package.json"):
                found.extend(m for m in p.rglob(name) if not is_ignored(m.as_posix()))
    return found


def collect_dependencies(paths):
    deps = []
    for manifest in discover_manifests(paths):
        parser = parse_requirements_txt if manifest.name == "requirements.txt" else parse_package_json
        deps.extend(parser(manifest))
    return deps


# ---------------------------------------------------------------- OSV.dev
def _vuln_severity(vuln: dict):
    """Pull a severity label out of an OSV record if it has one (GHSA records do)."""
    label = (vuln.get("database_specific") or {}).get("severity")
    return _OSV_LABELS.get(str(label).upper()) if label else None


def query_osv(name: str, version: str, ecosystem: str):
    """
    Returns a list of {id, summary, severity} dicts (empty = looked up, clean) or
    None when the lookup could not be completed (network down) - the caller must
    treat None differently from [].
    """
    payload = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version
    try:
        resp = requests.post(OSV_API_URL, json=payload, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError):
        return None
    return [{"id": v.get("id", "UNKNOWN"), "summary": v.get("summary", ""), "severity": _vuln_severity(v)}
            for v in data.get("vulns", [])]


def worst_severity(vulns) -> str:
    """Highest severity among the vulns; if OSV gave none, assume 'high' (conservative)."""
    known = [v["severity"] for v in vulns if v.get("severity")]
    return max(known, key=_SEVERITY_RANK.get) if known else "high"


# ---------------------------------------------------------------- typosquat
def check_typosquat(name: str, ecosystem: str, threshold: float = None):
    """Return the popular package that `name` imitates, or None."""
    cfg = get_config()
    threshold = cfg["typosquat_threshold"] if threshold is None else threshold
    base = POPULAR_PYPI if ecosystem == "PyPI" else POPULAR_NPM
    pool = set(base) | {p.lower() for p in cfg["extra_popular_packages"].get(ecosystem, [])}

    lname = name.lower()
    if lname in pool:
        return None                      # exact match = the real package
    best, best_ratio = None, 0.0
    for popular in pool:
        ratio = difflib.SequenceMatcher(None, lname, popular).ratio()
        if ratio > best_ratio:
            best, best_ratio = popular, ratio
    return best if best_ratio >= threshold else None


# ---------------------------------------------------------------- orchestration
def scan_dependencies(paths, skip_network: bool = False):
    findings = []
    osv_unavailable = False
    for dep in collect_dependencies(paths):
        imitated = check_typosquat(dep.name, dep.ecosystem)
        if imitated:
            findings.append(DependencyFinding(
                dep.name, dep.ecosystem, "typosquat", "high",
                f"'{dep.name}' closely resembles popular package '{imitated}' - possible typosquat",
                dep.file, dep.line))

        if skip_network:
            continue
        vulns = query_osv(dep.name, dep.version, dep.ecosystem)
        if vulns is None:
            osv_unavailable = True
        elif vulns:
            ids = ", ".join(v["id"] for v in vulns[:5])
            more = f" (+{len(vulns) - 5} more)" if len(vulns) > 5 else ""
            findings.append(DependencyFinding(
                dep.name, dep.ecosystem, "cve", worst_severity(vulns),
                f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} in "
                f"{dep.name} {dep.version or '(any version)'}: {ids}{more}",
                dep.file, dep.line))

    if osv_unavailable:
        findings.append(DependencyFinding(
            "OSV.dev", "network", "osv_unavailable", "low",
            "OSV.dev lookup unavailable (network error) - dependency vulnerability status could not be verified for this scan",
            "", 0))
    return findings
