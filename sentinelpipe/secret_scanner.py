"""
Module 2 - Secret Detection Engine.

Two layers run over every line that is scanned:

  1. SIGNATURE layer - regular expressions for known credential formats
     (AWS / GCP keys, GitHub & Slack tokens, JWTs, DB connection strings,
     private-key headers, "password = ..." style assignments).

  2. ENTROPY layer - any token of 20+ characters that no signature matched is
     measured with Shannon entropy; random-looking tokens are flagged as
     "possible unlabeled secret".

Findings are redacted (first 4 + last 4 characters only) before they are
printed or stored, so the audit log never becomes a second place secrets leak.

A line containing the marker  sentinelpipe:ignore  is skipped (for known-safe
test data).
"""

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

from sentinelpipe.config import get_config
from sentinelpipe.entropy import looks_random

IGNORE_MARKER = "sentinelpipe:ignore"

# (rule name, compiled regex, severity)
SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "critical"),
    ("AWS Secret Access Key",
     re.compile(r"(?i)aws(.{0,20})?(secret|private)?.{0,3}key['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}"),
     "critical"),
    ("GCP API Key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "critical"),
    ("GCP Service Account Key", re.compile(r"\"type\"\s*:\s*\"service_account\""), "critical"),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"), "critical"),
    ("Private Key Block",
     re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----"), "critical"),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}"), "high"),
    ("Database Connection String",
     re.compile(r"(?i)(postgres|postgresql|mysql|mongodb)(\+\w+)?://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+"), "high"),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "high"),
    ("Generic API Key Assignment",
     re.compile(r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9\-_]{16,45}['\"]?"), "high"),
    ("Hardcoded Password Assignment",
     re.compile(r"(?i)(password|passwd|pwd|secret)['\"]?\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"), "medium"),
]

_CANDIDATE_TOKEN = re.compile(r"[A-Za-z0-9+/_\-=]{20,}")


@dataclass
class SecretFinding:
    file: str
    line: int
    rule: str
    severity: str
    redacted: str

    def to_dict(self):
        return {"file": self.file, "line": self.line, "rule": self.rule,
                "severity": self.severity, "redacted": self.redacted}


def _redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"


def scan_line(line: str):
    """Run both layers on one line. Returns a list of (rule, severity, matched_text)."""
    cfg = get_config()
    if IGNORE_MARKER in line:
        return []

    found, covered = [], []
    for name, pattern, severity in SECRET_PATTERNS:
        for m in pattern.finditer(line):
            found.append((name, severity, m.group(0)))
            covered.append((m.start(), m.end()))

    # Entropy layer: only text NOT already explained by a signature
    for m in _CANDIDATE_TOKEN.finditer(line):
        if any(m.start() >= s and m.end() <= e for s, e in covered):
            continue
        token = m.group(0)
        if looks_random(token, cfg["entropy_min_length"], cfg["entropy_threshold"]):
            found.append(("High-Entropy String (possible secret)", "medium", token))
    return found


def scan_lines(filename: str, numbered_lines):
    """Scan an iterable of (line_number, text) pairs - used for staged *diff* lines."""
    results = []
    for lineno, text in numbered_lines:
        for rule, severity, secret in scan_line(text):
            results.append(SecretFinding(filename, lineno, rule, severity, _redact(secret)))
    return results


def scan_file(path: Path, display_name: str = None):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return scan_lines(display_name or str(path), enumerate(text.splitlines(), start=1))


def is_ignored(rel_path: str) -> bool:
    """True if a path matches an ignore pattern / ignored extension from the config."""
    cfg = get_config()
    posix = rel_path.replace("\\", "/")
    if Path(posix).suffix.lower() in cfg["ignore_extensions"]:
        return True
    return any(fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch("/" + posix, "*/" + pat)
               for pat in cfg["ignore_paths"])


def scan_paths(paths):
    """
    Scan files and directories. Directories are walked recursively and obey the
    ignore patterns; a file named explicitly on the command line is always scanned.
    """
    findings = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            for sub in sorted(p.rglob("*")):
                if sub.is_file() and not is_ignored(sub.as_posix()):
                    findings.extend(scan_file(sub))
        elif p.is_file():
            if Path(p).suffix.lower() not in get_config()["ignore_extensions"]:
                findings.extend(scan_file(p))
    return findings
