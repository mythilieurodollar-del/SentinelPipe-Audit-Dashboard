"""
Module 1 - Git / CI Integration Layer (command-line entry point).

    python -m sentinelpipe scan <paths...>   scan files/folders (CI: scan the full tree)
    python -m sentinelpipe scan --staged     scan only the lines a commit ADDS (pre-commit hook)
    python -m sentinelpipe install-hook      install the git pre-commit hook
    python -m sentinelpipe history           recent scans from the audit log
    python -m sentinelpipe export <id>       write a CSV / JSON report of one scan
    python -m sentinelpipe dashboard         start the Flask dashboard

Exit code:  0 = PASS or WARNING (allowed)    1 = BLOCK (commit / build is stopped)
"""

import argparse
import os
import stat
import sys
from collections import namedtuple
from pathlib import Path

from sentinelpipe import config, database, gitutils, reports
from sentinelpipe.dependency_scanner import scan_dependencies
from sentinelpipe.risk_engine import compute_risk
from sentinelpipe.secret_scanner import is_ignored, scan_lines, scan_paths

ICON = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED] ", "low": "[LOW] "}

HOOK_TEMPLATE = """#!/bin/sh
# SentinelPipe pre-commit hook (written by: sentinelpipe install-hook)
# Scans only the lines this commit adds. Exit 1 = BLOCK = the commit is rejected.
"{python}" -m sentinelpipe scan --staged
exit $?
"""


ScanResult = namedtuple("ScanResult", "report secrets deps scan_id")


# ------------------------------------------------------------------ scanning
def run_scan(paths=None, staged=False, skip_network=False, quiet=False, changed_only=False, base=None):
    repo = gitutils.get_repo()

    if staged:
        if repo is None:
            print("error: --staged needs a git repository (run `git init` first).")
            return None
        root = Path(repo.working_tree_dir)
        added = gitutils.staged_added_lines(repo)
        secret_findings = []
        for fname, numbered in added.items():
            if not is_ignored(fname):
                secret_findings.extend(scan_lines(fname, numbered))
        manifests = [os.path.relpath(root / f) for f in gitutils.staged_files(repo)
                     if Path(f).name in ("requirements.txt", "package.json") and not is_ignored(f)]
        dependency_findings = scan_dependencies(manifests, skip_network=skip_network)
    elif changed_only:
        if repo is None:
            print("error: --changed-only needs a git repository (run `git init` first).")
            return None
        root = Path(repo.working_tree_dir)
        changed = gitutils.changed_files(repo, base=base)
        changed_paths = [str(root / f) for f in changed if not is_ignored(f)]
        secret_findings = scan_paths(changed_paths)
        dependency_findings = scan_dependencies(changed_paths, skip_network=skip_network)
    else:
        paths = paths or ["."]
        secret_findings = scan_paths(paths)
        dependency_findings = scan_dependencies(paths, skip_network=skip_network)

    report = compute_risk(secret_findings, dependency_findings)
    repo_name, commit = gitutils.repo_info(repo, staged=staged)
    scan_id = database.log_scan(repo_name, commit, report, secret_findings, dependency_findings)

    if not quiet:
        print_report(report, secret_findings, dependency_findings, scan_id)
    return ScanResult(report, secret_findings, dependency_findings, scan_id)


def print_report(report, secrets, deps, scan_id):
    bar = "=" * 64
    print(f"\n{bar}\n  SentinelPipe scan #{scan_id}  -  verdict: {report.verdict}  (risk score {report.score})\n{bar}")

    print(f"\nSecrets found ({len(secrets)}):" if secrets else "\nSecrets found: none")
    for f in secrets:
        print(f"  {ICON.get(f.severity, '[?]')} {f.rule:<38} {f.file}:{f.line}  ->  {f.redacted}")

    print(f"\nDependency issues ({len(deps)}):" if deps else "\nDependency issues: none")
    for f in deps:
        where = f"{f.file}:{f.line}" if f.line else f.file
        print(f"  {ICON.get(f.severity, '[?]')} {f.package} ({f.ecosystem}) [{f.kind}]  {where}\n         {f.detail}")

    print("\n" + "-" * 64)
    print({"BLOCK": "  RESULT: BLOCKED - fix the critical/high findings before continuing.",
           "WARNING": "  RESULT: WARNING - allowed, but please review the findings.",
           "PASS": "  RESULT: PASS - no issues detected."}[report.verdict])
    print("-" * 64 + "\n")


# ------------------------------------------------------------------ commands
def cmd_scan(args):
    result = run_scan(args.paths, staged=args.staged, skip_network=args.no_network,
                      changed_only=args.changed_only, base=args.base)
    if result is None:
        return 2
    return 1 if result.report.verdict == "BLOCK" else 0


def cmd_install_hook(args):
    repo = gitutils.get_repo()
    if repo is None:
        print("Not a git repository (run `git init` first).")
        return 1
    hook = Path(repo.git_dir) / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    # Use the SAME python that is installing the hook: no PATH problems inside git.
    python = Path(sys.executable).as_posix()
    with open(hook, "w", newline="\n", encoding="ascii") as fh:      # LF endings: required by sh
        fh.write(HOOK_TEMPLATE.format(python=python))
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed pre-commit hook at {hook}\nIt runs: {python} -m sentinelpipe scan --staged")
    return 0


def cmd_history(args):
    scans = database.list_scans(limit=args.limit)
    if not scans:
        print("No scans logged yet.")
        return 0
    print(f"\n{'ID':<5}{'Timestamp (UTC)':<27}{'Repo':<22}{'Commit':<18}{'Verdict':<9}{'Score':<7}{'Secrets':<9}Deps")
    for s in scans:
        print(f"{s['id']:<5}{s['timestamp']:<27}{s['repo'][:20]:<22}{s['commit_hash'][:16]:<18}"
              f"{s['verdict']:<9}{s['score']:<7}{s['secret_count']:<9}{s['dependency_count']}")
    return 0


def cmd_export(args):
    result = database.get_scan(args.scan_id)
    if result is None:
        print(f"No scan with id {args.scan_id}.")
        return 1
    body = reports.scan_to_csv(result) if args.format == "csv" else reports.scan_to_json(result)
    out = Path(args.out or f"sentinelpipe_scan_{args.scan_id}.{args.format}")
    out.write_text(body, encoding="utf-8")
    print(f"Report written to {out}")
    return 0


def cmd_dashboard(args):
    from sentinelpipe.dashboard import app
    print(f"Dashboard running at http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="sentinelpipe", description="Secret leak & supply-chain scanner for CI/CD pipelines.")
    p.add_argument("--config", help="path to a sentinelpipe.config.json (default: ./sentinelpipe.config.json)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan files / folders / staged changes")
    s.add_argument("paths", nargs="*", help="files or folders (default: current folder)")
    s.add_argument("--staged", action="store_true", help="scan only the lines added by the staged diff")
    s.add_argument("--changed-only", action="store_true", help="scan only files changed versus the base branch")
    s.add_argument("--base", default=None, help="base branch or commit for --changed-only (default: main/master)")
    s.add_argument("--no-network", action="store_true", help="skip OSV.dev lookups (typosquat check still runs)")
    s.set_defaults(func=cmd_scan)

    sub.add_parser("install-hook", help="install the git pre-commit hook").set_defaults(func=cmd_install_hook)

    h = sub.add_parser("history", help="show recent scans")
    h.add_argument("--limit", type=int, default=20)
    h.set_defaults(func=cmd_history)

    e = sub.add_parser("export", help="export one scan as CSV or JSON")
    e.add_argument("scan_id", type=int)
    e.add_argument("--format", choices=["csv", "json"], default="csv")
    e.add_argument("--out")
    e.set_defaults(func=cmd_export)

    d = sub.add_parser("dashboard", help="start the Flask audit dashboard")
    d.add_argument("--port", type=int, default=5000)
    d.set_defaults(func=cmd_dashboard)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    config.load_config(args.config)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
