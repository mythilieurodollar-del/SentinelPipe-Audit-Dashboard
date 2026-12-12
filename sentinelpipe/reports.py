"""Module 5 (export) - turn a stored scan into a CSV or JSON report for review / compliance."""

import csv
import io
import json

FIELDS = ["severity", "category", "type", "file", "line", "detail"]


def scan_to_csv(result: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    s = result["scan"]
    writer.writerow(["scan_id", "repo", "commit_hash", "timestamp", "verdict", "score"])
    writer.writerow([s["id"], s["repo"], s["commit_hash"], s["timestamp"], s["verdict"], s["score"]])
    writer.writerow([])
    writer.writerow(FIELDS)
    for f in result["findings"]:
        writer.writerow([f[k] for k in FIELDS])
    return buf.getvalue()


def scan_to_json(result: dict) -> str:
    return json.dumps(result, indent=2)
