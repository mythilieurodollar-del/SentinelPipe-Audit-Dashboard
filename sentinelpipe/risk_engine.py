"""
Module 4 - Risk Scoring & Build Decision Engine  (report section 3.8, step 6).

Each finding adds its severity weight (default: critical 10, high 7, medium 4, low 1).

    PASS     total score == 0
    WARNING  total score from 1 up to block_total_score - 1
    BLOCK    ANY critical finding, or total score >= block_total_score (default 10)

Weights and the block threshold live in sentinelpipe.config.json.
"""

from dataclasses import dataclass

from sentinelpipe.config import get_config


@dataclass
class RiskReport:
    score: int
    verdict: str            # "PASS" | "WARNING" | "BLOCK"
    secret_count: int
    dependency_count: int
    breakdown: dict         # findings per severity


def compute_risk(secret_findings, dependency_findings) -> RiskReport:
    cfg = get_config()
    weights = cfg["severity_weights"]
    score = 0
    breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for f in list(secret_findings) + list(dependency_findings):
        if getattr(f, "kind", None) == "osv_unavailable":
            continue
        score += weights.get(f.severity, 1)
        breakdown[f.severity] = breakdown.get(f.severity, 0) + 1

    if breakdown["critical"] > 0 or score >= cfg["block_total_score"]:
        verdict = "BLOCK"
    elif score >= 1:
        verdict = "WARNING"
    else:
        verdict = "PASS"

    return RiskReport(score, verdict, len(secret_findings), len(dependency_findings), breakdown)
