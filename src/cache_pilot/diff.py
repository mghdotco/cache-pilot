"""Baseline snapshot diffing for CI caching regression gates."""
from __future__ import annotations

from typing import Any


def diff_reports(baseline: dict[str, Any], current: dict[str, Any], max_drop: int = 5) -> dict[str, Any]:
    base_score = int(baseline.get("overallScore", 0))
    cur_score = int(current.get("overallScore", 0))
    overall_delta = cur_score - base_score

    base_map = {r["target"]: r for r in baseline.get("resources", [])}
    cur_map = {r["target"]: r for r in current.get("resources", [])}

    new_findings: list[dict[str, Any]] = []
    resolved_findings: list[dict[str, Any]] = []

    for target, r in cur_map.items():
        base_rules = {f["rule_id"] for f in base_map.get(target, {}).get("findings", [])}
        for f in r.get("findings", []):
            if f["rule_id"] not in base_rules:
                new_findings.append({"target": target, "rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"]})

    for target, r in base_map.items():
        cur_rules = {f["rule_id"] for f in cur_map.get(target, {}).get("findings", [])}
        for f in r.get("findings", []):
            if f["rule_id"] not in cur_rules:
                resolved_findings.append({"target": target, "rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"]})

    regressed = (-overall_delta) > max_drop
    return {
        "overallDelta": overall_delta,
        "baselineScore": base_score,
        "currentScore": cur_score,
        "maxDrop": max_drop,
        "newFindings": new_findings,
        "resolvedFindings": resolved_findings,
        "regressed": regressed,
        "summary": f"Overall {overall_delta:+d} ({base_score} -> {cur_score}) | +{len(new_findings)} new, -{len(resolved_findings)} resolved",
    }
