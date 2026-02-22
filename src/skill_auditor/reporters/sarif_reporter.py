from __future__ import annotations

import json

from skill_auditor.models import Finding


def render_sarif(findings: list[Finding]) -> str:
    rules = {}
    results = []
    for finding in findings:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "properties": {"security-severity": finding.severity},
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _to_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": finding.line},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "skill-auditor", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _to_level(severity: str) -> str:
    mapping = {"high": "error", "medium": "warning", "low": "note"}
    return mapping.get(severity.lower(), "warning")
