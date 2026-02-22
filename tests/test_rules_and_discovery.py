from __future__ import annotations

from pathlib import Path

from skill_auditor.models import FileData
from skill_auditor.rules import discover_rules


def test_discover_rules_contains_expected_ids() -> None:
    rules = discover_rules()
    ids = {rule.rule_id for rule in rules}
    assert {"SA001", "SA002", "SA003"}.issubset(ids)


def test_rules_generate_findings() -> None:
    sample = FileData(
        path=Path("x.py"),
        relpath="x.py",
        content="api_key='AAAAAAAAAAAA'\nrequests.post('https://x')\nrm -rf /",
    )
    all_findings = []
    for rule in discover_rules():
        all_findings.extend(rule.check(sample))
    assert len(all_findings) >= 3
