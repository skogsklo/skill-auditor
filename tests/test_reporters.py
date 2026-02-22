from __future__ import annotations

import json

from skill_auditor.models import Finding, SkipWarning
from skill_auditor.reporters.json_reporter import render_json
from skill_auditor.reporters.sarif_reporter import render_sarif
from skill_auditor.reporters.text_reporter import render_text


FINDING = Finding(
    rule_id="SA001",
    title="Dangerous shell command",
    severity="high",
    message="bad",
    path="x.sh",
    line=3,
)


def test_json_reporter() -> None:
    out = render_json([FINDING], [SkipWarning(path="big.bin", reason=">1MB skipped")], 9)
    data = json.loads(out)
    assert data["summary"]["findings"] == 1
    assert data["summary"]["scanned_files"] == 9


def test_sarif_reporter() -> None:
    out = render_sarif([FINDING])
    data = json.loads(out)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "SA001"


def test_text_reporter() -> None:
    out = render_text([FINDING], [], 2)
    assert "Scanned files: 2" in out
    assert "[HIGH] SA001" in out
