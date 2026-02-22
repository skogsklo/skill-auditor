from __future__ import annotations

import json
from dataclasses import asdict

from skill_auditor.models import Finding, SkipWarning


def render_json(findings: list[Finding], skips: list[SkipWarning], scanned_files: int) -> str:
    payload = {
        "summary": {
            "scanned_files": scanned_files,
            "findings": len(findings),
            "skipped": len(skips),
        },
        "findings": [asdict(finding) for finding in findings],
        "skipped": [asdict(skip) for skip in skips],
    }
    return json.dumps(payload, indent=2, sort_keys=True)
