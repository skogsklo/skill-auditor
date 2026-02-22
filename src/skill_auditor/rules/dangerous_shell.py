from __future__ import annotations

import re

from skill_auditor.models import FileData, Finding
from skill_auditor.rules.base import Rule

PATTERN = re.compile(r"\b(rm\s+-rf\s+/|curl\s+[^\n]*\|\s*sh|sudo\s+rm\s+-rf)", re.IGNORECASE)


class DangerousShellRule(Rule):
    rule_id = "SA001"
    title = "Dangerous shell command"
    severity = "high"

    def check(self, file_data: FileData) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, line in enumerate(file_data.content.splitlines(), start=1):
            if PATTERN.search(line):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        message=f"Potentially dangerous shell usage: {line.strip()}",
                        path=file_data.relpath,
                        line=line_no,
                    )
                )
        return findings
