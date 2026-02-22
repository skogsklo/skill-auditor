from __future__ import annotations

import re

from skill_auditor.models import FileData, Finding
from skill_auditor.rules.base import Rule

PATTERN = re.compile(r"\b(requests\.(post|put)|httpx\.(post|put)|fetch\(|axios\.(post|put))", re.IGNORECASE)


class NetworkExfilRule(Rule):
    rule_id = "SA003"
    title = "Potential outbound data exfiltration"
    severity = "medium"

    def check(self, file_data: FileData) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, line in enumerate(file_data.content.splitlines(), start=1):
            if PATTERN.search(line):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        message="Outbound request call detected",
                        path=file_data.relpath,
                        line=line_no,
                    )
                )
        return findings
