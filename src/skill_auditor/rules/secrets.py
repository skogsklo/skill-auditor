from __future__ import annotations

import re

from skill_auditor.models import FileData, Finding
from skill_auditor.rules.base import Rule

PATTERNS = [
    re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]"),
    re.compile(r"(?i)secret\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"-----BEGIN (RSA|OPENSSH|EC) PRIVATE KEY-----"),
]


class SecretLikeDataRule(Rule):
    rule_id = "SA002"
    title = "Potential secret material"
    severity = "high"

    def check(self, file_data: FileData) -> list[Finding]:
        findings: list[Finding] = []
        lines = file_data.content.splitlines()
        for line_no, line in enumerate(lines, start=1):
            for pattern in PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            message="Potential secret/token/private key detected",
                            path=file_data.relpath,
                            line=line_no,
                        )
                    )
                    break
        return findings
