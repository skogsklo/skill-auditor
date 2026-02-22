from __future__ import annotations

from collections import Counter

from skill_auditor.models import Finding, SkipWarning


def render_text(findings: list[Finding], skips: list[SkipWarning], scanned_files: int) -> str:
    lines = [f"Scanned files: {scanned_files}", f"Findings: {len(findings)}", f"Skipped: {len(skips)}"]
    sev_counts = Counter(finding.severity for finding in findings)
    if sev_counts:
        lines.append(
            "Severity: " + ", ".join(f"{severity}={count}" for severity, count in sorted(sev_counts.items()))
        )
    for finding in findings:
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} - {finding.message}"
        )
    for skip in skips:
        lines.append(f"[WARN] skipped {skip.path}: {skip.reason}")
    return "\n".join(lines)
