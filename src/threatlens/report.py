from __future__ import annotations

import json
from collections import Counter

from .models import Finding


def findings_to_json(findings: list[Finding]) -> str:
    return json.dumps([finding.to_dict() for finding in findings], indent=2)


def findings_to_text(findings: list[Finding]) -> str:
    if not findings:
        return "No suspicious activity detected."

    severities = Counter(finding.severity for finding in findings)
    lines = [
        "ThreatLens Analysis Report",
        f"Findings: {len(findings)} | High: {severities.get('high', 0)} | Medium: {severities.get('medium', 0)} | Low: {severities.get('low', 0)}",
        "-" * 72,
    ]

    for finding in findings:
        lines.append(
            f"[{finding.severity.upper()}] {finding.timestamp} {finding.src_ip} {finding.rule} "
            f"path={finding.path} reason={finding.reason}"
        )

    return "\n".join(lines)
