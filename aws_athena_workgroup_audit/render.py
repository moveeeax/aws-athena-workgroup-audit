"""table / json / csv output."""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, List, Sequence

from aws_athena_workgroup_audit.model import (
    SEVERITIES,
    Finding,
    WorkGroup,
    severity_rank,
)

_COLUMNS = ("SEVERITY", "CHECK", "REGION", "WORKGROUP", "DETAIL")


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-severity_rank(f.severity), f.region, f.workgroup, f.check),
    )


def severity_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def render_table(
    findings: Sequence[Finding],
    workgroups: Sequence[WorkGroup],
    skipped: Dict[str, int],
) -> str:
    rows = [
        (f.severity.upper(), f.check, f.region, f.workgroup, f.detail)
        for f in sort_findings(findings)
    ]
    lines: List[str] = []
    if rows:
        widths = [len(col) for col in _COLUMNS]
        for row in rows:
            for index, cell in enumerate(row):
                widths[index] = max(widths[index], len(cell))
        # the detail column is last, so let it run to its natural width
        template = "  ".join("{:<%d}" % width for width in widths[:-1]) + "  {}"
        lines.append(template.format(*_COLUMNS))
        lines.append("  ".join("-" * width for width in widths[:-1]) + "  " + "-" * widths[-1])
        for row in rows:
            lines.append(template.format(*row))
        lines.append("")

    counts = severity_counts(findings)
    summary = "%d workgroup%s audited, %d finding%s (high %d, medium %d, low %d)" % (
        len(workgroups),
        "" if len(workgroups) == 1 else "s",
        len(findings),
        "" if len(findings) == 1 else "s",
        counts["high"],
        counts["medium"],
        counts["low"],
    )
    lines.append(summary)
    if not findings:
        lines.append("No findings at or above the requested severity.")
    if skipped:
        parts = ", ".join(
            "%s x%d" % (check_id, count) for check_id, count in sorted(skipped.items())
        )
        lines.append("Skipped as not applicable: %s" % parts)
    return "\n".join(lines)


def render_json(
    findings: Sequence[Finding],
    workgroups: Sequence[WorkGroup],
    skipped: Dict[str, int],
) -> str:
    payload = {
        "summary": {
            "workgroups": len(workgroups),
            "findings": len(findings),
            "by_severity": severity_counts(findings),
            "skipped": dict(sorted(skipped.items())),
        },
        "workgroups": [
            {
                "name": wg.display_name,
                "region": wg.region,
                "state": wg.state,
                "engine": wg.engine.raw or None,
                "engine_generation": wg.engine.generation,
                "auditable": wg.has_configuration,
                "source": wg.source,
            }
            for wg in workgroups
        ],
        "findings": [finding.as_dict() for finding in sort_findings(findings)],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def render_csv(findings: Sequence[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["severity", "check", "region", "workgroup", "detail", "source"])
    for finding in sort_findings(findings):
        writer.writerow(
            [
                finding.severity,
                finding.check,
                finding.region,
                finding.workgroup,
                finding.detail,
                finding.source,
            ]
        )
    return buffer.getvalue().rstrip("\n")


def render(
    fmt: str,
    findings: Sequence[Finding],
    workgroups: Sequence[WorkGroup],
    skipped: Dict[str, int],
) -> str:
    if fmt == "json":
        return render_json(findings, workgroups, skipped)
    if fmt == "csv":
        return render_csv(findings)
    return render_table(findings, workgroups, skipped)
