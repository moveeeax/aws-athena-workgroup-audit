"""Command line entrypoint."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Sequence

from aws_athena_workgroup_audit import __version__
from aws_athena_workgroup_audit.checks import CHECKS, audit, select_checks
from aws_athena_workgroup_audit.loader import InputError, load_inputs
from aws_athena_workgroup_audit.model import (
    SEVERITIES,
    Thresholds,
    severity_rank,
)
from aws_athena_workgroup_audit.render import render

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT = 2

PROG = "aws-athena-workgroup-audit"


def _csv_list(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Audit Amazon Athena workgroups offline from `aws athena get-work-group` "
            "JSON. Never calls AWS."
        ),
    )
    parser.add_argument(
        "--input",
        "-i",
        action="append",
        metavar="PATH",
        help="file, directory or - for stdin; repeatable (default: -)",
    )
    parser.add_argument(
        "--format",
        "-f",
        choices=("table", "json", "csv"),
        default="table",
        help="output format (default: table)",
    )
    parser.add_argument(
        "--severity",
        choices=SEVERITIES,
        default="low",
        help="only report findings at or above this severity (default: low)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES + ("none",),
        default="high",
        help="exit 1 when a finding at or above this severity remains (default: high)",
    )
    parser.add_argument("--only", type=_csv_list, default=[], help="run only these check ids")
    parser.add_argument("--skip", type=_csv_list, default=[], help="skip these check ids")
    parser.add_argument(
        "--workgroup",
        action="append",
        default=None,
        metavar="NAME",
        help="audit only these workgroup names; repeatable or comma-separated",
    )
    parser.add_argument(
        "--region",
        action="append",
        default=None,
        metavar="REGION",
        help="audit only these regions; repeatable or comma-separated",
    )
    parser.add_argument(
        "--max-scan-gb",
        type=float,
        default=None,
        metavar="GB",
        help="flag BytesScannedCutoffPerQuery above this many GB (1 GB = 2^30 bytes)",
    )
    parser.add_argument(
        "--min-engine",
        type=int,
        default=None,
        metavar="N",
        help="flag SQL workgroups whose effective engine generation is below N",
    )
    parser.add_argument(
        "--require-kms",
        action="store_true",
        help="treat SSE_S3 result encryption as a finding",
    )
    parser.add_argument(
        "--require-workgroup-limit",
        action="store_true",
        help="require a per-workgroup scan limit in the dump",
    )
    parser.add_argument(
        "--allow-bucket",
        action="append",
        default=None,
        metavar="BUCKET",
        help="allowed result bucket; repeatable or comma-separated",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="print the check ids with their severities and exit",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="suppress input warnings on stderr",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return parser


def _flatten_option(values: Optional[Sequence[str]]) -> tuple:
    if not values:
        return ()
    out: List[str] = []
    for value in values:
        out.extend(_csv_list(value))
    return tuple(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        for check in CHECKS:
            print("%-30s %-6s %s" % (check.id, check.severity, check.title))
        return EXIT_OK

    try:
        checks = select_checks(args.only, args.skip)
    except KeyError as exc:
        print("%s: unknown check id: %s" % (PROG, exc.args[0]), file=sys.stderr)
        return EXIT_INPUT
    if not checks:
        print("%s: --only/--skip left no checks to run" % PROG, file=sys.stderr)
        return EXIT_INPUT

    paths = args.input or ["-"]
    try:
        workgroups, warnings = load_inputs(paths)
    except InputError as exc:
        print("%s: %s" % (PROG, exc), file=sys.stderr)
        return EXIT_INPUT

    if warnings and not args.quiet:
        for warning in warnings:
            print("%s: warning: %s" % (PROG, warning), file=sys.stderr)

    wanted_names = _flatten_option(args.workgroup)
    if wanted_names:
        workgroups = [wg for wg in workgroups if wg.name in wanted_names]
    wanted_regions = tuple(region.lower() for region in _flatten_option(args.region))
    if wanted_regions:
        workgroups = [wg for wg in workgroups if wg.region in wanted_regions]

    thresholds = Thresholds(
        max_scan_gb=args.max_scan_gb,
        min_engine=args.min_engine,
        require_kms=args.require_kms,
        require_workgroup_limit=args.require_workgroup_limit,
        allow_buckets=_flatten_option(args.allow_bucket),
    )

    findings, skipped = audit(workgroups, thresholds, checks)

    floor = severity_rank(args.severity)
    shown = [f for f in findings if severity_rank(f.severity) >= floor]

    print(render(args.format, shown, workgroups, skipped))

    if args.fail_on == "none":
        return EXIT_OK
    gate = severity_rank(args.fail_on)
    if any(severity_rank(f.severity) >= gate for f in shown):
        return EXIT_FINDINGS
    return EXIT_OK
