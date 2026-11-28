"""One pure function per check.

A check returns ``None`` when it does not apply to the workgroup (Spark engines,
``list-work-groups`` summaries, thresholds that were not asked for). That is
deliberately different from returning ``[]``, which means the workgroup passed.
Skipping is never reported as passing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from aws_athena_workgroup_audit.model import (
    GB,
    Finding,
    Thresholds,
    WorkGroup,
    bucket_of,
    human_bytes,
)

Result = Optional[List[str]]


@dataclass(frozen=True)
class Check:
    id: str
    severity: str
    title: str
    fn: Callable[[WorkGroup, Thresholds], Result]


def _auditable(wg: WorkGroup) -> bool:
    return wg.has_configuration


def _sql_auditable(wg: WorkGroup) -> bool:
    return wg.has_configuration and not wg.is_spark


# --------------------------------------------------------------------------- #
# encryption
# --------------------------------------------------------------------------- #


def no_result_encryption(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _sql_auditable(wg):
        return None
    if wg.encryption_option:
        return []
    return [
        "ResultConfiguration has no EncryptionConfiguration; query results are written "
        "to S3 unencrypted"
    ]


def weak_result_encryption(wg: WorkGroup, t: Thresholds) -> Result:
    if not _sql_auditable(wg) or not t.require_kms:
        return None
    option = wg.encryption_option
    if option is None:
        return None  # NO_RESULT_ENCRYPTION owns that case
    if option == "SSE_S3":
        return ["EncryptionOption is SSE_S3 but --require-kms asks for SSE_KMS or CSE_KMS"]
    return []


def no_kms_key(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _sql_auditable(wg):
        return None
    option = wg.encryption_option
    if option not in ("SSE_KMS", "CSE_KMS"):
        return None
    if wg.encryption.get("KmsKey"):
        return []
    return ["EncryptionOption is %s but no KmsKey is set" % option]


# --------------------------------------------------------------------------- #
# enforcement and metrics
# --------------------------------------------------------------------------- #


def config_not_enforced(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _auditable(wg):
        return None
    if wg.enforced:
        return []
    return [
        "EnforceWorkGroupConfiguration is false; clients may override the result "
        "location, the encryption mode and the scan limit"
    ]


def metrics_disabled(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _auditable(wg):
        return None
    if wg.config.get("PublishCloudWatchMetricsEnabled") is True:
        return []
    return ["PublishCloudWatchMetricsEnabled is false; no CloudWatch signal for scanned bytes"]


def requester_pays_enabled(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _auditable(wg):
        return None
    if wg.config.get("RequesterPaysEnabled") is True:
        return ["RequesterPaysEnabled is true; this account pays for requester-pays buckets"]
    return []


# --------------------------------------------------------------------------- #
# cost controls
# --------------------------------------------------------------------------- #


def no_query_scan_limit(wg: WorkGroup, t: Thresholds) -> Result:
    if not _sql_auditable(wg):
        return None
    limit = wg.query_scan_limit
    if limit is None:
        return ["BytesScannedCutoffPerQuery is not set; a single query can scan without bound"]
    if t.max_scan_gb is not None and limit > t.max_scan_gb * GB:
        return [
            "BytesScannedCutoffPerQuery is %s, above the --max-scan-gb ceiling of %g GB"
            % (human_bytes(limit), t.max_scan_gb)
        ]
    return []


def no_workgroup_scan_limit(wg: WorkGroup, t: Thresholds) -> Result:
    if not _sql_auditable(wg) or not t.require_workgroup_limit:
        return None
    if wg.workgroup_scan_limit is None:
        return ["no per-workgroup scan limit (BytesScannedCutoffPerWorkGroup) in the dump"]
    return []


# --------------------------------------------------------------------------- #
# result location
# --------------------------------------------------------------------------- #


def no_result_location(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _sql_auditable(wg) or not wg.enforced:
        return None
    if wg.output_location:
        return []
    return [
        "configuration is enforced but ResultConfiguration has no OutputLocation; "
        "queries fail or fall back to a client-supplied bucket"
    ]


def result_location_off_allowlist(wg: WorkGroup, t: Thresholds) -> Result:
    if not _sql_auditable(wg) or not t.allow_buckets:
        return None
    location = wg.output_location
    if not location:
        return None
    bucket = bucket_of(location)
    if bucket is None:
        return ["OutputLocation %r is not an s3:// URI" % location]
    if bucket in t.allow_buckets:
        return []
    return [
        "OutputLocation bucket %s is outside the allow-list (%s)"
        % (bucket, ", ".join(t.allow_buckets))
    ]


def no_expected_bucket_owner(wg: WorkGroup, _t: Thresholds) -> Result:
    if not _sql_auditable(wg) or not wg.output_location:
        return None
    if wg.result_config.get("ExpectedBucketOwner"):
        return []
    return ["ResultConfiguration has no ExpectedBucketOwner; the bucket is not pinned to an account"]


# --------------------------------------------------------------------------- #
# engine and state
# --------------------------------------------------------------------------- #


def old_engine_version(wg: WorkGroup, t: Thresholds) -> Result:
    if t.min_engine is None:
        return None
    if wg.engine.family != "sql" or wg.engine.generation is None:
        return None
    if wg.engine.generation < t.min_engine:
        return [
            "effective engine is %r (generation %d), below --min-engine %d"
            % (wg.engine.raw, wg.engine.generation, t.min_engine)
        ]
    return []


def disabled_workgroup(wg: WorkGroup, _t: Thresholds) -> Result:
    if not wg.state:
        return None
    if wg.state.upper() == "DISABLED":
        return ["State is DISABLED but the workgroup still holds configuration"]
    return []


def missing_workgroup_name(wg: WorkGroup, _t: Thresholds) -> Result:
    if wg.name:
        return []
    return ["workgroup entry has no Name; it cannot be referenced by a query or by Terraform"]


CHECKS: Tuple[Check, ...] = (
    Check("NO_RESULT_ENCRYPTION", "high", "Query results written unencrypted", no_result_encryption),
    Check("WEAK_RESULT_ENCRYPTION", "medium", "Results encrypted with SSE_S3 only", weak_result_encryption),
    Check("NO_KMS_KEY", "high", "KMS encryption selected without a key", no_kms_key),
    Check("CONFIG_NOT_ENFORCED", "high", "Workgroup configuration is overridable", config_not_enforced),
    Check("NO_QUERY_SCAN_LIMIT", "high", "No per-query data scan limit", no_query_scan_limit),
    Check("NO_WORKGROUP_SCAN_LIMIT", "medium", "No per-workgroup data scan limit", no_workgroup_scan_limit),
    Check("NO_RESULT_LOCATION", "medium", "Enforced config without a result location", no_result_location),
    Check("RESULT_LOCATION_OFF_ALLOWLIST", "high", "Results land outside the allowed buckets", result_location_off_allowlist),
    Check("METRICS_DISABLED", "medium", "CloudWatch metrics publishing is off", metrics_disabled),
    Check("OLD_ENGINE_VERSION", "medium", "Engine pinned below the required generation", old_engine_version),
    Check("MISSING_WORKGROUP_NAME", "medium", "Workgroup entry without a name", missing_workgroup_name),
    Check("NO_EXPECTED_BUCKET_OWNER", "low", "Result bucket not pinned to an owner", no_expected_bucket_owner),
    Check("DISABLED_WORKGROUP", "low", "Disabled workgroup still configured", disabled_workgroup),
    Check("REQUESTER_PAYS_ENABLED", "low", "Requester-pays reads billed to this account", requester_pays_enabled),
)

CHECKS_BY_ID: Dict[str, Check] = {check.id: check for check in CHECKS}


def select_checks(only: Sequence[str] = (), skip: Sequence[str] = ()) -> Tuple[Check, ...]:
    """Resolve --only/--skip into the ordered check list. Raises KeyError on typos."""
    for check_id in list(only) + list(skip):
        if check_id not in CHECKS_BY_ID:
            raise KeyError(check_id)
    chosen = CHECKS
    if only:
        wanted = set(only)
        chosen = tuple(check for check in chosen if check.id in wanted)
    if skip:
        unwanted = set(skip)
        chosen = tuple(check for check in chosen if check.id not in unwanted)
    return chosen


def audit(
    workgroups: Sequence[WorkGroup],
    thresholds: Optional[Thresholds] = None,
    checks: Optional[Sequence[Check]] = None,
) -> Tuple[List[Finding], Dict[str, int]]:
    """Run every selected check over every workgroup.

    Returns the findings plus a per-check count of workgroups the check was
    skipped on, so the renderer can say what was not looked at.
    """
    thresholds = thresholds or Thresholds()
    checks = checks if checks is not None else CHECKS
    findings: List[Finding] = []
    skipped: Dict[str, int] = {}
    for wg in workgroups:
        for check in checks:
            try:
                details = check.fn(wg, thresholds)
            except Exception as exc:  # a malformed entry must not kill the run
                findings.append(
                    Finding(
                        check="CHECK_ERROR",
                        severity="low",
                        region=wg.region,
                        workgroup=wg.display_name,
                        detail="%s raised %s: %s" % (check.id, type(exc).__name__, exc),
                        source=wg.source,
                    )
                )
                continue
            if details is None:
                skipped[check.id] = skipped.get(check.id, 0) + 1
                continue
            for detail in details:
                findings.append(
                    Finding(
                        check=check.id,
                        severity=check.severity,
                        region=wg.region,
                        workgroup=wg.display_name,
                        detail=detail,
                        source=wg.source,
                    )
                )
    return findings, skipped
