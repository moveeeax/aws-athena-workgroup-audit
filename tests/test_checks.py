import copy

import pytest

from aws_athena_workgroup_audit.checks import CHECKS_BY_ID, audit, select_checks
from aws_athena_workgroup_audit.loader import load_inputs
from aws_athena_workgroup_audit.model import GB, Thresholds, bucket_of, human_bytes

from conftest import fixture

HARDENED = {
    "Name": "wg",
    "State": "ENABLED",
    "Configuration": {
        "ResultConfiguration": {
            "OutputLocation": "s3://athena-results-prod/wg/",
            "EncryptionConfiguration": {
                "EncryptionOption": "SSE_KMS",
                "KmsKey": "arn:aws:kms:eu-west-1:123456789012:key/abc",
            },
            "ExpectedBucketOwner": "123456789012",
        },
        "EnforceWorkGroupConfiguration": True,
        "PublishCloudWatchMetricsEnabled": True,
        "BytesScannedCutoffPerQuery": 50 * GB,
        "BytesScannedCutoffPerWorkGroup": 1024 * GB,
        "RequesterPaysEnabled": False,
        "EngineVersion": {
            "SelectedEngineVersion": "AUTO",
            "EffectiveEngineVersion": "Athena engine version 3",
        },
    },
}


def build(mutate=None, name="wg"):
    """One workgroup, run through the real loader so the model stays honest."""
    import json
    import tempfile
    import os

    entry = copy.deepcopy(HARDENED)
    entry["Name"] = name
    if mutate:
        mutate(entry)
    handle, path = tempfile.mkstemp(suffix="-eu-west-1.json")
    with os.fdopen(handle, "w") as fh:
        json.dump({"WorkGroup": entry}, fh)
    try:
        workgroups, _ = load_inputs([path])
    finally:
        os.unlink(path)
    return workgroups


def ids(findings):
    return sorted(f.check for f in findings)


def run(mutate=None, thresholds=None, name="wg"):
    return audit(build(mutate, name), thresholds or Thresholds())


def test_hardened_workgroup_is_clean():
    findings, _ = run()
    assert findings == []


def test_hardened_workgroup_clean_under_every_threshold():
    findings, _ = run(
        thresholds=Thresholds(
            max_scan_gb=100,
            min_engine=3,
            require_kms=True,
            require_workgroup_limit=True,
            allow_buckets=("athena-results-prod",),
        )
    )
    assert findings == []


def test_no_result_encryption():
    def mutate(entry):
        del entry["Configuration"]["ResultConfiguration"]["EncryptionConfiguration"]

    findings, _ = run(mutate, name="plaintext")
    assert ids(findings) == ["NO_RESULT_ENCRYPTION"]
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.workgroup == "plaintext"
    assert finding.region == "eu-west-1"


def test_weak_result_encryption_only_with_require_kms():
    def mutate(entry):
        entry["Configuration"]["ResultConfiguration"]["EncryptionConfiguration"] = {
            "EncryptionOption": "SSE_S3"
        }

    assert ids(run(mutate)[0]) == []
    assert ids(run(mutate, Thresholds(require_kms=True))[0]) == ["WEAK_RESULT_ENCRYPTION"]


def test_kms_without_key():
    def mutate(entry):
        entry["Configuration"]["ResultConfiguration"]["EncryptionConfiguration"] = {
            "EncryptionOption": "SSE_KMS"
        }

    findings, _ = run(mutate)
    assert ids(findings) == ["NO_KMS_KEY"]


def test_enforcement_toggle():
    def off(entry):
        entry["Configuration"]["EnforceWorkGroupConfiguration"] = False

    assert ids(run(off)[0]) == ["CONFIG_NOT_ENFORCED"]
    assert ids(run()[0]) == []


def test_missing_query_scan_limit():
    def mutate(entry):
        del entry["Configuration"]["BytesScannedCutoffPerQuery"]

    findings, _ = run(mutate)
    assert ids(findings) == ["NO_QUERY_SCAN_LIMIT"]
    assert findings[0].severity == "high"


@pytest.mark.parametrize(
    "limit_gb,max_scan_gb,reported",
    [
        (10, 100, False),
        (100, 100, False),
        (500, 100, True),
        (500, None, False),
        (0.5, 100, False),
    ],
)
def test_scan_limit_is_compared_on_bytes(limit_gb, max_scan_gb, reported):
    def mutate(entry):
        entry["Configuration"]["BytesScannedCutoffPerQuery"] = int(limit_gb * GB)

    findings, _ = run(mutate, Thresholds(max_scan_gb=max_scan_gb))
    assert ("NO_QUERY_SCAN_LIMIT" in ids(findings)) is reported


def test_workgroup_limit_only_when_required():
    def mutate(entry):
        del entry["Configuration"]["BytesScannedCutoffPerWorkGroup"]

    assert ids(run(mutate)[0]) == []
    assert ids(run(mutate, Thresholds(require_workgroup_limit=True))[0]) == [
        "NO_WORKGROUP_SCAN_LIMIT"
    ]


def test_missing_result_location_when_enforced():
    def mutate(entry):
        del entry["Configuration"]["ResultConfiguration"]["OutputLocation"]

    findings, _ = run(mutate)
    assert ids(findings) == ["NO_RESULT_LOCATION"]


def test_missing_result_location_is_skipped_when_not_enforced():
    def mutate(entry):
        del entry["Configuration"]["ResultConfiguration"]["OutputLocation"]
        entry["Configuration"]["EnforceWorkGroupConfiguration"] = False

    findings, skipped = run(mutate)
    assert ids(findings) == ["CONFIG_NOT_ENFORCED"]
    assert skipped.get("NO_RESULT_LOCATION") == 1


def test_result_location_allowlist():
    def mutate(entry):
        entry["Configuration"]["ResultConfiguration"][
            "OutputLocation"
        ] = "s3://random-scratch/athena/"

    assert ids(run(mutate)[0]) == []
    findings, _ = run(mutate, Thresholds(allow_buckets=("athena-results-prod",)))
    assert ids(findings) == ["RESULT_LOCATION_OFF_ALLOWLIST"]
    assert "random-scratch" in findings[0].detail


def test_metrics_disabled():
    def mutate(entry):
        entry["Configuration"]["PublishCloudWatchMetricsEnabled"] = False

    assert ids(run(mutate)[0]) == ["METRICS_DISABLED"]


@pytest.mark.parametrize(
    "version,min_engine,reported",
    [
        ("Athena engine version 10", 3, False),
        ("Athena engine version 3", 3, False),
        ("Athena engine version 2", 3, True),
        ("Athena engine version 2", None, False),
    ],
)
def test_engine_generation_is_numeric(version, min_engine, reported):
    def mutate(entry):
        entry["Configuration"]["EngineVersion"]["EffectiveEngineVersion"] = version

    findings, _ = run(mutate, Thresholds(min_engine=min_engine))
    assert ("OLD_ENGINE_VERSION" in ids(findings)) is reported


def test_expected_bucket_owner_is_low():
    def mutate(entry):
        del entry["Configuration"]["ResultConfiguration"]["ExpectedBucketOwner"]

    findings, _ = run(mutate)
    assert ids(findings) == ["NO_EXPECTED_BUCKET_OWNER"]
    assert findings[0].severity == "low"


def test_disabled_workgroup():
    def mutate(entry):
        entry["State"] = "DISABLED"

    assert ids(run(mutate)[0]) == ["DISABLED_WORKGROUP"]


def test_requester_pays():
    def mutate(entry):
        entry["Configuration"]["RequesterPaysEnabled"] = True

    assert ids(run(mutate)[0]) == ["REQUESTER_PAYS_ENABLED"]


def test_spark_workgroup_is_exempt_from_sql_checks():
    def mutate(entry):
        entry["Configuration"] = {
            "ExecutionRole": "arn:aws:iam::123456789012:role/spark",
            "CustomerContentEncryptionConfiguration": {"KmsKey": "arn:aws:kms:x"},
            "EnforceWorkGroupConfiguration": True,
            "PublishCloudWatchMetricsEnabled": True,
            "EngineVersion": {
                "SelectedEngineVersion": "PySpark engine version 3",
                "EffectiveEngineVersion": "PySpark engine version 3",
            },
        }

    findings, skipped = run(
        mutate, Thresholds(min_engine=3, require_kms=True, allow_buckets=("x",))
    )
    assert findings == []
    for check_id in (
        "NO_RESULT_ENCRYPTION",
        "NO_QUERY_SCAN_LIMIT",
        "NO_RESULT_LOCATION",
        "RESULT_LOCATION_OFF_ALLOWLIST",
        "NO_EXPECTED_BUCKET_OWNER",
    ):
        assert skipped.get(check_id) == 1, check_id


def test_summary_only_workgroups_are_skipped_not_passed():
    workgroups, _ = load_inputs([fixture("list-work-groups.json")])
    findings, skipped = audit(workgroups, Thresholds())
    assert findings == []
    assert skipped["CONFIG_NOT_ENFORCED"] == 2
    assert skipped["NO_RESULT_ENCRYPTION"] == 2


def test_unnamed_entry_is_reported_and_the_rest_still_audited():
    workgroups, _ = load_inputs([fixture("unnamed-entry.json")])
    findings, _ = audit(workgroups, Thresholds())
    by_wg = {}
    for finding in findings:
        by_wg.setdefault(finding.workgroup, []).append(finding.check)
    assert "MISSING_WORKGROUP_NAME" in by_wg["<unnamed>"]
    assert sorted(by_wg["still-audited"]) == [
        "CONFIG_NOT_ENFORCED",
        "METRICS_DISABLED",
        "NO_EXPECTED_BUCKET_OWNER",
        "NO_QUERY_SCAN_LIMIT",
        "NO_RESULT_ENCRYPTION",
    ]


def test_check_error_is_a_finding_not_a_crash():
    from aws_athena_workgroup_audit.checks import Check

    def boom(wg, thresholds):
        raise ValueError("nope")

    findings, _ = audit(build(), Thresholds(), [Check("BOOM", "high", "boom", boom)])
    assert ids(findings) == ["CHECK_ERROR"]


def test_select_checks_only_and_skip():
    only = select_checks(only=["NO_KMS_KEY", "METRICS_DISABLED"])
    assert [check.id for check in only] == ["NO_KMS_KEY", "METRICS_DISABLED"]
    without = select_checks(skip=["NO_KMS_KEY"])
    assert "NO_KMS_KEY" not in [check.id for check in without]
    with pytest.raises(KeyError):
        select_checks(only=["NOPE"])


def test_every_check_has_a_known_severity():
    for check_id, check in CHECKS_BY_ID.items():
        assert check.severity in ("high", "medium", "low"), check_id
        assert check.title and check.title[0].isupper()


@pytest.mark.parametrize(
    "location,bucket",
    [
        ("s3://bucket/prefix/", "bucket"),
        ("s3://bucket", "bucket"),
        ("S3://Bucket/x", "Bucket"),
        ("https://example.com", None),
        ("s3://", None),
    ],
)
def test_bucket_of(location, bucket):
    assert bucket_of(location) == bucket


def test_human_bytes():
    assert human_bytes(50 * GB) == "50 GB"
    assert human_bytes(10 * GB) == "10 GB"
    assert human_bytes(1536) == "1.50 KB"
