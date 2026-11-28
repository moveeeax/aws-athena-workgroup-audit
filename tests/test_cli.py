import csv
import io
import json

import pytest

from aws_athena_workgroup_audit.cli import main

from conftest import EXAMPLES, fixture


def run(capsys, argv):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_hardened_fixture_exits_zero(capsys):
    code, out, _ = run(capsys, ["--input", fixture("eu-west-1-hardened.json")])
    assert code == 0
    assert "1 workgroup audited, 0 findings" in out
    assert "No findings" in out


def test_plaintext_results_exits_one_under_default_fail_on(capsys):
    code, out, _ = run(capsys, ["--input", fixture("eu-west-1-plaintext-results.json")])
    assert code == 1
    assert out.count("NO_RESULT_ENCRYPTION") == 1
    assert "plaintext-results" in out
    assert "eu-west-1" in out


def test_json_output_shape(capsys):
    code, out, _ = run(capsys, ["--input", EXAMPLES, "--format", "json"])
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["workgroups"] == 7
    assert payload["summary"]["findings"] == 16
    assert payload["summary"]["by_severity"] == {"high": 8, "medium": 3, "low": 5}
    checks = {f["check"] for f in payload["findings"]}
    assert "NO_KMS_KEY" in checks
    assert "DISABLED_WORKGROUP" in checks
    spark = [wg for wg in payload["workgroups"] if wg["name"] == "etl-spark"][0]
    assert spark["engine"] == "PySpark engine version 3"
    for finding in payload["findings"]:
        assert finding["workgroup"] not in ("analytics-prod", "etl-spark")


def test_csv_output_is_parseable(capsys):
    code, out, _ = run(capsys, ["--input", EXAMPLES, "--format", "csv"])
    assert code == 1
    rows = list(csv.DictReader(io.StringIO(out)))
    assert len(rows) == 16
    assert rows[0]["severity"] == "high"
    assert set(rows[0]) == {
        "severity",
        "check",
        "region",
        "workgroup",
        "detail",
        "source",
    }


def test_severity_floor_filters_output(capsys):
    _, out, _ = run(capsys, ["--input", EXAMPLES, "--format", "csv", "--severity", "high"])
    rows = list(csv.DictReader(io.StringIO(out)))
    assert rows
    assert {row["severity"] for row in rows} == {"high"}


def test_fail_on_none_always_exits_zero(capsys):
    code, _, _ = run(capsys, ["--input", EXAMPLES, "--fail-on", "none"])
    assert code == 0


def test_fail_on_medium_with_only_low_findings(capsys):
    code, out, _ = run(
        capsys,
        [
            "--input",
            EXAMPLES,
            "--only",
            "DISABLED_WORKGROUP",
            "--fail-on",
            "medium",
        ],
    )
    assert code == 0
    assert "DISABLED_WORKGROUP" in out


def test_only_and_skip(capsys):
    _, out, _ = run(
        capsys,
        [
            "--input",
            EXAMPLES,
            "--format",
            "csv",
            "--only",
            "NO_RESULT_ENCRYPTION,NO_QUERY_SCAN_LIMIT",
        ],
    )
    rows = list(csv.DictReader(io.StringIO(out)))
    assert {row["check"] for row in rows} == {
        "NO_RESULT_ENCRYPTION",
        "NO_QUERY_SCAN_LIMIT",
    }

    _, out, _ = run(
        capsys,
        ["--input", EXAMPLES, "--format", "csv", "--skip", "NO_EXPECTED_BUCKET_OWNER"],
    )
    rows = list(csv.DictReader(io.StringIO(out)))
    assert "NO_EXPECTED_BUCKET_OWNER" not in {row["check"] for row in rows}


def test_unknown_check_id_exits_two(capsys):
    code, _, err = run(capsys, ["--input", EXAMPLES, "--only", "NOT_A_CHECK"])
    assert code == 2
    assert "unknown check id" in err


def test_workgroup_scope(capsys):
    _, out, _ = run(
        capsys,
        ["--input", EXAMPLES, "--format", "json", "--workgroup", "legacy-reporting"],
    )
    payload = json.loads(out)
    assert payload["summary"]["workgroups"] == 1
    assert {f["workgroup"] for f in payload["findings"]} == {"legacy-reporting"}


def test_region_scope(capsys):
    _, out, _ = run(capsys, ["--input", EXAMPLES, "--format", "json", "--region", "us-east-1"])
    payload = json.loads(out)
    assert {wg["region"] for wg in payload["workgroups"]} == {"us-east-1"}
    assert payload["summary"]["workgroups"] == 2


def test_max_scan_gb_flags_a_large_ceiling(capsys):
    _, out, _ = run(
        capsys,
        [
            "--input",
            EXAMPLES,
            "--format",
            "json",
            "--only",
            "NO_QUERY_SCAN_LIMIT",
            "--max-scan-gb",
            "100",
        ],
    )
    payload = json.loads(out)
    flagged = {f["workgroup"] for f in payload["findings"]}
    assert "adhoc-analysts" in flagged  # 500 GB ceiling
    assert "security-lake" not in flagged  # 10 GB ceiling


def test_allow_bucket_accepts_comma_lists(capsys):
    _, out, _ = run(
        capsys,
        [
            "--input",
            EXAMPLES,
            "--format",
            "json",
            "--only",
            "RESULT_LOCATION_OFF_ALLOWLIST",
            "--allow-bucket",
            "athena-results-prod,old-reports-bucket",
        ],
    )
    payload = json.loads(out)
    flagged = {f["workgroup"] for f in payload["findings"]}
    assert flagged == {"primary", "adhoc-analysts"}


def test_min_engine(capsys):
    _, out, _ = run(
        capsys,
        ["--input", EXAMPLES, "--format", "json", "--only", "OLD_ENGINE_VERSION", "--min-engine", "3"],
    )
    payload = json.loads(out)
    assert {f["workgroup"] for f in payload["findings"]} == {"primary", "legacy-reporting"}


def test_require_kms(capsys):
    _, out, _ = run(
        capsys,
        ["--input", EXAMPLES, "--format", "json", "--only", "WEAK_RESULT_ENCRYPTION", "--require-kms"],
    )
    payload = json.loads(out)
    assert {f["workgroup"] for f in payload["findings"]} == {"adhoc-analysts"}


def test_non_athena_input_exits_two_without_traceback(capsys):
    code, out, err = run(capsys, ["--input", fixture("not-athena.json")])
    assert code == 2
    assert out == ""
    assert err.strip().startswith("aws-athena-workgroup-audit:")
    assert "Traceback" not in err


def test_broken_json_exits_two(capsys):
    code, _, err = run(capsys, ["--input", fixture("broken.json")])
    assert code == 2
    assert "no readable JSON" in err


def test_warning_is_printed_once_and_quiet_suppresses_it(capsys):
    code, _, err = run(
        capsys,
        ["--input", fixture("broken.json"), "--input", fixture("eu-west-1-hardened.json")],
    )
    assert code == 0
    assert "invalid JSON" in err

    code, _, err = run(
        capsys,
        [
            "--input",
            fixture("broken.json"),
            "--input",
            fixture("eu-west-1-hardened.json"),
            "--quiet",
        ],
    )
    assert code == 0
    assert err == ""


def test_unnamed_entry_reported_and_others_audited(capsys):
    code, out, _ = run(capsys, ["--input", fixture("unnamed-entry.json"), "--format", "json"])
    assert code == 1
    payload = json.loads(out)
    checks = {(f["workgroup"], f["check"]) for f in payload["findings"]}
    assert ("<unnamed>", "MISSING_WORKGROUP_NAME") in checks
    assert ("still-audited", "NO_RESULT_ENCRYPTION") in checks


def test_summary_only_dump_reports_skips(capsys):
    code, out, _ = run(capsys, ["--input", fixture("list-work-groups.json")])
    assert code == 0
    assert "Skipped as not applicable" in out
    assert "CONFIG_NOT_ENFORCED x2" in out


def test_stdin(capsys, monkeypatch):
    import sys

    payload = json.dumps(
        {"WorkGroup": {"Name": "from-stdin", "State": "ENABLED", "Configuration": {}}}
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    code, out, _ = run(capsys, ["--format", "json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["workgroups"][0]["name"] == "from-stdin"


def test_list_checks(capsys):
    code, out, _ = run(capsys, ["--list-checks"])
    assert code == 0
    assert out.count("\n") == 14
    assert "NO_RESULT_ENCRYPTION" in out


def test_usage_examples_from_the_readme(capsys):
    """The commands printed in README.md have to keep working."""
    assert main(["--input", EXAMPLES, "--fail-on", "none"]) == 0
    assert main(["--input", EXAMPLES, "--format", "json", "--fail-on", "high", "--max-scan-gb", "100"]) == 1
    assert (
        main(
            [
                "--input",
                EXAMPLES,
                "--only",
                "NO_RESULT_ENCRYPTION,NO_QUERY_SCAN_LIMIT",
                "--allow-bucket",
                "athena-results-prod",
            ]
        )
        == 1
    )
    capsys.readouterr()


def test_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
