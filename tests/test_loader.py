import json

import pytest

from aws_athena_workgroup_audit.loader import (
    InputError,
    load_inputs,
    parse_documents,
    region_from_name,
)
from aws_athena_workgroup_audit.model import parse_engine_version

from conftest import EXAMPLES, fixture


def test_region_from_filename():
    assert region_from_name("eu-west-1-workgroups.json") == "eu-west-1"
    assert region_from_name("dump_us-gov-east-1.json") == "us-gov-east-1"
    assert region_from_name("workgroups.json") is None


def test_parse_concatenated_documents():
    text = '{"a": 1}\n{"b": 2}\n'
    assert parse_documents(text) == [{"a": 1}, {"b": 2}]


def test_parse_single_document():
    assert parse_documents('  {"a": 1}  ') == [{"a": 1}]


def test_parse_empty_document():
    assert parse_documents("   \n") == []


def test_get_work_group_shape():
    workgroups, warnings = load_inputs([fixture("eu-west-1-hardened.json")])
    assert warnings == []
    assert len(workgroups) == 1
    wg = workgroups[0]
    assert wg.name == "hardened"
    assert wg.region == "eu-west-1"
    assert wg.has_configuration is True
    assert wg.encryption_option == "SSE_KMS"
    assert wg.output_location == "s3://athena-results-prod/hardened/"
    assert wg.query_scan_limit == 53687091200


def test_list_work_groups_summaries_are_not_auditable():
    workgroups, _ = load_inputs([fixture("list-work-groups.json")])
    assert [wg.name for wg in workgroups] == ["primary", "analytics-prod"]
    assert all(wg.has_configuration is False for wg in workgroups)


def test_region_map_keys_win_over_filename():
    workgroups, _ = load_inputs([fixture("region-map.json")])
    by_name = {wg.name: wg.region for wg in workgroups}
    assert by_name == {"frankfurt": "eu-central-1", "sydney": "ap-southeast-2"}


def test_directory_of_concatenated_dumps():
    workgroups, warnings = load_inputs([EXAMPLES])
    assert warnings == []
    names = sorted(wg.name for wg in workgroups)
    assert names == [
        "adhoc-analysts",
        "analytics-prod",
        "cost-explorer-exports",
        "etl-spark",
        "legacy-reporting",
        "primary",
        "security-lake",
    ]
    regions = {wg.name: wg.region for wg in workgroups}
    assert regions["primary"] == "eu-west-1"
    assert regions["security-lake"] == "us-east-1"


def test_non_athena_input_raises():
    with pytest.raises(InputError):
        load_inputs([fixture("not-athena.json")])


def test_broken_json_raises_with_message():
    with pytest.raises(InputError) as excinfo:
        load_inputs([fixture("broken.json")])
    assert "no readable JSON" in str(excinfo.value)


def test_missing_path_raises():
    with pytest.raises(InputError):
        load_inputs(["/nonexistent/path/for/test"])


def test_broken_file_does_not_hide_a_good_one():
    workgroups, warnings = load_inputs(
        [fixture("broken.json"), fixture("eu-west-1-hardened.json")]
    )
    assert [wg.name for wg in workgroups] == ["hardened"]
    assert any("invalid JSON" in warning for warning in warnings)


def test_empty_directory_raises(tmp_path):
    with pytest.raises(InputError):
        load_inputs([str(tmp_path)])


def test_stdin_input(monkeypatch):
    import io
    import sys

    payload = json.dumps({"WorkGroup": {"Name": "from-stdin", "State": "ENABLED"}})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    workgroups, _ = load_inputs(["-"])
    assert [wg.name for wg in workgroups] == ["from-stdin"]
    assert workgroups[0].region == "unknown"


@pytest.mark.parametrize(
    "raw,family,generation",
    [
        ("Athena engine version 3", "sql", 3),
        ("Athena engine version 10", "sql", 10),
        ("Athena engine version 2", "sql", 2),
        ("PySpark engine version 3", "spark", 3),
        ("AUTO", "unknown", None),
        (None, "unknown", None),
        ("", "unknown", None),
    ],
)
def test_engine_version_parsing(raw, family, generation):
    engine = parse_engine_version(raw)
    assert engine.family == family
    assert engine.generation == generation


def test_auto_selected_engine_falls_back_to_effective():
    workgroups, _ = load_inputs([fixture("eu-west-1-hardened.json")])
    assert workgroups[0].engine.generation == 3
    assert workgroups[0].engine.family == "sql"
