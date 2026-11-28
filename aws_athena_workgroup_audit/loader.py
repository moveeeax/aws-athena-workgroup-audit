"""Flatten whatever the AWS CLI wrote into a per-region workgroup model.

The shapes that show up in practice:

* ``{"WorkGroup": {...}}``                     -- one ``get-work-group`` call
* several of those concatenated in one file    -- ``for w in ...; do aws athena get-work-group; done``
* ``{"WorkGroups": [{...}, ...]}``             -- ``list-work-groups`` (summaries, no Configuration)
* ``{"eu-west-1": <any of the above>, ...}``   -- a hand-rolled multi-region dump
* a bare list of any of the above
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Iterable, List, Optional, Tuple

from aws_athena_workgroup_audit.model import (
    UNKNOWN_REGION,
    WorkGroup,
    parse_engine_version,
)

REGION_RE = re.compile(
    r"(?:af|ap|ca|cn|eu|il|me|mx|sa|us|us-gov|us-iso|us-isob)-[a-z]+-\d+",
    re.IGNORECASE,
)


class InputError(Exception):
    """No usable Athena workgroup data could be read."""


def region_from_name(name: str) -> Optional[str]:
    match = REGION_RE.search(name)
    return match.group(0).lower() if match else None


def _looks_like_region_map(doc: dict) -> bool:
    if not doc:
        return False
    return all(
        isinstance(key, str) and REGION_RE.fullmatch(key) is not None for key in doc
    )


def _looks_like_workgroup(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    if "Configuration" in doc or "WorkGroupConfiguration" in doc:
        return True
    return "Name" in doc and ("State" in doc or "CreationTime" in doc)


def _engine_of(entry: dict, configuration: Optional[dict]) -> Any:
    sources = []
    if isinstance(configuration, dict):
        sources.append(configuration.get("EngineVersion"))
    sources.append(entry.get("EngineVersion"))
    for block in sources:
        if not isinstance(block, dict):
            continue
        effective = block.get("EffectiveEngineVersion")
        selected = block.get("SelectedEngineVersion")
        for candidate in (effective, selected):
            if isinstance(candidate, str) and candidate.strip().upper() != "AUTO":
                return parse_engine_version(candidate)
    return parse_engine_version(None)


def _workgroup_from_entry(entry: dict, region: str, source: str) -> WorkGroup:
    configuration = entry.get("Configuration")
    if not isinstance(configuration, dict):
        configuration = entry.get("WorkGroupConfiguration")
    if not isinstance(configuration, dict):
        configuration = None
    name = entry.get("Name")
    if not isinstance(name, str) or not name.strip():
        name = None
    entry_region = entry.get("Region")
    if isinstance(entry_region, str) and REGION_RE.fullmatch(entry_region):
        region = entry_region.lower()
    state = entry.get("State")
    description = entry.get("Description") or ""
    return WorkGroup(
        name=name,
        region=region,
        state=state if isinstance(state, str) else None,
        description=description if isinstance(description, str) else "",
        source=source,
        configuration=configuration,
        engine=_engine_of(entry, configuration),
        raw=entry,
    )


def _flatten(doc: Any, region: str, source: str, out: List[WorkGroup]) -> int:
    """Append every workgroup found in ``doc``. Returns how many were added."""
    added = 0
    if isinstance(doc, list):
        for item in doc:
            added += _flatten(item, region, source, out)
        return added
    if not isinstance(doc, dict):
        return 0

    if isinstance(doc.get("WorkGroup"), dict):
        out.append(_workgroup_from_entry(doc["WorkGroup"], region, source))
        added += 1
    if isinstance(doc.get("WorkGroups"), list):
        for item in doc["WorkGroups"]:
            if isinstance(item, dict):
                out.append(_workgroup_from_entry(item, region, source))
                added += 1
    if added:
        return added

    if _looks_like_region_map(doc):
        for key, value in doc.items():
            added += _flatten(value, key.lower(), source, out)
        return added

    if _looks_like_workgroup(doc):
        out.append(_workgroup_from_entry(doc, region, source))
        added += 1
    return added


def parse_documents(text: str) -> List[Any]:
    """Parse one JSON document, or several concatenated in the same stream."""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        return [json.loads(stripped)]
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    docs: List[Any] = []
    index = 0
    length = len(stripped)
    while index < length:
        while index < length and stripped[index] in " \t\r\n,":
            index += 1
        if index >= length:
            break
        doc, end = decoder.raw_decode(stripped, index)
        docs.append(doc)
        index = end
    return docs


def _iter_files(path: str) -> Iterable[str]:
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for name in sorted(files):
                if name.lower().endswith(".json"):
                    yield os.path.join(root, name)
    else:
        yield path


def load_inputs(paths: Iterable[str]) -> Tuple[List[WorkGroup], List[str]]:
    """Read every input path. Returns (workgroups, warnings).

    Raises :class:`InputError` when nothing readable and Athena-shaped was found.
    """
    workgroups: List[WorkGroup] = []
    warnings: List[str] = []
    saw_file = False
    saw_json = False

    for path in paths:
        if path == "-":
            saw_file = True
            text = sys.stdin.read()
            docs = _read_text("<stdin>", text, warnings)
            if docs is None:
                continue
            saw_json = True
            if not _flatten_all(docs, UNKNOWN_REGION, "<stdin>", workgroups):
                warnings.append("<stdin>: no Athena workgroups in input")
            continue

        if not os.path.exists(path):
            warnings.append("%s: no such file or directory" % path)
            continue

        files = list(_iter_files(path))
        if os.path.isdir(path) and not files:
            warnings.append("%s: directory contains no .json files" % path)
            continue

        for filename in files:
            saw_file = True
            try:
                with open(filename, "r", encoding="utf-8") as handle:
                    text = handle.read()
            except OSError as exc:
                warnings.append("%s: %s" % (filename, exc.strerror or exc))
                continue
            docs = _read_text(filename, text, warnings)
            if docs is None:
                continue
            saw_json = True
            region = region_from_name(os.path.basename(filename)) or UNKNOWN_REGION
            if not _flatten_all(docs, region, filename, workgroups):
                warnings.append("%s: no Athena workgroups in input" % filename)

    if workgroups:
        return workgroups, warnings
    if not saw_file:
        raise InputError("no input files found")
    if not saw_json:
        raise InputError("no readable JSON in input")
    raise InputError("input contains no Athena workgroups (expected get-work-group output)")


def _read_text(label: str, text: str, warnings: List[str]) -> Optional[List[Any]]:
    try:
        docs = parse_documents(text)
    except ValueError as exc:
        warnings.append("%s: invalid JSON (%s)" % (label, exc))
        return None
    if not docs:
        warnings.append("%s: empty input" % label)
        return None
    return docs


def _flatten_all(docs: List[Any], region: str, source: str, out: List[WorkGroup]) -> int:
    added = 0
    for doc in docs:
        added += _flatten(doc, region, source, out)
    return added
