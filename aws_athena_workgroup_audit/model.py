"""The normalised workgroup model every check reads from."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

GB = 1024 ** 3

SEVERITIES = ("high", "medium", "low")
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}

UNNAMED = "<unnamed>"
UNKNOWN_REGION = "unknown"

_ENGINE_GEN_RE = re.compile(r"version\s+(\d+)")


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity, 0)


@dataclass(frozen=True)
class EngineVersion:
    """`Athena engine version 3` parsed into something comparable."""

    raw: str = ""
    family: str = "unknown"  # "sql" | "spark" | "unknown"
    generation: Optional[int] = None

    @property
    def is_spark(self) -> bool:
        return self.family == "spark"


def parse_engine_version(raw: Any) -> EngineVersion:
    if not isinstance(raw, str) or not raw.strip():
        return EngineVersion()
    text = raw.strip()
    low = text.lower()
    match = _ENGINE_GEN_RE.search(low)
    generation = int(match.group(1)) if match else None
    if "spark" in low:
        family = "spark"
    elif "athena" in low:
        family = "sql"
    else:
        family = "unknown"
    return EngineVersion(raw=text, family=family, generation=generation)


@dataclass
class WorkGroup:
    """One Athena workgroup, from either get-work-group or list-work-groups."""

    name: Optional[str]
    region: str = UNKNOWN_REGION
    state: Optional[str] = None
    description: str = ""
    source: str = "<stdin>"
    configuration: Optional[dict] = None
    engine: EngineVersion = field(default_factory=EngineVersion)
    raw: dict = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        return self.name or UNNAMED

    @property
    def has_configuration(self) -> bool:
        """False for list-work-groups summaries, where nothing is auditable."""
        return isinstance(self.configuration, dict) and bool(self.configuration)

    @property
    def config(self) -> dict:
        return self.configuration if isinstance(self.configuration, dict) else {}

    @property
    def result_config(self) -> dict:
        value = self.config.get("ResultConfiguration")
        return value if isinstance(value, dict) else {}

    @property
    def encryption(self) -> dict:
        value = self.result_config.get("EncryptionConfiguration")
        return value if isinstance(value, dict) else {}

    @property
    def encryption_option(self) -> Optional[str]:
        option = self.encryption.get("EncryptionOption")
        return option if isinstance(option, str) and option else None

    @property
    def output_location(self) -> Optional[str]:
        value = self.result_config.get("OutputLocation")
        return value if isinstance(value, str) and value else None

    @property
    def is_spark(self) -> bool:
        """Spark workgroups encrypt through CustomerContentEncryptionConfiguration."""
        if self.engine.is_spark:
            return True
        return "CustomerContentEncryptionConfiguration" in self.config

    @property
    def enforced(self) -> bool:
        return self.config.get("EnforceWorkGroupConfiguration") is True

    @property
    def query_scan_limit(self) -> Optional[int]:
        value = self.config.get("BytesScannedCutoffPerQuery")
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @property
    def workgroup_scan_limit(self) -> Optional[int]:
        value = self.config.get("BytesScannedCutoffPerWorkGroup")
        return value if isinstance(value, int) and not isinstance(value, bool) else None


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    region: str
    workgroup: str
    detail: str
    source: str = ""

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "region": self.region,
            "workgroup": self.workgroup,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass
class Thresholds:
    """Everything a check needs beyond the workgroup itself."""

    max_scan_gb: Optional[float] = None
    min_engine: Optional[int] = None
    require_kms: bool = False
    require_workgroup_limit: bool = False
    allow_buckets: tuple = ()


def bucket_of(output_location: str) -> Optional[str]:
    """`s3://bucket/prefix/` -> `bucket`."""
    text = output_location.strip()
    if not text.lower().startswith("s3://"):
        return None
    rest = text[5:].lstrip("/")
    if not rest:
        return None
    return rest.split("/", 1)[0] or None


def human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if size < 1024 or unit == "PB":
            return ("%.0f %s" % (size, unit)) if size == int(size) else ("%.2f %s" % (size, unit))
        size /= 1024
    return "%.2f PB" % size
