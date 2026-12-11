import re
import csv
import io
import json
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class RawRecord:
    value: str
    confidence: int | None = None
    observed_at: datetime | None = None


def _to_int(value) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_datetime(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_json(text: str) -> list[RawRecord]:
    data = json.loads(text)
    items = data.get("indicators") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("JSON feed must contain an 'indicators' list")
    records = []
    for item in items:
        if isinstance(item, str):
            records.append(RawRecord(value=item))
        elif isinstance(item, dict):
            records.append(
                RawRecord(
                    value=str(item.get("value") or ""),
                    confidence=_to_int(item.get("confidence")),
                    observed_at=_to_datetime(item.get("observed_at")),
                )
            )
    return records


def parse_csv(text: str) -> list[RawRecord]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "indicator" not in reader.fieldnames:
        raise ValueError("CSV feed must have an 'indicator' column")
    return [
        RawRecord(
            value=(row.get("indicator") or "").strip(),
            confidence=_to_int(row.get("confidence")),
            observed_at=_to_datetime(row.get("observed_at")),
        )
        for row in reader
    ]


_PATTERN = re.compile(r"^\[\s*(?P<obj>[a-z0-9-]+):(?P<path>[^=]+?)\s*=\s*'(?P<val>[^']*)'\s*\]$")
_VALUE_TYPES = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr"}
_HASH_PATH = re.compile(r"^hashes\.'?(MD5|SHA-1|SHA-256)'?$")


def _stix_value(pattern) -> str:
    """Extract the value from a single-comparison STIX pattern; anything else returns ''."""
    match = _PATTERN.match(str(pattern or "").strip())
    if not match:
        return ""
    obj, path, value = match.group("obj"), match.group("path"), match.group("val")
    if obj in _VALUE_TYPES and path == "value":
        return value.strip()
    if obj == "file" and _HASH_PATH.match(path):
        return value.strip()
    return ""


def _stix_cve(obj: dict) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("source_name", "")).lower() == "cve":
            return str(ref.get("external_id") or "").strip()
    return ""


def parse_stix(text: str) -> list[RawRecord]:
    data = json.loads(text)
    if not isinstance(data, dict) or data.get("type") != "bundle" or not isinstance(data.get("objects"), list):
        raise ValueError("STIX feed must be a bundle with an 'objects' list")
    records = []
    for obj in data["objects"]:
        if not isinstance(obj, dict) or obj.get("revoked") is True:
            continue
        kind = obj.get("type")
        if kind == "indicator":
            records.append(
                RawRecord(
                    value=_stix_value(obj.get("pattern")),
                    confidence=_to_int(obj.get("confidence")),
                    observed_at=_to_datetime(obj.get("valid_from") or obj.get("created")),
                )
            )
        elif kind == "vulnerability":
            cve = _stix_cve(obj)
            if cve:
                records.append(RawRecord(value=cve, observed_at=_to_datetime(obj.get("created"))))
    return records


PARSERS = {"mock_json": parse_json, "mock_csv": parse_csv, "mock_stix": parse_stix}