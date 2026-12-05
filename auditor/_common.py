"""Shared helpers for the evidence auditor (standard library only).

Dataset layout expected under ``datasets/releases/<release>/``::

    graph/       nodes.csv|jsonl|json, edges.csv|jsonl|json
    skills/      skills.csv|jsonl|json
    toolkits/    toolkits.csv|jsonl|json, test_results.csv|jsonl|json
    missions/    missions.csv|jsonl|json
    security/    findings.csv|jsonl|json
    provenance/  SHA256SUMS

A domain path may also be a single file instead of a directory.
Missing or unreadable evidence is reported, never raised as a crash.
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path

EXTENSIONS = (".csv", ".jsonl", ".json")
TRUE_VALUES = {"true", "yes", "y", "1"}
FALSE_VALUES = {"false", "no", "n", "0"}


class DuplicateJSONKeyError(ValueError):
    """A JSON object repeats a key (exact or case-variant).

    BLIND-HOLDOUT-002 H2207/H2608: the standard parser silently keeps
    the last value, so ``{"status": "NOT_RUN", "status": "PASS"}``
    audited as PASS. Field lookup in this auditor is case-insensitive
    (see :func:`field`), so case-variant keys (``Status``/``status``)
    are equally ambiguous and equally rejected.
    """


def _strict_object(pairs):
    seen = {}
    for key, value in pairs:
        folded = str(key).strip().lower()
        if folded in seen:
            raise DuplicateJSONKeyError(
                f"duplicate JSON key {key!r} "
                f"(already present as {seen[folded]!r}); "
                "ambiguous record, last value must not silently win")
        seen[folded] = key
    return dict(pairs)


def strict_json_loads(text):
    """``json.loads`` that rejects duplicate object keys at any depth."""
    return json.loads(text, object_pairs_hook=_strict_object)


def find_dataset_file(domain_path, stems):
    """Return the first existing file for any of *stems*, or None.

    *domain_path* may be a directory containing ``<stem>.<ext>`` files
    or a single data file.
    """
    domain_path = Path(domain_path)
    if domain_path.is_file():
        return domain_path
    if not domain_path.is_dir():
        return None
    for stem in stems:
        for ext in EXTENSIONS:
            candidate = domain_path / f"{stem}{ext}"
            if candidate.is_file():
                return candidate
    return None


def read_records(path):
    """Read CSV / JSONL / JSON records. Returns (records, errors).

    JSON may be a list of objects, or an object holding a list under a
    ``records``/``items``/``data`` key. Malformed rows are counted as
    errors instead of raising.
    """
    path = Path(path)
    records, errors = [], []
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return [], [f"unreadable file {path}: {exc}"]
    suffix = path.suffix.lower()
    if suffix == ".csv":
        reader = csv.DictReader(text.splitlines())
        if reader.fieldnames is None:
            return [], [f"empty CSV file {path}"]
        for line_no, row in enumerate(reader, start=2):
            if row is None or all(v in (None, "") for v in row.values()):
                continue
            records.append(
                {str(k).strip(): (v.strip() if isinstance(v, str) else v)
                 for k, v in row.items() if k is not None}
            )
    elif suffix == ".jsonl":
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                value = strict_json_loads(line)
            except DuplicateJSONKeyError as exc:
                errors.append(f"{path}:{line_no}: {exc}")
                continue
            except json.JSONDecodeError as exc:
                errors.append(f"{path}:{line_no}: invalid JSON ({exc.msg})")
                continue
            if isinstance(value, dict):
                records.append(value)
            else:
                errors.append(f"{path}:{line_no}: record is not an object")
    elif suffix == ".json":
        try:
            value = strict_json_loads(text) if text.strip() else []
        except DuplicateJSONKeyError as exc:
            return [], [f"{path}: {exc}"]
        except json.JSONDecodeError as exc:
            return [], [f"{path}: invalid JSON ({exc.msg})"]
        if isinstance(value, dict):
            for key in ("records", "items", "data"):
                if isinstance(value.get(key), list):
                    value = value[key]
                    break
            else:
                value = [value]
        if not isinstance(value, list):
            return [], [f"{path}: top-level JSON is not a list or object"]
        for index, item in enumerate(value):
            if isinstance(item, dict):
                records.append(item)
            else:
                errors.append(f"{path}[{index}]: record is not an object")
    else:
        errors.append(f"unsupported dataset file type: {path}")
    return records, errors


def load_domain(release_dir, domain, stems):
    """Load one dataset component.

    Returns (records, missing, anomalies) where *missing* and
    *anomalies* are lists of human-readable strings.
    """
    release_dir = Path(release_dir)
    domain_path = release_dir / domain
    path = find_dataset_file(domain_path, stems)
    if path is None:
        return [], [f"{domain}/{'|'.join(stems)} dataset file"], []
    records, errors = read_records(path)
    return records, [], errors


def field(record, *names, default=None):
    """First non-empty value among *names* (case-insensitive keys)."""
    lowered = {str(k).strip().lower(): v for k, v in record.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and str(value).strip() != "":
            return value
    return default


def parse_bool(value):
    """True/False for recognised values, None otherwise."""
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in TRUE_VALUES:
        return True
    if text in FALSE_VALUES:
        return False
    return None


def parse_number(value):
    """Float for numeric values, None otherwise."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_count(value):
    """Non-negative int for count values, None otherwise.

    Non-integral floats are rejected, never truncated (H2106:
    ``parse_count(2.5)`` must not become 2); non-finite values are
    rejected instead of raising in ``int()``.
    """
    number = parse_number(value)
    if (number is None or not math.isfinite(number) or number < 0
            or number != int(number)):
        return None
    return int(number)


def rate(numerator, denominator):
    """Ratio rounded for reporting; None when denominator is zero."""
    if not denominator:
        return None
    return round(numerator / denominator, 6)


def result(status_pass, metrics, missing, anomalies):
    """Uniform audit-result dictionary."""
    return {
        "status": "PASS" if status_pass else "FAIL",
        "metrics": metrics,
        "missing": list(missing),
        "anomalies": list(anomalies),
        "missing_count": len(missing),
        "anomaly_count": len(anomalies),
    }
