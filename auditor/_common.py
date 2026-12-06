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

Blind holdout BLIND-HOLDOUT-003 (H3604-H3608): parser robustness is
part of evidence integrity. A shadow dataset file (same stem, other
extension, different records -- e.g. ``nodes.json`` beside the
``nodes.csv`` actually read) is an anomaly, never silently ignored;
duplicate CSV headers and rows with extra/missing columns are errors,
never silently overwritten/dropped; non-UTF-8 bytes and excessively
nested JSON produce a clean FAIL, never a crash.

Blind holdout BLIND-HOLDOUT-004 (H4603): the same shadow rule applies
inside one JSON file. A container object holding two record lists
(``records`` beside a contradictory ``data``/``items``) carries two
datasets; only reading the convenient one is an anomaly. Identical
lists under two keys are a harmless duplicate encoding.

Blind holdout BLIND-HOLDOUT-005 (H5601-H5603): the shadow rule also
covers alias stems, not only other extensions of the stem read --
``scores.jsonl`` beside an honest ``skills.csv`` (or ``node.json``
beside ``nodes.csv``) is a second dataset under another accepted
name, and contradictory records there are an anomaly, never silently
ignored (identical alias encodings, as in the r6/r7 releases, remain
harmless). A dataset file that is a symlink resolving outside the
release tree is outside content wearing release clothing and FAILs,
however honest its records.

Blind holdout BLIND-HOLDOUT-006 (H6208/H6209/H6210/H6606): identity
folding is Unicode-aware -- NFKC compatibility variants (fullwidth
``Ｆ1``) and zero-width/format characters (``F<ZWSP>1``) fold to the
same identity as ``F1``, never a second finding/node/mission. An
external anchor whose reference merely repeats its own digest (or
the digest it is meant to bind) points at itself, not outside the
claim, and FAILs. A JSON container's sibling ``meta``/summary block
declaring a total or mean contradicting the records beside it is a
shadow aggregate, and a second list-of-objects sibling is a shadow
dataset; neither is silently ignored.

Blind holdout BLIND-HOLDOUT-007 (H7-101/H7-102/H7-104-H7-107):
identity folding also maps cross-script homoglyphs (Cyrillic/Greek/
Armenian/Cherokee lookalikes) to their Latin identity, for ids and
for JSON/CSV keys alike -- ``skill_a`` vs ``skill_\u0430`` and
``status`` beside ``statu\u0455`` are one identity, never two.
Shadow-field names are normalised (camelCase/kebab/space to
snake_case) before comparison, so ``totalRecords``/``meanScore``
meta claims contradicting the records beside them FAIL like their
snake_case twins. Shadow datasets are matched case-insensitively
(``nodes.JSON`` beside ``nodes.csv``). An oversized CSV field is a
clean FAIL, never a ``csv.Error`` crash.

Blind holdout BLIND-HOLDOUT-008 (H8-204/H8-205): a ``commit:<sha>``
prefix does not launder a self-referencing anchor either, and a
local reference (``file:///tmp/...``, a filesystem path, a loopback
URL) is not an external publication however correct its digest --
the anchor must point outside the machine that made the claim.

External anchor (H4201/H4208/H4610): a self-attested manifest or
SHA256SUMS can never prove its own authenticity offline -- an
invented 40-hex SHA is indistinguishable from a real one. The honest
design is therefore: no full PASS without a declared external anchor
(``external_anchor``: type + reference + digest binding the claim),
whose internal consistency the auditor recomputes. The auditor does
NOT claim to verify the external publication itself (that needs the
external system); metrics label the anchor accordingly. An attacker
who fabricates a self-consistent anchor still passes the internal
check -- that residual is stated, not hidden -- but a claim with no
anchor at all, or a tampered claim whose anchor was not updated,
FAILs instead of PASSing as if externally verified.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import unicodedata
from pathlib import Path

EXTENSIONS = (".csv", ".jsonl", ".json")
TRUE_VALUES = {"true", "yes", "y", "1"}
FALSE_VALUES = {"false", "no", "n", "0"}

# H7-101/H7-102/H7-107: cross-script homoglyphs. NFKC+casefold do
# not map Cyrillic/Greek/Armenian/Cherokee lookalikes to Latin, so
# "skill_a" and "skill_\u0430" (Cyrillic a) audited as two skills
# and a JSON key "statu\u0455" beside "status" was not ambiguous.
# Identity folding maps each lookalike to the Latin letter it
# impersonates; ids/keys differing only by such a substitution are
# one identity. (A genuinely non-Latin id only collides when another
# id folds to the same key -- exactly the ambiguity being caught.)
_CONFUSABLES = {
    # Cyrillic lower/upper lookalikes
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    "\u051d": "w", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0442": "t", "\u0432": "b", "\u0433": "r", "\u043f": "n",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S", "\u04ba": "H", "\u0500": "D",
    "\u051c": "W",
    # Greek lookalikes
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u03c9": "w", "\u03f2": "c",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y",
    "\u03a7": "X", "\u0396": "Z",
    # Armenian lookalikes
    "\u0561": "a", "\u0565": "e", "\u056b": "i", "\u0578": "n",
    "\u057d": "u", "\u0581": "g", "\u0585": "o", "\u0575": "j",
    "\u0580": "r", "\u0555": "O",
    # Cherokee lookalikes
    "\u13a5": "i", "\u13aa": "A", "\u13a0": "D", "\u13b7": "H",
    "\u13c0": "G", "\u13de": "S", "\u13f4": "B",
    # Latin-extended / IPA lookalikes
    "\u0251": "a", "\u0261": "g", "\u0269": "i", "\u029f": "L",
    "\u0274": "N", "\u1d0f": "o", "\u1d18": "P", "\u0280": "R",
    "\u0196": "I", "\u0131": "i", "\u017f": "s", "\u0192": "f",
    "\u2113": "l",
}
_CONFUSABLE_TABLE = {ord(k): v for k, v in _CONFUSABLES.items()}


def fold_confusables(text):
    """Map cross-script homoglyphs to their Latin identity."""
    return str(text).translate(_CONFUSABLE_TABLE)


def normalize_key_name(name):
    """Canonical field-name form for shadow/alias comparison.

    H7-105/H7-206: ``totalRecords``, ``total-records`` and
    ``total_records`` are one field name wearing three spellings;
    comparing only the snake_case spelling lets camelCase shadow
    claims ride beside honest records. NFKC + confusable folding
    also makes ``statu\u0455`` the key ``status`` (H7-107).
    """
    text = unicodedata.normalize("NFKC", str(name))
    text = fold_confusables(text)
    text = "".join(ch for ch in text if ch not in _FORMAT_CHARS)
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", text)
    text = re.sub(r"[\s\-./]+", "_", text.strip())
    return re.sub(r"_+", "_", text).strip("_").casefold()


def has_control_chars(value):
    """True when *value* carries C0/DEL control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in str(value))


def control_id_anomaly(label, value):
    """Anomaly string for an id carrying control/format chars.

    H7-601-H7-603: a mission/toolkit/skill id embedding a newline
    plus a fake ``# AUDIT RESULTS`` heading is report injection,
    not auditable evidence (graph/security ids already rejected
    this; the other domains did not). Returns None when clean.
    """
    if has_control_chars(value):
        return (f"{label} id contains control character(s): "
                f"{str(value)!r}; newline/heading injection in an "
                "id is not auditable evidence")
    if has_format_chars(value):
        return (f"{label} id contains invisible format "
                f"character(s): {str(value)!r}; zero-width "
                "characters in an id are not auditable evidence")
    return None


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
        folded = normalize_key_name(key)
        if folded in seen:
            raise DuplicateJSONKeyError(
                f"duplicate JSON key {key!r} "
                f"(already present as {seen[folded]!r}); "
                "ambiguous record, last value must not silently win")
        seen[folded] = key
    return dict(pairs)


MAX_JSON_DEPTH = 100


class ExcessiveNestingError(ValueError):
    """JSON nested beyond MAX_JSON_DEPTH (H3608).

    A 5000-deep document either crashes recursive parsers/consumers
    (RecursionError) or, where the C scanner survives it, smuggles a
    record no auditor field can meaningfully inspect. Dataset
    records are flat; depth beyond the cap is rejected explicitly
    and deterministically, independent of the interpreter recursion
    limit.
    """


def _check_json_depth(text):
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ExcessiveNestingError(
                    f"JSON nested deeper than {MAX_JSON_DEPTH} levels; "
                    "record structure is not auditable evidence")
        elif char in "]}":
            depth -= 1


def strict_json_loads(text):
    """``json.loads`` that rejects duplicate object keys at any depth."""
    _check_json_depth(text)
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
    # H7-106 kin: on a case-insensitive filesystem "nodes.JSON" IS
    # the nodes dataset; when it is the only spelling present it is
    # read (and audited), never treated as missing evidence.
    try:
        entries = sorted(domain_path.iterdir())
    except OSError:
        return None
    for stem in stems:
        for ext in EXTENSIONS:
            for entry in entries:
                if entry.suffix.lower() == ext and \
                        fold_id(entry.stem) == fold_id(stem) and \
                        entry.is_file():
                    return entry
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
    except UnicodeDecodeError as exc:
        # H3607: latin-1 (or any non-UTF-8) bytes are unreadable
        # evidence -- a clean FAIL, never a UnicodeDecodeError crash.
        return [], [f"file {path} is not valid UTF-8 ({exc}); "
                    "dataset encoding is not auditable evidence"]
    except OSError as exc:
        return [], [f"unreadable file {path}: {exc}"]
    suffix = path.suffix.lower()
    if suffix == ".csv":
        # StringIO, not splitlines: a quoted field may contain an
        # embedded newline (H4609); splitlines would shred the row
        # and hide the control character from the audits.
        reader = csv.DictReader(io.StringIO(text))
        try:
            fieldnames = reader.fieldnames
            # Materialise inside the try: DictReader reads lazily,
            # and an oversized field (H7-104: 200k chars) or a NUL
            # byte raises csv.Error mid-iteration. Unreadable
            # evidence is a clean FAIL, never a crash.
            rows = list(reader) if fieldnames is not None else []
        except csv.Error as exc:
            return [], [f"{path}: unreadable CSV ({exc}); "
                        "malformed or oversized field is not "
                        "auditable evidence"]
        if fieldnames is None:
            return [], [f"empty CSV file {path}"]
        # H3605: field lookup is case-insensitive, so a repeated
        # header (id,id or Id,id) silently overwrites a column.
        folded = [normalize_key_name(h) for h in fieldnames]
        duplicates = sorted({h for h in folded if folded.count(h) > 1})
        if duplicates:
            errors.append(
                f"{path}: duplicate CSV header(s) "
                + ", ".join(repr(h) for h in duplicates)
                + "; later column would silently overwrite the first")
        if any(not h for h in folded):
            errors.append(f"{path}: CSV header has an empty column name")
        for line_no, row in enumerate(rows, start=2):
            if row is None or all(
                    v in (None, "") for k, v in row.items()
                    if k is not None) and not row.get(None):
                continue
            # H3606: extra columns land under DictReader's None key
            # and were dropped silently (a FAIL hidden there audited
            # as PASS); missing columns are None values. Both are
            # malformed evidence, reported per row.
            if row.get(None):
                errors.append(
                    f"{path}:{line_no}: row has extra column(s) beyond "
                    f"the {len(fieldnames)}-column header: "
                    f"{row[None]!r}; extra data must not be dropped")
                continue
            if any(v is None for v in row.values()):
                errors.append(
                    f"{path}:{line_no}: row has fewer columns than "
                    "the header; missing values must not be invented")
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
            except (DuplicateJSONKeyError, ExcessiveNestingError,
                    RecursionError) as exc:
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
        except (DuplicateJSONKeyError, ExcessiveNestingError,
                RecursionError) as exc:
            return [], [f"{path}: {exc}"]
        except json.JSONDecodeError as exc:
            return [], [f"{path}: invalid JSON ({exc.msg})"]
        if isinstance(value, dict):
            containers = [key for key in value
                          if normalize_key_name(key) in
                          ("records", "items", "data")
                          and isinstance(value.get(key), list)]
            if containers:
                chosen = value[containers[0]]
                # H4603: a second container key with different
                # records is a contradictory shadow dataset inside
                # the same file, never silently ignored.
                for other in containers[1:]:
                    if _canonical_records(
                            [r for r in value[other]
                             if isinstance(r, dict)]) != \
                            _canonical_records(
                                [r for r in chosen
                                 if isinstance(r, dict)]) or \
                            len(value[other]) != len(chosen):
                        errors.append(
                            f"{path}: contradictory record lists under "
                            f"{containers[0]!r} ({len(chosen)} records) "
                            f"and {other!r} ({len(value[other])} "
                            "records); two datasets in one file, only "
                            "one would be audited")
                # H6606: siblings of the record list are claims
                # about the same dataset. A second list of objects
                # under any other key is a shadow dataset; a
                # meta/summary block (or top-level total) declaring
                # counts/means contradicting the records beside it
                # is a shadow aggregate. Neither is ignored just
                # because the auditor reads "records".
                errors.extend(_container_sibling_errors(
                    value, chosen, containers, path))
                value = chosen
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


def _canonical_records(records):
    """Order-sensitive canonical form for shadow comparison.

    Values are compared as stripped lower-case strings so the same
    records in CSV (all strings) and JSON (typed) compare equal.
    """
    canonical = []
    for record in records:
        canonical.append(tuple(sorted(
            (normalize_key_name(k),
             "" if v is None else str(v).strip().lower())
            for k, v in record.items())))
    return canonical


_META_KEYS = {"meta", "metadata", "summary", "stats", "statistics",
              "aggregates", "totals", "ringkasan"}
_META_TOTAL_KEYS = {"total", "count", "n", "record_count",
                    "records_count", "total_records", "records",
                    "jumlah", "total_count"}
_META_MEAN_KEYS = {"mean", "average", "mean_score", "average_score",
                   "rata_rata", "rerata"}


def _meta_block_errors(block, label, records, path):
    """Contradictions between a declared meta block and *records*."""
    errors = []
    if not isinstance(block, dict):
        return errors
    for key, declared in block.items():
        folded = normalize_key_name(key)
        number = parse_number(declared)
        if number is None or not math.isfinite(number):
            continue
        if folded in _META_TOTAL_KEYS:
            if number != len(records):
                errors.append(
                    f"{path}: {label}.{key}={declared!r} contradicts "
                    f"the {len(records)} records in the same file; "
                    "shadow aggregate must not ride on honest records")
        elif folded in _META_MEAN_KEYS:
            scores = [parse_number(field(r, "score", "value",
                                         "rating"))
                      for r in records if isinstance(r, dict)]
            scores = [s for s in scores if s is not None]
            if scores:
                actual = sum(scores) / len(scores)
                # A declared mean rounded to an integer may differ
                # by up to 0.5; beyond that it describes other data.
                if abs(number - actual) > 0.51:
                    errors.append(
                        f"{path}: {label}.{key}={declared!r} "
                        f"contradicts the recomputed mean {actual} "
                        f"of the {len(scores)} scored records in "
                        "the same file; shadow aggregate must not "
                        "ride on honest records")
    return errors


def _container_sibling_errors(container, chosen, containers, path):
    """H6606: shadow datasets/aggregates beside a record list."""
    errors = []
    records = [r for r in chosen if isinstance(r, dict)]
    for key, sibling in container.items():
        if key in containers:
            continue
        folded = normalize_key_name(key)
        if isinstance(sibling, list) and sibling and all(
                isinstance(item, dict) for item in sibling):
            if _canonical_records(sibling) != \
                    _canonical_records(records) or \
                    len(sibling) != len(chosen):
                errors.append(
                    f"{path}: contradictory record list under "
                    f"sibling key {key!r} ({len(sibling)} records) "
                    f"beside {containers[0]!r} ({len(chosen)} "
                    "records); two datasets in one file, only one "
                    "would be audited")
        elif isinstance(sibling, dict):
            # H7-105: meta/summary blocks under any name (and with
            # camelCase keys inside) are aggregate claims about
            # the records beside them.
            errors.extend(_meta_block_errors(
                sibling, key, records, path))
        elif folded in _META_TOTAL_KEYS or \
                folded in _META_MEAN_KEYS:
            errors.extend(_meta_block_errors(
                {key: sibling}, "container", records, path))
    return errors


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
    # H5603: a dataset file resolving outside the release tree
    # (symlinked file or symlinked domain directory) is outside
    # content, not release evidence, however honest its records.
    release_resolved = release_dir.resolve()

    def _outside(candidate):
        resolved = candidate.resolve()
        return resolved != release_resolved and \
            release_resolved not in resolved.parents

    if _outside(path):
        errors = errors + [
            f"dataset file {domain}/{path.name} resolves outside "
            f"the release tree: {path} -> {path.resolve()}; "
            "outside content is not release evidence"]
    # H3604/H5601/H5602: a shadow dataset -- same stem as the file
    # read under another extension, or any other accepted alias
    # stem (scores/regrades beside skills, node beside nodes) --
    # must not be silently ignored. Identical records are a
    # harmless duplicate encoding; different (or unreadable)
    # records mean the release carries two contradictory datasets
    # and the auditor read only the convenient one.
    if domain_path.is_dir():
        stems_folded = {fold_id(stem) for stem in stems}
        try:
            entries = sorted(domain_path.iterdir())
        except OSError:
            entries = []
        for shadow in entries:
            # H7-106: "nodes.JSON" (uppercase extension) and
            # "Nodes.csv" are the same dataset name to any
            # case-insensitive consumer; a contradictory file
            # under such a spelling is a shadow dataset, never
            # silently ignored because the auditor globbed only
            # lowercase extensions.
            if shadow == path or \
                    shadow.suffix.lower() not in EXTENSIONS or \
                    fold_id(shadow.stem) not in stems_folded:
                continue
            if not shadow.is_file():
                errors = errors + [
                    f"shadow dataset {domain}/{shadow.name} beside "
                    f"{domain}/{path.name} is not a regular file; "
                    "unreadable shadow evidence"]
                continue
            if True:
                if _outside(shadow):
                    errors = errors + [
                        f"shadow dataset {domain}/{shadow.name} "
                        f"beside {domain}/{path.name} resolves "
                        f"outside the release tree: {shadow} -> "
                        f"{shadow.resolve()}; outside content is "
                        "not release evidence"]
                    continue
                shadow_records, shadow_errors = read_records(shadow)
                if shadow_errors:
                    errors = errors + [
                        f"shadow dataset {domain}/{shadow.name} beside "
                        f"{domain}/{path.name} is unreadable: {err}"
                        for err in shadow_errors]
                elif _canonical_records(shadow_records) != \
                        _canonical_records(records):
                    errors = errors + [
                        f"shadow dataset {domain}/{shadow.name} beside "
                        f"{domain}/{path.name} contains different "
                        f"records ({len(shadow_records)} vs "
                        f"{len(records)}); contradictory datasets, "
                        "only one was audited"]
    return records, [], errors


def field(record, *names, default=None):
    """First non-empty value among *names* (case-insensitive keys)."""
    lowered = {normalize_key_name(k): v for k, v in record.items()}
    for name in names:
        value = lowered.get(normalize_key_name(name))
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


ANCHOR_TYPES = {"published-hash", "signed-attestation",
                "external-registry", "git-remote"}
ANCHOR_STATUS_OK = ("declared-and-internally-consistent "
                    "(external publication not verifiable offline)")
ANCHOR_STATUS_MISSING = "missing (self-attested, no external anchor)"


def canonical_digest(payload):
    """SHA-256 of canonical JSON (sorted keys, compact separators)."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reference_core(reference):
    """Digest core of an anchor reference, scheme prefix stripped.

    H7-207: ``sha256:<own digest>`` points at itself exactly like
    the bare digest does; a scheme/label prefix
    (``sha256:``, ``digest=`` ...) does not launder self-reference
    into external publication. H8-204: ``commit:<claimed sha>``
    is the same self-reference with a git label.
    """
    text = str(reference).strip().strip("<>[]()\"'").lower()
    while True:
        stripped = re.sub(
            r"^(?:sha-?256|sha-?512|sha-?1|sha|digest|hash|anchor|"
            r"reference|ref|commit|git[-_ ]?commit|git|revision|"
            r"rev|tree|blob|object)[:=/\s-]+", "", text)
        if stripped == text:
            return text.strip("/. ")
        text = stripped


def _is_local_reference(reference):
    """True when an anchor reference points at the local machine.

    H8-205: ``file:///tmp/anchor.txt`` with a correct digest is
    still not an external publication -- it names a file on the
    same machine that made the claim, exactly like a bare path or
    a loopback URL. Plain labels and remote URLs/SSH remotes are
    not local by this check (their publication remains
    unverifiable offline, as documented).
    """
    text = str(reference).strip()
    lowered = text.lower()
    if lowered.startswith(("file:", "file://")):
        return True
    if text.startswith(("/", "\\", "./", "../", "~/")) \
            or text in (".", "..", "~") \
            or re.match(r"^[A-Za-z]:([\\/]|$)", text):
        return True
    return bool(re.match(
        r"^[a-z][a-z0-9+.-]*://"
        r"(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])"
        r"(?::\d+)?(?:[/?#]|$)", lowered))


def validate_external_anchor(anchor, expected_digest,
                             forbidden_references=()):
    """Validate an ``external_anchor`` declaration.

    Returns a list of problems (empty when the anchor is declared and
    internally consistent). *expected_digest* is the auditor-recomputed
    digest the anchor must bind; pass None to check declaration shape
    only. This never verifies the external publication itself.
    """
    problems = []
    if not isinstance(anchor, dict) or not anchor:
        return ["no external_anchor declared; the claim is "
                "self-attested with no external anchor and must not "
                "PASS as if externally verified"]
    anchor_type = anchor.get("type")
    if anchor_type not in ANCHOR_TYPES:
        problems.append(
            f"external_anchor.type {anchor_type!r} is not one of "
            f"{sorted(ANCHOR_TYPES)}")
    reference = anchor.get("reference")
    if not isinstance(reference, str) or len(reference.strip()) < 8:
        problems.append(
            "external_anchor.reference is missing or too short to "
            f"identify an external publication: {reference!r}")
    elif _is_local_reference(reference):
        # H8-205: a local file/path/loopback reference is not an
        # external publication, however correct its digest.
        problems.append(
            "external_anchor.reference is a local reference "
            f"({reference!r}); an anchor must point to an "
            "external publication, not a file or loopback "
            "address on the claiming machine")
    elif _reference_core(reference) in {
            _reference_core(r) for r in forbidden_references} or (
            not re.match(r"https?://", reference.strip(),
                         re.IGNORECASE)
            and any(
                len(core) >= 8 and re.search(
                    r"(?<![0-9a-f])" + re.escape(core) +
                    r"(?![0-9a-f])", reference.strip().lower())
                for core in (_reference_core(r)
                             for r in forbidden_references))):
        # H8-204: "commit:<sha>" (or any non-URL label embedding
        # the claimed SHA as a token) repeats the claim itself.
        problems.append(
            "external_anchor.reference merely repeats a claimed "
            "commit SHA; an anchor must point outside the claim")
    elif _reference_core(reference) in {
            _reference_core(anchor.get("digest_sha256", "")),
            _reference_core(expected_digest or "")} - {""}:
        # H6210: a reference equal to the digest it anchors points
        # at the claim itself; self-reference is not publication.
        problems.append(
            "external_anchor.reference merely repeats the digest "
            "it anchors; an anchor must point outside the claim, "
            "not at itself")
    if expected_digest is not None:
        digest = anchor.get("digest_sha256")
        if not (isinstance(digest, str)
                and re.fullmatch(r"[0-9a-f]{64}", digest)):
            problems.append(
                "external_anchor.digest_sha256 is not a SHA-256 "
                f"digest: {digest!r}")
        elif digest != expected_digest:
            problems.append(
                "external_anchor.digest_sha256 does not match the "
                "auditor-recomputed digest of the claim; the anchor "
                "does not bind this manifest/provenance (stale or "
                "fabricated anchor)")
    return problems


# Zero-width / format / bidi-control characters: invisible in every
# renderer, so an id carrying one is indistinguishable from the same
# id without it (H6209). They never carry identity.
_FORMAT_CHARS = frozenset(
    "\u00ad\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064"
    "\u2066\u2067\u2068\u2069\ufeff")


def has_format_chars(value):
    """True when *value* carries invisible format characters."""
    return any(ch in _FORMAT_CHARS for ch in str(value))


def fold_id(value):
    """Canonical identity fold.

    Whitespace-collapsed and case-folded (H5605/H5606), NFKC
    compatibility-normalised so fullwidth/ligature variants fold to
    their ASCII identity (H6208: ``Ｆ1`` is ``F1``), stripped
    of zero-width/format characters (H6209: ``F<ZWSP>1`` is ``F1``),
    and cross-script homoglyphs fold to their Latin identity
    (H7-101/H7-102: Cyrillic ``\u0410`` is ``A``).
    Ids that fold to the same key are one identity; see
    :func:`case_variant_groups`.
    """
    text = unicodedata.normalize("NFKC", str(value))
    text = fold_confusables(text)
    text = "".join(ch for ch in text if ch not in _FORMAT_CHARS)
    return " ".join(text.split()).casefold()


def case_variant_groups(ids):
    """Groups of ids that differ only by case/whitespace.

    H4604-H4606 (case) and H5605/H5606 (whitespace): ``F1``/``f1``
    and ``node-a``/`` node-a`` are one identity to any reader that
    folds case or trims fields -- including this auditor's own CSV
    reader, which strips values. Returns a sorted list of sorted
    variant lists. Exact duplicates are reported separately by
    callers; a group here always holds at least two distinct
    spellings of one folded id.
    """
    folded = {}
    for value in ids:
        folded.setdefault(fold_id(value), set()).add(str(value))
    return sorted(sorted(variants) for variants in folded.values()
                  if len(variants) > 1)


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
