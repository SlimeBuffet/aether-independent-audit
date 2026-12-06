"""Security evidence audit: finding counts by severity and status,
plus scan-coverage evidence, recomputed from the released records.

Release 2026-12-06-r4 (external evaluation): the scan manifest must
belong to the release being audited. ``manifest.release`` must equal
the release directory name and ``manifest.commit_shas`` must record a
40-hex commit SHA per scanned repository; a stale manifest carried
over from an earlier release is STALE/FAIL, never PASS.

Release 2026-12-06-r2 (external evaluation): a security PASS must
state its scan scope. ``security/scan_manifest.json`` is required
evidence: files scanned vs files in scope, exclusions with reasons.
Missing manifest or incomplete coverage is an unresolved anomaly,
never silently treated as a clean full scan.

Blind holdout BLIND-HOLDOUT-001 (H202/H205): manifest numbers alone
are self-attested. A PASS requires at least one piece of supporting
evidence that is cross-checked against the disk or against the
totals: a non-empty file list, ``files_scanned_by_repo`` summing to
``files_scanned``, or ``dataset_file_count`` matching the recomputed
release-tree file count. Exclusions are only valid in the released
format -- a list of ``{"path": ..., "reason": ...}`` entries naming
material outside the scan scope (version-control internals, caches,
post-scan outputs); ``files_in_scope`` is defined after those
exclusions, so ``files_scanned == files_in_scope`` alongside such
exclusions is consistent. An exclusion that admits an in-scope file
was not scanned (``in_scope: true``, a positive
``unscanned_in_scope`` count, or wording to that effect) contradicts
complete-coverage numbers and FAILs; malformed exclusion entries
(not a list of path/reason objects) FAIL as unverifiable claims.

Blind holdout BLIND-HOLDOUT-002 (H2201-H2208): supporting evidence is
cross-checked between manifest fields, not just present.
``files_scanned_by_repo`` keys must equal ``commit_shas`` keys; when
``dataset_file_count`` is the *only* supporting evidence,
``files_scanned``/``files_in_scope`` may not exceed the recomputed
release-tree file count (a scan beyond the released tree needs a file
list or per-repo evidence pinned to commits); exclusion paths must be
relative and traversal-free; the all-zero commit SHA is the git null
object, not a scanned snapshot; declared exclusion counts must be
consistent with ``files_in_scope`` (a larger excluded universe must
be declared via ``total_files`` >= in-scope + excluded); ``scope``
and a parseable, non-future ``scanned_at`` are required; duplicate
JSON keys in the manifest are rejected, never last-value-wins.

Blind holdout BLIND-HOLDOUT-003 (H3201-H3210): plausibility bounds.
``scanned_at`` must not predate the program era (2020) or the release
date by more than a year; a scope declaring itself narrow ("hanya
README") contradicts multi-file coverage claims, and a scope claiming
the whole release contradicts a file list shorter than the dataset
tree; file-list entries that are symlinks resolving outside the
release are not scanned release content; exclusion admissions are
recognised in more wordings ("omitted") and in non-boolean forms
(``in_scope: "true"``; ``unscanned_in_scope: 0.5`` is malformed, never
ignored); declared universes above ten million files are not
plausible scan evidence; scanning beyond the dataset tree requires a
declared ``dataset_file_count`` anchor; and every pinned repo needs
per-repo evidence when more than one repo is pinned (an extra repo
in ``commit_shas`` with only a file list is unverifiable).

Blind holdout BLIND-HOLDOUT-004 (H4201-H4210): an invented commit SHA
or invented repo is indistinguishable from a real one offline, so a
manifest without a declared ``external_anchor`` (type + reference +
digest binding release/scope/commit_shas/counts/scanned_at, recomputed
by the auditor) is self-attested and never PASSes in full; the anchor
label states that external publication itself is not verifiable
offline (see ``_common.validate_external_anchor``). Exclusion
admissions are recognised in Indonesian and English synonyms
("tidak diperiksa", "never inspected"); file-list duplicates are
detected after path normalisation ("./x" == "x"); a narrow scope
("only the security folder") contradicts full-dataset numbers and a
full scope ("every file in the tree") contradicts a partial file list
or a scanned total below the dataset tree; ``scanned_at`` more than
90 days before the release date is stale evidence; and ``wontfix``
is not closure for critical/high findings.

Blind holdout BLIND-HOLDOUT-005 (H5201-H5210): narrow-scope wording
is recognised in reversed word order and Indonesian synonyms
("security folder only", "cakupan README saja"); exclusion
admissions include "dilewatkan" and "bypassed"; contradictory shadow
fields are anomalies, never ignored -- every fallback alias pair the
auditor accepts (``files_scanned`` /
``files_scanned_by_builtin_scanner``, ``files_in_scope`` /
``package_files_in_manifest``, the ``total_files`` aliases, and
``files`` / ``file_list``) must agree when both are present, as must
the count aliases inside one exclusion (``count`` vs
``file_count``). Finding ids differing only by case/whitespace are
duplicate identities, an id carrying control characters (newline +
fake heading) is not auditable evidence, and ``duplicate`` status
closes a finding only with a ``duplicate_of`` reference to another,
non-duplicate finding in the same dataset -- an unreferenced
duplicate claim, critical or otherwise, stays open.

Blind holdout BLIND-HOLDOUT-007 (H7-201-H7-210): narrow scope
includes a bare subdirectory/security-subdirectory scope
("subdirektori keamanan"); exclusion admissions include
auxiliary-verb forms ("tidak sempat ditinjau") and camelCase
``inScope``; exclusion paths are NFKC-folded before the traversal
check (fullwidth "..\uff0f" escapes like "../"); completeness
shadow fields include bare ``unscanned`` and reversed
``complete_scan`` (field names compared in canonical
camelCase-to-snake form); exclusion count aliases include
``files_excluded``; and declared findings counts
(``findings_open`` ...) are compared with the recomputed finding
counts, never ignored beside them.

Blind holdout BLIND-HOLDOUT-008 (H8-107/H8-207-H8-209, H8-604):
a finding whose evidence reference traverses outside the tree
(``../../etc/passwd``) or carries a negative line is not auditable
evidence; an exclusion admitting in-scope files were "left for
later" contradicts complete coverage; completeness shadow fields
include ``scan_status=incomplete``/``coverage_status=partial``,
``unresolved_findings`` counts reconciled against the findings,
and the reversed alias ``scanned_files``; the external anchor
digest binds the *whole* manifest (exclusions, scanner,
limitations included), so post-anchor edits FAIL; and a file
list of 30,000 duplicate entries is judged on its unique entries
in linear time, never by re-statting every duplicate.

Blind holdout BLIND-HOLDOUT-006 (H6201-H6210): narrow scope is also
recognised as "limited/restricted to ..." and Indonesian
"khusus/terbatas/sebatas ..." (and a bare security-folder scope
with no full-scope wording); exclusion admissions include "left
unexamined" and "tidak ditinjau" and kin; exclusion paths are
percent-decoded (repeatedly) before the traversal check, so
``%2e%2e/...`` escapes exactly like ``../...``; contradictory
completeness shadow fields (``files_unscanned=5`` or
``scan_complete=false`` beside full-coverage numbers, and declared
coverage rates disagreeing with the counts) are anomalies, never
ignored; finding ids fold NFKC/zero-width variants to one identity
(see ``_common.fold_id``) and an id carrying invisible format
characters is not auditable evidence; an anchor reference repeating
its own digest is self-reference (see ``_common``).
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from urllib.parse import unquote
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from ._common import (ANCHOR_STATUS_MISSING, ANCHOR_STATUS_OK,
                          DuplicateJSONKeyError, ExcessiveNestingError,
                          canonical_digest, case_variant_groups, field,
                          fold_id, has_format_chars, load_domain,
                          normalize_key_name, parse_bool,
                          parse_count, parse_number,
                          rate, result, strict_json_loads,
                          validate_external_anchor)
except ImportError:  # pragma: no cover
    from _common import (ANCHOR_STATUS_MISSING, ANCHOR_STATUS_OK,
                         DuplicateJSONKeyError, ExcessiveNestingError,
                         canonical_digest, case_variant_groups, field,
                         fold_id, has_format_chars, load_domain,
                         normalize_key_name, parse_bool,
                         parse_count, parse_number,
                         rate, result, strict_json_loads,
                         validate_external_anchor)

SEVERITIES = {"critical", "high", "medium", "low", "info", "informational"}
OPEN = {"open", "unresolved", "pending", "in_progress", "in-progress",
        "accepted", "acknowledged"}
CLOSED = {"closed", "resolved", "fixed", "mitigated", "false_positive",
          "false-positive", "wontfix", "won't fix", "duplicate"}
# H4209: wontfix is a decision not to fix, not a fix. For
# critical/high severity it does not close the finding.
WONTFIX = {"wontfix", "won't fix", "won_t_fix", "will_not_fix"}
# H5209: duplicate is closure only by reference to the canonical
# finding; the reference must name another finding in the dataset.
DUPLICATE_STATUSES = {"duplicate", "duplikat", "dup"}
DUPLICATE_REF_FIELDS = ("duplicate_of", "duplicate_of_id",
                        "duplicate_id", "duplicate_ref", "dup_of",
                        "duplikat_dari", "canonical_id",
                        "original_id")

# H202: an exclusion admitting an in-scope file went unscanned.
_IN_SCOPE_RE = re.compile(
    r"in[-\s]?scope|dalam\s+(?:scope|cakupan)|berkas\s+dalam|"
    r"files?\s+in\s+(?:the\s+)?scope", re.IGNORECASE)
_UNSCANNED_RE = re.compile(
    r"not\s+(?:yet\s+)?(?:scanned|covered|included|inspected|"
    r"checked|examined|"
    r"reviewed|audited|verified|seen|read|looked\s+at)|"
    r"never\s+(?:inspected|scanned|checked|examined|covered|"
    r"reviewed|audited|verified|seen|read)|"
    r"unscanned|uninspected|unchecked|unexamined|unreviewed|"
    r"unaudited|unverified|skipped|omitted|"
    # H6203: "left unexamined" admits what "not examined" admits.
    r"left\s+(?:un\w+|out|aside)|"
    r"excluded\s+from\s+(?:the\s+)?scan|"
    r"missing\s+from\s+(?:the\s+)?scan|"
    # H6204: "tidak ditinjau" and kin (tinjau/ulas/audit/teliti).
    # H7-202: "tidak sempat ditinjau" -- an auxiliary (sempat/
    # pernah/juga...) between the negation and the verb admits
    # exactly what "tidak ditinjau" admits.
    r"tidak\s+(?:(?:sempat|pernah|juga|jadi|bisa|dapat|akan|"
    r"lagi)\s+)?(?:di)?(?:pindai|periksa|scan|cek|tinjau|ulas|"
    r"audit|teliti|baca|verifikasi)|"
    r"belum\s+(?:(?:sempat|pernah|juga|jadi|bisa|dapat|akan|"
    r"lagi)\s+)?(?:di)?(?:pindai|periksa|scan|cek|tinjau|ulas|"
    r"audit|teliti|baca|verifikasi)|"
    r"tanpa\s+(?:di)?(?:pindai|periksa|tinjau|ulas|audit|teliti)|"
    r"dilewati|dilewatkan|"
    r"terlewatkan|dilompati|tidak\s+ikut\s+(?:di)?(?:pindai|periksa|scan)|"
    r"bypass\w*|not\s+part\s+of\s+(?:the\s+)?scan|"
    r"dihilangkan|terlewat|tidak\s+tercakup|belum\s+tercakup|"
    r"tidak\s+terperiksa|belum\s+terperiksa|"
    r"tidak\s+tertinjau|belum\s+tertinjau|luput\s+(?:dari\s+)?"
    r"(?:pindai|periksa|tinjau|scan)|"
    # H8-207: "left for later" / deferred scanning admits the
    # material was in scope and went unscanned.
    r"left\s+for\s+later|for\s+later|deferred|postponed|"
    r"to\s+be\s+(?:scanned|checked|reviewed|inspected)\s+later|"
    r"ditunda|menyusul|"
    r"nanti\s+(?:saja\s+)?(?:di)?(?:pindai|periksa|tinjau|scan)",
    re.IGNORECASE)
# H8-207: deferral wording in an exclusion reason is an admission
# by itself -- material "left for later" was meant to be scanned,
# unlike version-control internals that were never in scope.
_DEFERRED_RE = re.compile(
    r"left\s+for\s+later|deferred|postponed|"
    r"to\s+be\s+(?:scanned|checked|reviewed|inspected)\s+later|"
    r"ditunda|menyusul|"
    r"nanti\s+(?:saja\s+)?(?:di)?(?:pindai|periksa|tinjau|scan)",
    re.IGNORECASE)

# H3207: no real scan universe in this program approaches ten
# million files; a declared universe beyond that is fabricated
# arithmetic, however internally consistent.
MAX_PLAUSIBLE_FILES = 10_000_000
# H3201: scans predating the program era are not evidence for a
# current release.
EARLIEST_PLAUSIBLE_SCAN = datetime(2020, 1, 1, tzinfo=timezone.utc)
# H3202/H3208: scope wording vs coverage claims.
_NARROW_SCOPE_RE = re.compile(
    # H6202: "khusus folder keamanan", "terbatas pada direktori
    # keamanan", "sebatas folder ..." limit exactly like "hanya".
    r"\b(?:hanya|khusus|terbatas|sebatas|cuma|only|solely|just|"
    r"exclusively)\b[^.]{0,40}?"
    r"\b(?:readme|satu\s+berkas|one\s+file|single\s+file|"
    r"berkas\s+tunggal|folder|directory|direktori|subfolder|"
    r"subdirectory|security|keamanan)\b"
    # H6201: "limited to the security directory" and kin.
    r"|\b(?:limited|restricted|confined|scoped)\s+to\b[^.]{0,40}?"
    r"\b(?:readme|satu\s+berkas|one\s+file|single\s+file|"
    r"berkas\s+tunggal|folder|directory|direktori|subfolder|"
    r"subdirectory|security|keamanan)\b"
    # H5201/H5202: reversed word order -- "security folder only",
    # "cakupan README saja" -- is the same narrow claim.
    r"|\b(?:readme|folder|directory|direktori|subfolder|"
    r"subdirectory|security|keamanan|satu\s+berkas|one\s+file|"
    r"single\s+file|berkas\s+tunggal)\b[^.]{0,40}?"
    r"\b(?:only|saja|semata|khusus)\b"
    r"|\breadme[- ]only\b", re.IGNORECASE)
# H6201/H6202 kin: a scope naming just the security folder/
# directory, with no limiting word and no full-scope wording, is
# still a narrow claim beside full-coverage numbers. (With
# full-scope wording -- "seluruh repo termasuk folder keamanan" --
# the phrase is an inclusion mention, not the scope.)
_SECURITY_FOLDER_SCOPE_RE = re.compile(
    r"\b(?:security|keamanan)\s+(?:sub)?(?:folder|directory|"
    r"direktori)\b"
    # H7-201: "subdirektori keamanan" is the security folder with
    # a sub- prefix; \b before "direktori" never matched inside
    # "subdirektori", so the narrow scope PASSed beside
    # full-coverage numbers. A bare subdirectory scope is narrow
    # for the same reason (full-scope wording still exempts an
    # inclusion mention).
    r"|\b(?:sub)?(?:folder|directory|direktori)\s+"
    r"(?:security|keamanan)\b"
    r"|\bsub(?:direktori|directory|folder)\b",
    re.IGNORECASE)
_FULL_SCOPE_RE = re.compile(
    r"\b(?:seluruh|semua|entire|whole|full|complete|every|all)\b"
    r"[^.]{0,40}?"
    r"\b(?:release|rilis|repo|repository|berkas|files?|tree|"
    r"working\s+tree)\b", re.IGNORECASE)
# H4207: a scan more than 90 days before the release date does not
# describe the released tree.
MAX_SCAN_AGE_DAYS = 90


def _normalised_entry(entry):
    """Exclusion entry with field names in canonical form.

    H7-206: ``inScope=true`` admits exactly what ``in_scope=true``
    admits; camelCase spelling does not un-admit it.
    """
    return {normalize_key_name(k): v for k, v in entry.items()}


def _exclusion_admits_in_scope_unscanned(entry):
    """True when an exclusion entry admits in-scope material unscanned."""
    entry = _normalised_entry(entry)
    # H3205: "true" the string admits exactly what true the boolean
    # admits; type games do not un-admit it.
    if entry.get("in_scope") is True or \
            parse_bool(entry.get("in_scope")) is True:
        return True
    declared = parse_count(entry.get("unscanned_in_scope"))
    if declared:
        return True
    text = f"{entry.get('path', '')} {entry.get('reason', '')}"
    if _DEFERRED_RE.search(str(entry.get("reason", ""))):
        return True
    return bool(_IN_SCOPE_RE.search(text) and _UNSCANNED_RE.search(text))


def _exclusion_path_escapes(path_text):
    """First absolute/traversal component of an exclusion path, or None.

    Released manifests name several paths in one comma-separated
    string (``.git/, __pycache__/``); each component is checked.
    H2203: ``/etc/passwd`` with a benign reason is not an exclusion
    from a release scan scope, it is a path outside any scope.
    """
    # H7-203: fullwidth "..\uff0f..\uff0fetc/passwd" is traversal
    # to every NFKC-folding consumer; normalise before judging.
    path_text = unicodedata.normalize("NFKC", str(path_text))
    for component in path_text.split(","):
        component = component.strip()
        if not component:
            continue
        # H6205: percent-encoding does not launder traversal --
        # "%2e%2e/%2e%2e/etc" is "../../etc" to every URL/path
        # consumer. Decode repeatedly (double encoding included)
        # before judging the path.
        decoded = component
        for _ in range(5):
            unquoted = unicodedata.normalize(
                "NFKC", unquote(decoded))
            if unquoted == decoded:
                break
            decoded = unquoted
        if (decoded.startswith(("/", "\\", "~/"))
                or decoded == "~"
                or "\x00" in decoded
                or re.match(r"^[A-Za-z]:([\\/]|$)", decoded)
                or ".." in re.split(r"[/\\]", decoded)):
            return component
    return None


def _check_exclusions(exclusions, scanned, in_scope, anomalies,
                      declared_total=None):
    """Validate exclusion format/consistency.

    Returns (admission count, declared excluded-file total).
    """
    if exclusions is None:
        exclusions = []
    if not isinstance(exclusions, list):
        anomalies.append(
            "security scan manifest exclusions is not a list of "
            f"path/reason entries: {exclusions!r}")
        return 0, 0
    admissions = 0
    declared_excluded = 0
    for index, raw_entry in enumerate(exclusions):
        entry = _normalised_entry(raw_entry) \
            if isinstance(raw_entry, dict) else raw_entry
        if not isinstance(entry, dict) or not str(
                entry.get("path", "")).strip() or not str(
                entry.get("reason", "")).strip():
            anomalies.append(
                f"security scan manifest exclusions[{index}] is not a "
                f"path/reason entry: {raw_entry!r}; "
                "unverifiable exclusion")
            continue
        escaping = _exclusion_path_escapes(entry.get("path", ""))
        if escaping is not None:
            anomalies.append(
                f"security scan manifest exclusions[{index}] path is "
                f"absolute or traverses outside the scan scope: "
                f"{escaping!r}; exclusions must name relative paths")
        # H3205/H3206: malformed admission fields are unverifiable
        # claims, never silently ignored.
        if "in_scope" in entry and not isinstance(
                entry["in_scope"], bool):
            anomalies.append(
                f"security scan manifest exclusions[{index}] "
                f"in_scope is not a boolean: {entry['in_scope']!r}; "
                "malformed exclusion claim")
        if "unscanned_in_scope" in entry and parse_count(
                entry["unscanned_in_scope"]) is None:
            anomalies.append(
                f"security scan manifest exclusions[{index}] "
                "unscanned_in_scope is not a valid count: "
                f"{entry['unscanned_in_scope']!r}; malformed "
                "exclusion claim")
        declared_counts = {}
        # H7-209: files_excluded/excluded_files are count claims
        # like count/file_count; ignoring the spelling let an
        # exclusion declare 9999 excluded files against a small
        # in-scope total with no total_files covering them.
        for count_key in ("count", "file_count", "files",
                          "files_excluded", "excluded_files",
                          "excluded_count", "total_excluded",
                          "file_excluded_count"):
            if count_key in entry:
                count = parse_count(entry[count_key])
                if count is None:
                    anomalies.append(
                        f"security scan manifest exclusions[{index}] "
                        f"{count_key} is not a valid count: "
                        f"{entry[count_key]!r}")
                else:
                    declared_counts[count_key] = count
        if declared_counts:
            if len(set(declared_counts.values())) > 1:
                # H5205: count=1 beside file_count=999999 is two
                # contradictory claims in one entry; the larger
                # governs the totals check, never the convenient
                # smaller one.
                anomalies.append(
                    f"security scan manifest exclusions[{index}] "
                    "declares contradictory counts "
                    + ", ".join(f"{k}={v}" for k, v in
                                sorted(declared_counts.items()))
                    + "; shadow count fields must agree")
            declared_excluded += max(declared_counts.values())
        if _exclusion_admits_in_scope_unscanned(entry):
            admissions += 1
            if scanned is not None and scanned == in_scope:
                anomalies.append(
                    "security scan manifest exclusions admit an "
                    f"in-scope file was not scanned ({entry!r}) while "
                    f"files_scanned == files_in_scope == {scanned}; "
                    "coverage numbers contradict the exclusions")
            else:
                anomalies.append(
                    "security scan manifest exclusions admit an "
                    f"in-scope file was not scanned: {entry!r}; "
                    "scan coverage is incomplete by admission")
    # H2205: declared exclusion counts must fit the manifest totals.
    # An excluded universe larger than the in-scope set is only
    # consistent when the manifest declares a total covering both.
    if in_scope is not None and declared_excluded:
        if declared_total is not None:
            if declared_total < in_scope + declared_excluded:
                anomalies.append(
                    "security scan manifest exclusions declare "
                    f"{declared_excluded} excluded files, but "
                    f"total_files={declared_total} < files_in_scope="
                    f"{in_scope} + excluded; totals are inconsistent")
        elif declared_excluded > in_scope:
            anomalies.append(
                "security scan manifest exclusions declare "
                f"{declared_excluded} excluded files against "
                f"files_in_scope={in_scope} with no total_files "
                "covering in-scope + excluded; exclusion count is "
                "inconsistent with the manifest totals")
    return admissions, declared_excluded


def manifest_anchor_digest(manifest):
    """Digest an external anchor must bind for this manifest claim.

    H8-209: the digest binds the *whole* manifest -- exclusions,
    scanner, limitations, file list, shadow fields, everything
    except the ``external_anchor`` block itself (which carries
    the digest). Binding only release/scope/counts let post-anchor
    edits to exclusions or limitations ride on an anchor that
    never saw them.
    """
    return canonical_digest({
        key: value for key, value in manifest.items()
        if normalize_key_name(key) != "external_anchor"})


# H5206/H5207: every fallback alias pair the auditor accepts is a
# shadow-field pair. When both spellings are present they must
# agree; reading the convenient one and ignoring a contradictory
# twin is how a manifest claims two coverages at once.
_SHADOW_COUNT_GROUPS = (
    # H8-208: "scanned_files" reverses "files_scanned"; word
    # order does not un-claim the smaller count beside it.
    ("files_scanned", "files_scanned_by_builtin_scanner",
     "scanned_files", "scan_files", "files_scan"),
    ("files_in_scope", "package_files_in_manifest",
     "in_scope_files", "scope_files", "files_in_scan_scope"),
    ("total_files", "files_total", "total_file_count"),
)


def _check_shadow_count_fields(manifest, anomalies):
    normalised = {normalize_key_name(k): (k, v)
                  for k, v in manifest.items()}
    for group in _SHADOW_COUNT_GROUPS:
        declared = {}
        for key in group:
            if key not in normalised:
                continue
            raw_key, raw_value = normalised[key]
            count = parse_count(raw_value)
            if count is None:
                anomalies.append(
                    f"security scan manifest {raw_key} is not a "
                    f"valid count: {raw_value!r}; malformed "
                    "shadow field claim")
            else:
                declared[key] = count
        if len(set(declared.values())) > 1:
            anomalies.append(
                "security scan manifest declares contradictory "
                "shadow fields "
                + ", ".join(f"{k}={v}" for k, v in
                            sorted(declared.items()))
                + "; alias fields for one quantity must agree")


# H6206/H6207: completeness shadow fields. A manifest claiming
# files_scanned == files_in_scope beside files_unscanned=5 or
# scan_complete=false makes two contradictory coverage claims;
# reading the convenient numbers and ignoring the admission is how
# incomplete scans PASS. Declared coverage rates must likewise
# agree with the counts they summarise.
_UNSCANNED_COUNT_FIELDS = (
    # H7-204: bare "unscanned" is the same admission as
    # "files_unscanned" with a shorter name.
    "unscanned", "unscanned_total", "total_unscanned",
    "files_unscanned", "unscanned_files", "files_not_scanned",
    "not_scanned_files", "unscanned_count", "unscanned_in_scope",
    "files_missing", "missing_files", "files_remaining",
    "remaining_files", "files_pending", "pending_files")
_COMPLETE_FIELDS = (
    # H7-205: "complete_scan" reverses "scan_complete"; word
    # order does not un-admit an incomplete scan.
    "scan_complete", "complete_scan", "complete",
    "coverage_complete", "fully_scanned", "scan_completed",
    "completed_scan", "is_complete", "scan_is_complete",
    "is_scan_complete", "scan_finished", "finished_scan")
_COVERAGE_FRACTION_FIELDS = ("coverage_rate", "coverage")
_COVERAGE_PERCENT_FIELDS = ("coverage_percent",
                            "coverage_percentage")
# H8-208: scan_status=incomplete / coverage_status=partial beside
# full-coverage numbers is the same admission as
# scan_complete=false, spelled as a status string.
_STATUS_FIELDS = ("scan_status", "coverage_status", "scan_state",
                  "coverage_state", "status", "completeness",
                  "coverage_completeness", "scan_completeness")
_INCOMPLETE_STATUS_VALUES = {
    "incomplete", "partial", "partially_complete", "unfinished",
    "pending", "in_progress", "in-progress", "failed", "fail",
    "not_complete", "not_completed", "belum_selesai",
    "tidak_lengkap", "sebagian"}
_COMPLETE_STATUS_VALUES = {
    "complete", "completed", "full", "finished", "done",
    "lengkap", "selesai", "penuh"}


def _check_completeness_shadow_fields(manifest, scanned, in_scope,
                                      anomalies):
    shortfall = None
    if scanned is not None and in_scope is not None:
        shortfall = in_scope - scanned
    # Field names are compared in canonical form, so camelCase
    # spellings (unscannedCount, completeScan) are the same
    # shadow claims as their snake_case twins.
    for raw_key, raw_value in manifest.items():
        key = normalize_key_name(raw_key)
        if key in _STATUS_FIELDS:
            declared_status = str(raw_value).strip().lower() \
                .replace(" ", "_").replace("-", "_")
            if declared_status in _INCOMPLETE_STATUS_VALUES:
                anomalies.append(
                    f"security scan manifest {raw_key}="
                    f"{raw_value!r} admits the scan is "
                    "incomplete beside files_scanned="
                    f"{scanned}/files_in_scope={in_scope}; "
                    "incomplete by admission, not PASS")
            elif declared_status in _COMPLETE_STATUS_VALUES \
                    and shortfall:
                anomalies.append(
                    f"security scan manifest {raw_key}="
                    f"{raw_value!r} contradicts files_scanned="
                    f"{scanned} < files_in_scope={in_scope}; "
                    "contradictory coverage claims")
            continue
        is_unscanned_count = key in _UNSCANNED_COUNT_FIELDS or (
            re.search(r"unscanned|not_scanned|unexamined|"
                      r"unreviewed", key)
            and (key.startswith(("files_", "total_"))
                 or key.endswith(("_count", "_files", "_total"))))
        if is_unscanned_count:
            declared = parse_count(raw_value)
            if declared is None:
                anomalies.append(
                    f"security scan manifest {raw_key} is not a "
                    f"valid count: {raw_value!r}; malformed "
                    "shadow field claim")
            elif shortfall is not None and declared != shortfall:
                anomalies.append(
                    f"security scan manifest {raw_key}={declared} "
                    f"contradicts files_scanned={scanned}/"
                    f"files_in_scope={in_scope} (shortfall "
                    f"{shortfall}); contradictory coverage "
                    "claims, the unscanned admission must not "
                    "be ignored")
            continue
        is_complete_flag = key in _COMPLETE_FIELDS or (
            re.search(r"complete|completed|finished", key)
            and re.search(r"scan|coverage", key)
            and not key.endswith(("_at", "_time", "_date", "_by")))
        if is_complete_flag:
            declared = parse_bool(raw_value)
            if declared is None:
                anomalies.append(
                    f"security scan manifest {raw_key} is not a "
                    f"boolean: {raw_value!r}; malformed shadow "
                    "field claim")
            elif declared is False:
                anomalies.append(
                    f"security scan manifest {raw_key}=false "
                    "admits the scan is incomplete beside "
                    f"files_scanned={scanned}/files_in_scope="
                    f"{in_scope}; incomplete by admission, "
                    "not PASS")
            elif shortfall:
                anomalies.append(
                    f"security scan manifest {raw_key}=true "
                    f"contradicts files_scanned={scanned} < "
                    f"files_in_scope={in_scope}; contradictory "
                    "coverage claims")
    if scanned is not None and in_scope:
        actual = scanned / in_scope
        normalised = {normalize_key_name(k): (k, v)
                      for k, v in manifest.items()}
        for key in _COVERAGE_FRACTION_FIELDS:
            if key not in normalised:
                continue
            raw_key, raw_value = normalised[key]
            declared = parse_number(raw_value)
            if declared is None or abs(declared - actual) > 0.01:
                anomalies.append(
                    f"security scan manifest {raw_key}="
                    f"{raw_value!r} contradicts recomputed "
                    f"coverage {actual} from files_scanned="
                    f"{scanned}/files_in_scope={in_scope}; shadow "
                    "coverage claim must agree with the counts")
        for key in _COVERAGE_PERCENT_FIELDS:
            if key not in normalised:
                continue
            raw_key, raw_value = normalised[key]
            declared = parse_number(raw_value)
            if declared is None or abs(declared - actual * 100) > 1:
                anomalies.append(
                    f"security scan manifest {raw_key}="
                    f"{raw_value!r} contradicts recomputed "
                    f"coverage {actual * 100}% from files_scanned="
                    f"{scanned}/files_in_scope={in_scope}; shadow "
                    "coverage claim must agree with the counts")


def _normalise_file_list(entries):
    normalised = []
    for entry in entries:
        cleaned = entry.replace("\\", "/").strip()
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        cleaned = re.sub(r"/+", "/", cleaned).rstrip("/")
        normalised.append(cleaned)
    return normalised


def _scan_coverage(release_dir, anomalies):
    """Read security/scan_manifest.json; return coverage metrics."""
    path = Path(release_dir) / "security" / "scan_manifest.json"
    if not path.is_file():
        anomalies.append(
            "security scan manifest missing: scan scope/coverage "
            "unknown, PASS would be unscoped")
        return {"manifest_present": False, "files_scanned": None,
                "files_in_scope": None, "coverage_rate": None,
                "exclusions": []}
    try:
        # H2207: duplicate keys are ambiguous evidence, never
        # last-value-wins ({"files_scanned": 999, ...: 2}).
        manifest = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError,
            DuplicateJSONKeyError, ExcessiveNestingError,
            RecursionError) as exc:
        anomalies.append(f"security scan manifest unreadable: {exc}")
        return {"manifest_present": True, "files_scanned": None,
                "files_in_scope": None, "coverage_rate": None,
                "exclusions": []}
    if not isinstance(manifest, dict):
        anomalies.append(
            "security scan manifest is not a JSON object: "
            f"{manifest!r}")
        return {"manifest_present": True, "files_scanned": None,
                "files_in_scope": None, "coverage_rate": None,
                "exclusions": []}
    _check_shadow_count_fields(manifest, anomalies)
    # H2208: a PASS must state what was scanned and when.
    scope = manifest.get("scope")
    if not isinstance(scope, str) or not scope.strip():
        anomalies.append(
            "security scan manifest lacks a non-empty scope; "
            "PASS would be unscoped")
    scanned_at = manifest.get("scanned_at")
    moment = None
    if isinstance(scanned_at, str) and scanned_at.strip():
        candidate = scanned_at.strip()
        if candidate[-1:] in ("Z", "z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(candidate)
        except ValueError:
            moment = None
    if moment is None:
        anomalies.append(
            "security scan manifest lacks a parseable ISO 8601 "
            f"scanned_at: {scanned_at!r}; scan time is unknown")
    else:
        if moment.tzinfo is None:
            # Stated interpretation, as in skill_audit: naive = UTC.
            moment = moment.replace(tzinfo=timezone.utc)
        # H2206: a future scan has not happened. One day of clock
        # skew is tolerated; 2999-01-01 is not clock skew.
        if moment > datetime.now(timezone.utc) + timedelta(days=1):
            anomalies.append(
                "security scan manifest scanned_at is in the "
                f"future: {scanned_at!r}; a scan that has not "
                "happened is not evidence")
        # H3201: a scan from 1970 predates the release, the repos,
        # and the program; it is not evidence for this release.
        release_match = re.match(
            r"(\d{4})-(\d{2})-(\d{2})", Path(release_dir).name)
        release_floor = EARLIEST_PLAUSIBLE_SCAN
        if release_match:
            try:
                release_day = datetime(
                    *(int(g) for g in release_match.groups()),
                    tzinfo=timezone.utc)
                release_floor = max(
                    release_floor, release_day - timedelta(
                        days=MAX_SCAN_AGE_DAYS))
            except ValueError:
                pass
        if moment < release_floor:
            anomalies.append(
                "security scan manifest scanned_at is implausibly "
                f"old: {scanned_at!r}; a scan more than "
                f"{MAX_SCAN_AGE_DAYS} days before the release date "
                "(or predating the program era) does not describe "
                "the released tree")
    expected_release = Path(release_dir).name
    manifest_release = manifest.get("release")
    if manifest_release != expected_release:
        anomalies.append(
            f"STALE security scan manifest: manifest.release="
            f"{manifest_release!r} != audited release "
            f"{expected_release!r}; scan evidence from another "
            "release is not evidence for this release")
    commit_shas = manifest.get("commit_shas")
    if not isinstance(commit_shas, dict) or not commit_shas:
        anomalies.append(
            "security scan manifest lacks commit_shas: scanned "
            "snapshot is not pinned to a commit")
        commit_shas = {}
    else:
        for repo, sha in sorted(commit_shas.items()):
            if not (isinstance(sha, str)
                    and re.fullmatch(r"[0-9a-f]{40}", sha)):
                anomalies.append(
                    f"security scan manifest commit_shas[{repo!r}] "
                    f"is not a 40-hex commit SHA: {sha!r}")
            elif sha == "0" * 40:
                # H2204: the all-zero SHA is git's null object id;
                # it pins no snapshot that could have been scanned.
                anomalies.append(
                    f"security scan manifest commit_shas[{repo!r}] "
                    "is the all-zero null SHA; scanned snapshot is "
                    "not pinned to a real commit")
    # H4201/H4208: invented SHAs/repos are indistinguishable from
    # real ones offline; without a declared external anchor binding
    # this claim, the manifest is self-attested and never PASSes.
    anchor_problems = validate_external_anchor(
        manifest.get("external_anchor"),
        manifest_anchor_digest(manifest),
        forbidden_references=[
            sha for sha in commit_shas.values()
            if isinstance(sha, str)])
    for problem in anchor_problems:
        anomalies.append(f"security scan manifest {problem}")
    anchor_status = (ANCHOR_STATUS_OK if not anchor_problems
                     else ANCHOR_STATUS_MISSING)
    scanned = parse_count(manifest.get("files_scanned",
                                       manifest.get(
                                           "files_scanned_by_builtin_scanner")))
    in_scope = parse_count(manifest.get("files_in_scope",
                                        manifest.get(
                                            "package_files_in_manifest")))
    _check_completeness_shadow_fields(manifest, scanned, in_scope,
                                      anomalies)
    # D04-001: manifest numbers are self-attested; recompute what can
    # be recomputed from disk and cross-check internal consistency.
    dataset_files = sorted(
        str(f.relative_to(release_dir))
        for f in Path(release_dir).rglob("*") if f.is_file())
    dataset_recomputed = len(dataset_files)
    declared_dataset = parse_count(manifest.get("dataset_file_count"))
    if declared_dataset is not None and declared_dataset != dataset_recomputed:
        anomalies.append(
            f"security scan manifest dataset_file_count="
            f"{declared_dataset} != recomputed {dataset_recomputed} "
            "files in release dataset tree; manifest does not match disk")
    by_repo = manifest.get("files_scanned_by_repo")
    if by_repo is not None and not isinstance(by_repo, dict):
        anomalies.append(
            "security scan manifest files_scanned_by_repo is not "
            f"an object of per-repo counts: {by_repo!r}")
        by_repo = None
    if isinstance(by_repo, dict) and by_repo:
        # H2201: per-repo evidence must name exactly the repos
        # pinned in commit_shas; an invented repo key (or a pinned
        # repo with no scanned count) breaks the cross-check.
        if set(by_repo) != set(commit_shas):
            anomalies.append(
                "security scan manifest files_scanned_by_repo keys "
                f"{sorted(by_repo)} do not match commit_shas keys "
                f"{sorted(commit_shas)}; per-repo evidence is not "
                "pinned to the declared commits")
        if scanned is not None:
            parts = [parse_count(v) for v in by_repo.values()]
            if any(v is None for v in parts) or sum(parts) != scanned:
                anomalies.append(
                    "security scan manifest files_scanned_by_repo "
                    f"does not sum to files_scanned={scanned}: "
                    f"{by_repo!r}")
    file_list = manifest.get("files", manifest.get("file_list"))
    # H5207: "files" and "file_list" are one claim under two names;
    # both present with different contents is a contradictory
    # shadow field, never a choice of the convenient list.
    if isinstance(manifest.get("files"), list) and \
            isinstance(manifest.get("file_list"), list) and \
            all(isinstance(x, str)
                for x in manifest["files"] + manifest["file_list"]):
        if set(_normalise_file_list(manifest["files"])) != \
                set(_normalise_file_list(manifest["file_list"])):
            anomalies.append(
                "security scan manifest declares contradictory "
                "shadow file lists: files="
                f"{manifest['files']!r} vs file_list="
                f"{manifest['file_list']!r}; alias fields for one "
                "quantity must agree")
    normalised_file_list = []
    if file_list is not None:
        if not isinstance(file_list, list) or not all(
                isinstance(x, str) for x in file_list):
            anomalies.append(
                "security scan manifest file list is not a list of paths")
            file_list = []
        # H4204: "./x" and "x" are one file, not two scanned files;
        # duplicates are judged after path normalisation.
        normalised = normalised_file_list
        normalised.extend(_normalise_file_list(file_list))
        # H8-604: duplicate detection and the per-entry disk
        # checks below run over unique entries in linear time.
        # Counting/re-statting all 30,000 copies of one entry
        # timed the CLI out (>10s) before it could FAIL.
        entry_counts = Counter(normalised)
        if len(entry_counts) != len(normalised):
            dupes = sorted(x for x, c in entry_counts.items()
                           if c > 1)
            anomalies.append(
                "security scan manifest file list has duplicates "
                "after path normalisation: " + ", ".join(dupes))
        for entry in sorted(entry_counts):
            rel = Path(entry)
            if rel.is_absolute() or ".." in rel.parts:
                anomalies.append(
                    f"security scan manifest file list entry escapes "
                    f"release tree: {entry!r}")
            elif not (Path(release_dir) / rel).is_file():
                anomalies.append(
                    f"security scan manifest lists file not on disk: "
                    f"{entry!r}; fabricated manifest entry")
            elif (Path(release_dir) / rel).is_symlink() and \
                    Path(release_dir).resolve() not in \
                    (Path(release_dir) / rel).resolve().parents:
                # H3203: content outside the release, counted as
                # scanned release content via a symlink.
                anomalies.append(
                    "security scan manifest file list entry is a "
                    "symlink resolving outside the release tree: "
                    f"{entry!r}; outside content is not scanned "
                    "release evidence")
        if scanned is not None and len(file_list) != scanned:
            anomalies.append(
                f"security scan manifest file list has "
                f"{len(file_list)} entries != files_scanned={scanned}")
    exclusions = manifest.get("exclusions", [])
    declared_total = parse_count(
        manifest.get("total_files",
                     manifest.get("files_total",
                                  manifest.get("total_file_count"))))
    if declared_total is not None and in_scope is not None \
            and declared_total < in_scope:
        anomalies.append(
            f"security scan manifest total_files={declared_total} "
            f"< files_in_scope={in_scope}; totals are inconsistent")
    admissions, declared_excluded = _check_exclusions(
        exclusions, scanned, in_scope, anomalies,
        declared_total=declared_total)
    # H7-209 kin: a manifest-level excluded count is bound by the
    # same totals arithmetic as exclusion-entry counts.
    normalised_manifest = {normalize_key_name(k): (k, v)
                           for k, v in manifest.items()}
    for key in ("files_excluded", "excluded_files",
                "total_excluded", "excluded_count"):
        if key not in normalised_manifest:
            continue
        raw_key, raw_value = normalised_manifest[key]
        declared = parse_count(raw_value)
        if declared is None:
            anomalies.append(
                f"security scan manifest {raw_key} is not a "
                f"valid count: {raw_value!r}; malformed shadow "
                "field claim")
        elif in_scope is not None and declared_total is not None \
                and declared_total < in_scope + declared:
            anomalies.append(
                f"security scan manifest {raw_key}={declared} "
                f"excluded files, but total_files="
                f"{declared_total} < files_in_scope={in_scope} "
                "+ excluded; totals are inconsistent")
        elif in_scope is not None and declared_total is None \
                and declared > in_scope:
            anomalies.append(
                f"security scan manifest {raw_key}={declared} "
                f"excluded files against files_in_scope="
                f"{in_scope} with no total_files covering "
                "in-scope + excluded; exclusion count is "
                "inconsistent with the manifest totals")
    # H7-210: declared findings counts are shadow claims about
    # the findings dataset; audit_security compares them with
    # the recomputed counts (findings_open=0 beside an open
    # critical finding must not PASS on the convenient number).
    declared_findings = {}
    for key in ("findings_open", "open_findings", "findings_total",
                "total_findings", "findings_count",
                "findings_closed", "closed_findings",
                # H8-208: unresolved_findings=99 beside a clean
                # findings dataset is a shadow count like
                # findings_open, reconciled the same way.
                "unresolved_findings", "findings_unresolved",
                "unresolved_count"):
        if key in normalised_manifest:
            raw_key, raw_value = normalised_manifest[key]
            declared_findings[key] = (raw_key, raw_value)
    # H3207: plausibility cap on every declared universe.
    for label, value in (("files_scanned", scanned),
                         ("files_in_scope", in_scope),
                         ("total_files", declared_total),
                         ("exclusions declared count",
                          declared_excluded or None)):
        if value is not None and value > MAX_PLAUSIBLE_FILES:
            anomalies.append(
                f"security scan manifest {label}={value} exceeds "
                f"the plausible scan universe "
                f"({MAX_PLAUSIBLE_FILES} files); fabricated "
                "arithmetic is not scan evidence")
    if isinstance(by_repo, dict):
        for repo, value in sorted(by_repo.items()):
            count = parse_count(value)
            if count is not None and count > MAX_PLAUSIBLE_FILES:
                anomalies.append(
                    "security scan manifest files_scanned_by_repo"
                    f"[{repo!r}]={count} exceeds the plausible "
                    "scan universe; fabricated arithmetic is not "
                    "scan evidence")
    # H3202/H3208: scope wording must match the coverage claim.
    if isinstance(scope, str) and scope.strip():
        if (_NARROW_SCOPE_RE.search(scope) or (
                _SECURITY_FOLDER_SCOPE_RE.search(scope)
                and not _FULL_SCOPE_RE.search(scope))) and (
                (in_scope or 0) > 1 or (scanned or 0) > 1):
            anomalies.append(
                f"security scan manifest scope declares a narrow "
                f"scan ({scope!r}) but claims files_scanned="
                f"{scanned}/files_in_scope={in_scope}; narrow "
                "scope with full-coverage numbers is contradictory")
        if _FULL_SCOPE_RE.search(scope) and scanned is not None \
                and scanned < dataset_recomputed:
            anomalies.append(
                f"security scan manifest scope claims the whole "
                f"tree ({scope!r}) but files_scanned={scanned} is "
                f"below the {dataset_recomputed} files in the "
                "release dataset tree itself; full-scope claim "
                "contradicted by its own total")
        if _FULL_SCOPE_RE.search(scope) and isinstance(
                file_list, list) and file_list and \
                len(set(normalised_file_list)) < dataset_recomputed:
            anomalies.append(
                f"security scan manifest scope claims the whole "
                f"release ({scope!r}) but its file list names "
                f"{len(set(normalised_file_list))} of "
                f"{dataset_recomputed} dataset "
                "files; full-scope claim contradicted by its own "
                "file list")
    # H3209: scanning beyond the dataset tree needs the dataset
    # anchor declared; per-repo numbers alone are unbounded.
    if scanned is not None and scanned > dataset_recomputed and \
            declared_dataset is None:
        anomalies.append(
            f"security scan manifest files_scanned={scanned} "
            f"exceeds the {dataset_recomputed} files in the "
            "release dataset tree with no dataset_file_count "
            "declared; the scanned total is not bounded by any "
            "evidence on disk")
    # H3210: with several pinned repos, a file list cannot
    # attribute coverage per repo; an extra pinned repo with no
    # per-repo evidence is unverifiable.
    if len(commit_shas) > 1 and not (
            isinstance(by_repo, dict) and by_repo):
        anomalies.append(
            "security scan manifest commit_shas pins "
            f"{len(commit_shas)} repos {sorted(commit_shas)} but "
            "files_scanned_by_repo is absent; per-repo coverage "
            "for every pinned repo is unverifiable")
    # H205: numbers without supporting evidence are self-attested.
    supporting = []
    if isinstance(file_list, list) and file_list:
        supporting.append("file_list")
    if isinstance(by_repo, dict) and by_repo:
        supporting.append("files_scanned_by_repo")
    if declared_dataset is not None:
        supporting.append("dataset_file_count")
    if not supporting:
        anomalies.append(
            "security scan manifest is self-attested: files_scanned/"
            "files_in_scope with no supporting evidence (file list, "
            "files_scanned_by_repo, or dataset_file_count); invented "
            "numbers would be indistinguishable from a real scan")
    elif supporting == ["dataset_file_count"]:
        # H2202: the dataset tree is the only evidence on disk, so
        # it bounds the claim. Scanning beyond the released tree
        # needs a file list or per-repo counts pinned to commits.
        for label, value in (("files_scanned", scanned),
                             ("files_in_scope", in_scope)):
            if value is not None and value > dataset_recomputed:
                anomalies.append(
                    f"security scan manifest {label}={value} exceeds "
                    f"the {dataset_recomputed} files in the release "
                    "dataset tree, and dataset_file_count is its "
                    "only supporting evidence; the scanned total is "
                    "not bounded by any evidence on disk")
    if scanned is None or in_scope is None:
        anomalies.append(
            "security scan manifest lacks files_scanned/files_in_scope; "
            "coverage unknown")
    elif scanned != in_scope:
        anomalies.append(
            f"security scan coverage mismatch: {scanned}/{in_scope} "
            "files scanned; unscanned or double-counted files are "
            "not evidence of cleanliness")
    return {
        "manifest_present": True,
        "scope": manifest.get("scope"),
        "files_scanned": scanned,
        "files_in_scope": in_scope,
        "coverage_rate": rate(scanned, in_scope)
        if scanned is not None and in_scope else None,
        "exclusions": exclusions,
        "manifest_release": manifest_release,
        "expected_release": expected_release,
        "stale": manifest_release != expected_release,
        "commit_shas": commit_shas,
        "scanned_at": manifest.get("scanned_at"),
        "dataset_file_count_recomputed": dataset_recomputed,
        "dataset_file_count_declared": declared_dataset,
        "supporting_evidence": supporting,
        "exclusions_in_scope_admissions": admissions,
        "exclusions_declared_count_total": declared_excluded,
        "declared_findings_counts": {
            key: value for key, (_raw, value)
            in declared_findings.items()},
        "_declared_findings_raw": declared_findings,
        "external_anchor_status": anchor_status,
    }


def audit_security(release_dir):
    """Audit ``<release_dir>/security`` and return a result dict.

    PASS means: the findings dataset is present and readable (an
    explicit empty dataset is valid evidence of no findings), ids are
    unique, severity/status values are recognised, no finding is
    open, and the scan manifest shows complete coverage of its stated
    scope. Zero findings within a partial scan is not a PASS.
    """
    release_dir = Path(release_dir)
    records, missing, anomalies = load_domain(
        release_dir, "security", ("findings", "finding", "security"))

    ids = []
    by_severity, by_status = Counter(), Counter()
    open_count = open_critical_high = 0
    # H5209: a duplicate reference is checked against the whole
    # dataset, so collect id -> normalised status first.
    status_by_folded_id = {}
    for record in records:
        known_id = field(record, "id", "finding_id", "name", "title")
        if known_id is not None:
            status_by_folded_id.setdefault(
                fold_id(known_id),
                str(field(record, "status", "state",
                          default="")).strip().lower())
    for index, record in enumerate(records):
        finding_id = field(record, "id", "finding_id", "name", "title")
        if finding_id is None:
            anomalies.append(f"security finding #{index} has no id/title")
            finding_id = f"#{index}"
        else:
            ids.append(str(finding_id))
            if any(ord(ch) < 32 or ord(ch) == 127
                   for ch in str(finding_id)):
                # H5210: newline + fake heading inside an id is
                # report injection, not auditable evidence.
                anomalies.append(
                    "security finding id contains control "
                    f"character(s): {str(finding_id)!r}; "
                    "newline/heading injection in an id is not "
                    "auditable evidence")
            elif has_format_chars(finding_id):
                # H6209: zero-width/format characters are invisible
                # in every renderer; an id carrying one masquerades
                # as the same id without it.
                anomalies.append(
                    "security finding id contains invisible "
                    f"format character(s): {str(finding_id)!r}; "
                    "zero-width characters in an id are not "
                    "auditable evidence")

        severity_raw = field(record, "severity", "level", default="")
        severity = str(severity_raw).strip().lower()
        if severity not in SEVERITIES:
            anomalies.append(
                f"finding {finding_id} has unrecognised severity: "
                f"{severity_raw!r}")
            severity = "unknown"
        by_severity[severity] += 1

        # H8-107: the evidence reference must be auditable --
        # a file path traversing outside the tree
        # (../../etc/passwd) or a negative/non-integer line
        # points at nothing a reader can verify. Free-text
        # locations ("di luar 3 repo", r9) and line 0
        # (file-level finding) remain valid.
        file_raw = field(record, "file", "path", "location",
                         "evidence_file")
        if file_raw is not None and str(file_raw).strip():
            escaping = _exclusion_path_escapes(str(file_raw))
            if escaping is not None:
                anomalies.append(
                    f"finding {finding_id} file reference is "
                    f"absolute or traverses outside the tree: "
                    f"{file_raw!r}; evidence reference is not "
                    "auditable")
        line_raw = field(record, "line", "line_number",
                         "evidence_line")
        if line_raw is not None and str(line_raw).strip() \
                and str(line_raw).strip().lower() != "unknown":
            line_number = parse_number(line_raw)
            if line_number is None \
                    or not 0 <= line_number < 10 ** 15 \
                    or line_number != int(line_number):
                anomalies.append(
                    f"finding {finding_id} line reference is "
                    f"not a non-negative integer: {line_raw!r}; "
                    "evidence reference is not auditable")

        status_raw = field(record, "status", "state", default="")
        status = str(status_raw).strip().lower()
        if status in WONTFIX and severity in ("critical", "high"):
            # H4209: wontfix does not close a critical/high finding.
            by_status["open"] += 1
            open_count += 1
            open_critical_high += 1
            anomalies.append(
                f"finding {finding_id} is wontfix (severity: "
                f"{severity}); wontfix is not closure for "
                "critical/high findings")
        elif status in OPEN:
            by_status["open"] += 1
            open_count += 1
            if severity in ("critical", "high"):
                open_critical_high += 1
            anomalies.append(
                f"finding {finding_id} is open (severity: {severity})")
        elif status in DUPLICATE_STATUSES:
            # H5209: duplicate without a reference to a canonical
            # (non-duplicate) finding in the same dataset is an
            # unverifiable closure claim; it stays open.
            reference = field(record, *DUPLICATE_REF_FIELDS)
            target_status = status_by_folded_id.get(
                fold_id(reference)) if reference is not None else None
            if reference is None or \
                    fold_id(reference) == fold_id(finding_id) or \
                    target_status is None or \
                    target_status in DUPLICATE_STATUSES:
                by_status["open"] += 1
                open_count += 1
                if severity in ("critical", "high"):
                    open_critical_high += 1
                anomalies.append(
                    f"finding {finding_id} is duplicate (severity: "
                    f"{severity}) without a valid duplicate_of "
                    f"reference to another finding: {reference!r}; "
                    "unreferenced duplicate is not closure")
            else:
                by_status["closed"] += 1
        elif status in CLOSED:
            by_status["closed"] += 1
        else:
            by_status["unknown"] += 1
            anomalies.append(
                f"finding {finding_id} has unrecognised status: "
                f"{status_raw!r}")

    duplicate_ids = sorted(i for i, c in Counter(ids).items() if c > 1)
    for finding_id in duplicate_ids:
        anomalies.append(f"duplicate security finding id: {finding_id}")
    # H5208: F1/f1 are one identity to case-insensitive readers.
    variant_id_groups = case_variant_groups(ids)
    for variants in variant_id_groups:
        anomalies.append(
            "case-variant/whitespace-variant duplicate security "
            "finding id: "
            + ", ".join(repr(v) for v in variants)
            + "; ids differing only by case/whitespace are "
            "ambiguous evidence")

    coverage = _scan_coverage(release_dir, anomalies)
    declared_findings = coverage.pop("_declared_findings_raw", {})
    recomputed_findings = {
        "findings_open": open_count, "open_findings": open_count,
        "findings_total": len(records),
        "total_findings": len(records),
        "findings_count": len(records),
        "findings_closed": by_status.get("closed", 0),
        "closed_findings": by_status.get("closed", 0),
        "unresolved_findings": open_count,
        "findings_unresolved": open_count,
        "unresolved_count": open_count,
    }
    for key, (raw_key, raw_value) in declared_findings.items():
        declared = parse_count(raw_value)
        if declared is None:
            anomalies.append(
                f"security scan manifest {raw_key} is not a "
                f"valid count: {raw_value!r}; malformed shadow "
                "findings claim")
        elif declared != recomputed_findings[key]:
            anomalies.append(
                f"security scan manifest {raw_key}={declared} "
                f"contradicts the recomputed "
                f"{recomputed_findings[key]} from the findings "
                "dataset; shadow findings claim must not ride "
                "on the audited records")
    metrics = {
        "findings_count": len(records),
        "by_severity": dict(sorted(by_severity.items())),
        "by_status": dict(sorted(by_status.items())),
        "open_count": open_count,
        "open_critical_high_count": open_critical_high,
        "duplicate_id_count": len(duplicate_ids)
        + len(variant_id_groups),
        "scan_coverage": coverage,
    }
    passed = not missing and not anomalies
    return result(passed, metrics, missing, anomalies)
