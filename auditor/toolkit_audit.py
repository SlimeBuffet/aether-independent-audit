"""Toolkit test audit: per-case pass rate recomputed from released
test results; aggregate rows reported separately, never summed.

Release 2026-12-06-r2 (external evaluation): aggregate test rows from
different scopes may overlap, so they are listed per source and never
added into a unique-test total. A toolkit with no per-case evidence
is ``UNKNOWN_NO_EVIDENCE`` and an unresolved anomaly — never an empty
bucket that silently passes.

Release 2026-12-06-r6 (external evaluation P0): ``NOT_RUN`` is an
explicit status, counted globally and per toolkit. Invariant:
``not_run > 0`` implies ``evidence_status != "PASS"`` (it is
``PARTIAL`` unless a failure already makes it ``FAIL``), and the
overall audit FAILs while required cases remain not run.
``executed_case_pass_rate`` (passed / executed) and
``completion_rate`` (executed / all per-case rows) are reported
separately so a 100% executed rate cannot hide unexecuted cases;
the legacy ``pass_rate`` field keeps the executed-rate meaning.

Blind holdout BLIND-HOLDOUT-002 (H2601-H2605, H2608): aggregate rows
cannot hide unexecuted cases either -- an aggregate row declaring
``not_run > 0`` (or status NOT_RUN) FAILs, and an empty 0/0 aggregate
row is not evidence. A toolkit whose cases are all SKIPPED has no
executed evidence and FAILs (PARTIAL per toolkit, never overall
PASS); a skipped majority (``skipped > executed``) is likewise
PARTIAL/FAIL, so low completion cannot PASS on a minority of passes.
Blind holdout BLIND-HOLDOUT-003 (H3603): duplicate per-case rows
(same toolkit + same case identity, or an exactly repeated row with
no case identity) are anomalies -- copying one PASS row ten times
must not inflate ``passed``. Re-runs belong in separate releases or
under distinct case ids, not as silent duplicates in one dataset.

Blind holdout BLIND-HOLDOUT-005 (H5606/H5607): case identity folds
case/whitespace (``test-a``/`` test-a`` is one case, not two PASS
rows). An aggregate row must identify its scope (missing/empty/
"unknown" scope, or a ``toolkit_id`` naming no known toolkit, is an
anomaly) and its counts must be corroborated by the per-case
evidence in the same dataset: ``tests_run``/``tests_passed`` may
not exceed the per-case rows (for the named toolkit, or overall)
that supposedly back them. An unattributable 100/100 aggregate
beside a handful of per-case rows is an unverifiable claim, and
aggregate rows never create evidence of their own.

Blind holdout BLIND-HOLDOUT-008 (H8-103/H8-104): inventory shadow
fields reconcile against per-case evidence -- a toolkit declaring
``has_tests=false`` or ``test_count_disk=0`` beside PASS rows
contradicts itself, and a per-case row whose ``actual`` outcome
token (``FAIL``) contradicts its ``status`` (``PASS``) is an
anomaly, never a passed case on the convenient field.

A NOT_RUN row for an unknown toolkit is still counted in
``per_case.not_run`` -- unknown ownership must not hide it. Duplicate
JSON keys in test results are rejected by the shared strict loader.

Blind holdout BLIND-HOLDOUT-006 (H6604/H6605): aggregate rows cannot
disguise themselves by relabelling. ``granularity`` synonyms
(``aggregated``, ``summary``, ``rollup`` ...) are aggregate, an
unrecognised granularity value is an anomaly, and any row carrying
the aggregate count fields ``tests_run``/``tests_passed`` (aggregate
fields per the data dictionary) is audited as an aggregate row
whatever its label -- a 100/100 row must not count as one passed
case. An aggregate whose scope names known toolkit(s) other than
its ``toolkit_id`` disagrees with itself and FAILs; a scope naming
exactly one known toolkit bounds the aggregate by that toolkit's
per-case evidence even without ``toolkit_id``.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

try:
    from ._common import (case_variant_groups, control_id_anomaly,
                          field, fold_id, load_domain,
                          normalize_key_name, parse_bool,
                          parse_count, rate, result)
except ImportError:  # pragma: no cover
    from _common import (case_variant_groups, control_id_anomaly,
                         field, fold_id, load_domain,
                         normalize_key_name, parse_bool,
                         parse_count, rate, result)

PASSED = {"pass", "passed", "ok", "success", "succeeded", "green"}
FAILED = {"fail", "failed", "error", "failure", "red"}
SKIPPED = {"skip", "skipped", "ignored", "xfail"}
NOT_RUN = {"not_run", "not run", "not-run", "notrun"}
# H6604: granularity vocabulary. Anything outside both sets is an
# unrecognised label, never a silent per-case row.
AGGREGATE_GRANULARITIES = {
    "aggregate", "aggregated", "aggregation", "summary",
    "summarised", "summarized", "rollup", "roll_up", "total",
    "totals", "combined", "overall", "suite", "suite_total"}
PER_CASE_GRANULARITIES = {
    "", "case", "per_case", "percase", "individual", "test_case",
    "single", "per_test", "test"}


def _bucket():
    return {"passed": 0, "failed": 0, "skipped": 0,
            "not_run": 0, "unknown": 0}


def audit_toolkits(release_dir):
    """Audit ``<release_dir>/toolkits`` and return a result dict.

    PASS means: the toolkit dataset and its test results are present
    and readable, toolkit ids are unique, every per-case test result
    names a known toolkit with a recognised status, every toolkit has
    per-case evidence, and no per-case test failed, errored, or
    remained NOT_RUN (not_run > 0 => PARTIAL per toolkit, FAIL
    overall — never PASS).
    Aggregate rows are reported per source; they do not create
    per-toolkit evidence and are never summed across scopes.
    """
    release_dir = Path(release_dir)
    toolkits, missing, anomalies = load_domain(
        release_dir, "toolkits", ("toolkits", "toolkit", "inventory"))
    tests, test_missing, test_errors = load_domain(
        release_dir, "toolkits",
        ("test_results", "tests", "test-results", "results"))
    missing = missing + test_missing
    anomalies = list(anomalies) + list(test_errors)

    toolkit_ids = []
    # H8-103: inventory declarations reconciled later against
    # the per-case evidence for the same toolkit.
    inventory_declarations = {}
    for index, toolkit in enumerate(toolkits):
        toolkit_id = field(toolkit, "id", "toolkit_id", "name", "toolkit")
        if toolkit_id is None:
            anomalies.append(f"toolkit record #{index} has no id/name")
        else:
            toolkit_ids.append(str(toolkit_id))
            inventory_declarations[str(toolkit_id)] = (
                parse_bool(field(toolkit, "has_tests",
                                 "has_test", "tests_present")),
                parse_count(field(
                    toolkit, "test_count_disk", "tests_on_disk",
                    "disk_test_count", "test_files")))
            # H7-602: newline+heading in a toolkit id is report
            # injection, like graph/security ids.
            control = control_id_anomaly("toolkit", toolkit_id)
            if control:
                anomalies.append(control)
    duplicate_ids = sorted(i for i, c in Counter(toolkit_ids).items() if c > 1)
    for toolkit_id in duplicate_ids:
        anomalies.append(f"duplicate toolkit id: {toolkit_id}")
    # H4605: TK1/tk1 are one identity to case-insensitive readers.
    case_variant_ids = case_variant_groups(toolkit_ids)
    for variants in case_variant_ids:
        anomalies.append(
            "case-variant duplicate toolkit id: "
            + ", ".join(variants)
            + "; ids differing only by case are ambiguous evidence")
    known_ids = set(toolkit_ids)

    passed = failed = skipped = not_run = unknown = 0
    seen_case_keys = Counter()
    duplicate_case_rows = 0
    aggregate_not_run = 0
    per_toolkit = {}
    aggregate_sources = []
    aggregate_rows = []
    for index, test in enumerate(tests):
        granularity = str(field(test, "granularity", default="")
                          or "").strip().lower() \
            .replace(" ", "_").replace("-", "_")
        normalised_keys = {normalize_key_name(k): v
                           for k, v in test.items()}
        # H6604: tests_run/tests_passed are aggregate-record
        # fields; a row carrying them is an aggregate claim
        # whatever granularity label it wears ("aggregated", or
        # even "case"). Counting it as one passed case would let
        # a 100/100 claim ride on a handful of per-case rows.
        # H7-108: ANY aggregate count field (tests_run alone,
        # without tests_passed, camelCase included) makes the row
        # an aggregate claim; requiring both fields let a
        # granularity=case row carrying tests_run=100 count as
        # one passed case.
        aggregate_shaped = any(
            key in normalised_keys for key in (
                "tests_run", "tests_passed", "tests_failed",
                "tests_skipped", "tests_total", "total_tests"))
        if granularity in AGGREGATE_GRANULARITIES or \
                aggregate_shaped:
            if aggregate_shaped and \
                    granularity not in AGGREGATE_GRANULARITIES:
                anomalies.append(
                    f"test result row #{index} carries aggregate "
                    "counts (tests_run/tests_passed) but "
                    "granularity="
                    f"{test.get('granularity')!r}; aggregate rows "
                    "must be labelled aggregate, not disguised as "
                    "per-case rows")
            run = parse_count(normalised_keys.get("tests_run"))
            ok = parse_count(normalised_keys.get("tests_passed"))
            if run is None or ok is None or ok > run:
                anomalies.append(
                    f"aggregate test row #{index} has invalid counts: "
                    f"tests_run={normalised_keys.get('tests_run')!r} "
                    "tests_passed="
                    f"{normalised_keys.get('tests_passed')!r}; "
                    "aggregate row disguised as a per-case row "
                    "is not per-case evidence")
                continue
            # H5607: an aggregate claim must say what it covers.
            scope_raw = test.get("scope")
            scope_text = str(scope_raw).strip() \
                if scope_raw is not None else ""
            if not scope_text or scope_text.lower() in (
                    "unknown", "tak dikenal", "tidak dikenal",
                    "n/a", "none", "-"):
                anomalies.append(
                    f"aggregate test row #{index} has no identified "
                    f"scope: {scope_raw!r}; an unattributable "
                    "aggregate claim is not evidence")
            toolkit_ref = field(test, "toolkit_id", "toolkit")
            if toolkit_ref is not None and \
                    str(toolkit_ref) not in known_ids:
                anomalies.append(
                    f"aggregate test row #{index} references "
                    f"unknown toolkit: {toolkit_ref!r}")
            # H6605: scope and toolkit_id must agree about whose
            # aggregate this is. A scope naming known toolkit(s)
            # other than (or besides) toolkit_id is a
            # self-contradictory attribution, even when the
            # counts fit the toolkit_id bound.
            scope_named = sorted(
                tid for tid in known_ids
                if re.search(r"(?<![\w-])" + re.escape(tid) +
                             r"(?![\w-])", scope_text,
                             re.IGNORECASE))
            if toolkit_ref is not None and scope_named and \
                    scope_named != [str(toolkit_ref)]:
                anomalies.append(
                    f"aggregate test row #{index} scope "
                    f"{scope_text!r} names toolkit(s) "
                    f"{scope_named} but toolkit_id="
                    f"{toolkit_ref!r}; scope and toolkit_id "
                    "disagree about the aggregate's owner")
            aggregate_rows.append({
                "index": index, "scope": scope_text,
                "scope_named": scope_named,
                "toolkit_ref": (str(toolkit_ref)
                                if toolkit_ref is not None else None),
                "tests_run": run, "tests_passed": ok})
            # H2601: an aggregate row's own not_run declaration is
            # honoured; 10/10 passed must not hide not_run=5.
            agg_not_run = 0
            agg_not_run_raw = field(
                test, "not_run", "tests_not_run", "not_run_count")
            if agg_not_run_raw is not None:
                parsed = parse_count(agg_not_run_raw)
                if parsed is None:
                    anomalies.append(
                        f"aggregate test row #{index} has invalid "
                        f"not_run count: {agg_not_run_raw!r}")
                else:
                    agg_not_run = parsed
            agg_status = field(test, "status", "result", "outcome")
            if str(agg_status).strip().lower() in NOT_RUN \
                    and not agg_not_run:
                agg_not_run = 1
            if agg_not_run:
                aggregate_not_run += agg_not_run
                anomalies.append(
                    f"aggregate test row #{index} declares "
                    f"not_run={agg_not_run} alongside "
                    f"tests_passed={ok}/{run}; aggregate counts do "
                    "not hide not-run cases (not PASS)")
            # H2605: an empty aggregate row is not evidence.
            if run == 0:
                anomalies.append(
                    f"aggregate test row #{index} is empty "
                    "(tests_run=0/tests_passed=0); an aggregate row "
                    "with no executed tests is not evidence")
            aggregate_sources.append({
                "scope": test.get("scope"),
                "source": test.get("source"),
                "tests_run": run,
                "tests_passed": ok,
                "tests_failed": run - ok,
                "not_run": agg_not_run,
                "pass_rate": rate(ok, run),
            })
            continue
        if granularity not in PER_CASE_GRANULARITIES:
            anomalies.append(
                f"test result row #{index} has unrecognised "
                f"granularity: {test.get('granularity')!r}; row "
                "classification must not be guessed")
        toolkit_id = field(test, "toolkit_id", "toolkit", "id", "name")
        status = field(test, "status", "result", "outcome")
        label = field(test, "test", "test_name", "case", default=f"#{index}")
        normalised = str(status).strip().lower() if status is not None else ""
        if toolkit_id is None or str(toolkit_id) not in known_ids:
            # H2604: unknown ownership must not hide a NOT_RUN case
            # from the r6 metric; count it globally (no per-toolkit
            # bucket is invented for an unknown id).
            if normalised in NOT_RUN:
                not_run += 1
                anomalies.append(
                    f"test result {label!r} references unknown "
                    f"toolkit: {toolkit_id!r} with status NOT_RUN; "
                    "counted in per_case.not_run (not PASS)")
            else:
                anomalies.append(
                    f"test result {label!r} references unknown "
                    f"toolkit: {toolkit_id!r}")
            continue
        toolkit_id = str(toolkit_id)
        # H3603: one case identity, one row. Case identity comes
        # from an explicit case id/label; rows without one are
        # identified by their exact content.
        case_identity = field(test, "test_case_id", "case_id",
                              "test", "test_name", "case")
        if case_identity is not None:
            # H5606: "test-a" and " test-a" are one case identity.
            case_key = (fold_id(toolkit_id), fold_id(case_identity))
        else:
            case_key = (fold_id(toolkit_id), json.dumps(
                {str(k): (fold_id(v) if isinstance(v, str) else v)
                 for k, v in test.items()},
                sort_keys=True, default=str))
        seen_case_keys[case_key] += 1
        if seen_case_keys[case_key] > 1:
            duplicate_case_rows += 1
            anomalies.append(
                f"duplicate test result row for toolkit "
                f"{toolkit_id} case {label!r} (occurrence "
                f"#{seen_case_keys[case_key]}); duplicated rows "
                "must not inflate passed/total counts")
        bucket = per_toolkit.setdefault(toolkit_id, _bucket())
        # H8-104: status=PASS beside actual=FAIL (expected=PASS)
        # is a self-contradicting row; the convenient field must
        # not win. Only exact outcome tokens count -- free-form
        # actual outputs ("21.0", "[1, true]") are values, not
        # status claims.
        actual_raw = field(test, "actual", "actual_result",
                           "actual_outcome")
        actual_token = str(actual_raw).strip().lower() \
            if actual_raw is not None else ""
        expected_raw = field(test, "expected", "expected_result",
                             "expected_outcome")
        expected_token = str(expected_raw).strip().lower() \
            if expected_raw is not None else ""
        if (actual_token in FAILED and normalised in PASSED) or \
                (actual_token in PASSED and normalised in FAILED) or \
                (expected_token in PASSED
                 and actual_token in FAILED
                 and normalised not in FAILED):
            anomalies.append(
                f"toolkit {toolkit_id} test {label!r} status "
                f"{status!r} contradicted by actual="
                f"{actual_raw!r} (expected={expected_raw!r}); "
                "status vs actual contradiction is not passed "
                "evidence")
        if normalised in PASSED:
            passed += 1
            bucket["passed"] += 1
        elif normalised in FAILED:
            failed += 1
            bucket["failed"] += 1
            anomalies.append(
                f"toolkit {toolkit_id} test {label!r} status: {status}")
        elif normalised in SKIPPED:
            skipped += 1
            bucket["skipped"] += 1
        elif normalised in NOT_RUN:
            not_run += 1
            bucket["not_run"] += 1
            anomalies.append(
                f"toolkit {toolkit_id} test {label!r} status: NOT_RUN "
                "(required case not executed; toolkit is PARTIAL, "
                "not PASS)")
        else:
            unknown += 1
            bucket["unknown"] += 1
            anomalies.append(
                f"toolkit {toolkit_id} test {label!r} has unrecognised "
                f"status: {status!r}")

    without_evidence = []
    for toolkit_id in sorted(known_ids):
        bucket = per_toolkit.setdefault(toolkit_id, _bucket())
        executed = bucket["passed"] + bucket["failed"]
        total = (executed + bucket["skipped"] + bucket["not_run"]
                 + bucket["unknown"])
        bucket["total_cases"] = total
        bucket["executed_cases"] = executed
        bucket["executed_case_pass_rate"] = rate(
            bucket["passed"], executed)
        bucket["completion_rate"] = rate(executed, total)
        # Legacy field: executed-case pass rate (see module docstring).
        bucket["pass_rate"] = bucket["executed_case_pass_rate"]
        # H8-103: has_tests=false / test_count_disk=0 beside
        # per-case rows is an inventory contradicting its own
        # evidence. (test_count_disk below the per-case count is
        # not flagged: disk counts bundled files, per-case rows
        # may include added regression cases, as in r9.)
        has_tests, test_count_disk = inventory_declarations.get(
            toolkit_id, (None, None))
        if total and has_tests is False:
            anomalies.append(
                f"toolkit {toolkit_id} inventory declares "
                f"has_tests=false but {total} per-case test "
                "row(s) are recorded; inventory contradicts "
                "its test evidence")
        if total and test_count_disk == 0:
            anomalies.append(
                f"toolkit {toolkit_id} inventory declares "
                f"test_count_disk=0 but {total} per-case test "
                "row(s) are recorded; inventory contradicts "
                "its test evidence")
        # H2602/H2603: skipped cases are unexecuted evidence.
        # All-skipped means nothing ran; a skipped majority means
        # completion is a minority. Neither may PASS overall.
        if bucket["skipped"] and executed == 0 \
                and not bucket["not_run"] and not bucket["unknown"]:
            anomalies.append(
                f"toolkit {toolkit_id} has {bucket['skipped']} "
                "SKIPPED case(s) and no executed case; PASS without "
                "execution is not evidence (PARTIAL, not PASS)")
        elif bucket["skipped"] >= executed > 0:
            # H7-109: 1 PASS + 1 SKIPPED (completion 50%) is not
            # a PASS either; skipped equalling executed is the
            # same minority-completion claim as a skipped
            # majority, one case earlier.
            anomalies.append(
                f"toolkit {toolkit_id} skipped majority/equality: "
                f"{bucket['skipped']} skipped vs {executed} "
                f"executed (completion_rate="
                f"{bucket['completion_rate']}); low completion is "
                "PARTIAL, not PASS")
        if total == 0:
            bucket["evidence_status"] = "UNKNOWN_NO_EVIDENCE"
            without_evidence.append(toolkit_id)
        elif bucket["failed"]:
            bucket["evidence_status"] = "FAIL"
        elif bucket["not_run"] or bucket["unknown"] \
                or not bucket["passed"] \
                or bucket["skipped"] >= executed:
            # Invariant: not_run > 0 => evidence_status != PASS.
            # Likewise a skipped majority (incl. all-skipped).
            bucket["evidence_status"] = "PARTIAL"
        else:
            bucket["evidence_status"] = "PASS"
    if without_evidence and not test_missing:
        anomalies.append(
            f"{len(without_evidence)} toolkits have no per-case test "
            "evidence (UNKNOWN_NO_EVIDENCE, not PASS): "
            + ", ".join(without_evidence))
    # H5607: aggregate counts must be corroborated by per-case
    # evidence in the same dataset. A scope/toolkit naming a known
    # toolkit is bounded by that toolkit's rows; any other scope
    # is bounded by all per-case rows. Beyond that, the aggregate
    # is an unverifiable claim riding on a PASS it did not earn.
    total_per_case = sum(bucket["total_cases"]
                         for bucket in per_toolkit.values())
    for aggregate in aggregate_rows:
        named = aggregate["toolkit_ref"] or aggregate["scope"]
        if named not in known_ids and \
                len(aggregate.get("scope_named") or []) == 1:
            # H6605: a scope naming exactly one known toolkit
            # bounds the aggregate by that toolkit, toolkit_id
            # or not.
            named = aggregate["scope_named"][0]
        if named in known_ids:
            bound_total = per_toolkit[named]["total_cases"]
            bound_passed = per_toolkit[named]["passed"]
            bound_label = f"toolkit {named}"
        else:
            bound_total = total_per_case
            bound_passed = passed
            bound_label = "the dataset"
        if aggregate["tests_run"] > bound_total or \
                aggregate["tests_passed"] > bound_passed:
            anomalies.append(
                f"aggregate test row #{aggregate['index']} "
                f"(scope {aggregate['scope']!r}) claims "
                f"tests_passed={aggregate['tests_passed']}/"
                f"tests_run={aggregate['tests_run']}, exceeding "
                f"the per-case evidence for {bound_label} "
                f"({bound_passed} passed of {bound_total} cases); "
                "an aggregate beyond its per-case corroboration "
                "is unverifiable and must not PASS")

    metrics = {
        "toolkit_count": len(toolkits),
        "test_result_rows": len(tests),
        "per_case": {
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "not_run": not_run,
            "unknown": unknown,
            "total_cases": passed + failed + skipped + not_run + unknown,
            "executed_cases": passed + failed,
            "executed_case_pass_rate": rate(passed, passed + failed),
            "completion_rate": rate(
                passed + failed,
                passed + failed + skipped + not_run + unknown),
            "pass_rate": rate(passed, passed + failed),
        },
        "aggregate_sources": aggregate_sources,
        "aggregate_not_run": aggregate_not_run,
        "aggregate_warning": (
            "aggregate scopes may overlap; counts are reported per "
            "source and must not be summed into a unique-test total"),
        "toolkits_with_per_case_evidence": (
            len(known_ids) - len(without_evidence)),
        "toolkits_without_per_case_evidence": without_evidence,
        "duplicate_id_count": len(duplicate_ids) + len(case_variant_ids),
        "duplicate_case_row_count": duplicate_case_rows,
        "per_toolkit": dict(sorted(per_toolkit.items())),
    }
    passed_audit = not missing and not anomalies and bool(toolkits)
    if not toolkits and not missing:
        anomalies.append("toolkits dataset contains no records")
        passed_audit = False
    return result(passed_audit, metrics, missing, anomalies)
