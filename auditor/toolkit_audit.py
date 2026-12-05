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
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:
    from ._common import field, load_domain, parse_count, rate, result
except ImportError:  # pragma: no cover
    from _common import field, load_domain, parse_count, rate, result

PASSED = {"pass", "passed", "ok", "success", "succeeded", "green"}
FAILED = {"fail", "failed", "error", "failure", "red"}
SKIPPED = {"skip", "skipped", "ignored", "xfail"}
NOT_RUN = {"not_run", "not run", "not-run", "notrun"}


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
    for index, toolkit in enumerate(toolkits):
        toolkit_id = field(toolkit, "id", "toolkit_id", "name", "toolkit")
        if toolkit_id is None:
            anomalies.append(f"toolkit record #{index} has no id/name")
        else:
            toolkit_ids.append(str(toolkit_id))
    duplicate_ids = sorted(i for i, c in Counter(toolkit_ids).items() if c > 1)
    for toolkit_id in duplicate_ids:
        anomalies.append(f"duplicate toolkit id: {toolkit_id}")
    known_ids = set(toolkit_ids)

    passed = failed = skipped = not_run = unknown = 0
    per_toolkit = {}
    aggregate_sources = []
    for index, test in enumerate(tests):
        if str(test.get("granularity", "")).strip().lower() == "aggregate":
            run = parse_count(test.get("tests_run"))
            ok = parse_count(test.get("tests_passed"))
            if run is None or ok is None or ok > run:
                anomalies.append(
                    f"aggregate test row #{index} has invalid counts: "
                    f"tests_run={test.get('tests_run')!r} "
                    f"tests_passed={test.get('tests_passed')!r}")
                continue
            aggregate_sources.append({
                "scope": test.get("scope"),
                "source": test.get("source"),
                "tests_run": run,
                "tests_passed": ok,
                "tests_failed": run - ok,
                "pass_rate": rate(ok, run),
            })
            continue
        toolkit_id = field(test, "toolkit_id", "toolkit", "id", "name")
        status = field(test, "status", "result", "outcome")
        label = field(test, "test", "test_name", "case", default=f"#{index}")
        if toolkit_id is None or str(toolkit_id) not in known_ids:
            anomalies.append(
                f"test result {label!r} references unknown toolkit: "
                f"{toolkit_id!r}")
            continue
        toolkit_id = str(toolkit_id)
        bucket = per_toolkit.setdefault(toolkit_id, _bucket())
        normalised = str(status).strip().lower() if status is not None else ""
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
        if total == 0:
            bucket["evidence_status"] = "UNKNOWN_NO_EVIDENCE"
            without_evidence.append(toolkit_id)
        elif bucket["failed"]:
            bucket["evidence_status"] = "FAIL"
        elif bucket["not_run"] or bucket["unknown"] or not bucket["passed"]:
            # Invariant: not_run > 0 => evidence_status != PASS.
            bucket["evidence_status"] = "PARTIAL"
        else:
            bucket["evidence_status"] = "PASS"
    if without_evidence and not test_missing:
        anomalies.append(
            f"{len(without_evidence)} toolkits have no per-case test "
            "evidence (UNKNOWN_NO_EVIDENCE, not PASS): "
            + ", ".join(without_evidence))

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
        "aggregate_warning": (
            "aggregate scopes may overlap; counts are reported per "
            "source and must not be summed into a unique-test total"),
        "toolkits_with_per_case_evidence": (
            len(known_ids) - len(without_evidence)),
        "toolkits_without_per_case_evidence": without_evidence,
        "duplicate_id_count": len(duplicate_ids),
        "per_toolkit": dict(sorted(per_toolkit.items())),
    }
    passed_audit = not missing and not anomalies and bool(toolkits)
    if not toolkits and not missing:
        anomalies.append("toolkits dataset contains no records")
        passed_audit = False
    return result(passed_audit, metrics, missing, anomalies)
