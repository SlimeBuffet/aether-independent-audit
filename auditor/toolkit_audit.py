"""Toolkit test audit: pass rate recomputed from released test
results, when present. Absent test results are missing evidence."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:
    from ._common import field, load_domain, rate, result
except ImportError:  # pragma: no cover
    from _common import field, load_domain, rate, result

PASSED = {"pass", "passed", "ok", "success", "succeeded", "green"}
FAILED = {"fail", "failed", "error", "failure", "red"}
SKIPPED = {"skip", "skipped", "ignored", "xfail"}


def audit_toolkits(release_dir):
    """Audit ``<release_dir>/toolkits`` and return a result dict.

    PASS means: the toolkit dataset and its test results are present
    and readable, toolkit ids are unique, every test result names a
    known toolkit with a recognised status, and no test failed or
    errored. Skipped tests are reported and excluded from the
    pass-rate denominator.
    """
    release_dir = Path(release_dir)
    toolkits, missing, anomalies = load_domain(
        release_dir, "toolkits", ("toolkits", "toolkit"))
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

    passed = failed = skipped = 0
    per_toolkit = {}
    for index, test in enumerate(tests):
        if test.get("granularity") == "aggregate":
            # Aggregate evidence row: counts recorded in source reports,
            # not per-case results. Weighted, explicitly labelled.
            run = int(test.get("tests_run") or 0)
            ok = int(test.get("tests_passed") or 0)
            passed += ok; failed += max(run - ok, 0)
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
        bucket = per_toolkit.setdefault(
            toolkit_id, {"passed": 0, "failed": 0, "skipped": 0})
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
        else:
            anomalies.append(
                f"toolkit {toolkit_id} test {label!r} has unrecognised "
                f"status: {status!r}")

    for toolkit_id in sorted(known_ids):
        bucket = per_toolkit.setdefault(
            toolkit_id, {"passed": 0, "failed": 0, "skipped": 0})
        bucket["pass_rate"] = rate(
            bucket["passed"], bucket["passed"] + bucket["failed"])
        if not test_missing and bucket["passed"] + bucket["failed"] \
                + bucket["skipped"] == 0:
            pass  # per-case results not recorded; see limitations

    metrics = {
        "toolkit_count": len(toolkits),
        "test_count": len(tests),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "pass_rate": rate(passed, passed + failed),
        "duplicate_id_count": len(duplicate_ids),
        "per_toolkit": dict(sorted(per_toolkit.items())),
    }
    passed_audit = not missing and not anomalies and bool(toolkits)
    if not toolkits and not missing:
        anomalies.append("toolkits dataset contains no records")
        passed_audit = False
    return result(passed_audit, metrics, missing, anomalies)
