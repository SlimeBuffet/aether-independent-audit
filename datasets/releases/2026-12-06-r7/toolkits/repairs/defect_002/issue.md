# Issue

Toolkit: rate-limit algorithm lab (anonymous ID in inventory; original name only in mapping_private.json).
Independent sample re-grade score: **78/100, gate FAIL (small fix)**.

Recorded finding: `--limit 0` crashed with an unhandled `ZeroDivisionError` traceback, exit 1 - exactly the edge-case failure the toolkit standard names. The 6-algorithm lab itself was verified correct (boundary burst: fixed-window admits 200 = 2x limit; token-bucket/GCRA/sliding admit exactly 100). Bundled tests (2/2) did not cover zero limits.
