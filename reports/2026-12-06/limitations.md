# Known limitations — release 2026-12-06

- Human intervention, retry count, and autonomous flag were not recorded per mission; autonomous success rate is null, not zero and not claimed.
- Verified success uses recorded mentions of independent verification/re-grade/verifier PASS in mission notes; it is a text-derived proxy, not blind re-verification.
- 1 mission was still running at snapshot; it stays in the denominator as unknown.
- Acceptance criteria were not pre-registered per mission in the source queue.
- Skill re-grades: 69 events / 61 unique skills reconstructed from mission reports; 3 of the claimed 64 new skills have no recorded re-grade found. Blind status mostly unknown (54/69); not assumed.
- Toolkit tests are aggregate recorded totals (102/102 wave total etc.), not per-case logs; coverage not recorded. Two repaired toolkits have retest evidence (13/13, 7/7) but no post-repair re-grade score recorded.
- Graph validated-edge rate is a confidence-label proxy (EXTRACTED vs INFERRED), not independent relation validation. 4 orphan nodes exist.
- Security scan: 14 of 16 package files scanned, 0 findings; deny-term list is private so the scan is not fully reproducible publicly. Zero findings is not zero risk.
- Anonymous public datasets prove arithmetic consistency and export integrity, not that underlying work succeeded (evidence level E2, not E3).
