# Changelog

## 2026-12-06-r10

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r9 tidak diubah. Dataset dibawa dari r9 dan dinyatakan
eksplisit di `RELEASE_NOTES.md` r10.

- Holdout 008 + kalibrasi gold: status jangkar eksternal TIDAK ADA —
  manifest scan tanpa `external_anchor` dan provenance tanpa
  `anchor.json` FAIL disengaja. Auditor r10: Evidence integrity
  FAIL, 27 anomali.
- Ringkasan Blind Holdout 008 (11/60 = 18,3% awal, FP 0/12; mutasi
  auditor 0/10, injeksi brief 0/10); rerun
  KNOWN_HOLDOUT_REGRESSION_RESULT 60/60, bukan generalisasi
  (`quality/holdout_008_summary.json`).
- Kalibrasi gold 001: agreement 48/48 ICC 0,998, accuracy MAE
  3,3–3,5 bias +1,6–1,9, kedua evaluator false-pass gate sama;
  agreement bukan accuracy, bukan validasi independen
  (`quality/calibration_gold_001.json`).
- Scan segar 3 repo lokal 557/557 berkas (pola generik; deny-term
  privat tidak dibuka), manifest terpin commit SHA, provenance
  SHA256SUMS 45 entri mencakup 46 berkas dataset, tanpa anchor.
- Sisa FAIL jujur: Graph (4 orphan), Toolkit (3 NOT_RUN), Mission
  (field historis), Security (12 terbuka + tanpa jangkar), Evidence
  (tanpa anchor.json); 27 anomali. M0, plafon 94, HOLD, E2.

## 2026-12-06-r9

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r8 tidak diubah. Dataset dibawa dari r8 dan dinyatakan
eksplisit di `RELEASE_NOTES.md` r9.

- Selesaikan Holdout 007 + rilis konsisten (evaluator P0): status
  jangkar eksternal TIDAK ADA — manifest scan tanpa
  `external_anchor` dan provenance tanpa `anchor.json` FAIL
  disengaja. Auditor r9: Evidence integrity FAIL, 27 anomali.
- Ringkasan Blind Holdout 007 (20/60 = 33,3% awal, FP 0/12;
  manifest/provenance 0/10 terdeteksi); rerun
  KNOWN_HOLDOUT_REGRESSION_RESULT 60/60, bukan generalisasi
  (`quality/holdout_007_summary.json`).
- Scan segar 3 repo lokal 493/493 berkas (pola generik; deny-term
  privat tidak dibuka), manifest terpin commit SHA, provenance
  SHA256SUMS 43 entri mencakup 44 berkas dataset, tanpa anchor.
- Sisa FAIL jujur: Graph (4 orphan), Toolkit (3 NOT_RUN), Mission
  (field historis), Security (12 terbuka + tanpa jangkar), Evidence
  (tanpa anchor.json); 27 anomali. M0, plafon 94, HOLD, E2.

## 2026-12-06-r8

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r7 tidak diubah. Dataset dibawa dari r7 dan dinyatakan
eksplisit di `RELEASE_NOTES.md` r8.

- Baseline konsisten berikutnya (evaluator P1): status jangkar
  eksternal TIDAK ADA — manifest scan tanpa `external_anchor` dan
  provenance tanpa `anchor.json` FAIL disengaja. Auditor r8:
  Evidence integrity FAIL, 27 anomali.
- Ringkasan Blind Holdout 005 (8/60 = 13,3% awal, FP 0/12) dan 006
  (7/60 = 11,7%, FP 0/12); rerun KNOWN_HOLDOUT_REGRESSION_RESULT,
  bukan generalisasi (`quality/holdout_005_006_summary.json`).
- Kalibrasi lintas divisi v2 D02/D04/D17: kesepakatan 46/48
  selisih ≤5, MAD 1,44, ICC(2,1) 0,986 CI95 [0,975, 0,992]
  (metode di berkas), semua dimensi <85 FAIL; agreement bukan
  accuracy (`quality/calibration_cross_division_002.json`).
- Scan segar 3 repo lokal 428/428 berkas (pola generik; deny-term
  privat tidak dibuka), manifest terpin commit SHA, provenance
  SHA256SUMS 42 entri mencakup 43 berkas dataset, tanpa anchor.
- Sisa FAIL jujur: Graph (4 orphan), Toolkit (3 NOT_RUN), Mission
  (field historis), Security (12 terbuka + tanpa jangkar), Evidence
  (tanpa anchor.json); 27 anomali. M0, plafon 94, HOLD, E2.

## 2026-12-06-r7

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r6 tidak diubah. Dataset dibawa dari r6 dan dinyatakan
eksplisit di `RELEASE_NOTES.md` r7.

- Baseline konsisten (evaluator P0): pengetatan jangkar eksternal —
  manifest scan tanpa `external_anchor` dan provenance tanpa
  `anchor.json` FAIL disengaja. Auditor r7: Evidence integrity FAIL,
  27 anomali (r6 kini juga FAIL/27 di bawah auditor terbaru; snapshot
  r6 tidak dikoreksi diam-diam).
- Ringkasan Blind Holdout 003 (8/60 = 13,3% awal, FP 0/12) dan 004
  (15/60 = 25,0%, FP 1/12); rerun KNOWN_HOLDOUT_REGRESSION_RESULT,
  bukan generalisasi (`quality/holdout_003_004_summary.json`).
- Kalibrasi lintas divisi D02/D04/D17 + adjudikasi: semua dimensi
  <85 FAIL, kesepakatan per kriteria 14/48 selisih ≤5; skor belum
  comparable (`quality/calibration_cross_division_001.json`).
- Scan segar 3 repo lokal 366/366 berkas (pola generik; deny-term
  privat tidak dibuka), manifest terpin commit SHA, provenance
  SHA256SUMS 40 entri mencakup 41 berkas dataset, tanpa anchor.
- Sisa FAIL jujur: Graph (4 orphan), Toolkit (3 NOT_RUN), Mission
  (field historis), Security (12 terbuka + tanpa jangkar), Evidence
  (tanpa anchor.json); 27 anomali. M0, plafon 94, HOLD, E2.

## 2026-12-06-r6

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r5 tidak diubah. Dataset dibawa dari r5 dan dinyatakan
eksplisit di `RELEASE_NOTES.md` r6.

- Perbaikan P0 evaluator: bug NOT_RUN auditor toolkit. Status `NOT_RUN`
  eksplisit dan terhitung global + per-toolkit; invariant
  `not_run > 0 => evidence_status PARTIAL` (bukan PASS); audit
  keseluruhan FAIL selama kasus wajib belum dieksekusi.
- `executed_case_pass_rate` (281/281 = 1.0) dan `completion_rate`
  (281/284 = 0.989437) terpisah; verdict auditor konsisten
  27 PASS / 3 PARTIAL (toolkit_004/022/030). Status tak dikenal
  dihitung `unknown` dan tidak pernah PASS.
- 3 tes negatif baru (`tests/test_toolkit_audit.py`); bukti di
  `quality/not_run_fix.json`. Metrics r5 historis tidak diubah.
- Scan segar 3 repo lokal 298/298 berkas (pola secret generik;
  deny-term privat tidak dibuka), manifest r6 terpin commit SHA,
  provenance SHA256SUMS 38 entri mencakup 39 berkas dataset.
- Sisa FAIL jujur: Graph (4 orphan), Toolkit (3 NOT_RUN, S1-a
  sebagian), Mission (field historis unknown), Security (12 temuan
  terbuka S1=3/S2=6/S3=3); 25 anomali. M0, plafon 94, HOLD, E2.

## 2026-12-06-r5

Rilis bukti lokal tersanitasi (Bahasa Indonesia; tidak diterbitkan/dikirim).
Snapshot r1–r4 tidak diubah. Graph/missions/skills dibawa dari r4 tanpa
perubahan dan dinyatakan eksplisit di `RELEASE_NOTES.md` r5.

- Toolkits: bukti per kasus 284 baris = 208 awal (205 PASS, 3 NOT_RUN;
  verdict 24 PASS / 6 PARTIAL) + 76 suite bawaan baru untuk 5 toolkit yang
  sebelumnya NO_TESTS (76/76 PASS). Gabungan 281 PASS / 3 NOT_RUN, ID unik
  284/284, verdict 27 PASS / 3 PARTIAL / 0 FAIL dari 30. S1-a SEBAGIAN,
  belum tertutup (3 NOT_RUN: server lokal, jaringan/proxy pihak ketiga,
  ffmpeg/ffprobe). 7 bug ditemukan suite baru dan diperbaiki.
- Threat review independen: S0=0, S1=3, S2=6, S3=3 — semua terbuka di
  `security/findings.csv` (+2 info closed); Security evidence FAIL jujur.
  Ringkasan tersanitasi + mitigasi prompt injection (brief bot blok DATA
  terdelimitasi, tes injeksi sintetis lulus, residual dicatat).
- Scanner sanitasi diperkuat: evasi terdeteksi 18/18 (sebelum lolos 14/18),
  false positive 0/24; leetspeak + penyisipan karakter acak masih lolos;
  adopsi di generator vault belum terjadi.
- Challenge suite auditor: mutasi 14/20 (70%, 6 false-pass) menjadi 20/20
  (100%) setelah 6 tes regresi masuk suite resmi; suite auditor 57 tes.
- Auditor memvalidasi manifest scan: hitung ulang pohon dataset
  (`dataset_file_count`), jumlah per repo, daftar file bila dinyatakan;
  manifest basi/tak terpin FAIL.
- Scan segar 3 repo lokal (pola secret generik; deny-term privat tidak
  dibuka) dengan manifest r5 terpin commit SHA, cakupan/pengecualian
  dinyatakan. Provenance SHA256SUMS + manifest r5.

## 2026-12-06-r4

- Security auditor validates `manifest.release` against the audited
  release and requires per-repository `commit_shas`; a stale manifest
  carried from an earlier release now FAILs (r3 shipped the r2
  manifest and passed — corrected, r3 snapshot unchanged).
- Fresh scan of all three repositories: 178/178 files, 0 open
  findings; manifest records release, scan time, commit SHAs, scope,
  and exclusion reasons. Regression tests for stale/unpinned
  manifests (43 tests).

All notable changes to the auditor, methodology, and evidence
releases are recorded here. Dates use `YYYY-MM-DD`.

## Unreleased

- Nothing yet.

## 2026-12-06-r3

Correction release after external evaluation of r2 (74/100, up from
70/100 for r1). The 2026-12-06 and 2026-12-06-r2 snapshots are
unchanged; r3 reuses the same mission set, graph snapshot, skill
events, and toolkit inventory. The security scan evidence is the r2
scan carried over unchanged (no fresh scan was run for r3).

- Skills: deduplication is now based on recorded `evaluated_at`
  (ISO 8601, offsets/`Z` honoured; naive values read as UTC): newest
  timestamp wins, tie-break larger `sequence`, then
  lexicographically largest `event_id`. A present-but-invalid
  `evaluated_at` is an explicit `invalid_timestamp` anomaly, excluded
  from deduplication. The historical events record no evaluation
  time, so all 69 events in `regrades.jsonl`/`scores.jsonl` (the same
  events in both files) now carry `evaluated_at: "unknown"` plus
  `sequence` (dataset file order, from 1); no date is invented. The
  dedupe metrics state `basis: "file-order-labeled"` with
  `n_with_evaluated_at: 0`, `n_unknown_evaluated_at: 54`,
  `n_invalid_timestamp: 0` (independent events), and the deduped
  statistics are unchanged from r2 (52 skills, mean 83.83).
- Definitions: README and METHODOLOGY now define completion
  (completed / all missions started), acceptance (explicit PASS with
  no FAIL alongside; PASS+FAIL is `unknown`), and note-marked
  independent verification (a note mention without a recorded
  failure -- not evidence of success) explicitly, and state that a
  Skill score audit PASS is structural dataset validity only, not a
  certification of competence.
- Provenance: r3 `SHA256SUMS` covers every file in the release
  directory including `provenance/manifest.json` (32 entries; only
  `SHA256SUMS` itself is excluded, as a file cannot contain its own
  hash).
- Auditor tests: 40 (was 31), adding
  `tests/test_skill_dedupe_timestamp.py` (timestamp order vs file
  order, sequence and event_id tie-breaks, invalid-timestamp
  rejection, unknown fallback labelling, mixed basis, offset/Z
  handling).

## 2026-12-06-r2

Correction release after external evaluation (70/100). The
2026-12-06 snapshot is unchanged; r2 reuses the same mission set,
graph snapshot, skill events, and toolkit inventory with corrected
classification and reporting.

- Missions: `verified_success` renamed to
  `note_marked_independent_verification` (71/138 = 0.5145; the r1
  figure 74/138 counted note mentions, including any failed
  re-grade). Acceptance is `true` only for explicit PASS without
  FAIL; PASS+FAIL notes are `unknown` (40 true / 5 false / 93
  unknown). `attempt_id`, `retry_count`, `human_intervention`, and
  `acceptance_criteria_ref` are explicit unknown columns; future
  missions use `schemas/missions_event.schema.json`.
- Skills: independent (54 events, mean 83.89) and non-independent
  (15 events, mean 89.20) statistics separated; latest independent
  event per skill deduped (52 skills, mean 83.83). The r1 combined
  mean 85.04 mixed both classes and is retracted as a headline.
- Toolkits: aggregate test rows reported per source, never summed;
  the r1 auditor's 210/210 summed figure is retracted. All 30
  toolkits are `UNKNOWN_NO_EVIDENCE` for per-case tests, so the
  toolkit audit now FAILs instead of passing on aggregates.
- Graph: auditor now reads `node_type`/`relation_type` columns
  (previously every type reported `unknown`). 4 orphan nodes remain;
  graph audit still FAILs.
- Security: full secret/privacy scan of all three repositories
  (132 files, 0 open findings; 2 closed info findings for
  intentional private content). Scan manifest with scope and
  exclusion reasons is required evidence; the old 14/16 coverage is
  explained in the r2 manifest (LICENSE excluded by suffix rule;
  second file unidentifiable from recorded evidence).
- Auditor tests: 31 (was 20), including regression tests for failed
  re-grade, PASS+FAIL, aggregate non-summing, type columns, and
  partial scan coverage.

## 2026-12-06

- First evidence release: `datasets/releases/2026-12-06/` with graph,
  skills, toolkits, missions, and security datasets and a
  `provenance/SHA256SUMS` manifest.
- Added the standard-library-only auditor (`auditor/`): graph
  integrity, skill score, toolkit test, mission, and security
  evidence audits, plus SHA-256 evidence-integrity verification.
- Mission rates use missions started as the denominator; unknown
  outcomes remain in the denominator and count as unresolved
  anomalies.
- Added record schemas (`schemas/`), audit policy, data dictionary,
  methodology, and security policy documents.
- Added auditor tests over small synthetic fixtures labelled
  `SYNTHETIC` (`tests/`), and a CI workflow that runs the tests and
  the strict audit for the current release.
