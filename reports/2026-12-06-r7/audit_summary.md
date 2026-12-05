# Ringkasan audit — rilis 2026-12-06-r7

Rilis bukti lokal, tersanitasi, Bahasa Indonesia; tidak diterbitkan/dikirim.
Snapshot r1–r6 tidak diubah. Dataset dibawa dari r6 dan dinyatakan
eksplisit di `datasets/releases/2026-12-06-r7/RELEASE_NOTES.md`.

## Baseline konsisten (evaluator P0)

- Pengetatan jangkar eksternal sesudah r6: manifest scan tanpa
  `external_anchor` dan provenance tanpa `provenance/anchor.json`
  **tidak pernah PASS penuh**. Auditor atas r6 kini Evidence FAIL,
  27 anomali; r7 menyatakan status yang sama apa adanya — manifest dan
  provenance r7 self-attested, FAIL disengaja, bukan ditutupi.
- Blind Holdout 003 segar terdeteksi awal 8/60 (13,3%), FP 0/12;
  004 segar 15/60 (25,0%), FP 1/12. Rerun sesudah perbaikan berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT (59/59 valid; 60/60), bukan bukti
  generalisasi. Ringkasan: `quality/holdout_003_004_summary.json`.
- Kalibrasi lintas divisi D02/D04/D17: semua dimensi adjudikasi <85
  (FAIL), kesepakatan per kriteria 14/48 selisih ≤5, 9/48 >10; skor
  belum comparable antar-divisi. Lembar + adjudikasi:
  `quality/calibration_cross_division_001.json`.

## Scan segar

366/366 berkas di 3 repo lokal (public-audit 340, private-vault 11,
private-toolkit-registry 15), pola secret generik saja, 0 hit,
manifest terpin commit SHA per repo. Deny-term privat tidak dibuka;
tanpa jangkar eksternal. Provenance SHA256SUMS 40 entri mencakup
41 berkas dataset r7 (kecuali dirinya), tanpa anchor.json.

## Hasil auditor r7 (persis)

```text
AUDIT RESULTS
Graph integrity: FAIL
Skill score audit: PASS
Toolkit test audit: FAIL
Mission audit: FAIL
Security evidence: FAIL
Evidence integrity: FAIL
Missing evidence: 0
Unresolved anomalies: 27
```

FAIL jujur dipertahankan: 4 node graph orphan; 3 kasus toolkit
NOT_RUN (S1-a sebagian); field historis misi tidak tercatat
(6 anomali); 12 temuan threat review terbuka (S1=3, S2=6, S3=3)
+ manifest tanpa jangkar eksternal; provenance tanpa anchor.json.
PASS skill adalah validitas struktural record, bukan sertifikasi
kompetensi. Status M0 — Unassessed, plafon 94, HOLD, bukti E2.
