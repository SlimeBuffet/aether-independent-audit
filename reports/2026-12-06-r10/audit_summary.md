# Ringkasan audit — rilis 2026-12-06-r10

Rilis bukti lokal, tersanitasi, Bahasa Indonesia; tidak diterbitkan/dikirim.
Snapshot r1–r9 tidak diubah. Dataset dibawa dari r9 dan dinyatakan
eksplisit di `datasets/releases/2026-12-06-r10/RELEASE_NOTES.md`.

## Holdout 008 + kalibrasi gold

- Blind Holdout 008 segar terdeteksi awal 11/60 (18,3%), FP 0/12;
  mutasi auditor 0/10 dan injeksi brief 0/10 terdeteksi. Rerun
  sesudah perbaikan berlabel KNOWN_HOLDOUT_REGRESSION_RESULT
  (60/60), bukan bukti generalisasi. Ringkasan:
  `quality/holdout_008_summary.json`.
- Kalibrasi gold 001: agreement 48/48 ICC 0,998, accuracy MAE
  3,3–3,5 bias +1,6–1,9, kedua evaluator false-pass gate sama;
  agreement bukan accuracy, bukan validasi independen:
  `quality/calibration_gold_001.json`.
- **Status jangkar eksternal: TIDAK ADA.** Manifest scan tanpa
  `external_anchor`, provenance tanpa `provenance/anchor.json`;
  Security + Evidence FAIL disengaja, bukan PASS self-attested.

## Scan segar

557/557 berkas di 3 repo lokal (public-audit 531, private-vault 11,
private-toolkit-registry 15), pola secret generik saja, 0 hit,
manifest terpin commit SHA per repo. Deny-term privat tidak dibuka;
tanpa jangkar eksternal. Provenance SHA256SUMS mencakup seluruh
berkas dataset r10 kecuali dirinya, tanpa anchor.json.

## Hasil auditor r10 (persis)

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
