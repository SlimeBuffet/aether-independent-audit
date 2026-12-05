# Ringkasan audit — rilis 2026-12-06-r8

Rilis bukti lokal, tersanitasi, Bahasa Indonesia; tidak diterbitkan/dikirim.
Snapshot r1–r7 tidak diubah. Dataset dibawa dari r7 dan dinyatakan
eksplisit di `datasets/releases/2026-12-06-r8/RELEASE_NOTES.md`.

## Baseline konsisten berikutnya (evaluator P1)

- Blind Holdout 005 segar terdeteksi awal 8/60 (13,3%), FP 0/12;
  006 segar 7/60 (11,7%), FP 0/12. Rerun sesudah perbaikan berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT (60/60; 60/60), bukan bukti
  generalisasi. Ringkasan: `quality/holdout_005_006_summary.json`.
- Kalibrasi lintas divisi v2 D02/D04/D17: kesepakatan per kriteria
  46/48 selisih ≤5 (95,8%), MAD 1,44, ICC(2,1) 0,986 CI95
  [0,975, 0,992] (metode McGraw & Wong di berkas), semua dimensi
  adjudikasi <85 (FAIL). Agreement bukan accuracy; skor belum
  comparable untuk ranking/alokasi:
  `quality/calibration_cross_division_002.json`.
- **Status jangkar eksternal: TIDAK ADA.** Manifest scan tanpa
  `external_anchor`, provenance tanpa `provenance/anchor.json`;
  Security + Evidence FAIL disengaja, bukan PASS self-attested.

## Scan segar

428/428 berkas di 3 repo lokal (public-audit 402, private-vault 11,
private-toolkit-registry 15), pola secret generik saja, 0 hit,
manifest terpin commit SHA per repo. Deny-term privat tidak dibuka;
tanpa jangkar eksternal. Provenance SHA256SUMS 42 entri mencakup
43 berkas dataset r8 (kecuali dirinya), tanpa anchor.json.

## Hasil auditor r8 (persis)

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
