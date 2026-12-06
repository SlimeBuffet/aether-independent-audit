# Catatan rilis 2026-12-06-r10

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1–r9 tidak diubah; koreksi selalu rilis baru.

## Mengapa r10 (Holdout 008 + kalibrasi gold)

- Ringkasan Blind Holdout 008 (11/60 = 18,3% terdeteksi awal,
  FP 0/12; mutasi auditor 0/10, injeksi brief 0/10), rerun berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT 60/60:
  `quality/holdout_008_summary.json`. Mayoritas serangan segar
  lolos awal; regresi bukan bukti generalisasi.
- Ringkasan kalibrasi gold 001: agreement 48/48 ICC 0,998 tetapi
  accuracy MAE 3,3–3,5 bias +1,6–1,9 dan kedua evaluator false-pass
  gate yang sama — agreement bukan accuracy, bukan validasi
  independen: `quality/calibration_gold_001.json`.
- **Status jangkar eksternal: TIDAK ADA.** Manifest scan tanpa
  `external_anchor` dan provenance tanpa `provenance/anchor.json`;
  Security + Evidence FAIL disengaja, bukan PASS self-attested.

## Dibawa dari r9 (dinyatakan eksplisit)

- `graph/`, `missions/`, `skills/`, `toolkits/` (284 baris per kasus:
  281 PASS / 3 NOT_RUN, verdict 27 PASS / 3 PARTIAL), findings 12
  terbuka S1=3/S2=6/S3=3, threat review, scanner evasion, challenge
  suite, not_run_fix, ringkasan holdout 003/004, 005/006, 007,
  kalibrasi 001 dan v2: isi sama dengan r9; label `release`
  ringkasan diperbarui ke r10 dengan catatan `dibawa_dari`.

## Baru di r10

- Ringkasan Holdout 008 + kalibrasi gold di atas; scan segar
  557/557 berkas 3 repo lokal terpin commit SHA; provenance
  SHA256SUMS mencakup seluruh berkas dataset r10 kecuali dirinya
  (tanpa anchor.json — Evidence FAIL jujur).

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status M0, plafon 94, HOLD, E2.
