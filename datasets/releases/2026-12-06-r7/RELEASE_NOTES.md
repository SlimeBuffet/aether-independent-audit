# Catatan rilis 2026-12-06-r7

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1–r6 tidak diubah; koreksi selalu rilis baru.

## Mengapa r7 (evaluator P0: baseline konsisten)

- Pengetatan jangkar eksternal sesudah r6 membuat auditor atas dataset r6
  menghasilkan **Evidence integrity FAIL** dan **27 anomali** (dari PASS/25):
  manifest scan tanpa `external_anchor` dan provenance tanpa
  `provenance/anchor.json`. r7 menyatakan status itu apa adanya:
  **tanpa jangkar eksternal tidak pernah PASS penuh**; manifest/provenance
  r7 self-attested dan FAIL disengaja, bukan ditutupi.
- Ringkasan Blind Holdout 003 (8/60 = 13,3% terdeteksi awal) dan 004
  (15/60 = 25,0%), FP 0/12 dan 1/12, rerun berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT: `quality/holdout_003_004_summary.json`.
- Lembar kalibrasi lintas divisi D02/D04/D17 + adjudikasi (semua dimensi
  <85 FAIL; kesepakatan per kriteria 14/48 selisih ≤5):
  `quality/calibration_cross_division_001.json`. Skor belum comparable
  antar-divisi.

## Dibawa dari r6 (dinyatakan eksplisit)

- `graph/`, `missions/`, `skills/`, `toolkits/` (284 baris per kasus:
  281 PASS / 3 NOT_RUN, verdict 27 PASS / 3 PARTIAL), findings 12 terbuka
  S1=3/S2=6/S3=3, threat review, scanner evasion, challenge suite,
  not_run_fix: isi sama dengan r6; label `release` ringkasan diperbarui
  ke r7 dengan catatan `dibawa_dari`.

## Baru di r7

- Dua ringkasan quality di atas; scan segar 366/366 berkas 3 repo
  lokal terpin commit SHA; provenance SHA256SUMS mencakup seluruh berkas
  dataset r7 kecuali dirinya (tanpa anchor.json — Evidence FAIL jujur).

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status M0, plafon 94, HOLD, E2.
