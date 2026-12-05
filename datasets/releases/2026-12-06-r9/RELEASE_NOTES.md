# Catatan rilis 2026-12-06-r9

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1–r8 tidak diubah; koreksi selalu rilis baru.

## Mengapa r9 (evaluator P0: selesaikan Holdout 007, rilis konsisten)

- Ringkasan Blind Holdout 007 (20/60 = 33,3% terdeteksi awal,
  FP 0/12; manifest/provenance 0/10 terdeteksi), rerun berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT 60/60:
  `quality/holdout_007_summary.json`. Deteksi kasus baru terbaik
  sejauh ini tetapi mayoritas serangan segar lolos awal; regresi
  bukan bukti generalisasi.
- **Status jangkar eksternal: TIDAK ADA.** Manifest scan tanpa
  `external_anchor` dan provenance tanpa `provenance/anchor.json`;
  Security + Evidence FAIL disengaja, bukan PASS self-attested.

## Dibawa dari r8 (dinyatakan eksplisit)

- `graph/`, `missions/`, `skills/`, `toolkits/` (284 baris per kasus:
  281 PASS / 3 NOT_RUN, verdict 27 PASS / 3 PARTIAL), findings 12
  terbuka S1=3/S2=6/S3=3, threat review, scanner evasion, challenge
  suite, not_run_fix, ringkasan holdout 003/004 dan 005/006,
  kalibrasi 001 dan v2: isi sama dengan r8; label `release`
  ringkasan diperbarui ke r9 dengan catatan `dibawa_dari`.

## Baru di r9

- Ringkasan Holdout 007 di atas; scan segar 493/493 berkas 3
  repo lokal terpin commit SHA; provenance SHA256SUMS mencakup
  seluruh berkas dataset r9 kecuali dirinya (tanpa anchor.json —
  Evidence FAIL jujur).

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status M0, plafon 94, HOLD, E2.
