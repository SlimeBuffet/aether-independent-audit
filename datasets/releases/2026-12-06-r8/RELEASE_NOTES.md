# Catatan rilis 2026-12-06-r8

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1–r7 tidak diubah; koreksi selalu rilis baru.

## Mengapa r8 (evaluator P1: baseline konsisten berikutnya)

- Ringkasan Blind Holdout 005 (8/60 = 13,3% terdeteksi awal, FP 0/12)
  dan 006 (7/60 = 11,7%, FP 0/12), rerun berlabel
  KNOWN_HOLDOUT_REGRESSION_RESULT: `quality/holdout_005_006_summary.json`.
  Deteksi kasus baru tetap rendah; regresi bukan bukti generalisasi.
- Artefak kalibrasi lintas divisi v2 D02/D04/D17: kesepakatan
  46/48 selisih ≤5 (95,8%), MAD 1,44, ICC(2,1) 0.986 CI95
  [0.975, 0.992] (metode di berkas), semua dimensi <85 FAIL:
  `quality/calibration_cross_division_002.json`. Agreement bukan
  accuracy; skor belum comparable untuk ranking/alokasi.
- **Status jangkar eksternal: TIDAK ADA.** Manifest scan tanpa
  `external_anchor` dan provenance tanpa `provenance/anchor.json`;
  Security + Evidence FAIL disengaja, bukan PASS self-attested.

## Dibawa dari r7 (dinyatakan eksplisit)

- `graph/`, `missions/`, `skills/`, `toolkits/` (284 baris per kasus:
  281 PASS / 3 NOT_RUN, verdict 27 PASS / 3 PARTIAL), findings 12
  terbuka S1=3/S2=6/S3=3, threat review, scanner evasion, challenge
  suite, not_run_fix, ringkasan holdout 003/004, kalibrasi 001: isi
  sama dengan r7; label `release` ringkasan diperbarui ke r8 dengan
  catatan `dibawa_dari`.

## Baru di r8

- Dua ringkasan quality di atas; scan segar 428/428 berkas 3
  repo lokal terpin commit SHA; provenance SHA256SUMS mencakup
  seluruh berkas dataset r8 kecuali dirinya (tanpa anchor.json —
  Evidence FAIL jujur).

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status M0, plafon 94, HOLD, E2.
