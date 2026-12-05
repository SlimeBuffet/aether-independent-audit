# Catatan rilis 2026-12-06-r6

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1 (2026-12-06), r2, r3, r4, r5 tidak diubah; koreksi selalu rilis baru.

## Perbaikan utama r6 (evaluator P0)

- Bug NOT_RUN auditor toolkit diperbaiki: status `NOT_RUN` eksplisit,
  field `not_run` global + per-toolkit, invariant
  `not_run > 0 => evidence_status PARTIAL` (bukan PASS), audit
  keseluruhan FAIL selama kasus wajib belum dieksekusi.
- `executed_case_pass_rate` (281/281 = 1.0) dan `completion_rate`
  (281/284 = 0.989437) dilaporkan terpisah; angka 100% tidak lagi
  menutupi 3 kasus belum jalan. Verdict auditor kini konsisten
  27 PASS / 3 PARTIAL (toolkit_004, toolkit_022, toolkit_030).
- Bukti: `quality/not_run_fix.json` + 3 tes negatif baru.
  Metrics r5 historis tidak dikoreksi diam-diam.

## Dibawa dari r5 (dinyatakan eksplisit)

- `graph/`, `missions/`, `skills/`, `toolkits/` (termasuk repairs dan
  284 baris bukti per kasus), `security/findings.csv` (12 temuan
  terbuka S1=3/S2=6/S3=3 + 2 info closed), threat review, scanner
  evasion, challenge suite: isi sama dengan r5; label `release` pada
  ringkasan JSON diperbarui ke r6 dengan catatan `dibawa_dari`.
- S1-a tetap SEBAGIAN (3 NOT_RUN: server lokal, jaringan/proxy,
  ffmpeg/ffprobe). Graph 4 orphan, field misi historis unknown.

## Baru di r6

- `quality/not_run_fix.json`; scan segar 3 repo lokal dengan manifest
  terpin commit SHA (`security/scan_manifest.json`); provenance
  SHA256SUMS mencakup seluruh berkas dataset r6 kecuali dirinya.

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status program tetap M0, plafon 94, HOLD.
