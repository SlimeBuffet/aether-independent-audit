# Catatan rilis 2026-12-06-r5

Rilis bukti lokal, tersanitasi, Bahasa Indonesia. Tidak diterbitkan/dikirim.
Snapshot r1 (2026-12-06), r2, r3, r4 tidak diubah; koreksi selalu rilis baru.

## Dibawa dari r4 tanpa perubahan (dinyatakan eksplisit)

- `graph/` (4 berkas): snapshot graph yang sama dengan r4 (1959 node, 4745 edge, 4 orphan).
- `missions/` (4 berkas): set 138 misi yang sama; field historis attempt/retry/intervention/kriteria tetap unknown.
- `skills/` (5 berkas): 69 event skor yang sama; `evaluated_at` tetap "unknown", dedupe basis file-order-labeled.
- `toolkits/repairs/defect_001|defect_002` (10 berkas): riwayat perbaikan lama yang sama.

## Baru/diperbarui di r5

- `toolkits/test_results.jsonl`: bukti per kasus 284 baris = 208 awal (205 PASS, 3 NOT_RUN)
  + 76 suite bawaan baru untuk 5 toolkit yang sebelumnya NO_TESTS (76/76 PASS).
  ID `test_case_id` eksplisit dan unik 284/284. Verdict toolkit: 27 PASS, 3 PARTIAL, 0 FAIL.
  S1-a SEBAGIAN, belum tertutup (3 NOT_RUN tersisa).
- `toolkits/toolkits_summary.json`: rekonsiliasi 208+76, status per toolkit, NOT_RUN jujur.
- `toolkits/bug_fixes.json`: 7 bug yang ditemukan suite baru dan diperbaiki.
- `toolkits/toolkits.csv` + `inventory.csv`: 30/30 toolkit kini punya suite bawaan.
- `security/findings.csv`: 2 info closed (konten privat disengaja di vault) + 12 temuan
  threat review TERBUKA (S1=3, S2=6, S3=3; S0=0). Security evidence karena itu FAIL — jujur.
- `security/threat_review_summary.md`: ringkasan threat review tersanitasi + mitigasi prompt injection.
- `security/scanner_evasion.json`: scanner sebelum 14/18 lolos, sesudah 18/18 terdeteksi,
  FP 0/24, evasi residual leetspeak + sisipan acak masih lolos.
- `quality/challenge_suite.json`: mutasi harness auditor 14/20 (70%) -> 20/20 (100%), suite 46 -> 57 tes.
- `security/scan_manifest.json` + `sanitization_report.md`: scan segar 3 repo lokal.
- Auditor kini memvalidasi manifest: hitung ulang pohon dataset, jumlah per repo,
  dan daftar file bila dinyatakan; manifest basi/tak terpin FAIL.

PASS berarti cek terdefinisi lulus pada record yang dirilis — bukan klaim
kompetensi, keamanan, atau kebersihan. Status program tetap M0, plafon 94, HOLD.
