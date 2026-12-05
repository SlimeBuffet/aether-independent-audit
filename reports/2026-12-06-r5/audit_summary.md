# Ringkasan audit — rilis 2026-12-06-r5

Rilis bukti lokal, tersanitasi, Bahasa Indonesia; tidak diterbitkan/dikirim.
Snapshot r1–r4 tidak diubah. Graph, missions, dan skills dibawa dari r4
tanpa perubahan dan dinyatakan eksplisit di
`datasets/releases/2026-12-06-r5/RELEASE_NOTES.md`.

## Yang baru di r5

- **Toolkit per kasus**: 284 baris bukti = 208 awal (205 PASS, 0 FAIL,
  0 ERROR, 3 NOT_RUN; verdict 24 PASS / 6 PARTIAL dari 30) + 76 suite
  bawaan baru untuk 5 toolkit yang sebelumnya NO_TESTS (76/76 PASS).
  Gabungan: 281 PASS / 3 NOT_RUN, ID unik 284/284, verdict toolkit
  27 PASS / 3 PARTIAL / 0 FAIL. 3 NOT_RUN jujur tersisa (server lokal,
  jaringan/proxy pihak ketiga, ffmpeg/ffprobe) — **S1-a sebagian,
  belum tertutup**.
- **7 bug** ditemukan suite baru dan diperbaiki
  (`toolkits/bug_fixes.json`).
- **Threat review**: S0=0, S1=3, S2=6, S3=3, semua terbuka di
  `security/findings.csv` (plus 2 info closed konten privat disengaja).
  Ringkasan tersanitasi di `security/threat_review_summary.md`.
- **Scanner**: sebelum lolos 14/18 evasi; scanner diperkuat terdeteksi
  18/18, false positive 0/24; leetspeak + sisipan acak masih lolos
  (`security/scanner_evasion.json`).
- **Prompt injection**: brief bot kini blok DATA terdelimitasi +
  sanitasi penanda; tes injeksi sintetis lulus; residual dicatat.
- **Challenge suite auditor**: mutasi 14/20 (70%, 6 false-pass) menjadi
  20/20 (100%, 0 false-pass) setelah 6 tes regresi masuk suite resmi;
  suite auditor 46 menjadi 57 tes (`quality/challenge_suite.json`).
- **Auditor memvalidasi manifest**: hitung ulang pohon dataset,
  jumlah per repo, daftar file bila dinyatakan; manifest basi FAIL.
- **Scan segar 3 repo lokal** dengan manifest terpin commit SHA,
  cakupan dan pengecualian dinyatakan (`security/scan_manifest.json`).

## Hasil auditor r5 (persis)

```text
AUDIT RESULTS
Graph integrity: FAIL
Skill score audit: PASS
Toolkit test audit: FAIL
Mission audit: FAIL
Security evidence: FAIL
Evidence integrity: PASS
Missing evidence: 0
Unresolved anomalies: 25
```

FAIL yang jujur dipertahankan: 4 node graph orphan; 3 kasus toolkit
NOT_RUN (status tak dikenal bagi auditor = anomali, bukan PASS);
field historis misi tidak tercatat (6 anomali); 12 temuan threat
review terbuka. PASS skill/evidence adalah validitas struktural
record, bukan sertifikasi kompetensi atau keamanan. Status program
tetap M0 — Unassessed, plafon skor 94, HOLD berlaku.
