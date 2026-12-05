# Ringkasan audit — rilis 2026-12-06-r6

Rilis bukti lokal, tersanitasi, Bahasa Indonesia; tidak diterbitkan/dikirim.
Snapshot r1–r5 tidak diubah. Dataset dibawa dari r5 dan dinyatakan
eksplisit di `datasets/releases/2026-12-06-r6/RELEASE_NOTES.md`.

## Perbaikan P0 evaluator: bug NOT_RUN

- Status `NOT_RUN` kini eksplisit di auditor toolkit, terhitung global
  dan per-toolkit (`not_run`), bersama `unknown` untuk status tak dikenal.
- Invariant: `not_run > 0 => evidence_status PARTIAL`, bukan PASS;
  audit keseluruhan FAIL selama kasus wajib belum dieksekusi.
- `executed_case_pass_rate` = 281/281 = 1.0 dan `completion_rate` =
  281/284 = 0.989437 dilaporkan terpisah.
- Verdict auditor konsisten dengan ringkasan: **27 PASS / 3 PARTIAL /
  0 FAIL** (PARTIAL: toolkit_004 15 PASS+1 NOT_RUN completion 0.9375;
  toolkit_022 23+1 completion 0.958333; toolkit_030 5+1 completion
  0.833333). Di r5 ketiga toolkit itu keliru tampil PASS pass_rate 1.0.
- 3 tes negatif baru membuktikan NOT_RUN tidak pernah menghasilkan
  PASS per-toolkit maupun keseluruhan. Bukti: `quality/not_run_fix.json`.
- **S1-a tetap sebagian, belum tertutup**: 3 kasus NOT_RUN belum
  dieksekusi (server lokal, jaringan/proxy pihak ketiga, ffmpeg/ffprobe).

## Scan segar

298/298 berkas di 3 repo lokal (public-audit 272, private-vault 11,
private-toolkit-registry 15), pola secret generik saja, 0 hit,
manifest terpin commit SHA per repo. Deny-term privat tidak dibuka;
bukan bukti sanitasi penuh. Provenance SHA256SUMS 38 entri mencakup
39 berkas dataset r6 (kecuali dirinya).

## Hasil auditor r6 (persis)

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

FAIL jujur dipertahankan: 4 node graph orphan; 3 kasus toolkit
NOT_RUN; field historis misi tidak tercatat (6 anomali); 12 temuan
threat review terbuka (S1=3, S2=6, S3=3). PASS skill/evidence adalah
validitas struktural record, bukan sertifikasi kompetensi atau
keamanan. Status program tetap M0 — Unassessed, plafon skor 94,
HOLD berlaku, bukti E2 bukan E3.
