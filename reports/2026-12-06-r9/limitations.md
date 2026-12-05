# Batasan — rilis 2026-12-06-r9

- **Tanpa jangkar eksternal**: manifest scan dan provenance r9
  self-attested; Security + Evidence FAIL disengaja (D04-001 terbuka).
  Jangkar konsisten-diri pun hanya tertangkap cek eksternal nyata.
- **S1 terbuka (3)**: D04-001 manifest self-attested, D04-002 scanner
  dapat dievasi/adopsi generator vault belum, D04-003 prompt injection
  termitigasi sebagian. Klaim bersih/aman terblokir.
- **Generalisasi lemah**: holdout segar 007 33,3% terdeteksi
  (rangkaian 001–007: 20%, 12,5%, 13,3%, 25,0%, 13,3%, 11,7%,
  33,3%); regresi kasus dikenal bukan bukti ketahanan kasus baru.
- **Kalibrasi v2** (dibawa r8): agreement 46/48 ≤5 dan ICC 0,986
  dari evaluator sesama model; belum divalidasi evaluator independen
  berbeda; agreement bukan accuracy.
- **S1-a sebagian**: 3 kasus toolkit NOT_RUN belum dieksekusi.
- **Scan r9** pola generik saja; deny-term privat tidak dibuka. Label
  sah: "tidak ditemukan pola pada n/m berkas". Manifest mempin HEAD;
  working tree memuat kerja belum ter-commit.
- Dataset dibawa dari r8: graph 4 orphan, field misi historis unknown,
  evaluated_at skill unknown (file-order), 12 temuan terbuka.
- Hash membuktikan kecocokan berkas, bukan kepengarangan/kebenaran.
- Level bukti E2 bukan E3; kompetensi M0, plafon 94, HOLD.
