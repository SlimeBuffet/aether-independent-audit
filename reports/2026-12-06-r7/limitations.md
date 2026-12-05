# Batasan — rilis 2026-12-06-r7

- **Tanpa jangkar eksternal**: manifest scan dan provenance r7
  self-attested; Security + Evidence FAIL disengaja (D04-001 terbuka).
  Jangkar konsisten-diri pun hanya tertangkap cek eksternal nyata.
- **S1 terbuka (3)**: D04-001 manifest self-attested, D04-002 scanner
  dapat dievasi/adopsi generator vault belum, D04-003 prompt injection
  termitigasi sebagian. Klaim bersih/aman terblokir.
- **Generalisasi lemah**: holdout segar 003 13,3%, 004 25,0% terdeteksi;
  regresi kasus dikenal bukan bukti ketahanan kasus baru.
- **Kalibrasi belum memadai**: kesepakatan per kriteria 14/48 ≤5;
  skor lintas divisi belum comparable, jangan untuk ranking/alokasi.
- **S1-a sebagian**: 3 kasus toolkit NOT_RUN belum dieksekusi.
- **Scan r7** pola generik saja; deny-term privat tidak dibuka. Label
  sah: "tidak ditemukan pola pada n/m berkas". Manifest mempin HEAD;
  working tree memuat kerja belum ter-commit.
- Dataset dibawa dari r6: graph 4 orphan, field misi historis unknown,
  evaluated_at skill unknown (file-order), 12 temuan terbuka.
- Hash membuktikan kecocokan berkas, bukan kepengarangan/kebenaran.
- Level bukti E2 bukan E3; kompetensi M0, plafon 94, HOLD.
