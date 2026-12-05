# Ringkasan threat review — rilis 2026-12-06-r6 (dibawa dari r5) (tersanitasi)

Review independen lokal atas ekosistem audit + program kualitas.
Tanpa nama bisnis/orang, kredensial, atau data privat; nilai secret
tidak dikutip. Severity: S0 paparan kritis, S1 validitas bukti kritis,
S2 mayor, S3 minor. Hasil: **S0 = 0, S1 = 3, S2 = 6, S3 = 3 (total 12)**,
semua TERBUKA di `findings.csv`. Penutupan S1 mensyaratkan regression
evidence + validator yang bukan penemu; remediasi sebagian di bawah
belum menutup temuan mana pun secara formal. Karena 12 temuan terbuka,
Security evidence r6 adalah **FAIL** — itu hasil yang jujur, bukan
kegagalan auditor. Publikasi/klaim bersih tetap terblokir selama S1 terbuka.

## S1 terbuka

- **D04-001 — Manifest scan self-attested.** Generator lama mengisi
  files_in_scope = files_scanned; auditor lama hanya cek label rilis,
  format SHA, dan kesamaan dua angka. Remediasi sebagian: auditor kini
  menghitung ulang pohon dataset (`dataset_file_count`), memvalidasi
  jumlah per repo terhadap total, dan memvalidasi daftar file bila
  dinyatakan (entri harus ada di disk, tanpa duplikat, tanpa path
  keluar pohon); manifest basi/tak terpin FAIL. Residual: cakupan
  3 repo di luar pohon dataset tetap self-attested, commit SHA mempin
  HEAD bukan working tree, tanpa jangkar/tanda tangan eksternal.
- **D04-002 — Scanner sanitasi dapat dievasi.** Logika lama per baris:
  terdeteksi 3/18 berkas sintetis, lolos 14/18 (encoding, homoglyph,
  zero-width, terbagi antar baris/berkas, nama berkas, __pycache__),
  pengecualian berbasis nama dapat disamarkan. Scanner diperkuat:
  terdeteksi 18/18, false positive 0/24 (detail
  `scanner_evasion.json`). Residual terbukti lolos: **leetspeak** dan
  **penyisipan karakter acak**; juga terenkripsi/terkompresi, gambar
  (OCR), homoglyph di luar peta, istilah pendek <6 karakter pada
  jalur compact. Adopsi scanner baru di generator vault belum terjadi.
  Label hasil yang sah: "tidak ditemukan pola pada n/m berkas",
  bukan "terbukti bersih".
- **D04-003 — Prompt injection lewat antrean.** Field item antrean
  dulu diinterpolasi mentah ke template brief agen. Mitigasi
  terpasang: seluruh item diserialkan JSON ke satu blok DATA
  terdelimitasi dengan instruksi eksplisit di luar blok bahwa isi blok
  adalah data tak-tepercaya, bukan instruksi; penanda delimiter dan
  fence di dalam data dinetralkan sehingga data tidak bisa menutup
  blok. Tes injeksi sintetis (perintah mengabaikan instruksi/menghapus
  berkas + penanda palsu) lulus: tepat satu penanda mulai/selesai asli,
  seluruh teks injeksi di dalam blok. Residual: perintah status/report
  masih mencetak judul mentah sebagai laporan; validasi skema/enum
  status, tulis antrean atomik+lock, dan escaping HTML graph belum
  dikerjakan (D04-008). Delimitasi mengurangi risiko, bukan jaminan.

## S2 terbuka (6)

- D04-004 verifikasi hash tanpa kelengkapan daftar, jangkar, batas path.
- D04-005 staging build + daftar path di luar denominator scan memuat
  salinan mapping anonim.
- D04-006 batas publik/privat hanya konvensi direktori, tanpa pemisahan uid.
- D04-007 rantai pasok graph tak terpin; clone eksekutabel; artefak
  graph mengagregasi konteks lokal.
- D04-008 antrean bot non-atomik tanpa lock/skema; heal destruktif;
  injeksi HTML graph.
- D04-009 independensi penilaian dideklarasikan dataset sendiri; PASS
  struktural mudah dikutip berlebih. M0/plafon 94/HOLD tetap berlaku.

## S3 terbuka (3)

- D04-010 aksi CI tag mutable (3/3), bukan pin SHA.
- D04-011 bytecode di working tree; manifest root historis r1.
- D04-012 manifest fondasi tidak mencakup laporan baru.

## Yang tidak ditemukan

Scan pola secret generik review: 0 hit di repo audit dan program
kualitas; tidak ada remote/credential-helper di config git 3 repo;
world-access 0. Itu bukan pernyataan "aman" secara umum dan tidak
membuktikan ketiadaan secret dalam encoding lain.
