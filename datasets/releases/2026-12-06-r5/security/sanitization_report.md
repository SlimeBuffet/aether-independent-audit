# Laporan sanitasi — 2026-12-06-r5

Scan segar 2026-12-05T20:57:27.925882+00:00: 253/253 berkas
di 3 repo lokal {'public-audit': 227, 'private-vault': 11, 'private-toolkit-registry': 15}, pola secret generik saja — daftar deny-term
privat tidak dibuka/dijalankan ulang, jadi hasil ini **bukan** bukti
sanitasi penuh (D04-002 terbuka). Label sah: tidak ditemukan pola
generik di luar hit yang tercatat di `scan_manifest.json`
(`generic_pattern_hits`, hanya repo/file/baris/jenis, tanpa nilai).
Temuan: 14 total, 12 terbuka (threat review S1=3/S2=6/S3=3), 2 info
closed. Manifest terpin commit SHA per repo; auditor memvalidasi
label rilis, pin SHA, hitung ulang pohon dataset
(38 berkas), dan jumlah per repo. Pengecualian dan
batasan lengkap di `scan_manifest.json`.
