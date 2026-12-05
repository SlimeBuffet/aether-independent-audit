# Batasan — rilis 2026-12-06-r5

- **S1 terbuka (3)**: manifest scan sebagian self-attested (D04-001),
  scanner dapat dievasi leetspeak/sisipan acak dan adopsi di generator
  vault belum terjadi (D04-002), prompt injection termitigasi sebagian
  (D04-003). Publikasi dan klaim bersih/aman terblokir sampai tertutup
  dengan regression evidence + validator bukan penemu.
- **S1-a sebagian**: 3 kasus toolkit NOT_RUN belum pernah dieksekusi
  (server lokal, jaringan/proxy pihak ketiga, ffmpeg/ffprobe);
  known-answer hanya 1+1 per toolkit; mutation/challenge per toolkit
  belum ada; penulis kasus awal sama dengan pelaksana run, validator
  independen belum ada.
- **Scan r5** memakai pola secret generik saja; daftar deny-term privat
  tidak dibuka dalam pekerjaan ini, jadi scan deny-term tidak
  dijalankan ulang dan hasil tidak boleh dikutip sebagai bukti
  sanitasi penuh. Label sah: "tidak ditemukan pola pada n/m berkas".
- **Manifest** mempin commit HEAD tiap repo; working tree yang dipindai
  memuat kerja belum ter-commit, jadi pin tidak mengidentifikasi
  seluruh pohon yang dipindai. Berkas yang dihasilkan scan itu sendiri
  (manifest, provenance, metrics) dikecualikan dengan alasan tercatat.
- **Graph/missions/skills** identik dengan r4: 4 orphan, field misi
  historis unknown, evaluated_at skill unknown (basis file-order).
- **Challenge 20/20** pada set mutasi manual yang sama yang memandu
  perbaikan tes; bukan mutation testing menyeluruh, objek hanya auditor.
- Hash membuktikan berkas cocok dengan manifest rilis, bukan siapa
  yang membuatnya atau bahwa record menggambarkan kerja nyata.
- Level bukti tetap E2, bukan E3; kompetensi tetap M0, plafon 94, HOLD.
