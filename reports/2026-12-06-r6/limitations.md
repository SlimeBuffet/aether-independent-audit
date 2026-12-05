# Batasan — rilis 2026-12-06-r6

- **S1 terbuka (3)**: manifest scan sebagian self-attested (D04-001),
  scanner dapat dievasi dan adopsi di generator vault belum terjadi
  (D04-002), prompt injection termitigasi sebagian (D04-003).
  Publikasi dan klaim bersih/aman terblokir sampai tertutup dengan
  regression evidence + validator bukan penemu.
- **S1-a sebagian**: 3 kasus toolkit NOT_RUN belum pernah dieksekusi
  (server lokal, jaringan/proxy pihak ketiga, ffmpeg/ffprobe).
  Perbaikan r6 membuat statusnya jujur PARTIAL, bukan menutup S1-a.
  Known-answer hanya 1+1 per toolkit; mutation per toolkit belum ada.
- **Scan r6** memakai pola secret generik saja; daftar deny-term privat
  tidak dibuka, jadi hasil tidak boleh dikutip sebagai bukti sanitasi
  penuh. Label sah: "tidak ditemukan pola pada n/m berkas".
- **Manifest** mempin commit HEAD tiap repo; working tree yang dipindai
  memuat kerja belum ter-commit, jadi pin tidak mengidentifikasi
  seluruh pohon yang dipindai. Berkas hasil scan/audit r6 dikecualikan
  dengan alasan tercatat; integritasnya dicakup provenance SHA-256.
- **Dataset dibawa dari r5**: graph 4 orphan, field misi historis
  unknown, evaluated_at skill unknown (basis file-order), 12 temuan
  threat review terbuka — semua tetap FAIL/anomali jujur.
- Hash membuktikan berkas cocok dengan manifest rilis, bukan siapa
  yang membuatnya atau bahwa record menggambarkan kerja nyata.
- Level bukti tetap E2, bukan E3; kompetensi tetap M0, plafon 94, HOLD.
