# Hackathon 303 Operations — Auto JSON & 3-Tier Security Classifier

Aplikasi web berbasis **Rust (Axum + Tokio)** untuk operasional pendataan Hackathon 303: mengimpor data audit CSV, memfilter kandidat situs judol/potensi judol, menghasilkan JSON terpisah 1:1 sesuai skema `master-submission-template.json`, mengklasifikasikan ke 3 tingkat keamanan, menangkap screenshot target secara pasif via headless Chrome/Edge, menampilkan gambar target di Web UI, dan mengekspor hasil ke format folder `json/` + `image/` (ZIP maupun folder lokal).

## Fitur Utama

1. **Ingesti & Filter CSV Audit**
   - Mendukung CSV default maupun unggah CSV kustom (UTF-8 dengan/tanpa BOM, LF/CRLF, alias kolom).
   - Memfilter kategori `judol` / potensi judol dan menormalisasi `seed_domain` sesuai aturan Hackathon 303 (huruf kecil, tanpa `http(s)://`, tanpa `www.`, tanpa path/port, deteksi eTLD+1 via PSL, serta karantina baris link kosong).
2. **Generator JSON Massal & Rentang Kustom**
   - Menghasilkan 1 file JSON master lengkap per domain (`_schema_info`, `internal_tracking`, `claims_json`, `dossier_data`) untuk seluruh data (`all`), jumlah tertentu (`count`), atau rentang (`start`–`end`, mis. `10-200`).
   - Mempertahankan kolom yang belum terisi (`null` / `[]` / `""`).
3. **3 Mode Pengecekan Pasif & 3 Tingkat Keamanan**
   - Mode pengecekan: `offline_csv`, `passive_osint` (DoH + RDAP + HTTP GET pasif dengan guard SSRF & kepatuhan R4 read-only), dan `hybrid`.
   - Output dikelompokkan ke 3 tingkat keamanan: `keamanan_ketat`, `keamanan_sedang`, dan `keamanan_lemah`.
4. **Screenshot Headless Chrome/Edge & Pratinjau UI**
   - Mengambil screenshot target PNG (`1280x720`) via headless Chrome/Edge dengan guard SSRF & R4 serta mengisi `dossier_data.bukti_aktif.screenshot_utama`.
   - Menampilkan gambar hasil tangkapan layar target langsung di panel inspektor Web UI.
5. **Smart Finder Dua Arah: Data &harr; Image (Firecrawl + Windows OCR)**
   - **Hanya punya data / nama situs**: mencari kandidat URL via Firecrawl `/v2/search` lalu mengambil screenshot via Firecrawl `/v2/scrape` (dengan fallback Chrome/Edge lokal dan meta `og:image`).
   - **Hanya punya gambar (image)**: membaca teks/domain pada gambar via **Windows WinRT OCR**, menelusuri kandidat URL lewat Firecrawl Search, dan menghasilkan JSON master lengkap beserta gambar lampirannya.
   - Konfigurasi API key: salin `.env.example` menjadi `.env` dan isi `FIRECRAWL_API_KEY=...` (atau masukkan langsung di kolom opsional UI). File `.env` sudah diabaikan oleh `.gitignore`.
6. **Live Inspect Monitor (Real-Time Aktif / Down / Baru Mati)**
   - Memeriksa status hidup/mati seluruh situs yang dimuat secara paralel (`16–96` worker sekaligus, default `32`).
   - Pilihan auto-refresh tiap `1s`, `5s` (default), `10s`, atau `30s` untuk mendeteksi situs yang `aktif`, `down`, `nxdomain`, `diblokir` (TrustPositif/InternetPositif), `parked`, serta mendeteksi situs yang **Baru Mati** (`aktif` → `down`) dan menyinkronkannya ke `status_efek_setelah_tindakan`.
7. **Pre-Export Editor, Netra DeepSeek AI & Ekspor `json/` + `image/` / `1 Folder = 1 Link`**:
   - Mengedit `team`, `contact`, `ringkasan`, `security_tier`, `claims[]`, atau raw JSON sebelum ekspor.
   - Integrasi **Netra Runtime** (`https://api.netraruntime.com/v1`, model `deepseek/deepseek-v4.1-flash:uncensored`) dan tombol **Stamp Playbook DeepSeek AI** agar `claims.json` memenuhi syarat wajib `ai_used` menyebut `deepseek`.
   - Ekspor ZIP/folder: format resmi panitia **`panitia_bulk`** (`json/<domain>.json` skema panitia + 1 bulk `image/<domain>.png|.jpg`), format master `json_and_image`, `per_link_folder`, atau per 3 tier keamanan.
   - Terintegrasi dengan jalur database terpusat `Audit_Semua_Data/` (via `H303_DEFAULT_CSV_PATH` & `H303_AUDIT_DATA_DIR`, lihat `AGENTS.md`, `CLAUDE.md`, `CONTEXT.md`).

## Cara Menjalankan (Windows & Linux)

Pastikan Rust (`cargo` / `rustc`) sudah terpasang. Untuk tangkap screenshot dan OCR lokal:
- **Windows**: memakai Chrome/Edge + Windows OCR bawaan.
- **Linux** (mis. PC kampus): pasang `google-chrome`/`chromium` dan opsional `tesseract-ocr` (`sudo apt install chromium-browser tesseract-ocr`).

```bash
cargo run --release
```

Kemudian buka `http://127.0.0.1:3030` di browser.

## Pengujian

```powershell
cargo test --lib
cargo test --test m3_server_tests
```

## Contributors

- [@Rifsan](https://github.com/Rifsan) — Author & Maintainer
- [@b4its](https://github.com/b4its) — Contributor
