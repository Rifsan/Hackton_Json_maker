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
5. **Pre-Export Editor & Ekspor `json/` + `image/`**
   - Mengedit `team`, `contact`, `ringkasan`, `security_tier`, `claims[]`, atau raw JSON sebelum ekspor.
   - Ekspor ZIP (datar, 3 folder tingkat keamanan, serta format folder `json/` + `image/`) dan ekspor langsung ke folder lokal disk.

## Cara Menjalankan

Pastikan Rust (`cargo` / `rustc`) sudah terpasang, dan Chrome atau Microsoft Edge tersedia bila ingin memakai fitur tangkap screenshot:

```powershell
cargo run
```

Kemudian buka `http://127.0.0.1:3030` di browser.

## Pengujian

```powershell
cargo test --lib
cargo test --test m3_server_tests
```
