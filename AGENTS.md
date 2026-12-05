# AGENTS.md — Hackathon 303 Rust App (`hackathon-303-app`)

Gunakan konfigurasi dan jalur database standar berikut saat bekerja di repo `hackathon-303-app`:

- **Default Raw CSV Input**: `c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data\gabungan_data_mentah\gabungan_data_mentah_terkurasi.csv` (dapat dioverride lewat `H303_DEFAULT_CSV_PATH` di `.env`).
- **Audit Data Dir (`json/` + Bulk `image/` Lookup & Export)**: `c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data` (env `H303_AUDIT_DATA_DIR`), dengan `Audit_Semua_Data\data_jadi\json\<seed_domain>.json` (skema panitia) dan `Audit_Semua_Data\data_jadi\image\<seed_domain>.png|.jpg` (1 bulk folder gambar).
- **Google Drive Sync Folder (`Audit semua data`)**: `1kcGGbkfh6iP-Dym_MX-mQld6mllKKRca` (`gabungan data mentah`: `1COb6GkPj38-bwfx1X8RhXY9CbFU1zrMZ`, `data jadi`: `15AdEY9kYX3xT2WJHfffGQu40LWvGkAQb`).
- **Netra Runtime DeepSeek**:
  - `NETRA_API_BASE=https://api.netraruntime.com/v1`
  - `NETRA_MODEL=deepseek/deepseek-v4.1-flash:uncensored`
  - `NETRA_API_KEY` dan `FIRECRAWL_API_KEY` hanya boleh disimpan di `.env` lokal (git-ignored). Jangan pernah menaruh secret asli di file ter-commit, UI bundle, log tes, atau dossier PDF.
- **Playbook Compliance**:
  - `claims_json.ai_used` untuk submission siap kirim wajib menyertakan `"deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"`.
  - Mode ekspor default panitia `panitia_bulk` menghasilkan **1 folder `json/<seed_domain>.json` (skema panitia)** dan **1 bulk folder `image/<seed_domain>.png|.jpg`**. Mode `per_link_folder` tetap tersedia bila dibutuhkan.
  - Jangan ubah `src/filter.rs` tanpa memverifikasi `dummy_expansion_tests`.
