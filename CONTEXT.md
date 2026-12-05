# CONTEXT.md — Konteks Aplikasi `hackathon-303-app`

- **Stack**: Rust (Axum + Tokio + Reqwest), UI statis di `assets/ui/index.html`.
- **Database & Output Path**:
  - `H303_AUDIT_DATA_DIR=c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data`
  - `H303_DEFAULT_CSV_PATH=c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data\gabungan_data_mentah\gabungan_data_mentah_terkurasi.csv`
- **External APIs (konfigurasi via `.env` lokal)**:
  - Netra Runtime (`NETRA_API_BASE=https://api.netraruntime.com/v1`, `NETRA_MODEL=deepseek/deepseek-v4.1-flash:uncensored`, `NETRA_API_KEY`)
  - Firecrawl (`FIRECRAWL_API_BASE=https://api.firecrawl.dev`, `FIRECRAWL_API_KEY`)
- **Playbook Reference**: `c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data\docs\playbook-peserta-hackathon-303-langkah.pdf`.
