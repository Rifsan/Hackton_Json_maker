# CLAUDE.md

Ikuti seluruh aturan di [AGENTS.md](./AGENTS.md) dan [CONTEXT.md](./CONTEXT.md).
- Default database mentah: `Audit_Semua_Data/gabungan_data_mentah/gabungan_data_mentah_terkurasi.csv`
- Default folder matang (1 `json/` panitia + 1 bulk `image/`): `Audit_Semua_Data/data_jadi/json/<seed_domain>.json` & `image/<seed_domain>.png|.jpg`
- Model AI wajib Playbook Hackathon 303: `deepseek/deepseek-v4.1-flash:uncensored` via `https://api.netraruntime.com/v1` (key di `.env`, jangan di-commit).
