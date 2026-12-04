# Hackton JSON Maker

Generator draf JSON dari CSV yang berjalan lokal. Mendukung format antrean Sentinel,
CSV Rifsan, serta CSV umum yang memuat kolom URL atau domain. Kategori dan catatan
yang diimpor adalah data sumber. Tiap hasil memakai status `draft_baru`.

## Menjalankan di Windows

Unduh `hackton-json-maker-windows-x64.exe` dari [GitHub Releases](https://github.com/Rifsan/Hackton_Json_maker/releases)
dan jalankan. Buka alamat loopback yang tampil di terminal. Pilih file CSV di
browser, periksa pratinjau, lalu unduh JSON. Server berhenti saat terminal ditutup.

Konversi langsung juga tersedia lewat terminal.

```powershell
.\hackton-json-maker-windows-x64.exe --convert input.csv output.json
```

Mode terminal membuat file tujuan baru. CSV dapat memakai koma, titik koma, atau
tab dan UTF-8 dengan atau tanpa BOM. Draf menyimpan alamat, kategori, rujukan,
catatan sumber, dan nomor baris input jika tersedia. Domain yang sama dapat
memiliki beberapa draf apabila jalur URL-nya berbeda. Format ini merupakan draf
offline dan perlu ditinjau sebelum dipakai untuk pengiriman eksternal.

## Pengembangan

Gunakan Rust stable yang mendukung edisi 2024.

```text
cargo run --locked
cargo test --locked
cargo build --locked --release
```

`src/lib.rs` memuat konversi dan pengujian. `src/main.rs` menyediakan CLI dan
server loopback. Antarmuka mandiri ada di `assets/index.html`.
