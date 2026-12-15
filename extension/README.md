# Encrypted Drive — Chrome Extension

Extension Manifest V3 untuk enkripsi/dekripsi berkas secara client-side
(**AES-256-GCM + Argon2id**) sebelum diunggah ke Google Drive. Password dan kunci
tidak pernah meninggalkan perangkat; Google Drive hanya menyimpan ciphertext.

## Struktur

| Berkas | Fungsi |
| --- | --- |
| `manifest.json` | Konfigurasi MV3: side panel, `identity`, OAuth `drive.file` |
| `background.js` | Membuka side panel saat ikon toolbar diklik |
| `popup.html` / `popup.css` / `popup.js` | UI side panel (hasil integrasi dari `encrypted-drive-frontend`) |
| `adapter.js` | **Titik integrasi**: menghubungkan UI ke kripto worker + Drive API |
| `crypto.js` | Port `encrypt.py`/`decrypt.py` dengan format chunked 1 MiB |
| `crypto-worker.js` | Wrapper Web Worker agar Argon2id (64 MB) tidak membekukan UI |
| `drive.js` | Google Drive REST v3 + `chrome.identity` (token, upload resumable, list, download, delete) |
| `test/roundtrip.mjs` | Test round-trip, password salah, tampering, truncation |
| `build.mjs` | Bundle `crypto-worker.js` (+ `hash-wasm`) ke `dist/` |

## Instalasi

```bash
npm install          # pasang hash-wasm + esbuild
npm test             # verifikasi kripto (round-trip + negative cases)
npm run build        # WAJIB -> dist/crypto-worker.bundle.js
```

> `dist/` di-ignore git. Setiap clone baru **harus** menjalankan `npm run build`
> sebelum extension dimuat, jika tidak worker kripto gagal dimuat.

Lalu di Chrome:

1. Buka `chrome://extensions/`, aktifkan **Developer mode**.
2. **Load unpacked** → pilih folder `extension/` (folder yang berisi `manifest.json`).
3. Salin **Extension ID** yang muncul.
4. Di [Google Cloud Console](https://console.cloud.google.com/):
   - Aktifkan **Google Drive API**.
   - Buat **OAuth client ID** tipe *Chrome Extension*, isi Application ID dengan Extension ID langkah 3.
   - Tempel `client_id` ke `manifest.json` → `oauth2.client_id`.
5. Klik **Reload** pada kartu extension di `chrome://extensions/`.
6. Klik ikon extension → side panel terbuka → **Hubungkan** akun Google.

## Alur kerja

- **Enkripsi**: pilih berkas → password → `crypto.js` mengenkripsi per chunk di
  Web Worker → `drive.js` mengunggah resumable → nama asli, MIME, dan ukuran asli
  disimpan di `appProperties` Drive (nama berkas di Drive menjadi `<nama>.enc`).
- **Dekripsi dari Drive**: daftar diambil via query
  `appProperties has { key='enc' and value='v1' }` → unduh → dekripsi di worker →
  tombol **Unduh hasil** menyimpan plaintext.
- **Dekripsi lokal**: pilih berkas `.enc` dari perangkat; format dikenali lewat
  magic header, bukan ekstensi.

## Format berkas (chunked, self-describing)

```
[header 58 byte][chunk0: ciphertext||tag(16)][chunk1]...
```

- **KDF**: Argon2id, iterations=3, parallelism=4, memory=64 MiB, key 32 byte.
- **Cipher**: AES-256-GCM, nonce per chunk = `noncePrefix(8) || counter(4 BE)`.
- **AAD per chunk**: `SHA-256(header) || counter(4 BE) || finalFlag(1)` — mengikat
  header dan urutan chunk sehingga truncation/reorder terdeteksi.
- **Nonce unik per berkas**, salt 16 byte acak.

## Catatan keamanan & batasan

- Password hanya ada di memori; tidak disimpan, tidak dikirim, tidak di-log.
- Dekripsi gagal (autentikasi GCM) bila password salah atau ciphertext diubah.
- Proses berjalan di side panel; **menutup panel saat proses berlangsung akan
  membatalkan** enkripsi/unggah.
- `encrypt.py` / `decrypt.py` di root repo masih memakai format single-blob lama
  (`salt||nonce||ciphertext`) dan **tidak kompatibel** dengan format chunked ini.
- Proyek ini untuk penelitian; belum di-audit untuk produksi.
