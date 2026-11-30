# Porting Kripto (JavaScript)

Modul ini adalah port dari `encrypt.py` / `decrypt.py` ke JavaScript dengan format
chunked

## Berkas

| Berkas | Fungsi |
| --- | --- |
| `crypto.js` | Inti: `encryptFile()` / `decryptFile()` + spesifikasi format |
| `crypto-worker.js` | Wrapper Web Worker agar Argon2id (64 MB) tidak membekukan UI |
| `test/roundtrip.mjs` | Test round-trip, password salah, tampering, truncation |
| `build.mjs` | Bundle worker (+ `hash-wasm`) dengan esbuild |

## API

```js
import { encryptFile, decryptFile } from "./crypto.js";

const encryptedBlob = await encryptFile(file, password, {
  chunkSize: 1024 * 1024,          // opsional, default 1 MiB
  onProgress: (ratio) => {},       // opsional, 0..1
});

const plainBlob = await decryptFile(encryptedBlob, password, {
  onProgress: (ratio) => {},
});
```

`file` bisa `File` atau `Blob`. `password` string atau `Uint8Array`. Fungsi
mengembalikan `Blob` (`application/octet-stream`).

## Protokol Web Worker

`crypto-worker.js` menerima pesan dan membalas dengan `id` yang sama:

```js
const worker = new Worker("crypto-worker.bundle.js", { type: "module" });

worker.postMessage({ id: 1, type: "encrypt", file, password });
// balasan:
// { id: 1, kind: "progress", progress: 0.42 }
// { id: 1, kind: "done", blob }        // Blob hasil
// { id: 1, kind: "error", error }      // pesan error

worker.postMessage({ id: 2, type: "decrypt", blob, password });
```

Untuk `type: "decrypt"` field-nya `blob` (bukan `file`).

## Format berkas (chunked, self-describing)

```
[header 58 byte]
[chunk0: ciphertext || tag(16)]
[chunk1: ciphertext || tag(16)]
...
```

Header big-endian, 58 byte: magic `"ENCCRYPT"`, version, id cipher/KDF, saltLen,
Argon2 (iterations/parallelism/memoryCost), keyLen, chunkSize, totalPlaintextSize,
noncePrefix(8), salt(16). Detail offset ada di komentar atas `crypto.js`.

- **KDF**: Argon2id, `iterations=3`, `parallelism=4`, `memory=65536 KiB` (64 MB), key 32 byte.
- **Cipher**: AES-256-GCM, nonce per chunk = `noncePrefix(8) || counter(4 BE)`.
- **AAD per chunk**: `SHA-256(header) || counter(4 BE) || finalFlag(1)` — mengikat header,
  urutan chunk, dan mencegah truncation/reorder.
- **Metadata asli** (nama file, mime) tidak disimpan di berkas; simpan di tempat lain
  (mis. `appProperties` Drive) dan pakai saat menyimpan hasil dekripsi.

> Catatan: format single-blob lama (`salt||nonce||ciphertext`) **tidak** kompatibel
> dengan format chunked ini. `encrypt.py`/`decrypt.py` masih memakai format lama.

## Build & test

```bash
npm install
npm test        # validasi round-trip + negative cases
npm run build   # -> dist/crypto-worker.bundle.js
```

`hash-wasm` harus di-bundle (tidak boleh di-load dari CDN) karena kebijakan CSP
Manifest V3 melarang remote code di extension.
