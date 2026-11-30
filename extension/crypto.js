// Port JavaScript dari encrypt.py / decrypt.py dengan format CHUNKED.
//
// Format berkas:
//   [header 58 byte]
//   [chunk0: ciphertext + tag 16 byte]
//   [chunk1: ciphertext + tag 16 byte]
//   ...
//
// Header (big-endian), 58 byte:
//   0  8  magic "ENCCRYPT"
//   8  1  version
//   9  1  cipherId (1 = AES-256-GCM)
//   10 1  kdfId    (1 = Argon2id)
//   11 1  saltLen
//   12 4  argon2 iterations   (uint32)
//   16 1  argon2 parallelism  (uint8)
//   17 4  argon2 memoryCost   (uint32, KiB)
//   21 1  keyLen
//   22 4  chunkSize           (uint32, byte plaintext per chunk)
//   26 8  totalPlaintextSize  (uint64)
//   34 8  noncePrefix
//   42 16 salt
//
// Nonce per chunk = noncePrefix(8) || counter(uint32 BE).
// AAD per chunk   = SHA-256(header)(32) || counter(uint32 BE) || finalFlag(1).
// AAD mengikat urutan chunk dan mencegah pemotongan (truncation) berkas.

import { argon2id } from "hash-wasm";

export const MAGIC = "ENCCRYPT";
export const VERSION = 1;
export const CIPHER_AES_256_GCM = 1;
export const KDF_ARGON2ID = 1;

export const SALT_SIZE = 16;
export const NONCE_PREFIX_SIZE = 8;
export const NONCE_SIZE = 12;
export const KEY_SIZE = 32;
export const TAG_SIZE = 16;
export const HEADER_SIZE = 58;
export const DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1 MiB

export const ARGON2_ITERATIONS = 3;
export const ARGON2_PARALLELISM = 4;
export const ARGON2_MEMORY_KIB = 65536; // 64 MB

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

async function deriveKey(password, salt, params) {
  const passwordBytes =
    typeof password === "string" ? new TextEncoder().encode(password) : password;

  const keyBytes = await argon2id({
    password: passwordBytes,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryCost,
    hashLength: params.keyLen,
    outputType: "binary",
  });

  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildHeader({ salt, noncePrefix, chunkSize, totalSize }) {
  const header = new Uint8Array(HEADER_SIZE);
  const view = new DataView(header.buffer);

  for (let i = 0; i < MAGIC.length; i++) header[i] = MAGIC.charCodeAt(i);
  header[8] = VERSION;
  header[9] = CIPHER_AES_256_GCM;
  header[10] = KDF_ARGON2ID;
  header[11] = SALT_SIZE;
  view.setUint32(12, ARGON2_ITERATIONS, false);
  header[16] = ARGON2_PARALLELISM;
  view.setUint32(17, ARGON2_MEMORY_KIB, false);
  header[21] = KEY_SIZE;
  view.setUint32(22, chunkSize, false);
  view.setBigUint64(26, BigInt(totalSize), false);
  header.set(noncePrefix, 34);
  header.set(salt, 42);

  return header;
}

function parseHeader(headerBytes) {
  assert(
    headerBytes.length === HEADER_SIZE,
    "Berkas terenkripsi tidak valid (header terlalu pendek)."
  );

  for (let i = 0; i < MAGIC.length; i++) {
    assert(
      headerBytes[i] === MAGIC.charCodeAt(i),
      "Berkas ini bukan berkas terenkripsi yang dikenali."
    );
  }

  const view = new DataView(
    headerBytes.buffer,
    headerBytes.byteOffset,
    headerBytes.byteLength
  );
  const version = headerBytes[8];
  assert(version === VERSION, `Versi format tidak didukung: ${version}`);

  const cipherId = headerBytes[9];
  const kdfId = headerBytes[10];
  assert(cipherId === CIPHER_AES_256_GCM, "Algoritma cipher tidak didukung.");
  assert(kdfId === KDF_ARGON2ID, "Algoritma KDF tidak didukung.");

  const saltLen = headerBytes[11];
  const keyLen = headerBytes[21];
  assert(saltLen === SALT_SIZE, "Ukuran salt tidak didukung.");
  assert(keyLen === KEY_SIZE, "Ukuran kunci tidak didukung.");

  return {
    version,
    iterations: view.getUint32(12, false),
    parallelism: headerBytes[16],
    memoryCost: view.getUint32(17, false),
    keyLen,
    chunkSize: view.getUint32(22, false),
    totalSize: Number(view.getBigUint64(26, false)),
    noncePrefix: headerBytes.slice(34, 34 + NONCE_PREFIX_SIZE),
    salt: headerBytes.slice(42, 42 + SALT_SIZE),
  };
}

function chunkNonce(noncePrefix, index) {
  const nonce = new Uint8Array(NONCE_SIZE);
  nonce.set(noncePrefix, 0);
  new DataView(nonce.buffer).setUint32(8, index, false);
  return nonce;
}

function chunkAAD(headerDigest, index, isFinal) {
  const aad = new Uint8Array(32 + 4 + 1);
  aad.set(headerDigest, 0);
  new DataView(aad.buffer).setUint32(32, index, false);
  aad[36] = isFinal ? 1 : 0;
  return aad;
}

function plaintextLenAt(totalSize, chunkSize, chunkCount, index) {
  if (index < chunkCount - 1) return chunkSize;
  return totalSize - (chunkCount - 1) * chunkSize;
}

/**
 * Mengenkripsi Blob/File menjadi Blob format chunked.
 * @param {Blob} file
 * @param {string|Uint8Array} password
 * @param {{chunkSize?: number, onProgress?: (ratio:number)=>void}} [options]
 * @returns {Promise<Blob>}
 */
export async function encryptFile(file, password, options = {}) {
  const chunkSize = options.chunkSize || DEFAULT_CHUNK_SIZE;
  const onProgress = options.onProgress;

  const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE));
  const noncePrefix = crypto.getRandomValues(
    new Uint8Array(NONCE_PREFIX_SIZE)
  );
  const totalSize = file.size;

  const header = buildHeader({ salt, noncePrefix, chunkSize, totalSize });
  const headerDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", header)
  );

  const key = await deriveKey(password, salt, {
    iterations: ARGON2_ITERATIONS,
    parallelism: ARGON2_PARALLELISM,
    memoryCost: ARGON2_MEMORY_KIB,
    keyLen: KEY_SIZE,
  });

  const chunkCount = Math.max(1, Math.ceil(totalSize / chunkSize));
  const parts = [header];

  for (let index = 0; index < chunkCount; index++) {
    const start = index * chunkSize;
    const end = Math.min(start + chunkSize, totalSize);
    const plain = new Uint8Array(await file.slice(start, end).arrayBuffer());
    const isFinal = index === chunkCount - 1;

    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: chunkNonce(noncePrefix, index),
          additionalData: chunkAAD(headerDigest, index, isFinal),
          tagLength: 128,
        },
        key,
        plain
      )
    );

    parts.push(ciphertext);
    if (onProgress) onProgress((index + 1) / chunkCount);
  }

  return new Blob(parts, { type: "application/octet-stream" });
}

/**
 * Mendekripsi Blob format chunked kembali menjadi Blob plaintext.
 * @param {Blob} encryptedBlob
 * @param {string|Uint8Array} password
 * @param {{onProgress?: (ratio:number)=>void}} [options]
 * @returns {Promise<Blob>}
 */
export async function decryptFile(encryptedBlob, password, options = {}) {
  const onProgress = options.onProgress;

  assert(
    encryptedBlob.size >= HEADER_SIZE + TAG_SIZE,
    "DEKRIPSI GAGAL: berkas terenkripsi tidak valid atau rusak (terlalu pendek)."
  );

  const headerBytes = new Uint8Array(
    await encryptedBlob.slice(0, HEADER_SIZE).arrayBuffer()
  );
  const header = parseHeader(headerBytes);

  const headerDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", headerBytes)
  );

  const { totalSize, chunkSize } = header;
  const chunkCount = Math.max(1, Math.ceil(totalSize / chunkSize));

  let expectedSize = HEADER_SIZE;
  for (let index = 0; index < chunkCount; index++) {
    expectedSize += plaintextLenAt(totalSize, chunkSize, chunkCount, index) + TAG_SIZE;
  }
  assert(
    encryptedBlob.size === expectedSize,
    "DEKRIPSI GAGAL: berkas terenkripsi rusak atau tidak lengkap (ukuran tidak sesuai)."
  );

  const key = await deriveKey(password, header.salt, {
    iterations: header.iterations,
    parallelism: header.parallelism,
    memoryCost: header.memoryCost,
    keyLen: header.keyLen,
  });

  const parts = [];
  let offset = HEADER_SIZE;

  for (let index = 0; index < chunkCount; index++) {
    const plainLen = plaintextLenAt(totalSize, chunkSize, chunkCount, index);
    const cipherLen = plainLen + TAG_SIZE;
    const ciphertext = new Uint8Array(
      await encryptedBlob.slice(offset, offset + cipherLen).arrayBuffer()
    );
    offset += cipherLen;

    const isFinal = index === chunkCount - 1;

    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: chunkNonce(header.noncePrefix, index),
          additionalData: chunkAAD(headerDigest, index, isFinal),
          tagLength: 128,
        },
        key,
        ciphertext
      );
    } catch {
      throw new Error(
        "DEKRIPSI GAGAL: password salah atau berkas telah dimanipulasi (corrupt)."
      );
    }

    parts.push(new Uint8Array(plaintext));
    if (onProgress) onProgress((index + 1) / chunkCount);
  }

  return new Blob(parts, { type: "application/octet-stream" });
}
