// Test round-trip format chunked (Node 20+).
// Jalankan: npm install && npm test
import {
  encryptFile,
  decryptFile,
  HEADER_SIZE,
  DEFAULT_CHUNK_SIZE,
} from "../crypto.js";

function randomBlob(size) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes.subarray(0, Math.min(size, 65536)));
  // getRandomValues maksimal 65536 byte per panggilan; isi sisanya bertahap.
  for (let i = 65536; i < size; i += 65536) {
    crypto.getRandomValues(bytes.subarray(i, Math.min(i + 65536, size)));
  }
  return new Blob([bytes]);
}

async function assertEqualBlob(a, b, label) {
  const [ab, bb] = await Promise.all([a.arrayBuffer(), b.arrayBuffer()]);
  const av = new Uint8Array(ab);
  const bv = new Uint8Array(bb);
  if (av.length !== bv.length) throw new Error(`${label}: ukuran berbeda`);
  for (let i = 0; i < av.length; i++) {
    if (av[i] !== bv[i]) throw new Error(`${label}: byte berbeda di ${i}`);
  }
}

async function testSize(size, chunkSize = DEFAULT_CHUNK_SIZE) {
  const plain = randomBlob(size);
  const password = "rahasia-" + size;

  const encrypted = await encryptFile(plain, password, { chunkSize });
  if (encrypted.size <= HEADER_SIZE) throw new Error("hasil enkripsi kosong");

  const decrypted = await decryptFile(encrypted, password);
  await assertEqualBlob(plain, decrypted, `size ${size}`);

  console.log(
    `OK  size=${size} chunk=${chunkSize} encrypted=${encrypted.size} byte`
  );
  return encrypted;
}

async function main() {
  // Ukuran: 0, lebih kecil dari 1 chunk, tepat 1 chunk, banyak chunk.
  await testSize(0);
  await testSize(1);
  await testSize(1000);
  await testSize(1024 * 1024, 256 * 1024);
  await testSize(1024 * 1024 + 123, 256 * 1024);

  // Password salah harus gagal.
  const encrypted = await testSize(5000, 1024);
  let wrongPasswordFailed = false;
  try {
    await decryptFile(encrypted, "password-salah");
  } catch {
    wrongPasswordFailed = true;
  }
  if (!wrongPasswordFailed) throw new Error("password salah tidak terdeteksi");
  console.log("OK  password salah terdeteksi");

  // Tampering 1 byte di area ciphertext harus gagal.
  const bytes = new Uint8Array(await encrypted.arrayBuffer());
  bytes[HEADER_SIZE + 2] ^= 0xff;
  let tamperFailed = false;
  try {
    await decryptFile(new Blob([bytes]), "rahasia-5000");
  } catch {
    tamperFailed = true;
  }
  if (!tamperFailed) throw new Error("tampering tidak terdeteksi");
  console.log("OK  tampering terdeteksi");

  // Truncation harus gagal.
  const truncated = new Blob([bytes.slice(0, bytes.length - 1)]);
  let truncFailed = false;
  try {
    await decryptFile(truncated, "rahasia-5000");
  } catch {
    truncFailed = true;
  }
  if (!truncFailed) throw new Error("truncation tidak terdeteksi");
  console.log("OK  truncation terdeteksi");

  console.log("\nSEMUA TEST LULUS");
}

main().catch((err) => {
  console.error("TEST GAGAL:", err);
  process.exit(1);
});
