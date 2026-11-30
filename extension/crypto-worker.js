// Worker yang menjalankan kripto berat (Argon2id 64 MB) di luar main thread.
import { encryptFile, decryptFile } from "./crypto.js";

self.onmessage = async (event) => {
  const { id, type, file, blob, password } = event.data;

  const onProgress = (ratio) =>
    self.postMessage({ id, kind: "progress", progress: ratio });

  try {
    if (type === "encrypt") {
      const result = await encryptFile(file, password, { onProgress });
      self.postMessage({ id, kind: "done", blob: result });
    } else if (type === "decrypt") {
      const result = await decryptFile(blob, password, { onProgress });
      self.postMessage({ id, kind: "done", blob: result });
    } else {
      throw new Error(`Tipe permintaan tidak dikenal: ${type}`);
    }
  } catch (err) {
    self.postMessage({ id, kind: "error", error: err.message || String(err) });
  }
};
