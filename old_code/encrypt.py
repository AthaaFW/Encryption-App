import os
import sys
import getpass
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Spesifikasi format file & KDF.
# Nilai ini HARUS identik dengan decrypt.py dan implementasi di browser extension.
SALT_SIZE = 16          # byte
NONCE_SIZE = 12         # byte
KEY_SIZE = 32           # byte, wajib 32 untuk AES-256
ARGON2_ITERATIONS = 3   # time cost
ARGON2_LANES = 4        # parallelism
ARGON2_MEMORY_COST = 65536  # KiB (64 MB)


def derive_key(password: bytes, salt: bytes) -> bytes:
    """Menghasilkan kunci 32-byte menggunakan Argon2id."""
    kdf = Argon2id(
        salt=salt,
        length=KEY_SIZE,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_COST,
    )
    return kdf.derive(password)


def encrypt_file(input_filepath: str, output_filepath: str, password: str) -> None:
    """Mengenkripsi file dengan AES-256-GCM + Argon2id.

    Format output: salt(16) || nonce(12) || ciphertext+tag(16)
    """
    password_bytes = password.encode("utf-8")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password_bytes, salt)

    with open(input_filepath, "rb") as f:
        file_data = f.read()

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, file_data, associated_data=None)

    with open(output_filepath, "wb") as f:
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    print(f"File berhasil dienkripsi dan disimpan sebagai: {output_filepath}")


if __name__ == "__main__":
    file_asli = "Videos.mkv"
    file_enkripsi = "Videos_terenkripsi.enc"

    password = getpass.getpass("Enter Your Password: ")
    if not password:
        print("GAGAL: password tidak boleh kosong.")
        sys.exit(1)

    print("--- Memulai Proses ---")
    try:
        encrypt_file(file_asli, file_enkripsi, password)
    except FileNotFoundError:
        print(f"GAGAL: file input tidak ditemukan: {file_asli}")
        sys.exit(1)
