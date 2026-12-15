import sys
import getpass
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Spesifikasi format file & KDF.
# Nilai ini HARUS identik dengan encrypt.py dan implementasi di browser extension.
SALT_SIZE = 16          # byte
NONCE_SIZE = 12         # byte
KEY_SIZE = 32           # byte, wajib 32 untuk AES-256
TAG_SIZE = 16           # byte, tag autentikasi GCM
ARGON2_ITERATIONS = 3   # time cost
ARGON2_LANES = 4        # parallelism
ARGON2_MEMORY_COST = 65536  # KiB (64 MB)

HEADER_SIZE = SALT_SIZE + NONCE_SIZE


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


def decrypt_file(encrypted_filepath: str, output_filepath: str, password: str) -> None:
    """Mendekripsi file hasil encrypt.py.

    Format input: salt(16) || nonce(12) || ciphertext+tag(16)
    """
    with open(encrypted_filepath, "rb") as f:
        file_content = f.read()

    if len(file_content) < HEADER_SIZE + TAG_SIZE:
        raise ValueError(
            "DEKRIPSI GAGAL: file terenkripsi tidak valid atau rusak (terlalu pendek)."
        )

    salt = file_content[:SALT_SIZE]
    nonce = file_content[SALT_SIZE:HEADER_SIZE]
    ciphertext = file_content[HEADER_SIZE:]

    key = derive_key(password.encode("utf-8"), salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag:
        raise ValueError(
            "DEKRIPSI GAGAL: password salah atau file telah dimanipulasi (corrupt)."
        )

    with open(output_filepath, "wb") as f:
        f.write(plaintext)

    print(f"File berhasil didekripsi dan disimpan sebagai: {output_filepath}")


if __name__ == "__main__":
    file_enkripsi = "Videos_terenkripsi.enc"
    file_pulih = "Videos_recovery.mkv"

    password = getpass.getpass("Enter Your Password: ")

    print("--- Memulai Proses ---")
    try:
        decrypt_file(file_enkripsi, file_pulih, password)
    except FileNotFoundError:
        print(f"GAGAL: file tidak ditemukan: {file_enkripsi}")
        sys.exit(1)
    except ValueError as e:
        print(e)
        sys.exit(1)
