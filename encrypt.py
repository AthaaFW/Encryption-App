import os
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: bytes, salt: bytes) -> bytes:
    """Menghasilkan kunci 32-byte menggunakan Argon2id."""
    kdf = Argon2id(
        salt=salt,
        length=32,          # Wajib 32 byte untuk AES-256
        iterations=3,       # Time cost
        lanes=4,            # Parallelism
        memory_cost=65536   # 64 MB RAM
    )
    return kdf.derive(password)

def encrypt_file(input_filepath, output_filepath, password: str):
    """Mengenkripsi PDF/Gambar dengan AES-256-GCM dan Argon2id."""
    password_bytes = password.encode('utf-8')

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = derive_key(password_bytes, salt)

    with open(input_filepath, 'rb') as f:
        file_data = f.read()

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, file_data, associated_data=None)

    with open(output_filepath, 'wb') as f:
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)
    
    print(f"File berhasil dienkripsi dan disimpan sebagai: {output_filepath}")

if __name__ == "__main__":
    password = "agoyis123"
    
    file_asli = "Videos.mkv"
    file_enkripsi = "Videos_terenkripsi.enc"
    file_pulih = "Videos_recovery.mkv"
    
    print("--- Memulai Proses ---")
    encrypt_file(file_asli,file_enkripsi,password)
