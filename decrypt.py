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

def decrypt_file(encrypted_filepath, output_filepath, password: str):
    """Mendekripsi file kembali menjadi PDF/Gambar asli."""
    password_bytes = password.encode('utf-8')

    with open(encrypted_filepath, 'rb') as f:
        file_content = f.read()

    salt = file_content[:16]
    nonce = file_content[16:28]
    ciphertext = file_content[28:]

    key = derive_key(password_bytes, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
        
        with open(output_filepath, 'wb') as f:
            f.write(plaintext)
        print(f"File berhasil didekripsi dan disimpan sebagai: {output_filepath}")
        
    except Exception as e:
        print("DEKRIPSI GAGAL: Password salah atau file telah dimanipulasi (corrupt)!")

if __name__ == "__main__":
    password = input("Enter Your Password: ")
    file_enkripsi = "Videos_terenkripsi.enc"
    file_pulih = "Videos_recovery.mkv"
    
    print("--- Memulai Proses ---")
    decrypt_file(file_enkripsi,file_pulih,password)
