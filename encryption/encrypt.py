import os
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC_HEADER = b"FENC1"
SALT_SIZE = 16
NONCE_SIZE = 12
PBKDF2_ITERATIONS = 200_000


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: Path, output_path: Path, password: str) -> int:
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError("Input file does not exist.")
    if not password:
        raise ValueError("Password is required for encryption.")

    plaintext = input_path.read_bytes()
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    try:
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    finally:
        key = b"\x00" * len(key)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(MAGIC_HEADER + salt + nonce + ciphertext)
    return output_path.stat().st_size