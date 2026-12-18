from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .encrypt import MAGIC_HEADER, NONCE_SIZE, SALT_SIZE, derive_key

MIN_PAYLOAD_SIZE = len(MAGIC_HEADER) + SALT_SIZE + NONCE_SIZE + 16


def decrypt_file(input_path: Path, output_path: Path, password: str) -> int:
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError("Encrypted file does not exist.")
    if not password:
        raise ValueError("Password is required for decryption.")

    data = input_path.read_bytes()
    if len(data) < MIN_PAYLOAD_SIZE or not data.startswith(MAGIC_HEADER):
        raise ValueError("Invalid or corrupted encrypted file format.")

    offset = len(MAGIC_HEADER)
    salt = data[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = data[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = data[offset:]

    key = derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: wrong password or file was tampered with.") from exc
    finally:
        key = b"\x00" * len(key)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(plaintext)
    return len(plaintext)