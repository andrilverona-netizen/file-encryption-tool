from pathlib import Path
import pytest
from encryption import decrypt_file, encrypt_file


def test_roundtrip(tmp_path: Path):
    src = tmp_path / "sample.txt"
    enc = tmp_path / "sample.txt.enc"
    dec = tmp_path / "restored.txt"
    src.write_text("Confidential data", encoding="utf-8")
    encrypt_file(src, enc, "Pass123!")
    decrypt_file(enc, dec, "Pass123!")
    assert dec.read_text(encoding="utf-8") == "Confidential data"


def test_wrong_password_fails(tmp_path: Path):
    src = tmp_path / "note.txt"
    enc = tmp_path / "note.txt.enc"
    dec = tmp_path / "out.txt"
    src.write_text("Secret", encoding="utf-8")
    encrypt_file(src, enc, "RightPass")
    with pytest.raises(ValueError):
        decrypt_file(enc, dec, "WrongPass")
    assert not dec.exists()


def test_tampered_file_fails(tmp_path: Path):
    src = tmp_path / "doc.txt"
    enc = tmp_path / "doc.txt.enc"
    dec = tmp_path / "out.txt"
    src.write_text("Integrity check", encoding="utf-8")
    encrypt_file(src, enc, "Secret123")
    raw = bytearray(enc.read_bytes())
    raw[-1] ^= 0xFF
    enc.write_bytes(bytes(raw))
    with pytest.raises(ValueError):
        decrypt_file(enc, dec, "Secret123")
    assert not dec.exists()


def test_unique_ciphertext_per_encryption(tmp_path: Path):
    src = tmp_path / "same.txt"
    enc1 = tmp_path / "one.enc"
    enc2 = tmp_path / "two.enc"
    src.write_text("Repeat", encoding="utf-8")
    encrypt_file(src, enc1, "SamePass")
    encrypt_file(src, enc2, "SamePass")
    assert enc1.read_bytes() != enc2.read_bytes()