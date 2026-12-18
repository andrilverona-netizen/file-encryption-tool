# File Encryption and Decryption Tool

A Python and Flask web application that encrypts and decrypts files using **AES-256-GCM** and derives keys from user passwords with **PBKDF2-HMAC-SHA256**[cite: 1, 5, 6, 15].

## Problem Statement
Storing or sharing sensitive files without encryption exposes personal records, academic certificates, and financial documents to unauthorized access or tampering[cite: 2, 3, 20].

## Features
- File selection and password-based encryption to `.enc` output[cite: 2, 15, 19]
- Authenticated decryption with wrong-password and tamper detection (no partial output written on failure)[cite: 15, 20]
- SQLite activity history and authorized file downloads (metadata only; no passwords, keys, or file contents stored in DB)[cite: 8, 9, 19]

## Encryption & Decryption Process
1. Read the input file in binary mode and generate a fresh random 16-byte salt and 12-byte nonce.
2. Derive a 256-bit key with PBKDF2-HMAC-SHA256 and encrypt using AES-256-GCM (`FENC1` + salt + nonce + ciphertext/tag)[cite: 6, 15].
3. On decryption, parse the header, salt, and nonce, re-derive the key, verify the authentication tag, and write the restored file only on success[cite: 15, 20].

## Technology Stack
- Python 3.10+, Flask, Flask-SQLAlchemy, SQLite[cite: 6, 11]
- `cryptography` (`AESGCM`, `PBKDF2HMAC`)[cite: 6]
- HTML, CSS, JavaScript, VS Code, Git & GitHub[cite: 6, 13, 14]

## Installation Instructions
```bash
cd file-encryption-tool
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
pytest -v
python app.py