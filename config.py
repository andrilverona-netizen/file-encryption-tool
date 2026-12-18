from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = "change-this-dev-secret-key"
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{BASE_DIR / 'instance' / 'database.db'}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    ENCRYPTED_FOLDER = BASE_DIR / "encrypted_files"
    DECRYPTED_FOLDER = BASE_DIR / "decrypted_files"
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024