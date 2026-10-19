import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///evp.sqlite")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # SEC12: key used to sign audit log entries. If not set, one is derived from SECRET_KEY.
    AUDIT_HMAC_KEY = os.environ.get("AUDIT_HMAC_KEY") or None
