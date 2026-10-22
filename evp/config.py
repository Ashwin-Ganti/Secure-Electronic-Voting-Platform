import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///evp.sqlite")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # SEC12: key used to sign audit log entries. If not set, one is derived from SECRET_KEY.
    AUDIT_HMAC_KEY = os.environ.get("AUDIT_HMAC_KEY") or None
    # SEC08 primitives only: enforced when the integrity service is used.
    # Independent 32-byte key encoded as 64 lowercase hex characters; no fallback.
    BALLOT_INTEGRITY_KEY = os.environ.get("BALLOT_INTEGRITY_KEY") or None
    BALLOT_INTEGRITY_KEY_ID = os.environ.get("BALLOT_INTEGRITY_KEY_ID", "v1")
    BALLOT_INTEGRITY_VERIFICATION_KEYS = os.environ.get("BALLOT_INTEGRITY_VERIFICATION_KEYS") or None
