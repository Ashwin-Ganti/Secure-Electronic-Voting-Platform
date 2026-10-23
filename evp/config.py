import os


class Config:
    # SEC11 — Plaintext development remains explicit; encrypted mode cannot fall back.
    STORAGE_ENCRYPTION_MODE = os.environ.get("STORAGE_ENCRYPTION_MODE", "plaintext")
    STORAGE_APPLICATION_KEY_FILE = os.environ.get("STORAGE_APPLICATION_KEY_FILE") or None
    STORAGE_REGISTRY_KEY_FILE = os.environ.get("STORAGE_REGISTRY_KEY_FILE") or None
    # Creation is an explicit first-launch operation, not automatic recovery.
    STORAGE_ALLOW_CREATE = os.environ.get("STORAGE_ALLOW_CREATE", "false")
    # SEC10: development remains explicit HTTP; secured policy is opt-in until
    # the TLS listener/gateway increments supply encrypted network connections.
    SEC10_TRANSPORT_MODE = os.environ.get("SEC10_TRANSPORT_MODE", "development")
    SEC10_HTTPS_ORIGIN = os.environ.get("SEC10_HTTPS_ORIGIN") or None
    SEC10_HSTS_MAX_AGE = os.environ.get("SEC10_HSTS_MAX_AGE", "300")
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///evp.sqlite")
    # SEC-01 — Separate synthetic authority: registry records live outside evp.sqlite
    # so an application account is not itself treated as eligibility evidence.
    SQLALCHEMY_BINDS = {
        "registry": os.environ.get(
            "CITIZEN_REGISTRY_DATABASE_URL", "sqlite:///citizen_registry.sqlite"
        ),
    }
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # SEC-20 — Recovery sets belong outside the live Flask instance directory.
    # Relative paths resolve from the project root. Only the explicit backup
    # worker runs scheduling; constructing a Flask/Gunicorn app starts no jobs.
    BACKUP_DIRECTORY = os.environ.get("BACKUP_DIRECTORY", "backups")
    BACKUP_TIMEOUT_SECONDS = 30.0
    # Validate these in the operator/worker path so bad backup-only settings do
    # not stop existing HTTP serving. Environment overrides arrive as strings.
    BACKUP_INTERVAL_SECONDS = os.environ.get("BACKUP_INTERVAL_SECONDS", 300)
    BACKUP_RETENTION_COUNT = os.environ.get("BACKUP_RETENTION_COUNT", 10)
    # SEC-19 — Bound each read-only SQLite readiness probe's lock wait.
    # This does not change application transaction/busy-timeout behavior.
    AVAILABILITY_PROBE_TIMEOUT_SECONDS = 1.0
    # SEC-19 — Bound writer contention on both stores below worker timeouts.
    SQLITE_BUSY_TIMEOUT_MS = int(os.environ.get("SQLITE_BUSY_TIMEOUT_MS", "1000"))
    # SEC-19 — Enable only behind our single header-replacing proxy. Local
    # Python runs directly and does not trust client forwarding headers.
    TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "0") == "1"
    # SEC-05 — Trusted role selects these server-side inactivity limits.
    ADMIN_INACTIVITY_TIMEOUT_SECONDS = 180
    VOTER_INACTIVITY_TIMEOUT_SECONDS = 600
    # SEC-09 — Prototype authorisation lifetime, independent of session inactivity
    # and the SEC08 review envelope's own maximum lifetime.
    VOTING_AUTHORISATION_TTL_SECONDS = int(os.environ.get("VOTING_AUTHORISATION_TTL_SECONDS", "300"))
    # SEC12: key used to sign audit log entries. If not set, one is derived from SECRET_KEY.
    AUDIT_HMAC_KEY = os.environ.get("AUDIT_HMAC_KEY") or None
    # SEC08 primitives only: enforced when the integrity service is used.
    # Independent 32-byte key encoded as 64 lowercase hex characters; no fallback.
    BALLOT_INTEGRITY_KEY = os.environ.get("BALLOT_INTEGRITY_KEY") or None
    BALLOT_INTEGRITY_KEY_ID = os.environ.get("BALLOT_INTEGRITY_KEY_ID", "v1")
    BALLOT_INTEGRITY_VERIFICATION_KEYS = os.environ.get("BALLOT_INTEGRITY_VERIFICATION_KEYS") or None


def voting_authorisation_ttl(config):
    """Reject invalid policy rather than silently disabling token expiration."""
    seconds = config.get("VOTING_AUTHORISATION_TTL_SECONDS")
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("VOTING_AUTHORISATION_TTL_SECONDS must be a positive integer")
    return seconds
