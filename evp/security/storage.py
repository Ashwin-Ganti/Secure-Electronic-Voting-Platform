"""SEC11 configuration foundation; this module does not yet encrypt databases."""

import hmac
import re
from dataclasses import dataclass, field
from pathlib import Path


class StorageConfigurationError(RuntimeError):
    """Operator-facing error that excludes paths, secret contents and OS errors."""


@dataclass(frozen=True)
class StorageKeys:
    application: bytes = field(repr=False)
    registry: bytes = field(repr=False)


def _read_key(config, setting):
    path = config.get(setting)
    if not isinstance(path, str) or not path or not Path(path).is_absolute():
        raise StorageConfigurationError(f"SEC11: {setting} requires an absolute key-file path.")
    try:
        with open(path, "rb") as source:
            raw = source.read(66)
    except (OSError, ValueError):
        raise StorageConfigurationError(f"SEC11: cannot read {setting}.") from None
    # Bounded reads also detect oversized files, without loading their contents.
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", raw):
        raise StorageConfigurationError(f"SEC11: {setting} requires 64 lowercase hex characters.")
    return bytes.fromhex(raw.decode("ascii").strip())


def load_storage_keys(config):
    """Load separate keys; never derive them from existing application secrets."""
    application = _read_key(config, "STORAGE_APPLICATION_KEY_FILE")
    registry = _read_key(config, "STORAGE_REGISTRY_KEY_FILE")
    if hmac.compare_digest(application, registry):
        raise StorageConfigurationError("SEC11: application and registry keys must differ.")
    for setting in ("SECRET_KEY", "AUDIT_HMAC_KEY", "BALLOT_INTEGRITY_KEY"):
        existing = config.get(setting)
        if not isinstance(existing, (str, bytes)):
            continue
        encoded = existing.encode("utf-8") if isinstance(existing, str) else existing
        candidates = [encoded]
        if re.fullmatch(rb"[0-9a-fA-F]{64}", encoded):
            candidates.append(bytes.fromhex(encoded.decode("ascii")))
        if any(hmac.compare_digest(key, other)
               for key in (application, registry) for other in candidates):
            raise StorageConfigurationError("SEC11: storage keys must be independent of application keys.")
    return StorageKeys(application, registry)


def validate_storage_startup(config):
    """Never let requested encrypted mode start with ordinary SQLite engines."""
    mode = config.get("STORAGE_ENCRYPTION_MODE", "plaintext")
    if mode not in ("plaintext", "sqlcipher"):
        raise StorageConfigurationError("SEC11: STORAGE_ENCRYPTION_MODE must be plaintext or sqlcipher.")
    if mode == "plaintext":
        return
    load_storage_keys(config)
    raise StorageConfigurationError(
        "SEC11: SQLCipher engine integration is not available yet; encrypted mode cannot start."
    )
