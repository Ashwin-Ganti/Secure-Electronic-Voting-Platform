"""SEC11 configuration evidence, not proof of database encryption."""

from pathlib import Path

import pytest

from evp import create_app
from evp.security.storage import (
    StorageConfigurationError, load_storage_keys, validate_storage_startup,
)


@pytest.fixture
def storage_config(tmp_path):
    application = tmp_path / "application.key"
    registry = tmp_path / "registry.key"
    application.write_bytes(b"11" * 32 + b"\n")
    registry.write_bytes(b"22" * 32)
    return {"SECRET_KEY": "test-only-secret", "STORAGE_ENCRYPTION_MODE": "sqlcipher",
            "STORAGE_APPLICATION_KEY_FILE": str(application),
            "STORAGE_REGISTRY_KEY_FILE": str(registry)}


def test_keys_load_without_exposing_secret_fields(storage_config):
    keys = load_storage_keys(storage_config)
    assert keys.application == bytes.fromhex("11" * 32)
    assert keys.registry == bytes.fromhex("22" * 32)
    assert repr(keys) == "StorageKeys()"


@pytest.mark.parametrize("setting", ["STORAGE_APPLICATION_KEY_FILE", "STORAGE_REGISTRY_KEY_FILE"])
@pytest.mark.parametrize("value", [b"", b"1" * 63, b"A" * 64, b"g" * 64,
                                    b"11" * 32 + b"\n\n", b"x" * 100000,
                                    b"\xff" * 64, b"11" * 32 + b"\r\n"])
def test_malformed_keys_rejected(storage_config, setting, value):
    Path(storage_config[setting]).write_bytes(value)
    with pytest.raises(StorageConfigurationError, match="64 lowercase hex"):
        load_storage_keys(storage_config)


@pytest.mark.parametrize("path", [None, "", "relative.key", "/nonexistent-sec11-test/key", "/invalid\0key"])
def test_invalid_paths_rejected(storage_config, path):
    storage_config["STORAGE_APPLICATION_KEY_FILE"] = path
    with pytest.raises(StorageConfigurationError):
        load_storage_keys(storage_config)


def test_directory_is_not_a_key(storage_config, tmp_path):
    storage_config["STORAGE_APPLICATION_KEY_FILE"] = str(tmp_path)
    with pytest.raises(StorageConfigurationError):
        load_storage_keys(storage_config)


def test_duplicate_database_keys_rejected(storage_config):
    storage_config["STORAGE_REGISTRY_KEY_FILE"] = storage_config["STORAGE_APPLICATION_KEY_FILE"]
    with pytest.raises(StorageConfigurationError, match="must differ"):
        load_storage_keys(storage_config)


@pytest.mark.parametrize("setting", ["SECRET_KEY", "AUDIT_HMAC_KEY", "BALLOT_INTEGRITY_KEY"])
@pytest.mark.parametrize("value", ["11" * 32, bytes.fromhex("11" * 32), "22" * 32])
def test_existing_key_reuse_rejected(storage_config, setting, value):
    storage_config[setting] = value
    with pytest.raises(StorageConfigurationError, match="independent"):
        load_storage_keys(storage_config)


@pytest.mark.parametrize("mode", [None, True, "", "SQLCIPHER", "false", "typo"])
def test_unknown_mode_cannot_silently_disable_encryption(mode):
    with pytest.raises(StorageConfigurationError):
        validate_storage_startup({"STORAGE_ENCRYPTION_MODE": mode})


def test_explicit_plaintext_mode_requires_no_keys():
    validate_storage_startup({"STORAGE_ENCRYPTION_MODE": "plaintext"})


@pytest.mark.parametrize("creation", [None, 1, 0, "yes", "TRUE", "", []])
def test_creation_flag_requires_explicit_boolean(creation):
    with pytest.raises(StorageConfigurationError):
        validate_storage_startup({"STORAGE_ENCRYPTION_MODE": "plaintext",
                                  "STORAGE_ALLOW_CREATE": creation})


@pytest.mark.parametrize("testing", [False, True])
def test_missing_stores_refused_before_engine_setup(storage_config, monkeypatch, testing, tmp_path):
    from evp.extensions import db
    def unexpected_init(*args, **kwargs):
        pytest.fail("Database setup must not run after SEC11 rejection")
    monkeypatch.setattr(db, "init_app", unexpected_init)
    with pytest.raises(StorageConfigurationError, match="database missing"):
        create_app({**storage_config, "TESTING": testing,
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'missing.sqlite'}",
                    "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{tmp_path / 'missing-registry.sqlite'}"}})


def test_errors_do_not_expose_file_paths_or_contents(storage_config):
    path = storage_config["STORAGE_APPLICATION_KEY_FILE"]
    Path(path).write_text("private-invalid-test-value")
    with pytest.raises(StorageConfigurationError) as error:
        load_storage_keys(storage_config)
    assert path not in str(error.value)
    assert "private-invalid-test-value" not in str(error.value)
