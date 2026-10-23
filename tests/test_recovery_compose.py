"""SEC-20 — Validate effective Compose persistence without touching a daemon."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("override,source", [
    (None, None),
    ("docker/compose.sec19-test.yaml", "sec19_test_data"),
    ("docker/compose.sec19-load.yaml", "sec19_load_data"),
])
def test_backup_storage_and_disposable_source_isolation(override, source):
    if shutil.which("docker") is None:
        pytest.skip("Docker Compose CLI required for effective configuration checks")
    if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode:
        pytest.skip("Docker Compose plugin unavailable")
    command = ["docker", "compose", "--env-file", os.devnull, "-f", str(ROOT / "compose.yaml")]
    if override:
        command += ["-f", str(ROOT / override)]
    env = dict(os.environ, SECRET_KEY="SEC20-TEST-ONLY-compose-secret",
               BACKUP_INTERVAL_SECONDS="300", BACKUP_RETENTION_COUNT="10")
    result = subprocess.run(command + ["config", "--format", "json"],
                            capture_output=True, text=True, env=env, check=True)
    config = json.loads(result.stdout)
    worker = config["services"]["backup"]
    mounts = {mount["target"]: mount for mount in worker["volumes"]}
    assert mounts["/app/instance"]["read_only"] is True
    assert mounts["/app/backups"]["type"] == "volume"
    assert mounts["/app/backups"]["source"] == "backup_data"
    assert worker["environment"]["BACKUP_DIRECTORY"] == "/app/backups"
    assert worker["environment"]["BACKUP_INTERVAL_SECONDS"] == "300"
    assert worker["environment"]["BACKUP_RETENTION_COUNT"] == "10"
    assert worker["depends_on"]["web"]["condition"] == "service_healthy"
    assert worker["command"] == ["python", "-m", "flask", "--app", "evp", "backup", "watch"]
    assert not worker.get("ports")
    if source:
        assert mounts["/app/instance"]["type"] == "volume"
        assert mounts["/app/instance"]["source"] == source
    else:
        assert mounts["/app/instance"]["source"].endswith("/instance/docker")
        web = config["services"]["web"]
        assert any(mount["target"] == "/app/backups" and mount["source"] == "backup_data"
                   for mount in web["volumes"])
