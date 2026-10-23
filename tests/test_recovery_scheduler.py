"""SEC-20 — Retention and scheduling without wall-clock sleeps or live data."""

import signal
from threading import Event
from types import SimpleNamespace

import pytest

from evp.services import recovery, recovery_scheduler as scheduler


@pytest.fixture
def recovery_app(app, tmp_path):
    app.config.update(BACKUP_DIRECTORY=str(tmp_path / "recovery-store"),
                      BACKUP_INTERVAL_SECONDS=300, BACKUP_RETENTION_COUNT=10)
    with app.app_context():
        yield app


def _sets(count):
    return [recovery.create_recovery_set()["recovery_id"] for _ in range(count)]


def test_retention_keeps_newest_verified_sets(recovery_app):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 2
    identifiers = _sets(4)
    removed = recovery.prune_recovery_sets(identifiers[-1])
    assert set(removed) == set(identifiers[:2])
    assert {item["recovery_id"] for item in recovery.list_recovery_sets()} == set(identifiers[2:])
    assert all(item["status"] == "verified" for item in recovery.list_recovery_sets())


def test_default_retention_keeps_ten(recovery_app):
    assert recovery.positive_backup_setting("BACKUP_RETENTION_COUNT") == 10
    identifiers = _sets(12)
    recovery.prune_recovery_sets(identifiers[-1])
    assert {item["recovery_id"] for item in recovery.list_recovery_sets()} == set(identifiers[-10:])


def test_protected_set_survives_even_when_older_than_newest_count(recovery_app):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 1
    identifiers = _sets(3)
    assert recovery.prune_recovery_sets(identifiers[0]) == [identifiers[1]]
    assert {item["recovery_id"] for item in recovery.list_recovery_sets()} == {identifiers[0], identifiers[2]}


def test_retention_ignores_invalid_partial_unrelated_and_symlink_artifacts(recovery_app, tmp_path):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 1
    identifiers = _sets(3)
    root = recovery.backup_directory()
    bad = root / identifiers[0] / "evp.sqlite"
    bad.write_bytes(b"corrupt fixture")
    partial = root / ".incomplete-fixture"
    partial.mkdir()
    unknown = root / "operator-notes.txt"
    unknown.write_text("preserve")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sentinel").write_text("preserve")
    link = root / "backup-20200101T000000000000Z-00000000000000000000000000000000"
    link.symlink_to(outside, target_is_directory=True)
    assert recovery.prune_recovery_sets(identifiers[-1]) == [identifiers[1]]
    assert bad.read_bytes() == b"corrupt fixture"
    assert partial.is_dir() and unknown.read_text() == "preserve"
    assert link.is_symlink() and (outside / "sentinel").read_text() == "preserve"
    assert recovery.verify_recovery_set(identifiers[-1])["status"] == "complete"


def test_invalid_protected_set_refuses_all_pruning(recovery_app):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 1
    identifiers = _sets(3)
    (recovery.backup_directory() / identifiers[-1] / "manifest.json").write_text("{}")
    with pytest.raises(recovery.RecoveryError):
        recovery.prune_recovery_sets(identifiers[-1])
    assert all((recovery.backup_directory() / identifier).exists() for identifier in identifiers)


def test_deletion_error_preserves_the_newest_recovery_point(recovery_app, monkeypatch):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 1
    identifiers = _sets(2)

    def fail(_path):
        raise PermissionError("fixture-only diagnostic")

    monkeypatch.setattr(recovery.shutil, "rmtree", fail)
    with pytest.raises(recovery.RecoveryError, match="Backup retention failed"):
        recovery.prune_recovery_sets(identifiers[-1])
    assert recovery.verify_recovery_set(identifiers[-1])["status"] == "complete"


@pytest.mark.parametrize("setting", ["BACKUP_INTERVAL_SECONDS", "BACKUP_RETENTION_COUNT"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "no", "0", float("inf")])
def test_invalid_worker_configuration_fails_before_backing_up(recovery_app, setting, value):
    recovery_app.config[setting] = value
    with pytest.raises(recovery.RecoveryError, match=setting):
        scheduler.run_backup_worker(Event(), lambda _: None, once=True)
    assert not recovery.backup_directory().exists()


def test_environment_style_positive_strings_are_supported(recovery_app):
    recovery_app.config.update(BACKUP_INTERVAL_SECONDS="300", BACKUP_RETENTION_COUNT="10")
    assert recovery.positive_backup_setting("BACKUP_INTERVAL_SECONDS") == 300
    assert recovery.positive_backup_setting("BACKUP_RETENTION_COUNT") == 10


def test_worker_lock_excludes_second_worker_and_releases_on_exception(recovery_app):
    with pytest.raises(RuntimeError, match="fixture exit"):
        with scheduler.worker_lock():
            with pytest.raises(recovery.RecoveryError, match="lock unavailable"):
                with scheduler.worker_lock():
                    pytest.fail("Second worker acquired the same store")
            raise RuntimeError("fixture exit")
    # A persistent lock file is not a stale lock: the OS released ownership.
    with scheduler.worker_lock():
        pass


class FakeStop:
    def __init__(self, cycles):
        self.cycles = cycles
        self.waits = []

    def is_set(self):
        return len(self.waits) >= self.cycles

    def wait(self, seconds):
        self.waits.append(seconds)


def test_failure_retries_next_interval_without_pruning_then_succeeds(recovery_app, monkeypatch):
    stop = FakeStop(2)
    calls = []
    reports = []
    ticks = iter([10, 12, 310, 311])
    monkeypatch.setattr(scheduler, "time", SimpleNamespace(monotonic=lambda: next(ticks)))

    def create():
        calls.append("create")
        if len(calls) == 1:
            raise recovery.RecoveryError("Store temporarily unavailable")
        return {"recovery_id": "new-set"}

    def prune(identifier):
        calls.append(("prune", identifier))
        return []

    monkeypatch.setattr(scheduler, "create_recovery_set", create)
    monkeypatch.setattr(scheduler, "prune_recovery_sets", prune)
    scheduler.run_backup_worker(stop, reports.append)
    assert calls == ["create", "create", ("prune", "new-set")]
    assert stop.waits == [298, 299]
    assert reports[0].startswith("backup_failed:")
    assert "backup_created: new-set" in reports


def test_repeated_actual_cycles_create_unique_backups_and_apply_retention(recovery_app):
    recovery_app.config["BACKUP_RETENTION_COUNT"] = 2
    reports = []
    scheduler.run_backup_worker(FakeStop(4), reports.append)
    created = [line.split(": ")[1] for line in reports if line.startswith("backup_created:")]
    assert len(set(created)) == 4
    assert {item["recovery_id"] for item in recovery.list_recovery_sets()} == set(created[-2:])


def test_retention_error_is_reported_without_stopping_future_cycles(recovery_app, monkeypatch):
    reports = []

    def fail(_identifier):
        raise recovery.RecoveryError("Retention unavailable")

    monkeypatch.setattr(scheduler, "prune_recovery_sets", fail)
    scheduler.run_backup_worker(FakeStop(2), reports.append)
    assert len(recovery.list_recovery_sets()) == 2
    assert sum(line.startswith("retention_failed:") for line in reports) == 2


def test_stop_event_avoids_new_work(recovery_app, monkeypatch):
    stop = Event()
    stop.set()
    monkeypatch.setattr(scheduler, "create_recovery_set", lambda: pytest.fail("Stopped worker ran a backup"))
    scheduler.run_backup_worker(stop, lambda _: None)
    assert recovery.list_recovery_sets() == []


def test_cli_once_creates_verified_set_and_restores_signal_handlers(recovery_app):
    before = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    result = recovery_app.test_cli_runner().invoke(args=["backup", "watch", "--once"])
    assert result.exit_code == 0, result.output
    assert "backup_created:" in result.output and "retention_completed:" in result.output
    assert len(recovery.list_recovery_sets()) == 1
    assert all(signal.getsignal(signum) == handler for signum, handler in before.items())


def test_cli_once_failure_exits_nonzero_without_pruning(recovery_app, monkeypatch):
    identifiers = _sets(2)

    def fail():
        raise recovery.RecoveryError("Simulated unavailable database")

    monkeypatch.setattr(scheduler, "create_recovery_set", fail)
    result = recovery_app.test_cli_runner().invoke(args=["backup", "watch", "--once"])
    assert result.exit_code != 0 and "backup_failed:" in result.output
    assert {item["recovery_id"] for item in recovery.list_recovery_sets()} == set(identifiers)
