"""SEC-20 — End-to-end isolated loss/corruption/tamper recovery and regressions."""

import json
import sys
from types import SimpleNamespace

import pytest

from evp.services.recovery import ID_PATTERN
from tools import recovery_drill as drill


@pytest.mark.parametrize("scenario", ["loss", "corruption", "tamper"])
def test_recovery_drill_checks_real_committed_state_and_security(scenario):
    result = drill.run_scenario(scenario)
    assert result["scenario"] == scenario
    assert ID_PATTERN.fullmatch(result["recovery_id"])
    assert all(result["checks"].values())
    if scenario == "tamper":
        assert result["rto_seconds"] is None
        assert result["checks"]["healthy_target_unchanged"]
        assert result["checks"]["new_target_not_published"]
    else:
        assert result["failed_readiness_observed"]
        assert result["rto_seconds"] >= 0  # Observation, never a hardware speed threshold.
        assert "Flask readiness" in result["rto_boundary"]
        assert result["checks"]["all_committed_rows_preserved"]
        assert result["checks"]["fresh_admin_and_voter_mfa"]
        assert result["checks"]["eligible_adult_citizen_and_card"]
        assert result["checks"]["unlinked_voter_denied"]
        assert result["checks"]["duplicate_vote_refused"]
        assert result["checks"]["new_vote_after_recovery"]
        assert result["checks"]["admin_180_second_timeout"]
        assert result["checks"]["voter_600_second_timeout"]
        assert result["recovered_counts"] == {
            "user": 4, "election": 1, "candidate": 3, "synthetic_elector": 25,
            "vote": 1, "voter_participation": 1, "ballot_integrity": 1,
            "vote_preference": 3, "ballot_review": 0}
    serialized = json.dumps(result)
    for forbidden in ("password_hash", "SECRET_KEY", "DEMO-ELECTOR", "demo-voter", "payload", "verification_code"):
        assert forbidden not in serialized


def test_drill_never_uses_environment_database_paths(tmp_path, monkeypatch):
    application = tmp_path / "developer-evp.sqlite"
    registry = tmp_path / "developer-registry.sqlite"
    application.write_bytes(b"Never touch the developer application store")
    registry.write_bytes(b"Never touch the developer registry store")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{application}")
    monkeypatch.setenv("CITIZEN_REGISTRY_DATABASE_URL", f"sqlite:///{registry}")
    monkeypatch.setenv("BACKUP_DIRECTORY", str(tmp_path / "developer-backups"))
    assert all(drill.run_scenario("loss")["checks"].values())
    assert application.read_bytes() == b"Never touch the developer application store"
    assert registry.read_bytes() == b"Never touch the developer registry store"
    assert not (tmp_path / "developer-backups").exists()


def test_unknown_scenario_is_not_interpreted_as_a_database_path(tmp_path):
    with pytest.raises(drill.DrillError, match="Unknown"):
        drill.run_scenario(str(tmp_path))


def test_cli_writes_new_aggregate_report_and_refuses_overwrite(tmp_path, monkeypatch, capsys):
    output = tmp_path / "reports" / "drill.json"
    monkeypatch.setattr(sys, "argv", ["recovery_drill", "--scenario", "tamper", "--output", str(output)])
    drill.main()
    assert json.loads(capsys.readouterr().out) == json.loads(output.read_text())
    before = output.read_bytes()
    with pytest.raises(SystemExit) as error:
        drill.main()
    assert error.value.code != 0
    assert output.read_bytes() == before


def test_failure_closes_databases_and_removes_all_owned_artifacts(monkeypatch):
    owned = []
    original = drill.tempfile.TemporaryDirectory

    def directory(**kwargs):
        result = original(**kwargs)
        owned.append(result.name)
        return result

    def fail(*_args):
        raise drill.DrillError("Injected post-restore check failure")

    monkeypatch.setattr(drill, "tempfile", SimpleNamespace(TemporaryDirectory=directory))
    monkeypatch.setattr(drill, "_exercise_restored", fail)
    with pytest.raises(drill.DrillError, match="Injected"):
        drill.run_scenario("corruption")
    assert owned
    assert all(not drill.Path(path).exists() for path in owned)
