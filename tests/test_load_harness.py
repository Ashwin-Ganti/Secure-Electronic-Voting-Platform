"""SEC-19 — Deterministic accounting/safety tests, no timed performance gates."""

import json

import pytest

from evp.extensions import db
from evp.models import AuthenticatedSession, Election, User
from evp.services import sessions
from tools import load_test
from tools.load_fixtures import protected_snapshot
from tools.load_test import Response, category, latency_summary, local_base_url, profile_passes, run_workload, summarize


@pytest.mark.parametrize("value", ["http://localhost:5056/", "http://127.0.0.1:5000",
                                   "http://[::1]:5056", "http://proxy:5056",
                                   "http://10.1.2.3:5056", "http://172.16.0.2", "http://192.168.1.5"])
def test_only_local_targets_are_accepted(value):
    assert local_base_url(value) == value.rstrip("/")


@pytest.mark.parametrize("value", ["https://localhost", "file:///etc/passwd", "http://example.com",
                                   "http://8.8.8.8", "http://[2606:4700::1111]", "http://169.254.169.254",
                                   "http://user:secret@localhost", "http://@localhost", "http://proxy/login",
                                   "http://proxy?secret=x", "http://proxy#fragment", "http://proxy:999999"])
def test_external_or_ambiguous_targets_are_rejected(value):
    with pytest.raises(ValueError):
        local_base_url(value)


@pytest.mark.parametrize("response,expected", [
    (Response(200, 1, b"expected marker"), "successful"),
    (Response(200, 1, b"login page"), "unexpected"),
    (Response(302, 1), "unexpected"),
    (Response(403, 1), "unexpected"),
    (Response(429, 1, b'{"status":"throttled"}'), "throttled"),
    (Response(429, 1, b"malformed"), "unexpected"),
    (Response(503, 1, b"unavailable"), "unavailable"),
    (Response(500, 1), "unexpected"),
    (Response(0, 1, error="transport_error"), "unexpected"),
    (Response(200, 1, b"expected marker", "oversized_response"), "unexpected"),
])
def test_response_classification_does_not_count_redirects_or_failures_as_success(response, expected):
    assert category(response, b"expected marker") == expected


def test_metrics_separate_admission_rejection_and_success_latency_without_secrets():
    samples = [(Response(200, 100, b"sensitive test content"), "successful"),
               (Response(429, 1), "throttled"), (Response(503, 3), "unavailable"),
               (Response(500, 20), "unexpected"),
               (Response(0, 30, error="transport_error"), "unexpected")]
    report = summarize(samples, elapsed=2, concurrency=3, peak=3)
    assert (report["successful"], report["throttled_429"], report["controlled_503"], report["unexpected"]) == (1, 1, 1, 2)
    assert report["total_requests"] == 5 and report["requests_per_second"] == 2.5
    assert report["successful_requests_per_second"] == 0.5
    assert report["successful_latency_ms"]["p95"] == 100
    assert report["rejected_latency_ms"]["average"] == 2
    assert "sensitive test content" not in json.dumps(report)
    assert report["status_counts"] == {"200": 1, "429": 1, "503": 1, "500": 1, "transport_error": 1}


def test_latency_interpolation_handles_empty_single_and_small_samples():
    assert latency_summary([]) == {"average": None, "p50": None, "p95": None, "maximum": None}
    assert latency_summary([7]) == {"average": 7, "p50": 7, "p95": 7, "maximum": 7}
    assert latency_summary([10, 20, 30, 40, 50]) == {"average": 30, "p50": 30, "p95": 48, "maximum": 50}


def test_each_worker_owns_one_client_and_all_requested_work_is_accounted_for():
    class Client:
        def __init__(self):
            self.calls = []
        def request(self, path):
            self.calls.append(path)
            marker = dict(load_test.SCENARIOS["mixed"])[path]
            return Response(200, 1, marker)
    clients = [Client(), Client(), Client()]
    report = run_workload(clients, 8, "mixed", think_time=0)
    assert [len(client.calls) for client in clients] == [3, 3, 2]
    assert report["total_requests"] == report["successful"] == 8
    assert report["unexpected"] == 0
    assert 1 <= report["peak_in_flight"] <= 3


@pytest.mark.parametrize("profile,metrics,passes", [
    ("normal", {"successful": 10, "total_requests": 10, "unexpected": 0, "throttled_429": 0}, True),
    ("normal", {"successful": 9, "total_requests": 10, "unexpected": 0, "throttled_429": 1}, False),
    ("overload", {"successful": 2, "total_requests": 10, "unexpected": 0, "throttled_429": 8}, True),
    ("overload", {"successful": 2, "total_requests": 10, "unexpected": 1, "throttled_429": 7}, False),
    ("overload", {"successful": 10, "total_requests": 10, "unexpected": 0, "throttled_429": 0}, False),
])
def test_functional_pass_criteria_have_no_hardware_latency_threshold(profile, metrics, passes):
    assert profile_passes(profile, metrics) is passes


def test_cli_requires_disposable_environment_before_fixture_setup(monkeypatch):
    monkeypatch.delenv("EVP_DISPOSABLE_LOAD", raising=False)
    with pytest.raises(SystemExit) as caught:
        load_test.main(["--profile", "normal"])
    assert caught.value.code == 2


@pytest.mark.parametrize("arguments", [["--concurrency", "0"], ["--requests", "1"],
                                        ["--timeout", "nan"], ["--think-time", "-1"]])
def test_invalid_workload_fails_before_setup(monkeypatch, arguments):
    monkeypatch.setenv("EVP_DISPOSABLE_LOAD", "1")
    with pytest.raises(SystemExit) as caught:
        load_test.main(["--profile", "normal", *arguments])
    assert caught.value.code == 2


def test_snapshot_allows_only_activity_refresh_and_detects_protected_state_changes(app, monkeypatch):
    from datetime import datetime, timedelta, timezone
    now = datetime(2026, 10, 22, tzinfo=timezone.utc)
    monkeypatch.setattr(sessions, "utc_now", lambda: now)
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        token = sessions.start_session(user.id)
        db.session.commit()
        user_id = user.id
    before = protected_snapshot(app)
    monkeypatch.setattr(sessions, "utc_now", lambda: now + timedelta(seconds=1))
    with app.app_context():
        assert sessions.refresh_session(token, user_id).active
        db.session.commit()
    assert protected_snapshot(app) == before
    with app.app_context():
        db.session.get(Election, 1).title = "Changed protected test election"
        db.session.commit()
    assert protected_snapshot(app) != before


def test_load_verification_uses_sec07_participation_and_review_cleanup(app, client, login):
    from evp.models import VoterParticipation
    from evp.services.ballot_verification import StoredBallotIntegrityError
    from tests.ballot_helpers import post_ballot
    from tools.load_fixtures import LoadFixture
    login()
    assert post_ballot(client, "/voter/elections/1", data={
        "rank_1": "1", "rank_2": "2", "rank_3": "3"}).status_code == 302
    verifier = object.__new__(LoadFixture)
    verifier.app = app
    result = verifier.verify_ballots()
    assert result["votes"] == result["participations"] == result["integrity_evidence"] == 1
    assert result["consumed_reviews"] == 0
    with app.app_context():
        db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
    with pytest.raises(StoredBallotIntegrityError):
        verifier.verify_ballots()
