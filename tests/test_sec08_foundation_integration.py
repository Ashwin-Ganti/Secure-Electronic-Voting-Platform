from tests.ballot_helpers import ballot_post
"""SEC08 combined with SEC01 eligibility and SEC17 result publication."""
import pytest

from evp.extensions import db
from evp.models import (
    AuditLog, BallotIntegrity, BallotReview, Election, SyntheticCitizenProfile,
    SyntheticElector, User, Vote, VotePreference, VoterElectionApproval,
)
from evp.services.ballot_submission import accept_ballot
from evp.services.eligibility import EligibilityDenied
from tests.ballot_helpers import post_ballot, review_fields

URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}
ADMIN = ('demo-admin', 'TEST-ONLY-long-admin-pass')


@pytest.mark.parametrize('change', ['approval', 'link', 'citizenship', 'age', 'active', 'enrolled'])
def test_current_eligibility_required_after_review_in_route_and_acceptance(app, client, login, change):
    login()
    fields = review_fields(ballot_post(client, URL, data=RANKS))
    assert set(fields) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    with client.session_transaction() as session:
        binding = session['ballot_binding']
        session_token = session['auth_session_token']
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        user_id = voter.id
        if change == 'approval':
            db.session.get(VoterElectionApproval, (user_id, 1)).approved = False
        elif change == 'link':
            db.session.delete(voter.registry_link)
        elif change in ('citizenship', 'age'):
            profile = db.session.get(SyntheticCitizenProfile, 'DEMO-ELECTOR-001')
            if change == 'citizenship':
                profile.is_citizen = False
            else:
                from datetime import date
                profile.date_of_birth = date(2020, 1, 1)
        else:
            setattr(db.session.get(SyntheticElector, 'DEMO-ELECTOR-001'), change, False)
        db.session.commit()
    response = ballot_post(client, URL + '/confirm', data=fields)
    assert response.status_code == 403
    assert fields['payload'].encode() not in response.data
    assert b'name="rank_1"' not in response.data
    with app.app_context():
        with pytest.raises(EligibilityDenied):
            accept_ballot(user_id, 1, **{k: v for k, v in fields.items() if k != 'csrf_token'},
                          session_binding=binding, session_token=session_token)
        assert not db.session.get(BallotReview, (user_id, 1)).consumed
        for model in (Vote, VotePreference, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


@pytest.mark.parametrize('phase', ['publish', 'public_view'])
@pytest.mark.parametrize('damage', ['tag', 'ranking', 'metadata', 'missing_evidence'])
def test_publication_and_public_results_reject_modified_ballots(app, client, login, phase, damage):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        election = db.session.get(Election, 1)
        election.status = 'closed'
        db.session.commit()
    login(*ADMIN)
    if phase == 'public_view':
        assert client.post('/admin/elections/1/release').status_code == 302
    with app.app_context():
        statements = {
            'tag': "UPDATE ballot_integrity SET tag='invalid'",
            'ranking': 'UPDATE vote_preference SET rank=8 WHERE rank=1',
            'metadata': "UPDATE candidate SET name='Injected label' WHERE id=1",
            'missing_evidence': 'DELETE FROM ballot_integrity',
        }
        db.session.execute(db.text(statements[damage]))
        db.session.commit()
    if phase == 'publish':
        response = client.post('/admin/elections/1/release')
    else:
        login()
        response = client.get(URL + '/results')
    assert response.status_code == 409
    assert response.headers['Cache-Control'] == 'no-store'
    assert b'ballot verification failed' in response.data
    for secret in (b'Total votes recorded', b'First-choice counts', b'Injected label', b'Round 1'):
        assert secret not in response.data
    with app.app_context():
        assert db.session.get(Election, 1).results_released is (phase == 'public_view')
        event = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'integrity.tally_blocked'))
        assert event is not None and event.actor_id is None and event.source_ip is None
