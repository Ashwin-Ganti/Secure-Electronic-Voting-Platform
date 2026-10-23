from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from types import SimpleNamespace

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import RequestEntityTooLarge

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, VoterRegistryLink
from ..services import audit, ballot_integrity, voting_authorisation
from ..services.ballot_submission import (
    AlreadyVoted, BallotBusy, BallotConflict, ElectionIntegrityConflict, prepare_ballot,
)
from ..services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from ..services.voting import LEGACY_MESSAGE, cast_vote, has_legacy_votes, receipt_election_id
from ..services.participation import has_participated, participated_election_ids
from ..services.eligibility import EligibilityDenied, EligibilityStatus, check_eligibility
from ..services.forms import protected_form, valid_ballot_csrf
from ..services.registry import RegistryValidationError, link_voter_card
from ..services.voting import are_results_public, get_election_tally

bp = Blueprint("voter", __name__, url_prefix="/voter")


@bp.after_request
def prevent_voter_response_storage(response):
    # SEC07 — Rankings, review envelopes and voter state must not be cached.
    # This is a cache directive, not a promise of browser-history erasure.
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


def _deny_ballot(election, decision):
    # SEC-01 — A denial page exposes no candidates or ballot form. A registry
    # outage is unavailable service (503), never an implicit eligibility grant.
    status = 503 if decision.status is EligibilityStatus.REGISTRY_UNAVAILABLE else 403
    return render_template("voter/eligibility_denied.html", election=election,
                           message=decision.message), status


@bp.get("/")
@role_required("voter")
def dashboard():
    elections = db.session.scalars(db.select(Election).where(Election.status == "open").order_by(Election.id.desc())).all()
    # SEC17: Also fetch explicitly released elections so voters can view past results
    released_elections = db.session.scalars(db.select(Election).where(Election.results_released == True).order_by(Election.id.desc())).all()
    voted_ids = participated_election_ids(g.user.id)
    return render_template("voter/dashboard.html", elections=elections, released_elections=released_elections, voted_ids=voted_ids)


@bp.route("/card", methods=["GET", "POST"])
@role_required("voter")
@protected_form
def card():
    if request.method == "POST":
        try:
            # SEC-01 — Ownership comes from the authenticated session. Submitted
            # user IDs, roles and eligibility claims cannot target another voter.
            link_voter_card(g.user, g.user, request.form.get("elector_reference", ""),
                            request.form.get("verification_code", ""))
            db.session.commit()
        except RegistryValidationError as error:
            db.session.rollback()
            flash(str(error), "danger")
        except IntegrityError:
            db.session.rollback()
            flash("Card details could not be verified or the card is already linked.", "danger")
        except SQLAlchemyError:
            db.session.rollback()
            abort(503, description="Card verification is unavailable. Please try again later.")
        else:
            flash("Card linked. Ask an administrator to approve you for each election.", "success")
            return redirect(url_for("voter.card"))
    link = db.session.get(VoterRegistryLink, g.user.id)
    elections = db.session.scalars(db.select(Election).order_by(Election.id.desc())).all()
    decisions = [(election, check_eligibility(g.user, election)) for election in elections]
    return render_template("voter/card.html", link=link, decisions=decisions)


@bp.route("/elections/<int:election_id>", methods=["GET", "POST"])
@role_required("voter")
def election_detail(election_id):
    election = db.get_or_404(Election, election_id)
    # SEC-01 — Gate BOTH GET and POST before rendering candidates or processing
    # submitted choices. Login alone, direct URLs, and form fields grant no access.
    decision = check_eligibility(g.user, election)
    if not decision.allowed:
        return _deny_ballot(election, decision)

    if has_participated(g.user.id, election.id):
        if request.method == "POST":
            return _duplicate_vote(election_id)
        return _recorded_ballot_page(election)
    legacy = has_legacy_votes(election.id)
    ranks = {}
    authorisation = None
    try:
        if request.method != "POST":
            if request.method == 'GET' and election.status == 'open' and not legacy and election.candidates:
                authorisation = voting_authorisation.issue_authorisation(
                    g.user.id, election.id, session.get('auth_session_token'))
        else:
            ranks = {candidate.id: request.form.get(f"rank_{candidate.id}", "")
                     for candidate in election.candidates}
            _require_ballot_csrf(election_id)
            current = voting_authorisation.validate_authorisation(
                g.user.id, election.id, session.get('auth_session_token'),
                request.form.get('authorisation_token'))
            if len(request.form.getlist('authorisation_token')) != 1:
                raise voting_authorisation.AuthorisationDenied()
            authorisation = SimpleNamespace(token=request.form['authorisation_token'],
                                            expires_at=current.expires_at)
            fields = {f"rank_{candidate.id}" for candidate in election.candidates}
            submitted = {key for key in request.form if key.startswith("rank_")}
            if submitted != fields or set(request.form) != fields | {"csrf_token", "authorisation_token"} or any(len(request.form.getlist(key)) != 1 for key in fields):
                raise ValueError("Rank every candidate exactly once, from 1 to the number of candidates.")
            try:
                ranked = [(int(rank), candidate_id) for candidate_id, rank in ranks.items()]
            except ValueError:
                raise ValueError("Enter a whole-number rank for every candidate.") from None
            if sorted(rank for rank, _ in ranked) != list(range(1, len(fields) + 1)):
                raise ValueError("Use each rank from 1 to the number of candidates exactly once.")
            binding = session.get("ballot_binding")
            if not binding:
                binding = ballot_integrity.new_nonce()
                session["ballot_binding"] = binding
            envelope, verified = prepare_ballot(g.user.id, election.id,
                [candidate_id for _, candidate_id in sorted(ranked)], binding)
    except ElectionIntegrityConflict:
        return _rejected(election.id, election_blocked=True)
    except AlreadyVoted:
        # SEC-02 — Another request may accept after the initial UI check.
        # Only the service transaction/database decides participation.
        return _duplicate_vote(election_id)
    except BallotBusy as error:
        db.session.rollback()
        return _failure_page(str(error), 503)
    except ballot_integrity.BallotIntegrityConfigurationError:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503)
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    except ballot_integrity.BallotIntegrityError:
        return _rejected(election.id)
    except SQLAlchemyError:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503, persist=False)
        return _failure_page("Your ballot was not accepted. Please try again later.", 503)
    except EligibilityDenied as error:
        # SEC-01 — A revoked grant must not fall back to rendering a ballot.
        return _deny_ballot(election, error.decision)
    except voting_authorisation.AuthorisationDenied:
        return _authorisation_rejected(election_id)
    except ValueError as error:
        flash(str(error), "danger")
    else:
        if request.method == "POST":
            response = render_template("voter/review.html", election=election, envelope=envelope,
                choices=verified.choices, authorisation=authorisation,
                remaining_seconds=max(0, min(authorisation.expires_at,
                    ballot_integrity._parse_json(envelope['payload'])['expires_at'])
                    - int(voting_authorisation.utc_now().timestamp())))
            return response, 200, {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    if has_participated(g.user.id, election.id):
        if request.method == "POST":
            return _duplicate_vote(election_id)
        return _recorded_ballot_page(election)
    return render_template("voter/election.html", election=election,
                           vote=None, ranks=ranks, authorisation=authorisation,
                           legacy=legacy, legacy_message=LEGACY_MESSAGE)


def _recorded_ballot_page(election, *, confirmation=False):
    display = SimpleNamespace(id=election.id, title=election.title, status=election.status)
    try:
        candidates, _ = load_verified_election_ballots(election.id)
        if not has_participated(g.user.id, election.id):
            db.session.rollback()
            abort(404)
        # Copy verified informational fields before releasing the snapshot lock.
        cards = [SimpleNamespace(name=candidate.name, description=candidate.description)
                 for candidate in candidates]
    except StoredBallotIntegrityError:
        if not audit.security_failure("integrity.stored_ballot_failed", "verification_failed",
                                      election_id=display.id, status=409):
            return _failure_page("Ballot verification is temporarily unavailable.", 503)
        return render_template("voter/submitted.html", election=display, integrity_failed=True), 409, {"Cache-Control": "no-store"}
    except (ballot_integrity.BallotIntegrityConfigurationError, SQLAlchemyError) as error:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=display.id, status=503, persist=not isinstance(error, SQLAlchemyError))
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    db.session.rollback()  # Read-only verification: release the lock without an acceptance/audit write.
    if confirmation:
        return render_template("voter/confirmation.html", election=display), 200, {"Cache-Control": "no-store"}
    return render_template("voter/submitted.html", election=display, candidates=cards,
                           integrity_failed=False), 200, {"Cache-Control": "no-store"}


def _failure_page(message, status):
    if status == 503:
        # Rollback expires g.user. Do not query the unavailable database again
        # through the shared navigation template when reporting an outage.
        return message, status, {"Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8"}
    return render_template("voter/verification_error.html", message=message), status, {"Cache-Control": "no-store"}


def _require_ballot_csrf(election_id):
    # SEC-09 supporting hardening: a bearer authorisation is not a CSRF token.
    if not valid_ballot_csrf():
        if not audit.security_failure('security.csrf_rejected', 'invalid_csrf',
                                      election_id=election_id, status=403):
            abort(503)
        abort(403, description='The form expired or could not be verified. Reopen the ballot and try again.')


def _authorisation_rejected(election_id):
    if not audit.security_failure('voting.authorisation_rejected', 'invalid_or_expired_authorisation',
                                  election_id=election_id, status=400):
        return _failure_page('Voting authorisation is temporarily unavailable.', 503)
    return _failure_page(str(voting_authorisation.AuthorisationDenied()), 400)


def _duplicate_vote(election_id):
    # SEC-02 — Reject without creating another ballot/confirmation. Reuse the
    # SEC12 chain, omitting identity, IP, choices and submission secrets so this
    # event does not add a voter-to-ballot correlation to the audit log.
    db.session.rollback()
    try:
        audit.record("voting.duplicate_rejected", "denied", actor=None,
            target_type="election", target_id=election_id,
            details={"reason": "already_voted"}, include_source_ip=False, commit=True)
    except (audit.AuditLogError, SQLAlchemyError):
        db.session.rollback()
        return _failure_page("Your ballot was not accepted. Please try again later.", 503)
    return _failure_page(str(AlreadyVoted()), 409)


def _rejected(election_id, *, election_blocked=False):
    if not audit.security_failure("integrity.submission_rejected",
            "election_integrity_failed" if election_blocked else "verification_failed",
            election_id=election_id, status=409 if election_blocked else 400):
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    if election_blocked:
        return _failure_page(str(ElectionIntegrityConflict()), 409)
    return _failure_page("Your ballot could not be verified. Review your choices and try again.", 400)


@bp.before_request
def bound_ballot_request():
    if request.method == "POST":
        # Bound transport before form parsing, including URL-encoding overhead.
        request.max_content_length = 262144


@bp.errorhandler(RequestEntityTooLarge)
def ballot_too_large(error):
    audit.security_failure("integrity.submission_rejected", "request_too_large",
                           election_id=(request.view_args or {}).get("election_id"), status=413)
    return _failure_page("The ballot request is too large. Please review your choices again.", 413)


class _ConfirmationAuditUnavailable(RuntimeError):
    """Keep audit-write failures unavailable without mislabelling a key error."""


def _accept_review(user, election, **envelope):
    """Audit generic confirmation conflicts without coupling route handlers.

    Keep typed foundation conflicts (eligibility/integrity/SEC02) available to
    their specific handlers. Storage errors propagate to the unavailable path;
    an unrelated constraint failure must not be labelled a duplicate vote.
    """
    election_id = election.id
    try:
        return cast_vote(user, election, **envelope)
    except BallotConflict as error:
        if type(error) is not BallotConflict:
            raise
        if not audit.security_failure("integrity.submission_conflict", "submission_conflict",
                                      election_id=election_id, status=409):
            raise _ConfirmationAuditUnavailable() from None
        raise


@bp.post("/elections/<int:election_id>/confirm")
@role_required("voter")
def confirm_ballot(election_id):
    election = db.get_or_404(Election, election_id)
    # SEC-01 — Confirmation is also a ballot submission endpoint, not an exemption.
    decision = check_eligibility(g.user, election)
    if not decision.allowed:
        return _deny_ballot(election, decision)
    _require_ballot_csrf(election_id)
    if set(request.form) != {"payload", "tag", "csrf_token", "authorisation_token"} or any(
            len(request.form.getlist(key)) != 1 for key in request.form):
        return _rejected(election_id)
    try:
        accepted = _accept_review(g.user, election, payload=request.form["payload"], tag=request.form["tag"],
                  session_binding=session.get("ballot_binding"),
                  authorisation_token=request.form['authorisation_token'],
                  session_token=session.get('auth_session_token'))
    except _ConfirmationAuditUnavailable:
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    except EligibilityDenied as error:
        return _deny_ballot(election, error.decision)
    except ElectionIntegrityConflict:
        return _rejected(election_id, election_blocked=True)
    except AlreadyVoted:
        return _duplicate_vote(election_id)
    except BallotBusy as error:
        db.session.rollback()
        return _failure_page(str(error), 503)
    except ballot_integrity.BallotIntegrityConfigurationError:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503)
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    except ballot_integrity.BallotIntegrityError:
        return _rejected(election_id)
    except voting_authorisation.AuthorisationDenied:
        return _authorisation_rejected(election_id)
    except BallotConflict as error:
        db.session.rollback()
        return _failure_page(str(error), 409)
    except SQLAlchemyError:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503, persist=False)
        return _failure_page("Your ballot was not accepted. Please try again later.", 503)
    # SEC07 — Retire only the transient ballot binding after committed success.
    # Keep authenticated login/MFA/session and authority checks unchanged.
    session.pop('ballot_binding', None)
    # SEC07 + SEC18 — Deliver the receipt once, via a fragment that is not sent
    # in subsequent HTTP requests. No voter->receipt mapping goes into cookies,
    # participation, query strings or database records. Later GETs stay generic.
    return redirect(url_for("voter.confirmation", election_id=election_id,
                            _anchor='receipt=' + accepted.receipt_id))


@bp.get("/elections/<int:election_id>/confirmation")
@role_required("voter")
def confirmation(election_id):
    election = db.get_or_404(Election, election_id)
    if not has_participated(g.user.id, election.id):
        abort(404)
    return _recorded_ballot_page(election, confirmation=True)


@bp.route('/verify', methods=['GET', 'POST'])
def verify_receipt():
    code = request.form.get('receipt_code', '').strip() if request.method == 'POST' else ''
    searched = bool(code)
    verified = False
    if searched:
        try:
            identifier = receipt_election_id(code)
            if identifier is not None:
                load_verified_election_ballots(identifier)
                verified = receipt_election_id(code) == identifier
        except StoredBallotIntegrityError:
            if not audit.security_failure('integrity.stored_ballot_failed', 'verification_failed',
                                          election_id=identifier, status=409):
                return _failure_page('Ballot verification is temporarily unavailable.', 503)
            return _failure_page('Ballot verification failed.', 409)
        except (ballot_integrity.BallotIntegrityConfigurationError, SQLAlchemyError):
            db.session.rollback()
            return _failure_page('Ballot verification is temporarily unavailable.', 503)
        finally:
            db.session.rollback()
    return render_template('voter/verify.html', verified=verified, searched=searched)


#SEC17: Public/Voter endpoint to view officially released results
@bp.get("/elections/<int:election_id>/results")
@role_required("voter")
def results(election_id):
    election = db.get_or_404(Election, election_id)

    # AC1 & AC2: Block access if the election is not explicitly released
    if not are_results_public(election):
        flash("Results for this election are not yet available to the public.", "warning")
        return redirect(url_for("voter.dashboard"))

    # AC3: Allow access because results_released is True
    try:
        rows, total = get_election_tally(election)

        # SEC17 — Refresh publication state under the same lock as verification.
        db.session.refresh(election)
        if not are_results_public(election):
            db.session.rollback()
            flash("Results for this election are not yet available to the public.", "warning")
            return redirect(url_for("voter.dashboard"))

        # SEC16 — Verify digital certificate before exposing results to public/voter
        from ..services.result_certification import verify_result_certificate, ResultIntegrityError
        cert = getattr(election, "certificate", None)
        if cert is not None:
            try:
                verify_result_certificate(election)
            except ResultIntegrityError:
                db.session.rollback()
                abort(409)

        # Integration: Fetch Preferential Voting (FEA-002) results
        from ..services.voting import election_result
        result = None
        counting_error = None
        if has_legacy_votes(election.id):
            counting_error = LEGACY_MESSAGE
        else:
            try:
                result = election_result(election)
            except ValueError as error:
                counting_error = str(error)

        candidate_names = {candidate.id: candidate.name for candidate in election.candidates}

        # SEC08 — Render verified labels before releasing the snapshot lock.
        response = render_template(
            "voter/results.html",
            election=election,
            rows=rows,
            total=total,
            result=result,
            counting_error=counting_error,
            candidate_names=candidate_names,
        )
    except StoredBallotIntegrityError:
        from ..security.events import emit
        emit("integrity.tally_blocked", "verification_failed", 409, election_id)
        db.session.rollback()
        try:
            # SEC08 — Public tally failures use the same secret-free audit event.
            audit.record(
                "integrity.tally_blocked",
                "failure",
                actor=None,
                target_type="election",
                target_id=election_id,
                details={"reason": "verification_failed"},
                include_source_ip=False,
                commit=True,
            )
        except (audit.AuditLogError, SQLAlchemyError):
            emit("audit.persistence_failed", "audit_write_failed", 503, election_id)
            db.session.rollback()
            return _failure_page("Results verification is temporarily unavailable.", 503)
        return _failure_page("Results are unavailable because ballot verification failed.", 409)
    except (ballot_integrity.BallotIntegrityConfigurationError, SQLAlchemyError) as error:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503, persist=not isinstance(error, SQLAlchemyError))
        return _failure_page("Results verification is temporarily unavailable.", 503)

    db.session.rollback()
    return response, 200, {"Cache-Control": "no-store"}
