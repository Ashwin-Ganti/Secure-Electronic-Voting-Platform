"""SEC-19 — Public, minimal process liveness and dependency readiness."""

from flask import Blueprint, jsonify

from .services.availability import databases_ready

bp = Blueprint("health", __name__, url_prefix="/health")


def _status(ready):
    response = jsonify(status="ok" if ready else "unavailable")
    response.status_code = 200 if ready else 503
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.get("/live")
def live():
    # SEC-19 — Process liveness remains independent of database availability.
    return _status(True)


@bp.get("/ready")
def ready():
    # SEC-19 — Never return dependency names, paths, records or error diagnostics.
    return _status(databases_ready())
