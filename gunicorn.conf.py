"""SEC-19 — Conservative process-level capacity for the local Docker prototype."""

import os


def positive_integer(name, default):
    value = int(os.environ.get(name, default))
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


bind = "0.0.0.0:5056"  # Internal only; Compose publishes the proxy instead.
workers = positive_integer("WEB_CONCURRENCY", 2)
worker_class = "sync"
threads = 1
timeout = positive_integer("GUNICORN_TIMEOUT_SECONDS", 30)
graceful_timeout = 30
backlog = 64
preload_app = False  # Each worker constructs its own Flask app/SQLAlchemy pools.
accesslog = None  # Nginx provides request/status/timing evidence at the edge.
errorlog = "-"
# SEC-19 — Only the explicitly enabled Flask proxy middleware handles headers.
forwarded_allow_ips = ""
