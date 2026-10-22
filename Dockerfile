FROM python:3.14-slim AS runtime

WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    FLASK_DEBUG=0

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY evp/ ./evp/
COPY gunicorn.conf.py ./
EXPOSE 5056
CMD ["python", "-m", "gunicorn", "--config", "gunicorn.conf.py", "evp:create_app()"]

# Compose uses this development target so the existing pytest suite is available.
FROM runtime AS development
# OpenSSL CLI supports disposable certificates and real TLS tests.
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-dev.txt ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ ./tests/
COPY tools/ ./tools/
# SEC-04 inventory tests compare the documented policy with registered routes.
COPY SEC04_POLICY.md ./SEC04_POLICY.md
COPY scripts/ ./scripts/

# Explicit SEC10 target; development uses the separate SEC-19 HTTP proxy/worker stack.
FROM runtime AS secured
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
CMD ["python", "-m", "evp.security.serve", "--cert", "/run/tls/tls.crt", "--key", "/run/tls/tls.key", "--ca", "/run/tls/ca.crt", "--bind", "0.0.0.0:5444"]
