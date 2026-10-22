FROM python:3.14-slim AS runtime

WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    FLASK_DEBUG=0

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY evp/ ./evp/
EXPOSE 5056
CMD ["python", "-m", "flask", "--app", "evp", "run", "--host=0.0.0.0", "--port=5056"]

# Compose uses this development target so the existing pytest suite is available.
FROM runtime AS development
# OpenSSL CLI supports disposable certificates and real TLS tests.
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-dev.txt ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ ./tests/
# SEC-04 inventory tests compare the documented policy with registered routes.
COPY SEC04_POLICY.md ./SEC04_POLICY.md
COPY scripts/ ./scripts/

# Explicit SEC10 target; development remains on the existing Flask HTTP command.
FROM runtime AS secured
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
CMD ["python", "-m", "evp.security.serve", "--cert", "/run/tls/tls.crt", "--key", "/run/tls/tls.key", "--ca", "/run/tls/ca.crt", "--bind", "0.0.0.0:5444"]
