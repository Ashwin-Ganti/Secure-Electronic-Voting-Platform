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
COPY scripts/ ./scripts/
