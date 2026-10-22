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
COPY requirements-dev.txt ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ ./tests/
# SEC-04 inventory tests compare the documented policy with registered routes.
COPY SEC04_POLICY.md ./SEC04_POLICY.md
