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
COPY requirements-dev.txt ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ ./tests/
COPY tools/ ./tools/
