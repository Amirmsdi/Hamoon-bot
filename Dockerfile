# syntax=docker/dockerfile:1
# Pinned by tag and digest so builds are reproducible.
ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

# ---- base: hash-verified runtime dependencies ----------------------------
FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN groupadd --system --gid 10001 hamoon \
 && useradd --system --uid 10001 --gid hamoon --home-dir /app --shell /usr/sbin/nologin hamoon
WORKDIR /app
COPY requirements.lock ./
# BuildKit cache: wheels downloaded by a failed attempt are reused by the next one.
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked \
    PIP_NO_CACHE_DIR=0 pip install --timeout 300 --retries 10 \
        --require-hashes --no-deps -r requirements.lock

# ---- runtime: application code, non-root -----------------------------------
FROM base AS runtime
# The package is used from source via PYTHONPATH instead of `pip install .`,
# which would fetch an unpinned build backend at build time.
ENV PYTHONPATH=/app/src
COPY pyproject.toml alembic.ini ./
COPY src ./src
COPY migrations ./migrations
USER hamoon
CMD ["python", "-m", "hamoon.database.healthcheck"]

# ---- dev-deps: test/lint tools, installed BEFORE any source is copied --------
# Built on `base` (not `runtime`) so editing src/ or tests/ never invalidates
# this slow download layer.
FROM base AS dev-deps
COPY requirements-dev.lock ./
# Slow links to files.pythonhosted.org: longer read timeout and explicit retries.
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked \
    PIP_NO_CACHE_DIR=0 pip install --timeout 300 --retries 10 \
        --require-hashes --no-deps -r requirements-dev.lock

# ---- dev: runtime code + test suite on top of dev-deps ------------------------
FROM dev-deps AS dev
ENV PYTHONPATH=/app/src
COPY pyproject.toml alembic.ini ./
COPY src ./src
COPY migrations ./migrations
COPY tests ./tests
USER hamoon
CMD ["pytest"]
