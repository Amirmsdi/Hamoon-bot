#!/usr/bin/env sh
# Regenerates the hash-pinned lock files from pyproject.toml.
# Runs inside the same pinned Python image as the Dockerfile, so the lock
# matches the runtime platform. Commit both lock files after running.
set -eu

cd "$(dirname "$0")/.."

PY_IMAGE="python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
PIP_TOOLS_VERSION="7.5.2"

docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
  -v "$PWD:/src" -w /src \
  "$PY_IMAGE" sh -c "
    pip install --quiet --user pip-tools==${PIP_TOOLS_VERSION} &&
    /tmp/.local/bin/pip-compile --quiet --strip-extras --generate-hashes --allow-unsafe \
        --output-file requirements.lock pyproject.toml &&
    /tmp/.local/bin/pip-compile --quiet --strip-extras --generate-hashes --allow-unsafe \
        --extra dev --output-file requirements-dev.lock pyproject.toml
  "
echo "Lock files updated: requirements.lock, requirements-dev.lock"
