ARG PYTHON_IMAGE=python:3.12-slim@sha256:090ba77e2958f6af52a5341f788b50b032dd4ca28377d2893dcf1ecbdfdfe203

FROM ${PYTHON_IMAGE} AS base

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /tmp/openassetwatch-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/openassetwatch-requirements.txt

COPY app ./app

# Production image for docker-compose.control-tower.yml. Build it only from a
# staged context (scripts/control_tower_stage.py): verified source archives of
# the accepted revision plus the reviewed packaging files.
FROM base AS production

ARG OAW_SOURCE_COMMIT
ARG OAW_SOURCE_TREE
ARG OAW_PACKAGING_COMMIT
LABEL org.opencontainers.image.title="OpenAssetWatch Control Tower backend"
LABEL org.opencontainers.image.revision="${OAW_SOURCE_COMMIT}"
LABEL org.openassetwatch.source.tree="${OAW_SOURCE_TREE}"
LABEL org.openassetwatch.packaging.revision="${OAW_PACKAGING_COMMIT}"

COPY database ./database
COPY packaging/backend_serve.py /opt/openassetwatch/backend_serve.py
RUN python -m compileall -q /app/app /opt/openassetwatch \
    && useradd --system --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin openassetwatch \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/openassetwatch

USER 10001
EXPOSE 8000 8443
ENTRYPOINT ["python", "/opt/openassetwatch/backend_serve.py"]
CMD ["serve"]

# Local development image for docker-compose.yml. It stays the last stage, so a
# build without a target keeps the existing reloading source-mounted workflow.
FROM base AS development

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
