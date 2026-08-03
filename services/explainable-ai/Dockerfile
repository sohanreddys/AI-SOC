# syntax=docker/dockerfile:1
#
# Build context is the REPO ROOT, not this directory -- see
# docker-compose.yml's `build.context: .` / `build.dockerfile:` override
# for this service, the same non-default setup kafka-streaming-layer's
# Dockerfile already uses and explains. Required because
# historical_comparison.py imports `feature-store`'s own `models.py`/
# `offline_store.py` directly (a documented cross-service exception, see
# that module's docstring) -- a plain `./services/explainable-ai` context
# has no visibility outside itself to copy that sibling directory in.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

FROM base AS builder
COPY services/explainable-ai/requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM base
RUN useradd --create-home --uid 1000 aisoc
COPY --from=builder /root/.local /home/aisoc/.local
COPY services/explainable-ai/explainable_ai/ ./explainable_ai/

# feature-store's models.py/offline_store.py/config.py are pure stdlib
# (sqlite3, dataclasses, enum -- no redis/psycopg2 at module level, see
# that service's requirements.txt for where those actually get pulled
# in), so copying its source here doesn't drag anything new into this
# image, only its already-tested point-in-time query logic.
COPY services/feature-store/feature_store/ ./feature_store/

RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_LOGS_DIR=/data/logs \
    AISOC_MODELS_DIR=/data/models \
    AISOC_FEATURE_STORE_SQLITE_PATH=/data/feature_store/features.db

USER aisoc
# All three are other services' outputs -- ai-engine's trained artifacts,
# the pipeline's detection/normalized-event JSONL, feature-store's SQLite
# -- this service's own code only ever reads them. logs/ and models/ are
# mounted :ro in docker-compose.yml; feature_store/ isn't, only because
# feature-store's own OfflineFeatureStore class (reused directly here,
# see historical_comparison.py) sets WAL mode unconditionally, which
# needs filesystem write access to create -wal/-shm sidecar files even
# for pure reads -- see that compose entry's own comment.
VOLUME ["/data/logs", "/data/models", "/data/feature_store"]
EXPOSE 8002

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/healthz', timeout=2)" || exit 1

CMD ["uvicorn", "explainable_ai.main:app", "--host", "0.0.0.0", "--port", "8002"]
