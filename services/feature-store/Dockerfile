# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

FROM base AS builder
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM base
RUN useradd --create-home --uid 1000 aisoc
COPY --from=builder /root/.local /home/aisoc/.local
COPY feature_store/ ./feature_store/
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_REDIS_HOST=redis \
    AISOC_LOGS_DIR=/data/logs

RUN mkdir -p /data/logs /data/feature_store && chown -R aisoc:aisoc /data/logs /data/feature_store

USER aisoc
VOLUME ["/data/logs", "/data/feature_store"]

# Default: tail log-collection-engine's raw event stream (its default
# `base_filename: events` -> `raw/events.jsonl`) and compute features
# continuously. Deliberately the *raw* stream, not `normalized/*.jsonl`:
# every extractor's event_matcher (see feature_store/extractors/)
# depends on the raw collector envelope's `host_id`/`data.{...}` fields
# -- normalization's `UnifiedEvent` schema doesn't carry those (see
# `log-normalization-engine/normalizer/models.py`), only a flattened
# `description`/`process` view meant for a different consumer. Point
# `--path` at `raw/etf_events.jsonl` instead (or run a second container)
# for a host running `endpoint-telemetry-framework` instead of
# `log-collection-engine` -- see README.md.
CMD ["python", "-m", "feature_store.main", "run", "--path", "/data/logs/raw/events.jsonl"]
