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
COPY ueba_engine/ ./ueba_engine/
COPY main.py .
RUN mkdir -p /data/ueba_engine && chown -R aisoc:aisoc /app /data/ueba_engine
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_UEBA_ENGINE_DB=/data/ueba_engine/ueba.db

USER aisoc
VOLUME ["/data/ueba_engine"]

# `run` tails the normalized event stream and scores entities continuously
# -- the actual long-running job this container exists to run under
# `restart: unless-stopped`. Isolation Forest models must be trained
# separately (a one-off `docker compose run` invoking `train`, same
# pattern ai-engine's own Dockerfile documents for its models) before
# `compromised_account` findings can fire; every other detector and the
# baseline z-score signal work correctly from a cold start with no
# trained model at all -- see this service's own README.
ENTRYPOINT ["python", "main.py"]
CMD ["--models-dir", "/data/ueba_engine/models", "run", \
     "--events-path", "/data/logs/normalized/normalized_events.jsonl", "--from-start"]
