# syntax=docker/dockerfile:1
#
# Build context is the REPO ROOT, not this directory -- see
# docker-compose.yml's `build.context: .` / `build.dockerfile:` override
# for this service, the only one in the project set up that way. Every
# COPY path below is relative to the repo root as a result. This is
# required because normalizer_stage.py/detection_stage.py import
# log-normalization-engine's and threat-detection-engine's own source
# directly (see those files' docstrings) -- a plain `./services/
# kafka-streaming-layer` context has no visibility outside itself to
# copy those sibling directories in.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

FROM base AS builder
COPY services/kafka-streaming-layer/requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM base
RUN useradd --create-home --uid 1000 aisoc
COPY --from=builder /root/.local /home/aisoc/.local
COPY services/kafka-streaming-layer/streaming_sdk/ ./streaming_sdk/

# Both have zero/near-zero third-party runtime dependencies (see their
# own requirements.txt) -- copying their source here doesn't pull
# anything new into this image, only their already-tested logic.
COPY services/log-normalization-engine/normalizer/ ./log-normalization-engine/normalizer/
COPY services/threat-detection-engine/detection/ ./threat-detection-engine/detection/

RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_LOGS_DIR=/data/logs \
    AISOC_KAFKA_BOOTSTRAP_SERVERS=kafka:9092 \
    PYTHONPATH=/app/log-normalization-engine:/app/threat-detection-engine

RUN mkdir -p /data/logs && chown -R aisoc:aisoc /data/logs

USER aisoc
VOLUME ["/data/logs"]

# No default CMD -- docker-compose.yml selects a role per service
# (bootstrap/bridge/normalizer/detector/ai/alert) via `command:`, the
# same "one image, several roles" pattern documented in
# streaming_sdk/service_main.py's own module docstring.
ENTRYPOINT ["python", "-m", "streaming_sdk.service_main"]
