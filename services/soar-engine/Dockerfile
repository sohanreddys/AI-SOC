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
COPY soar_engine/ ./soar_engine/
COPY playbooks/ ./playbooks/
RUN mkdir -p /data/soar_engine/quarantine && chown -R aisoc:aisoc /app /data/soar_engine
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_SOAR_ENGINE_DB=/data/soar_engine/soar.db \
    AISOC_SOAR_ENGINE_QUARANTINE_DIR=/data/soar_engine/quarantine \
    AISOC_SOAR_DETECTIONS_PATH=/data/logs/detections/detections.jsonl

USER aisoc
VOLUME ["/data/soar_engine"]
EXPOSE 8010

# The FastAPI app's own lifespan (see soar_engine/service.py) starts the
# background trigger worker -- one process serves both the write-capable
# playbook/approval API and the continuous detections-stream tailer, no
# separate CMD for "the engine" vs "the API" the way ueba-engine's split
# `train`/`run` subcommands need.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8010/health', timeout=2)" || exit 1

CMD ["uvicorn", "soar_engine.service:app", "--host", "0.0.0.0", "--port", "8010"]
