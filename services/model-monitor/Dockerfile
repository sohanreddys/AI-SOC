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
COPY model_monitor/ ./model_monitor/
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_MODEL_MONITOR_DATA_DIR=/data/model_monitor

RUN mkdir -p /data/model_monitor && chown -R aisoc:aisoc /data/model_monitor

USER aisoc
VOLUME ["/data/model_monitor"]

# `serve` loops every 5 minutes (default) over every registered model's
# PRODUCTION version: computes precision/recall/F1/ROC-AUC/FPR/FNR from
# newly labeled predictions, runs all three drift detectors, and
# evaluates retraining triggers -- the actual long-running monitoring
# job this container exists to run under `restart: unless-stopped`.
ENTRYPOINT ["python", "-m", "model_monitor.main"]
CMD ["serve"]
