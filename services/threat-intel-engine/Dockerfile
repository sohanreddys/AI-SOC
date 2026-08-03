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
COPY threat_intel/ ./threat_intel/
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_LOGS_DIR=/data/logs

# See log-normalization-engine/Dockerfile's comment on this line -- a
# fresh named volume is mounted root:root until something pre-chowns the
# image's copy of the mount point before first attach.
RUN mkdir -p /data/logs && chown -R aisoc:aisoc /data/logs

USER aisoc
VOLUME ["/data/logs"]

# Provider API keys (AbuseIPDB/VirusTotal/OTX/URLHaus) come from the
# environment -- see .env.example. OpenPhish alone needs no key and stays
# fully functional with nothing configured.
CMD ["python", "-m", "threat_intel.main", "run"]
