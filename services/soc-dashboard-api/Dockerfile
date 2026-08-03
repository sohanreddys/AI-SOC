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
COPY app/ ./app/
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH \
    AISOC_LOGS_DIR=/data/logs

USER aisoc
VOLUME ["/data/logs"]
EXPOSE 8000

# 127.0.0.1, not localhost -- see soc-dashboard's Dockerfile for the
# IPv6-resolves-first bug this sidesteps; uvicorn's `--host 0.0.0.0` below
# is IPv4-only the same way nginx's `listen 80` is.
# /healthz, not /api/system/health -- the latter is authenticated
# (AISOC_API_TOKEN, see app/auth.py) and a container HEALTHCHECK has no
# way to supply it; /healthz needs no auth since it reports only
# "process is up," never real SOC data.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

# Multiple workers is deliberately NOT used here in favor of running
# multiple container replicas (see docker-compose.yml's dashboard-api
# service and DEPLOYMENT.md's scaling section) -- replicas behind nginx's
# upstream load balancing get you the same throughput with independent
# process isolation and rolling-restart-ability, which --workers inside a
# single container doesn't. This is exactly why AISOC_REDIS_URL exists:
# each replica's local ConnectionManager only sees its own WebSocket
# clients, so live-alert fan-out has to go through Redis pub/sub to reach
# clients connected to a *different* replica (see app/routers/websocket.py).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
