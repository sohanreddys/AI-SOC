# syntax=docker/dockerfile:1
#
# This is a host agent, not a regular backend service — see
# config/collectors.linux.yaml's header and DEPLOYMENT.md's "collection
# engine" section. Its psutil-based collectors only see what their
# container's own PID/network namespace can see; run without `pid: host`
# and `network_mode: host` (Linux-only compose settings — see
# docker-compose.yml) and this container will monitor itself, which is
# not the point. On macOS endpoints, running this natively (see the
# top-level README and scripts/install_service.sh) rather than in a
# container remains the right choice: Unified Logging, the richest source
# this engine has, isn't containerizable on Linux at all, let alone macOS.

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
COPY engine/ ./engine/
COPY config/collectors.linux.yaml ./config/collectors.yaml
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH

# Deliberately NOT switching to a non-root user: process_monitor/
# network_monitor need to read /proc entries for processes this container
# doesn't own (other host processes, once pid: host is set), which
# requires root inside the container regardless of host privileges. This
# is the one service in the whole project where that tradeoff is made
# consciously and explains why — every other container in this repo runs
# unprivileged.
VOLUME ["/data/logs"]

CMD ["python", "-m", "engine.main", "--config", "config/collectors.yaml"]
