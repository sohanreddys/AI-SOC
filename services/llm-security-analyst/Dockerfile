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
COPY analyst/ ./analyst/
COPY main.py entrypoint.sh ./
RUN chmod +x entrypoint.sh && chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH

# See log-normalization-engine/Dockerfile's comment on this line -- a
# fresh named volume is mounted root:root until something pre-chowns the
# image's copy of the mount point before first attach.
RUN mkdir -p /data/logs && chown -R aisoc:aisoc /data/logs

USER aisoc
VOLUME ["/data/logs"]

# API keys (AISOC_ANTHROPIC_API_KEY / AISOC_OPENAI_API_KEY / local Ollama
# URL) come from the environment — see .env.example — never baked into
# the image.
ENTRYPOINT ["./entrypoint.sh"]
