# syntax=docker/dockerfile:1
#
# The heaviest image in this project (scikit-learn, xgboost, and
# sentence-transformers' own torch dependency) — expected and normal for
# an ML-serving service, not a sign the Dockerfile is doing something
# wrong. `/data/models` is a volume, not baked into the image: this
# container's default CMD *serves* from already-trained models, it
# doesn't train them at build time (there's no training data available
# during `docker build`) — see DEPLOYMENT.md for the one-off `train`
# invocation that populates the volume before first start.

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
COPY ai_engine/ ./ai_engine/
COPY main.py .
RUN mkdir -p /data/models /data/logs && chown -R aisoc:aisoc /app /data
ENV PATH=/home/aisoc/.local/bin:$PATH
# sentence-transformers' model cache -- baked into the image build so the
# container doesn't hit the network for it on every cold start.
ENV HF_HOME=/home/aisoc/.cache/huggingface

USER aisoc
VOLUME ["/data/logs", "/data/models"]

CMD ["python", "main.py", "run", "--mode", "follow", \
     "--events-dir", "/data/logs/normalized", \
     "--detections-dir", "/data/logs/detections", \
     "--output-dir", "/data/logs/ai_findings", \
     "--models-dir", "/data/models"]
