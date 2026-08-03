# syntax=docker/dockerfile:1
#
# Two-stage build: `builder` installs dependencies into a user-site
# directory, the final stage copies only that directory plus the source —
# no compiler toolchain, pip cache, or build artifacts ship in the image
# that actually runs. Runs as a non-root user (a container escaping to
# root-on-host is a real severity difference from root-in-container, even
# though this specific engine has no third-party runtime dependencies to
# exploit — defense in depth costs nothing here).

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
COPY normalizer/ ./normalizer/
COPY main.py .
RUN chown -R aisoc:aisoc /app
ENV PATH=/home/aisoc/.local/bin:$PATH

# A brand-new named volume is mounted root:root by the Docker daemon --
# pre-creating and chowning the mount point before it's ever attached
# means Docker copies *this* ownership into the volume on first use
# instead of leaving it owned by root, which would make every write
# below fail with a real PermissionError once running as `aisoc` (caught
# live: `mkdir /data/logs/normalized` failing under the non-root user is
# exactly this).
RUN mkdir -p /data/logs && chown -R aisoc:aisoc /data/logs

USER aisoc
VOLUME ["/data/logs"]

# --input-dir/--output-dir passed explicitly rather than relying on this
# engine's own dev-mode defaults (which are relative to main.py's location
# on a local checkout, not meaningful inside a container) — see
# DEPLOYMENT.md's "shared /data/logs volume" section for why every
# service's log paths converge on one mounted volume.
CMD ["python", "main.py", "--mode", "follow", \
     "--input-dir", "/data/logs/raw", \
     "--output-dir", "/data/logs/normalized"]
