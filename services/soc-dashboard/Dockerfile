# syntax=docker/dockerfile:1
#
# Two-stage: a Node build stage that never ships (npm, the full
# node_modules tree, and the TypeScript source all stay out of the final
# image), then a tiny nginx stage serving the compiled static bundle.
# This container's nginx (nginx.conf below) only knows how to serve
# static files and fall back to index.html for client-side routing — it
# is deliberately NOT the reverse proxy that routes /api and /ws (that's
# docker/nginx/ at the repo root, in front of this container). Two nginx
# layers, two different jobs: this one serves a static bundle and knows
# nothing about the rest of the stack, so it stays independently
# buildable/deployable exactly the way this service already was outside
# Docker.

FROM node:20-slim AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci
COPY . .
# No VITE_API_BASE_URL at build time -- src/api.ts defaults to
# window.location.origin, which is correct once the edge nginx serves
# both this bundle and proxies /api,/ws from the same origin.
#
# VITE_API_TOKEN, if the deployment set AISOC_API_TOKEN (see
# app/auth.py), must match it exactly -- Vite env vars are compiled into
# the static bundle at build time, not read at runtime, so this has to
# flow in as a build ARG rather than docker-compose.yml's usual
# environment: block. This does mean the token is visible in this
# image's build layers (`docker history`) -- not a new exposure beyond
# what src/api.ts's own comment already documents (anyone who can read
# the shipped JS bundle can read this value regardless of how it got
# there); it is a shared secret for a small trusted team, not real
# per-user identity.
ARG VITE_API_TOKEN=
ENV VITE_API_TOKEN=$VITE_API_TOKEN
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
# 127.0.0.1, not localhost: /etc/hosts resolves localhost to ::1 first in
# this base image, and nginx here only listens on IPv4 -- busybox wget
# tried the IPv6 address and got a real connection-refused, caught
# running this for real against a live container, not assumed away.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
