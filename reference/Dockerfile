# syntax=docker/dockerfile:1
#
# Two-stage build for the FileKey reference app:
#   1. `oven/bun`   — install deps and run `bun run build:web` (the same build Vercel runs).
#   2. `nginx`      — serve the static `web/` output with the production security headers / CSP.
#
# Build & run locally (from reference/):
#   docker compose up --build
#   open http://localhost:8080        # localhost is a WebAuthn secure context
#
# See DOCKER.md for the recette (staging) notes — passkeys need a secure context
# (localhost or HTTPS on a real domain), so plain http://<ip> will not work.

# ---- 1. Build the static site with Bun ----------------------------------------
FROM oven/bun:1-alpine AS build
WORKDIR /app

# Install dependencies first so this layer is cached unless the lockfile changes.
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

# Copy the source and produce the static build (web/dist, recover.html, blog/, ...).
# Build artifacts are .dockerignore'd, so they are always regenerated fresh here.
COPY . .
RUN bun run build:web

# ---- 2. Serve the built site with nginx ---------------------------------------
FROM nginx:1.27-alpine AS runtime

# Routing + security headers that mirror reference/vercel.json.
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY docker/security-headers.conf /etc/nginx/snippets/filekey-headers.conf

# The built site: web/ holds index.html, dist/, recover.html, blog/, sitemap.xml, ...
COPY --from=build /app/web /usr/share/nginx/html

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
