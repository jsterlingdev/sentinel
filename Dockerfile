# syntax=docker/dockerfile:1.7
# Sentinel server image: FastAPI API + built dashboard. The monitoring agent is not part of
# this image; it runs directly on each monitored host (see README).

# ---- 1. dashboard
FROM node:24-alpine AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- 2. python wheel
FROM python:3.13-slim AS wheel
WORKDIR /build
RUN pip install --no-cache-dir hatchling
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m hatchling build -t wheel -d /dist

# ---- 3. runtime
FROM python:3.13-slim
ARG INSTALL_AI=false
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SENTINEL_FRONTEND_DIST=/app/dashboard
RUN groupadd --system --gid 10001 sentinel \
 && useradd --system --uid 10001 --gid sentinel --home-dir /app --shell /usr/sbin/nologin sentinel
WORKDIR /app
COPY --from=wheel /dist/ /tmp/dist/
RUN set -eu; whl="$(ls /tmp/dist/*.whl)"; \
    if [ "$INSTALL_AI" = "true" ]; then extras="server,ai"; else extras="server"; fi; \
    pip install "${whl}[${extras}]"; rm -rf /tmp/dist
COPY --from=frontend /build/frontend/dist /app/dashboard
COPY docker/entrypoint.sh /usr/local/bin/sentinel-entrypoint
RUN chmod 0755 /usr/local/bin/sentinel-entrypoint
USER sentinel
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=4)"
ENTRYPOINT ["sentinel-entrypoint"]
CMD ["sentinel-server", "run", "--host", "0.0.0.0", "--port", "8000"]
