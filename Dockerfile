# --- 1. Build the web app -------------------------------------------------------
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# vite builds into ../triage/web
RUN npm run build

# --- 2. Python runtime (no Node) -----------------------------------------------
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY triage/ triage/
COPY --from=web /src/triage/web/ triage/web/
COPY samples/ samples/
COPY fixtures/ fixtures/
# Editable install keeps the package at /app/triage, so samples/ and fixtures/ resolve next to it.
RUN pip install -e . && useradd --create-home --uid 10001 triage && mkdir -p /app/data \
    && chown -R triage /app/data
USER triage

# Bound to all interfaces *inside* the container only; compose publishes it to 127.0.0.1.
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c \
  "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["python", "-m", "triage", "serve", "--host", "0.0.0.0", "--port", "8000"]
