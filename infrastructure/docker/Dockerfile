# METIS application image for a single-machine self-hosted deployment.
# The frontend is built separately (`cd frontend && npm ci && npm run build`)
# and served by the reverse proxy / static web server.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=config.settings.dev

RUN groupadd --system metis \
    && useradd --system --gid metis --create-home --shell /usr/sbin/nologin metis

WORKDIR /app

COPY pyproject.toml ./
COPY backend ./backend
RUN pip install --no-cache-dir .

# Gunicorn is intentionally not a project dependency; install it for
# container/web deployments. Add daphne/uvicorn here if you serve /ws/*
# WebSocket routes through Channels.
RUN pip install --no-cache-dir "gunicorn>=22,<24"

RUN mkdir -p /var/lib/metis/evidence /var/lib/metis/backups \
    && chown -R metis:metis /var/lib/metis /app

USER metis

WORKDIR /app/backend

EXPOSE 8000

# Liveness probe; readiness is /api/health/ready/ (checks SQLite, Git, evidence).
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health/', timeout=3)"]

CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "120"]
