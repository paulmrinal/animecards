FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PRODUCTION=true \
    SECURE_COOKIES=true \
    TRUST_PROXY_HEADERS=true \
    ANIMECARDS_DATA_DIR=/data \
    PORT=8080 \
    WEB_CONCURRENCY=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY animecards ./animecards
COPY wsgi.py ./

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin animecards \
    && mkdir -p /data \
    && chown -R animecards:animecards /app /data \
    && chmod 700 /data

USER animecards

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/healthz', timeout=3)"

CMD ["sh", "-c", "exec gunicorn --workers ${WEB_CONCURRENCY:-1} --threads 8 --timeout 90 --bind 0.0.0.0:${PORT:-8080} wsgi:app"]
