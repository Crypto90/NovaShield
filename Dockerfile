# NovaShield - security command center
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NOVASHIELD_DATA_DIR=/data \
    NOVASHIELD_PORT=8443

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin novashield \
 && mkdir -p /data && chown novashield:novashield /data && chmod 700 /data

COPY novashield ./novashield

USER novashield
VOLUME ["/data"]
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
  CMD ["python", "-m", "novashield.healthcheck"]

CMD ["python", "-m", "novashield"]
