# syntax=docker/dockerfile:1
FROM python:3.13.18-slim-bookworm

ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --system --gid 10001 reporter \
    && useradd --no-create-home --uid 10001 --gid reporter --shell /usr/sbin/nologin reporter \
    && install -d -o reporter -g reporter -m 0750 /data
COPY --link src/ /app/src/
USER reporter
ENTRYPOINT ["python", "-m", "ingress_abuse_reporter"]
