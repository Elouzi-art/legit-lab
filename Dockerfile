# syntax=docker/dockerfile:1
FROM python:3.12-slim

LABEL maintainer="legit-lab"
LABEL description="Legit-Lab: static triage of PDF, URL and Windows PE files (heuristics, threat intelligence, ML). PE files are analysed statically and never executed."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_ENV=production \
    PORT=5000

WORKDIR /app

# Debian security updates only; no compilers (all dependencies ship wheels).
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user.
RUN groupadd --system --gid 10001 legitlab \
    && useradd --system --uid 10001 --gid legitlab --no-create-home --shell /usr/sbin/nologin legitlab

COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -r requirements.txt

COPY app/ /app/
COPY entrypoint.sh /app/entrypoint.sh

# Existing, deliberate behaviour: the URL phishing model is generated at BUILD
# time (never at container start).
RUN python generate_dataset.py && python ml_model.py

# Optional PE model bundle. docker/pe-artifacts/ exists only if CI staged a
# SHA-256-verified GitHub Release bundle (scripts/fetch_pe_models.py).
# Without it the image still starts and reports PE models as unavailable.
COPY docker/ /tmp/docker-ctx/
RUN if [ -f /tmp/docker-ctx/pe-artifacts/manifest.json ]; then \
        mkdir -p /opt/pe-models && cp -r /tmp/docker-ctx/pe-artifacts/. /opt/pe-models/; \
    fi \
    && rm -rf /tmp/docker-ctx \
    && chmod +x /app/entrypoint.sh \
    && mkdir -p /app/uploads /app/data \
    && chown -R legitlab:legitlab /app/uploads /app/data

USER legitlab

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT','5000'), timeout=4)" || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
