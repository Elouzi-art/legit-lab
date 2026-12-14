#!/bin/sh
# Production entry point. Never trains anything: the URL model is built at image
# build time and PE models are only loaded (after SHA-256 validation) on demand.
set -e

cd /app

# Use a verified PE bundle baked into the image, unless the operator mounted one.
if [ -z "${LEGIT_LAB_PE_BUNDLE_DIR:-}" ] && [ -f /opt/pe-models/manifest.json ]; then
  export LEGIT_LAB_PE_BUNDLE_DIR=/opt/pe-models
fi

echo "[legit-lab] Starting gunicorn on 0.0.0.0:${PORT:-5000} (PE bundle: ${LEGIT_LAB_PE_BUNDLE_DIR:-built-in, not trained})"
# One worker + threads: the Flask secret key is generated per process unless
# FLASK_SECRET_KEY is set. exec lets gunicorn receive SIGTERM for graceful stop.
exec gunicorn \
  --bind "0.0.0.0:${PORT:-5000}" \
  --workers "${WEB_CONCURRENCY:-1}" \
  --threads "${GUNICORN_THREADS:-4}" \
  --timeout "${GUNICORN_TIMEOUT:-60}" \
  --graceful-timeout 20 \
  --access-logfile - \
  app:app
