#!/bin/sh
set -eu

CERT_DIR="/etc/nginx/certs"
CERT_FILE="${CERT_DIR}/fullchain.pem"
KEY_FILE="${CERT_DIR}/privkey.pem"

if [ ! -s "${CERT_FILE}" ] || [ ! -s "${KEY_FILE}" ]; then
  mkdir -p "${CERT_DIR}"
  SERVER_NAME="${NGINX_SERVER_NAME:-localhost}"
  echo "Generating self-signed TLS certificate for ${SERVER_NAME}" >&2
  openssl req -x509 -nodes -newkey rsa:2048 \
    -days "${TLS_CERT_DAYS:-365}" \
    -keyout "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -subj "/CN=${SERVER_NAME}" >/dev/null 2>&1
fi

if [ "$#" -eq 0 ]; then
  set -- nginx -g "daemon off;"
fi

exec "$@"
