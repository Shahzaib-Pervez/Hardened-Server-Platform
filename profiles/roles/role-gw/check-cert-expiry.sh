#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Role A TLS Certificate Expiry Alert Check
set -euo pipefail

CERT_PATH="${1:-/etc/hsp/tls/hsp-gw.crt}"
WARN_DAYS="${2:-30}"

if [[ ! -f "$CERT_PATH" ]]; then
    logger -p authpriv.err -t hsp-cert-check "CRITICAL: TLS certificate missing at $CERT_PATH"
    echo "CRITICAL: Certificate not found: $CERT_PATH" >&2
    exit 2
fi

END_DATE=$(openssl x509 -enddate -noout -in "$CERT_PATH" | cut -d= -f2)
END_EPOCH=$(date -d "$END_DATE" +%s)
NOW_EPOCH=$(date +%s)
DAYS_LEFT=$(( (END_EPOCH - NOW_EPOCH) / 86400 ))

if (( DAYS_LEFT <= 0 )); then
    logger -p authpriv.crit -t hsp-cert-check "CRITICAL: TLS cert $CERT_PATH EXPIRED ($DAYS_LEFT days)"
    echo "CRITICAL: Certificate EXPIRED ($DAYS_LEFT days left)" >&2
    exit 2
elif (( DAYS_LEFT <= WARN_DAYS )); then
    logger -p authpriv.warn -t hsp-cert-check "WARNING: TLS cert $CERT_PATH expires in $DAYS_LEFT days"
    echo "WARNING: Certificate expires in $DAYS_LEFT days (threshold=$WARN_DAYS)"
    exit 1
else
    logger -p authpriv.info -t hsp-cert-check "OK: TLS cert $CERT_PATH valid for $DAYS_LEFT days"
    echo "OK: Certificate valid for $DAYS_LEFT days (expires $END_DATE)"
    exit 0
fi
