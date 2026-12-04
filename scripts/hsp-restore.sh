#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Clean-VM Encrypted Restore & Verification Script
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo $0 <path-to-archive.tar.gz.enc> [--verify-only]" >&2
    exit 64
fi

ARCHIVE_ENC="$1"
VERIFY_ONLY=0
[[ "${2:-}" == "--verify-only" ]] && VERIFY_ONLY=1
KEY_FILE="${HSP_BACKUP_KEY_FILE:-/etc/hsp/backup-passphrase.key}"

if [[ ! -f "$ARCHIVE_ENC" || ! -f "$KEY_FILE" ]]; then
    echo "[HSP-RESTORE] ERROR: Archive ($ARCHIVE_ENC) or decryption key ($KEY_FILE) missing." >&2
    exit 1
fi

if [[ -f "${ARCHIVE_ENC}.sha256" ]]; then
    echo "[HSP-RESTORE] Verifying SHA-256 integrity checksum..."
    sha256sum -c "${ARCHIVE_ENC}.sha256"
fi

RESTORE_TMP=$(mktemp -d /tmp/hsp-restore.XXXXXX)
trap 'rm -rf "$RESTORE_TMP"' EXIT

echo "[HSP-RESTORE] Decrypting archive with AES-256-PBKDF2..."
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -in "$ARCHIVE_ENC" -out "$RESTORE_TMP/decrypted.tar.gz" -pass "file:$KEY_FILE"

tar -tzf "$RESTORE_TMP/decrypted.tar.gz" >/dev/null
echo "[HSP-RESTORE] Archive decryption & tarball integrity verified."

if [[ $VERIFY_ONLY -eq 1 ]]; then
    echo "[HSP-RESTORE] --verify-only complete. Contents:"
    tar -tzf "$RESTORE_TMP/decrypted.tar.gz" | head -n 30
    exit 0
fi

tar -xzf "$RESTORE_TMP/decrypted.tar.gz" -C "$RESTORE_TMP"

echo "[HSP-RESTORE] Restoring configurations to target host..."
[[ -d "$RESTORE_TMP/etc/hsp" ]] && cp -a "$RESTORE_TMP/etc/hsp/." /etc/hsp/
[[ -f "$RESTORE_TMP/etc/nftables.conf" ]] && cp -a "$RESTORE_TMP/etc/nftables.conf" /etc/nftables.conf && nft -f /etc/nftables.conf
[[ -d "$RESTORE_TMP/etc/nginx" ]] && cp -a "$RESTORE_TMP/etc/nginx/." /etc/nginx/ && nginx -t && systemctl reload nginx
[[ -d "$RESTORE_TMP/data/hsp-app" ]] && mkdir -p /var/www/hsp-app && cp -a "$RESTORE_TMP/data/hsp-app/." /var/www/hsp-app/

if [[ -f "$RESTORE_TMP/data/postgresql-all.sql" ]] && command -v psql >/dev/null 2>&1; then
    echo "[HSP-RESTORE] Restoring PostgreSQL database dump..."
    su - postgres -c "psql -f '$RESTORE_TMP/data/postgresql-all.sql'"
fi

ROLE=$(cat /etc/hsp/role 2>/dev/null || echo gw)
echo "[HSP-RESTORE] Running post-restore hsp-ctl verification gate..."
/usr/local/bin/hsp-ctl --role "$ROLE" --output /var/lib/hsp/evidence/post-restore-compliance.json || true
echo "[HSP-RESTORE] Restore rehearsal complete. Record date and RTO/RPO in customer recovery log."
