#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Encrypted Backup Script
# Enforces separate encryption key (escrowed outside host) and application-consistent dumps.
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
BACKUP_DIR="${2:-/var/backups/hsp}"
KEY_FILE="${HSP_BACKUP_KEY_FILE:-/etc/hsp/backup-passphrase.key}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
HOST=$(hostname)

mkdir -p "$BACKUP_DIR"

if [[ ! -f "$KEY_FILE" ]]; then
    echo "[HSP-BACKUP] WARNING: No customer-escrowed key found at $KEY_FILE."
    echo "[HSP-BACKUP] Generating lab key — ESCROW THIS KEY OFF-HOST IMMEDIATELY and remove from ordinary backups!"
    umask 0077
    openssl rand -base64 32 > "$KEY_FILE"
fi

STAGE=$(mktemp -d "/tmp/hsp-backup-${TS}.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

echo "[HSP-BACKUP] Collecting role ($ROLE) configuration & state..."
mkdir -p "$STAGE/etc" "$STAGE/data"
cp -a /etc/hsp "$STAGE/etc/" 2>/dev/null || true
cp -a /etc/nftables.conf "$STAGE/etc/" 2>/dev/null || true
cp -a /etc/sysctl.d/99-hsp-hardening.conf "$STAGE/etc/" 2>/dev/null || true
cp -a /etc/ssh/sshd_config.d/99-hsp-hardening.conf "$STAGE/etc/" 2>/dev/null || true
cp -a /etc/sudoers.d/99-hsp-sudo "$STAGE/etc/" 2>/dev/null || true
cp -a /etc/apparmor.d/usr.local.bin.hsp-* "$STAGE/etc/" 2>/dev/null || true

case "$ROLE" in
    gw)
        cp -a /etc/nginx "$STAGE/etc/" 2>/dev/null || true
        cp -a /var/www/hsp-app "$STAGE/data/" 2>/dev/null || true
        ;;
    db)
        if command -v pg_dumpall >/dev/null 2>&1; then
            echo "[HSP-BACKUP] Taking application-consistent PostgreSQL dump..."
            su - postgres -c "pg_dumpall --clean" > "$STAGE/data/postgresql-all.sql"
        fi
        ;;
    mgmt)
        cp -a /var/lib/hsp/evidence "$STAGE/data/" 2>/dev/null || true
        ;;
esac

ARCHIVE_PLAIN="$STAGE/hsp-${HOST}-${ROLE}-${TS}.tar.gz"
ARCHIVE_ENC="$BACKUP_DIR/hsp-${HOST}-${ROLE}-${TS}.tar.gz.enc"

tar -czf "$ARCHIVE_PLAIN" -C "$STAGE" etc data
openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
    -in "$ARCHIVE_PLAIN" -out "$ARCHIVE_ENC" -pass "file:$KEY_FILE"
chmod 0600 "$ARCHIVE_ENC"
sha256sum "$ARCHIVE_ENC" > "${ARCHIVE_ENC}.sha256"

echo "[HSP-BACKUP] Encrypted backup created: $ARCHIVE_ENC"
echo "[HSP-BACKUP] SHA-256 checksum: $(cat "${ARCHIVE_ENC}.sha256")"
echo "[HSP-BACKUP] REMINDER: Copy archive off-host to hsp-mgmt and rehearse restore via hsp-restore.sh!"
