#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Build Versioned .deb Package for C11 Toolchain & Baseline Policies
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG_NAME="hsp-security-suite"
PKG_VER="1.0.0-1"
ARCH="amd64"
STAGE_DIR="$ROOT_DIR/build/dist/${PKG_NAME}_${PKG_VER}_${ARCH}"

echo "[HSP] Building hardened C11 binaries..."
make -C "$ROOT_DIR" all

echo "[HSP] Staging Debian package at $STAGE_DIR..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/DEBIAN" \
         "$STAGE_DIR/usr/local/bin" \
         "$STAGE_DIR/etc/hsp" \
         "$STAGE_DIR/etc/sysctl.d" \
         "$STAGE_DIR/etc/audit/rules.d" \
         "$STAGE_DIR/etc/apparmor.d" \
         "$STAGE_DIR/etc/systemd/system"

install -m 0755 "$ROOT_DIR/build/bin/hsp-ctl" "$STAGE_DIR/usr/local/bin/"
install -m 0755 "$ROOT_DIR/build/bin/hsp-watch" "$STAGE_DIR/usr/local/bin/"
install -m 0755 "$ROOT_DIR/build/bin/hsp-collect" "$STAGE_DIR/usr/local/bin/"
install -m 0755 "$ROOT_DIR/build/bin/hsp-ai-bridge" "$STAGE_DIR/usr/local/bin/"

install -m 0644 "$ROOT_DIR/profiles/baseline/control-catalogue.json" "$STAGE_DIR/etc/hsp/"
install -m 0644 "$ROOT_DIR/profiles/baseline/exceptions.json" "$STAGE_DIR/etc/hsp/"
install -m 0644 "$ROOT_DIR/profiles/baseline/sysctl-hsp.conf" "$STAGE_DIR/etc/sysctl.d/99-hsp-hardening.conf"
install -m 0640 "$ROOT_DIR/profiles/baseline/audit-hsp.rules" "$STAGE_DIR/etc/audit/rules.d/99-hsp.rules"
install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-watch" "$STAGE_DIR/etc/apparmor.d/"
install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-collect" "$STAGE_DIR/etc/apparmor.d/"
install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-ai-bridge" "$STAGE_DIR/etc/apparmor.d/"
install -m 0644 "$ROOT_DIR/policy/systemd/hsp-watch.service" "$STAGE_DIR/etc/systemd/system/"
install -m 0644 "$ROOT_DIR/policy/systemd/hsp-collect.service" "$STAGE_DIR/etc/systemd/system/"
install -m 0644 "$ROOT_DIR/policy/systemd/hsp-status.service" "$STAGE_DIR/etc/systemd/system/"

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VER}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: libc6 (>= 2.38), libssl3t64 | libssl3, libcurl4t64 | libcurl4, apparmor, nftables, auditd
Maintainer: HSP Engineering Team <security@hsp-project.local>
Description: Hardened Server Platform (HSP) C11 Userspace Security Suite
 Reproducible compliance verifier (hsp-ctl), real-time inotify/epoll file
 integrity daemon (hsp-watch), OpenSSL SHA-256 evidence collector & redactor
 (hsp-collect), and read-only advisory AI bridge (hsp-ai-bridge) for Ubuntu 24.04 LTS.
EOF

cat > "$STAGE_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
for u in hspwatch hspcollect hspai hspstatus; do
    id -u "$u" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
done
mkdir -p /var/log/hsp /var/lib/hsp/evidence
chown hspwatch:adm /var/log/hsp || true
chown hspcollect:adm /var/lib/hsp/evidence || true
chmod 0750 /var/log/hsp /var/lib/hsp/evidence
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
exit 0
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/postinst"

OUT_DEB="$ROOT_DIR/build/dist/${PKG_NAME}_${PKG_VER}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUT_DEB"
sha256sum "$OUT_DEB" > "${OUT_DEB}.sha256"
echo "[HSP] Package built successfully: $OUT_DEB"
