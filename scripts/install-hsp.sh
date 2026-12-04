#!/usr/bin/env bash
# ==============================================================================
# Hardened Server Platform (HSP) — One-Command Ubuntu 24.04 LTS Deployment Script
# Usage: sudo ./scripts/install-hsp.sh --role <gw|mgmt|db|build> [--non-interactive]
# ==============================================================================
set -euo pipefail

ROLE="gw"
NON_INTERACTIVE=0
SKIP_APT=0
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) ROLE="$2"; shift 2 ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        --skip-apt) SKIP_APT=1; shift ;;
        -h|--help)
            echo "Usage: sudo $0 --role <gw|mgmt|db|build> [--non-interactive] [--skip-apt]"
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 64 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[HSP] ERROR: Must run as root (use sudo)." >&2
    exit 1
fi

case "$ROLE" in
    gw|mgmt|db|build) ;;
    *) echo "[HSP] ERROR: Invalid role '$ROLE'. Allowed: gw, mgmt, db, build" >&2; exit 64 ;;
esac

echo "========================================================================"
echo " Hardened Server Platform (HSP) v1.0.0-rc1 Installer"
echo " Target Role: $ROLE | Source Root: $ROOT_DIR"
echo " Assurance: Measured hardening against HSP Baseline 1.0 (Ubuntu 24.04)"
echo "========================================================================"

# 1. Verify Ubuntu 24.04 LTS
if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    echo "[HSP] Detected OS: ${PRETTY_NAME:-Unknown}"
    if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
        echo "[HSP] WARNING: HSP is engineered and tested for Ubuntu Server 24.04 LTS."
    fi
fi

# 2. Install base and role packages
if [[ $SKIP_APT -eq 0 ]]; then
    export DEBIAN_FRONTEND=noninteractive
    # Disable stale unmounted CD-ROM apt entries if present (without touching online mirrors)
    if ! find /cdrom/dists -maxdepth 2 -name Release 2>/dev/null | grep -q .; then
        sed -i '/cdrom/d' /etc/apt/sources.list 2>/dev/null || true
        python3 - <<'PYEOF'
import pathlib, re
d = pathlib.Path("/etc/apt/sources.list.d")
if d.is_dir():
    for p in d.iterdir():
        if not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if "cdrom" not in txt:
            continue
        if p.suffix == ".sources":
            stanzas = [s for s in re.split(r"\n\s*\n", txt.strip()) if "cdrom" not in s]
            if stanzas:
                p.write_text("\n\n".join(stanzas) + "\n", encoding="utf-8")
            else:
                p.rename(p.with_suffix(p.suffix + ".disabled"))
        elif p.suffix == ".list":
            lines = [ln for ln in txt.splitlines() if "cdrom" not in ln]
            p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
PYEOF
    fi
    apt-get update -y
    BASE_PKGS=(
        openssh-server build-essential gcc make libssl-dev libcurl4-openssl-dev openssl
        apparmor apparmor-utils nftables auditd audispd-plugins aide
        rsyslog rsyslog-gnutls mokutil gnupg python3 curl ca-certificates
    )
    case "$ROLE" in
        gw)    ROLE_PKGS=(nginx) ;;
        db)    ROLE_PKGS=(postgresql postgresql-client) ;;
        mgmt)  ROLE_PKGS=(ansible restic) ;;
        build) ROLE_PKGS=(valgrind dpkg-dev apt-utils xorriso git) ;;
    esac
    apt-get install -y --no-install-recommends "${BASE_PKGS[@]}" "${ROLE_PKGS[@]}"
fi

# 3. Sync project to /opt/hsp if executed from another directory
if [[ "$ROOT_DIR" != "/opt/hsp" ]]; then
    mkdir -p /opt/hsp
    cp -a "$ROOT_DIR"/. /opt/hsp/
    ROOT_DIR="/opt/hsp"
fi
chmod +x /opt/hsp/scripts/*.sh /opt/hsp/build/*/*.sh /opt/hsp/profiles/roles/role-gw/*.sh 2>/dev/null || true

# 4. Compile & install hardened C11 security toolchain
echo "[HSP] Compiling 4 C11 security binaries with hardened GCC flags..."
make -C "$ROOT_DIR" clean all
make -C "$ROOT_DIR" test
make -C "$ROOT_DIR" install

# 5. Create dedicated least-privilege accounts & directories
getent group hspadmins >/dev/null || groupadd hspadmins
if id -u hspadmin >/dev/null 2>&1; then
    usermod -aG hspadmins,sudo hspadmin
elif [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    usermod -aG hspadmins,sudo "${SUDO_USER}"
fi

for svc_user in hspwatch hspcollect hspai hspstatus; do
    id -u "$svc_user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$svc_user"
done
usermod -aG adm hspai 2>/dev/null || true

mkdir -p /etc/hsp/tls /var/log/hsp /var/lib/hsp/evidence /var/log/sudo-io /var/backups/hsp \
         /etc/ssh/sshd_config.d /run/sshd /etc/audit/rules.d /etc/apparmor.d /etc/sysctl.d /etc/sudoers.d
echo "$ROLE" > /etc/hsp/role
install -m 0644 "$ROOT_DIR/profiles/baseline/control-catalogue.json" /etc/hsp/control-catalogue.json
install -m 0644 "$ROOT_DIR/profiles/baseline/exceptions.json" /etc/hsp/exceptions.json
chown -R hspwatch:adm /var/log/hsp
touch /var/log/hsp/ai-advisory.jsonl
chown hspai:adm /var/log/hsp/ai-advisory.jsonl
chmod 0640 /var/log/hsp/ai-advisory.jsonl
chown -R hspcollect:adm /var/lib/hsp/evidence
chmod 0750 /var/log/hsp /var/lib/hsp/evidence

# 6. Mount hardening (/dev/shm nodev,nosuid,noexec)
if ! grep -q '/dev/shm' /etc/fstab; then
    echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab
fi
mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true

# 7. Apply Kernel Sysctl Baseline (disable desktop apport crash-reporter override)
systemctl disable --now apport 2>/dev/null || true
install -m 0644 "$ROOT_DIR/profiles/baseline/sysctl-hsp.conf" /etc/sysctl.d/99-hsp-hardening.conf
sysctl --system >/dev/null

# 8. Strict File Permissions
chmod 0644 /etc/passwd /etc/group
chmod 0640 /etc/shadow
chmod 0440 /etc/sudoers
[[ -f /etc/ssh/sshd_config ]] && chmod 0600 /etc/ssh/sshd_config

# 9. Hardened SSH & Logged Sudoers
cat > /etc/issue.net <<'EOF'
******************************************************************************
AUTHORIZED ACCESS ONLY — Hardened Server Platform (HSP 1.0)
All sessions, sudo commands, and file modifications are audited and logged.
******************************************************************************
EOF
install -m 0600 "$ROOT_DIR/profiles/baseline/sshd-hsp.conf" /etc/ssh/sshd_config.d/99-hsp-hardening.conf
sshd -t
install -m 0440 "$ROOT_DIR/profiles/baseline/sudoers-hsp" /etc/sudoers.d/99-hsp-sudo
visudo -cf /etc/sudoers.d/99-hsp-sudo

# 10. Auditd Baseline
install -m 0640 "$ROOT_DIR/profiles/baseline/audit-hsp.rules" /etc/audit/rules.d/99-hsp.rules
augenrules --load 2>/dev/null || true
systemctl enable --now auditd 2>/dev/null || true

# 11. Role-Specific Default-Deny nftables Firewall
install -m 0600 "$ROOT_DIR/policy/nftables/hsp-${ROLE}.nft" /etc/nftables.conf
nft -c -f /etc/nftables.conf
systemctl enable --now nftables 2>/dev/null || nft -f /etc/nftables.conf 2>/dev/null || true

# 12. Generate Internal Self-Signed Lab TLS Certs (if customer certs not already provided)
if [[ ! -f "/etc/hsp/tls/hsp-${ROLE}.crt" ]]; then
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -days 365 -keyout "/etc/hsp/tls/hsp-${ROLE}.key" -out "/etc/hsp/tls/hsp-${ROLE}.crt" \
        -subj "/CN=hsp-${ROLE}.hsp.local/O=Hardened Server Platform" 2>/dev/null
    chmod 0600 "/etc/hsp/tls/hsp-${ROLE}.key"
    chmod 0644 "/etc/hsp/tls/hsp-${ROLE}.crt"
fi

# 13. Install hsp-watch AppArmor Profile & Hardened systemd Unit
install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-watch" /etc/apparmor.d/usr.local.bin.hsp-watch
install -m 0644 "$ROOT_DIR/policy/systemd/hsp-watch.service" /etc/systemd/system/hsp-watch.service

# 14. Role-Specific Configuration
case "$ROLE" in
    gw)
        echo "[HSP] Configuring Role A: Hardened Nginx TLS Web Gateway..."
        mkdir -p /var/www/hsp-app /etc/systemd/system/nginx.service.d
        install -m 0644 "$ROOT_DIR/profiles/roles/role-gw/hsp-tls-hardening.conf" /etc/nginx/conf.d/hsp-tls-hardening.conf
        install -m 0644 "$ROOT_DIR/profiles/roles/role-gw/hsp-gateway.conf" /etc/nginx/sites-available/hsp-gateway.conf
        install -m 0644 "$ROOT_DIR/profiles/roles/role-gw/nginx-hsp-hardening.conf" /etc/systemd/system/nginx.service.d/hsp-hardening.conf
        install -m 0644 "$ROOT_DIR/policy/apparmor/usr.sbin.nginx.hsp" /etc/apparmor.d/usr.sbin.nginx
        ln -sf /etc/nginx/sites-available/hsp-gateway.conf /etc/nginx/sites-enabled/hsp-gateway.conf
        rm -f /etc/nginx/sites-enabled/default
        nginx -t

        # Install sample local backend service on 127.0.0.1:8080
        cat > /etc/systemd/system/hsp-backend.service <<'EOF'
[Unit]
Description=HSP Sample Internal Application Backend (127.0.0.1:8080)
After=network.target
[Service]
Type=simple
User=www-data
ExecStart=/usr/bin/python3 /opt/hsp/profiles/roles/role-gw/hsp-backend.py
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
[Install]
WantedBy=multi-user.target
EOF
        install -m 0644 "$ROOT_DIR/policy/systemd/hsp-cert-check.service" /etc/systemd/system/
        install -m 0644 "$ROOT_DIR/policy/systemd/hsp-cert-check.timer" /etc/systemd/system/
        systemctl daemon-reload
        systemctl enable --now hsp-backend nginx hsp-cert-check.timer 2>/dev/null || true
        ;;

    db)
        echo "[HSP] Configuring Role B: Hardened Private PostgreSQL Server..."
        PG_CONF_DIR=$(find /etc/postgresql -maxdepth 2 -name main -type d | head -n 1 || true)
        if [[ -n "$PG_CONF_DIR" ]]; then
            chown postgres:postgres /etc/hsp/tls/hsp-db.key /etc/hsp/tls/hsp-db.crt
            mkdir -p "$PG_CONF_DIR/conf.d"
            install -m 0640 -o postgres -g postgres "$ROOT_DIR/profiles/roles/role-db/hsp-postgresql.conf" "$PG_CONF_DIR/conf.d/99-hsp-hardening.conf"
            install -m 0640 -o postgres -g postgres "$ROOT_DIR/profiles/roles/role-db/pg_hba-hsp.conf" "$PG_CONF_DIR/pg_hba.conf"
            systemctl enable --now postgresql 2>/dev/null || true
        fi
        ;;

    mgmt)
        echo "[HSP] Configuring Role C: Management Bastion, Collector, Read-Only Status & Advisory AI..."
        install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-collect" /etc/apparmor.d/usr.local.bin.hsp-collect
        install -m 0644 "$ROOT_DIR/policy/apparmor/usr.local.bin.hsp-ai-bridge" /etc/apparmor.d/usr.local.bin.hsp-ai-bridge
        install -m 0644 "$ROOT_DIR/policy/systemd/hsp-collect.service" /etc/systemd/system/hsp-collect.service
        install -m 0644 "$ROOT_DIR/policy/systemd/hsp-status.service" /etc/systemd/system/hsp-status.service
        systemctl daemon-reload
        systemctl enable --now hsp-collect hsp-status rsyslog 2>/dev/null || true
        ;;

    build)
        echo "[HSP] Configuring Isolated Builder Node (hsp-build)..."
        mkdir -p /srv/hsp-apt-repo
        bash "$ROOT_DIR/build/debian/build-deb.sh"
        bash "$ROOT_DIR/build/repo/build-apt-repo.sh" /srv/hsp-apt-repo "$ROOT_DIR/build/dist" pilot
        ;;
esac

# 15. Load AppArmor profiles in enforcing mode & start hsp-watch
if command -v apparmor_parser >/dev/null 2>&1; then
    for prof in /etc/apparmor.d/usr.local.bin.hsp-* /etc/apparmor.d/usr.sbin.nginx; do
        [[ -f "$prof" ]] && apparmor_parser -r -W "$prof" 2>/dev/null || true
    done
    systemctl enable --now apparmor 2>/dev/null || true
fi
systemctl daemon-reload
systemctl enable --now hsp-watch 2>/dev/null || true
systemctl enable --now ssh 2>/dev/null || systemctl reload ssh 2>/dev/null || true

# 16. Install CLI status & one-command launcher helpers
ln -sf /opt/hsp/scripts/hsp-status.sh /usr/local/bin/hsp-status
ln -sf /opt/hsp/scripts/hsp-start.sh /usr/local/bin/hsp-start

# 17. Generate initial SPDX SBOM, compliance report & evidence bundle
echo "[HSP] Generating SPDX 2.3 SBOM and running hsp-ctl verification gate..."
bash "$ROOT_DIR/scripts/hsp-evidence-bundle.sh" "$ROLE" || true

echo "========================================================================"
echo " HSP Installation Complete (Role: $ROLE)"
echo " Run 'sudo hsp-status' to view system health and compliance summary."
echo "========================================================================"
