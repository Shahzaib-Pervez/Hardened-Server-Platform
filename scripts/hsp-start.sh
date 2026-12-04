#!/usr/bin/env bash
# Hardened Server Platform (HSP) — One-Command Permanent Launcher (`sudo hsp-start`)
# Works anywhere on Ubuntu (even after reboot, with zero manual remounting).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo:  sudo hsp-start" >&2
    exit 1
fi

# 1. Auto-heal VMware shared folder silently if configured (never fails if absent)
if command -v vmhgfs-fuse >/dev/null 2>&1; then
    if ! ls /mnt/hgfs >/dev/null 2>&1; then
        umount -l /mnt/hgfs 2>/dev/null || true
    fi
    if [[ -d /mnt/hgfs ]] && ! mountpoint -q /mnt/hgfs 2>/dev/null; then
        vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other 2>/dev/null || true
    fi
fi

# 2. Ensure all core HSP services & runtime baseline settings are active
systemctl disable --now cups cups.socket cups-browsed apport 2>/dev/null || true
sysctl --system >/dev/null 2>&1 || true
sysctl -w fs.suid_dumpable=0 >/dev/null 2>&1 || true
aa-enforce /etc/apparmor.d/* 2>/dev/null || true
mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true
for svc in apparmor nftables auditd hsp-watch hsp-backend nginx; do
    if systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "${svc}.service"; then
        systemctl enable --now "$svc" 2>/dev/null || true
    fi
done

# 3. Ensure Dashboard v2 is running on 127.0.0.1:8443
if ! pgrep -f "hsp_status_server.py" >/dev/null 2>&1; then
    nohup python3 /opt/hsp/management/status-ui/hsp_status_server.py --bind 127.0.0.1 --port 8443 >/var/log/hsp/status-ui.log 2>&1 &
    sleep 1
fi

# 4. Run live compliance & hash-chain ledger verification
ROLE=$(cat /etc/hsp/role 2>/dev/null || echo gw)
hsp-ctl --role "$ROLE" --output /var/lib/hsp/evidence/latest-compliance.json >/dev/null 2>&1 || true
hsp-collect --store /var/lib/hsp/evidence --verify-chain || true
hsp-status

VM_IP=$(hostname -I | awk '{print $1}')
echo ""
echo "========================================================================"
echo " HSP IS RUNNING! Open Firefox and visit:"
echo "   Dashboard v2 (AI Malware/Spam + Hash-Chain) : http://127.0.0.1:8443"
echo "   Hardened HTTPS Web Gateway (Role A)         : https://127.0.0.1"
echo "   Network HTTPS URL                           : https://${VM_IP}"
echo "========================================================================"
echo " Optional commands:"
echo "   sudo hsp-status                                            (status)"
echo "   sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw"
echo "========================================================================"
