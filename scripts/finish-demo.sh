#!/usr/bin/env bash
set -euo pipefail

echo "[HSP] 1. Syncing all updated C11 sources, policies, tests & Dashboard v2 into /opt/hsp..."
cp -a /mnt/hgfs/OS_Project/src/hsp-collect/main.c /opt/hsp/src/hsp-collect/main.c
cp -a /mnt/hgfs/OS_Project/src/hsp-ai-bridge/main.c /opt/hsp/src/hsp-ai-bridge/main.c
cp -a /mnt/hgfs/OS_Project/management/status-ui/hsp_status_server.py /opt/hsp/management/status-ui/hsp_status_server.py
cp -a /mnt/hgfs/OS_Project/profiles/roles/role-gw/hsp-gateway.conf /etc/nginx/sites-available/hsp-gateway.conf
cp -a /mnt/hgfs/OS_Project/policy/apparmor/usr.local.bin.hsp-watch /etc/apparmor.d/usr.local.bin.hsp-watch
cp -a /mnt/hgfs/OS_Project/policy/apparmor/usr.local.bin.hsp-ai-bridge /etc/apparmor.d/usr.local.bin.hsp-ai-bridge
cp -a /mnt/hgfs/OS_Project/policy/apparmor/usr.sbin.nginx.hsp /etc/apparmor.d/usr.sbin.nginx
cp -a /mnt/hgfs/OS_Project/tests/integration/run_integration_tests.sh /opt/hsp/tests/integration/run_integration_tests.sh
cp -a /mnt/hgfs/OS_Project/scripts/hsp-status.sh /opt/hsp/scripts/hsp-status.sh
cp -a /mnt/hgfs/OS_Project/scripts/hsp-start.sh /opt/hsp/scripts/hsp-start.sh
chmod +x /opt/hsp/scripts/hsp-start.sh /opt/hsp/scripts/hsp-status.sh
ln -sf /opt/hsp/scripts/hsp-start.sh /usr/local/bin/hsp-start
ln -sf /opt/hsp/scripts/hsp-status.sh /usr/local/bin/hsp-status

# Enable auto-start of Dashboard v2 on boot & auto-mount VMware shared folder on boot
cp -a /mnt/hgfs/OS_Project/policy/systemd/hsp-status.service /etc/systemd/system/hsp-status.service
if ! grep -q 'vmhgfs-fuse' /etc/fstab 2>/dev/null; then
    echo ".host:/ /mnt/hgfs fuse.vmhgfs-fuse allow_other,nofail 0 0" >> /etc/fstab
fi

echo "[HSP] 2. Rebuilding & installing all 4 hardened C11 binaries..."
make -C /opt/hsp all install >/dev/null

echo "[HSP] 3. Preparing hspai audit log permissions & reloading AppArmor + Nginx..."
usermod -aG adm hspai 2>/dev/null || true
touch /var/log/hsp/ai-advisory.jsonl
chown hspai:adm /var/log/hsp/ai-advisory.jsonl
chmod 0640 /var/log/hsp/ai-advisory.jsonl
for prof in /etc/apparmor.d/usr.local.bin.hsp-watch /etc/apparmor.d/usr.local.bin.hsp-ai-bridge /etc/apparmor.d/usr.sbin.nginx; do
    [[ -f "$prof" ]] && apparmor_parser -r -W "$prof"
done
nginx -t && systemctl restart nginx

echo "[HSP] 4. Updating compliance report & appending to cryptographic SHA-256 hash-chain ledger..."
systemctl disable --now cups cups.socket cups-browsed 2>/dev/null || true
aa-enforce /etc/apparmor.d/* 2>/dev/null || true
hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-compliance.json
hsp-collect --store /var/lib/hsp/evidence --ingest /var/lib/hsp/evidence/latest-compliance.json
hsp-collect --store /var/lib/hsp/evidence --verify-chain
hsp-status

echo "[HSP] 5. Running full 16-gate acceptance test suite..."
bash /opt/hsp/tests/integration/run_integration_tests.sh gw

echo "[HSP] 6. Restarting Read-Only Operations & AI Threat Dashboard v2 on http://127.0.0.1:8443..."
pkill -f "hsp_status_server.py" 2>/dev/null || true
sleep 1
nohup python3 /opt/hsp/management/status-ui/hsp_status_server.py --bind 127.0.0.1 --port 8443 >/var/log/hsp/status-ui.log 2>&1 &
sleep 1
echo "========================================================================"
echo " LIVE DASHBOARD v2 READY: http://127.0.0.1:8443"
echo " HARDENED HTTPS GATEWAY : https://127.0.0.1"
echo "========================================================================"
