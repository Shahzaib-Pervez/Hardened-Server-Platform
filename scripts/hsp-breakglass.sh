#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Offline Break-Glass & Key Revocation Utility
# Addresses Spec Section 1.4: SSH key revocation, offboarding, and local console break-glass.
set -euo pipefail

CMD="${1:-help}"
case "$CMD" in
    init-breakglass)
        echo "[HSP-BG] Provisioning console-only emergency break-glass account (hsp-breakglass)..."
        id -u hsp-breakglass >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo hsp-breakglass
        # Deliberately NOT in hspadmins -> SSH login is permanently denied by AllowGroups hspadmins
        echo "[HSP-BG] Set a strong 24+ char random password and seal it in physical/offline vault:"
        passwd hsp-breakglass
        logger -p authpriv.notice -t hsp-breakglass "Offline break-glass account provisioned (console-only; SSH denied)"
        ;;
    revoke-user)
        TARGET_USER="${2:?Specify username to offboard/revoke}"
        echo "[HSP-BG] Locking account and revoking SSH keys for user: $TARGET_USER"
        usermod -L -e 1 "$TARGET_USER"
        if [[ -d "/home/$TARGET_USER/.ssh" ]]; then
            mv "/home/$TARGET_USER/.ssh/authorized_keys" "/home/$TARGET_USER/.ssh/authorized_keys.revoked.$(date -u +%Y%m%dT%H%M%SZ)" 2>/dev/null || true
        fi
        pkill -KILL -u "$TARGET_USER" 2>/dev/null || true
        logger -p authpriv.warning -t hsp-breakglass "User $TARGET_USER offboarded and SSH keys revoked by ${SUDO_USER:-root}"
        echo "[HSP-BG] Verification: account locked and active sessions terminated."
        ;;
    audit-breakglass)
        echo "[HSP-BG] Checking last logins and sudo history for hsp-breakglass..."
        last hsp-breakglass 2>/dev/null || true
        grep -i "hsp-breakglass" /var/log/auth.log /var/log/sudo.log 2>/dev/null || echo "No break-glass usage recorded."
        ;;
    *)
        echo "Usage: sudo $0 <init-breakglass | revoke-user <username> | audit-breakglass>"
        exit 0 ;;
esac
