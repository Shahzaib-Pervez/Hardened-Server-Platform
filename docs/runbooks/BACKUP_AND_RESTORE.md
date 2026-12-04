# Backup, Disaster Recovery & Clean-VM Restore Runbook

> **Engineering Rule:** A backup job reporting "success" is NOT proof of recoverability. A backup is marked **proven** only after a rehearsed restore to a clean Ubuntu 24.04 LTS VM.

## 1. Customer Recovery Objectives (Record Per Deployment)
- **RPO (Max Data Loss):** 24 hours (daily encrypted snapshot) — adjust per customer SLA.
- **RTO (Max Recovery Time):** 60 minutes (clean VM Autoinstall + `hsp-restore.sh`).
- **Encryption Key Custody:** Customer-escrowed offline passphrase/key (`HSP_BACKUP_KEY_FILE`), NEVER stored on the same host or inside ordinary backup media.

## 2. Executing an Encrypted Backup
```bash
sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
     bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp
```
Transfer the `.tar.gz.enc` and `.sha256` files to the separate administrative boundary on `hsp-mgmt` (or immutable off-site storage) using dedicated backup-only credentials.

## 3. Clean-VM Restore Rehearsal
1. Boot a fresh Ubuntu 24.04 LTS VM using the corresponding `hsp-<role>-cidata.iso`.
2. Verify archive integrity & decryption without mutating the live system first:
   ```bash
   sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
        bash /opt/hsp/scripts/hsp-restore.sh /tmp/hsp-gw-*.tar.gz.enc --verify-only
   ```
3. Perform full restore & automatic `hsp-ctl` post-restore verification:
   ```bash
   sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
        bash /opt/hsp/scripts/hsp-restore.sh /tmp/hsp-gw-*.tar.gz.enc
   ```
4. Verify Role A HTTPS (`curl -ksSf https://127.0.0.1/healthz`) or Role B PostgreSQL data integrity (`psql`), then log the successful restore-test date.
