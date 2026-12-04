# Staged Updates & Honest Rollback Policy

## 1. Staged Promotion Rings
All vendor `.deb` packages built on `hsp-build` are GPG-signed (`InRelease`) and promoted sequentially:
1. **CI Ring:** Automated `make test`, ASan/UBSan, Valgrind, and clean-VM install.
2. **Internal Ring:** Vendor lab VMs (`hsp-gw`, `hsp-mgmt`, `hsp-db`).
3. **Pilot Ring:** Non-critical customer systems with explicit acceptance.
4. **Stable Ring:** Production deployments during scheduled maintenance windows via `ansible/playbooks/update-ring.yml`.

## 2. Honest Rollback Matrix
HSP explicitly **does not claim universal atomic rollback**, because package downgrades cannot safely reverse database schema migrations or application data changes.

| Component | Supported Rollback Method | Limits & Notes |
|---|---|---|
| **Linux Kernel** | Reboot into previous Ubuntu LTS kernel via GRUB2 menu | Supported; verify Secure Boot & AppArmor after boot. |
| **HSP C Toolchain (`.deb`)** | `apt-get install hsp-security-suite=<prev-ver>` from signed repo | Supported; re-run `hsp-ctl` after downgrade. |
| **VMware Lab VM** | Revert to pre-maintenance VMware snapshot | Lab/pilot only; never rely solely on snapshots for production DBs. |
| **Role B Database (`hsp-db`)** | Application-consistent `pg_dumpall` restore via `hsp-restore.sh` | Package downgrade NEVER reverses SQL schema changes. |
| **Interrupted APT Update** | `dpkg --configure -a && apt-get -f install` then re-run `hsp-ctl` | Documented and drilled in acceptance testing. |
