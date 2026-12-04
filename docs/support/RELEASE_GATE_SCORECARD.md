# Support Lifecycle & Production Release-Gate Scorecard

## 1. Separate Upstream vs. Vendor Lifecycles
- **Upstream OS Lifecycle (Ubuntu 24.04 LTS):** Controlled by Canonical Ltd.
- **HSP Vendor Maintenance Lifecycle:** Controlled by the HSP engineering team, scoped strictly to HSP C11 binaries, policies, profiles, and role automation during business hours (PKT / UTC+5). No 24/7 SLA is promised without a staffed rotation.

## 2. Production Release-Gate Scorecard (Part X)

| Release Gate | Required Artifact / Automated Test | Current Repo Status |
|---|---|---|
| **Product Scope** | `README.md`, `SECURITY.md`, Threat Model | Implemented & explicit exclusions documented |
| **Base OS** | Ubuntu Server 24.04 LTS x86_64 UEFI Secure Boot | Configured in Autoinstall + VMware `.vmx` |
| **Installer** | Unattended Autoinstall + `cidata` seed ISOs + `install-hsp.sh` | Built & ready for clean-VM boot verification |
| **C Toolchain Safety** | Hardened GCC flags, ASan/UBSan, Valgrind, ELF PIE/RELRO | Implemented in `Makefile` & `tests/unit/` |
| **Security Baseline** | `hsp-ctl` C verifier + `control-catalogue.json` + `exceptions.json` | Implemented (18+ automated checks) |
| **Access Control** | Key-only SSH, no root SSH, logged sudo, `hsp-breakglass.sh` | Implemented & scripted |
| **Network** | Role-specific default-deny `nftables` (`gw`, `mgmt`, `db`, `build`) | Implemented |
| **MAC (AppArmor)** | Custom enforcing profiles for Nginx, `hsp-watch`, `hsp-collect`, `hsp-ai-bridge` | Implemented |
| **Supply Chain** | `.deb` packager, GPG-signed APT `InRelease`, SPDX 2.3 SBOM, SHA-256 provenance | Implemented |
| **Backup & Restore** | AES-256 encrypted `hsp-backup.sh` + clean-VM `hsp-restore.sh` | Implemented |
| **Advisory AI Safety** | Read-only `hsp-ai-bridge`, regex PII redactor, 20-case benchmark (0 unsafe) | Implemented & verified |
| **External Pentest & Legal** | Third-party security assessment & legal EULA/license sign-off | **Required before commercial GA label** |

> **Current Release Label:** `Prototype / Production-Style Engineering Release` — Ready for clean-VM validation, pilot deployment, and independent external assessment prior to commercial GA.
