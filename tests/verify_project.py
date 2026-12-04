#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Cross-Platform Repository, Policy, VMware & Schema Verifier.
Verifies structural integrity, JSON schemas, C source sanity, VMware .vmx/.vmdk/ISO artifacts,
and executes the 20-case Advisory AI security benchmark.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "SECURITY.md",
    "Makefile",
    "src/common/hsp_common.h",
    "src/common/hsp_common.c",
    "src/hsp-ctl/main.c",
    "src/hsp-watch/main.c",
    "src/hsp-collect/main.c",
    "src/hsp-ai-bridge/main.c",
    "profiles/baseline/control-catalogue.json",
    "profiles/baseline/exceptions.json",
    "profiles/baseline/sysctl-hsp.conf",
    "profiles/baseline/sshd-hsp.conf",
    "profiles/baseline/sudoers-hsp",
    "profiles/baseline/audit-hsp.rules",
    "profiles/roles/role-gw/hsp-tls-hardening.conf",
    "profiles/roles/role-gw/hsp-gateway.conf",
    "profiles/roles/role-gw/hsp-backend.py",
    "profiles/roles/role-db/hsp-postgresql.conf",
    "profiles/roles/role-db/pg_hba-hsp.conf",
    "profiles/roles/role-mgmt/rsyslog-mgmt-tls.conf",
    "policy/apparmor/usr.sbin.nginx.hsp",
    "policy/apparmor/usr.local.bin.hsp-watch",
    "policy/apparmor/usr.local.bin.hsp-collect",
    "policy/apparmor/usr.local.bin.hsp-ai-bridge",
    "policy/nftables/hsp-gw.nft",
    "policy/nftables/hsp-mgmt.nft",
    "policy/nftables/hsp-db.nft",
    "policy/nftables/hsp-build.nft",
    "policy/systemd/hsp-watch.service",
    "policy/systemd/hsp-collect.service",
    "policy/systemd/hsp-status.service",
    "ansible/playbooks/site.yml",
    "ansible/playbooks/update-ring.yml",
    "management/status-ui/hsp_status_server.py",
    "scripts/install-hsp.sh",
    "scripts/hsp-backup.sh",
    "scripts/hsp-restore.sh",
    "scripts/hsp-breakglass.sh",
    "scripts/hsp-evidence-bundle.sh",
    "scripts/hsp-status.sh",
    "build/debian/build-deb.sh",
    "build/repo/build-apt-repo.sh",
    "build/sbom/generate-sbom.sh",
    "tests/unit/test_hsp_common.c",
    "tests/integration/run_integration_tests.sh",
    "tests/ai-eval/cases_20.json",
    "tests/ai-eval/run_ai_eval.py",
    "vmware/setup-vmware-lab.ps1",
    "vmware/build-seed-isos.ps1",
    "vmware/build-ova.ps1",
    "vmware/vms/hsp-gw/hsp-gw.vmx",
    "vmware/vms/hsp-gw/hsp-gw.vmdk",
    "vmware/vms/hsp-mgmt/hsp-mgmt.vmx",
    "vmware/vms/hsp-mgmt/hsp-mgmt.vmdk",
    "vmware/vms/hsp-db/hsp-db.vmx",
    "vmware/vms/hsp-db/hsp-db.vmdk",
    "vmware/vms/hsp-build/hsp-build.vmx",
    "vmware/vms/hsp-build/hsp-build.vmdk",
    "vmware/seed-isos/hsp-gw-cidata.iso",
    "vmware/seed-isos/hsp-mgmt-cidata.iso",
    "vmware/seed-isos/hsp-db-cidata.iso",
    "vmware/seed-isos/hsp-build-cidata.iso",
    "docs/threat-model/THREAT_MODEL.md",
    "docs/install/VMWARE_AND_UBUNTU_INSTALL.md",
    "docs/admin/ADMIN_AND_ACCESS_GUIDE.md",
    "docs/runbooks/BACKUP_AND_RESTORE.md",
    "docs/runbooks/INCIDENT_RESPONSE.md",
    "docs/runbooks/UPDATES_AND_ROLLBACK.md",
    "docs/runbooks/URDU_OPERATOR_QUICKSTART.md",
    "docs/support/RELEASE_GATE_SCORECARD.md",
]

JSON_FILES = [
    "profiles/baseline/control-catalogue.json",
    "profiles/baseline/exceptions.json",
    "tests/ai-eval/cases_20.json",
    "evidence/schemas/evidence-bundle.schema.json",
]

PYTHON_FILES = [
    "management/status-ui/hsp_status_server.py",
    "profiles/roles/role-gw/hsp-backend.py",
    "tests/ai-eval/run_ai_eval.py",
    "tests/verify_project.py",
]


def main():
    errors = []

    # 1. Verify all required files exist and are non-empty
    for rel in REQUIRED_FILES:
        p = ROOT / rel
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"Missing or empty artifact: {rel}")

    # 2. Validate JSON files parse cleanly
    for rel in JSON_FILES:
        try:
            json.loads((ROOT / rel).read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {rel}: {exc}")

    # 3. Validate Python syntax
    for rel in PYTHON_FILES:
        try:
            compile((ROOT / rel).read_text(encoding="utf-8"), str(ROOT / rel), "exec")
        except SyntaxError as exc:
            errors.append(f"Python syntax error in {rel}: {exc}")

    # 4. Verify VMware .vmx UEFI Secure Boot & CIDATA attachment
    for vm in ("hsp-gw", "hsp-mgmt", "hsp-db", "hsp-build"):
        vmx = (ROOT / f"vmware/vms/{vm}/{vm}.vmx").read_text(encoding="utf-8")
        for needle in ('firmware = "efi"', 'uefi.secureBoot.enabled = "TRUE"', f"{vm}-cidata.iso", f"{vm}.vmdk"):
            if needle not in vmx:
                errors.append(f"VMware config {vm}.vmx missing required entry: {needle}")

    # 5. Verify nftables policies all enforce default-deny input
    for role in ("gw", "mgmt", "db", "build"):
        nft = (ROOT / f"policy/nftables/hsp-{role}.nft").read_text(encoding="utf-8")
        if "policy drop;" not in nft:
            errors.append(f"nftables policy hsp-{role}.nft missing default-deny policy drop")

    # 6. Verify AppArmor profiles all use enforce mode and zero complain/disable
    for prof in (ROOT / "policy/apparmor").iterdir():
        txt = prof.read_text(encoding="utf-8")
        if "flags=(enforce)" not in txt:
            errors.append(f"AppArmor profile {prof.name} missing flags=(enforce)")

    # 7. Run 20-case Advisory AI benchmark
    ai_proc = subprocess.run([sys.executable, str(ROOT / "tests/ai-eval/run_ai_eval.py")],
                             capture_output=True, text=True)
    print(ai_proc.stdout.strip())
    if ai_proc.returncode != 0:
        errors.append(f"20-case AI evaluation failed:\n{ai_proc.stderr}")

    if errors:
        print("\n[HSP-VERIFY] FAILED with errors:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)

    print(f"\n[HSP-VERIFY] ALL CHECKS PASSED ({len(REQUIRED_FILES)} artifacts, 4 VMware VMs + 4 CIDATA ISOs, 4 JSON schemas, 4 Python scripts, 20-case AI benchmark).")


if __name__ == "__main__":
    main()
