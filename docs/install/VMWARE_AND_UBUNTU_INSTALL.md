# VMware Workstation & Ubuntu 24.04 LTS Installation Guide

## Path A: Unattended VMware Workstation Lab (Recommended)

### Prerequisites
- VMware Workstation 17+ on Windows 10/11 (x86_64 virtualization enabled in BIOS/UEFI).
- Official **Ubuntu Server 24.04 LTS** ISO (`ubuntu-24.04.2-live-server-amd64.iso`).
- Recommended host resources: 8–16 GB RAM, 4+ CPU cores, ~20 GB free disk space (thin-provisioned VMDKs grow dynamically).

### Step 1: Configure Your SSH Public Key (Optional but Recommended for Production)
Before building seed ISOs, replace the placeholder SSH public key in `build/autoinstall/hsp-*/user-data` with your real `ssh-ed25519` public key, then re-run `.\vmware\build-seed-isos.ps1`.

### Step 2: Attach Ubuntu 24.04 ISO & Open in VMware Workstation
From PowerShell inside `OS_Project`:
```powershell
# If you already have Ubuntu 24.04 Server ISO locally:
.\vmware\setup-vmware-lab.ps1 -UbuntuIsoPath "C:\Downloads\ubuntu-24.04.2-live-server-amd64.iso" -LaunchVMware

# Or download it automatically and attach to all 4 VMs:
.\vmware\setup-vmware-lab.ps1 -DownloadUbuntuIso -LaunchVMware
```

### Step 3: Boot & Verify
1. Power on `vmware/vms/hsp-gw/hsp-gw.vmx` (UEFI Secure Boot is pre-enabled).
2. Ubuntu Subiquity automatically detects the second CD-ROM (`CIDATA`) and runs unattended installation + HSP hardening.
3. After reboot, log in via VMware Console or SSH on the Management Network (`hspadmin`) and run:
   ```bash
   sudo hsp-status
   sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw
   ```

---

## Path B: Deploy on an Existing Ubuntu Server 24.04 LTS VM or Bare-Metal Host

1. Copy the `OS_Project` directory onto your Ubuntu 24.04 LTS server (e.g., `/tmp/hsp-src`).
2. Run the one-command installer for the desired single trust role:
   ```bash
   cd /tmp/hsp-src
   sudo bash scripts/install-hsp.sh --role gw      # Role A: Web Gateway
   # OR --role mgmt                                # Role C: Management Bastion + AI
   # OR --role db                                  # Role B: Private PostgreSQL
   # OR --role build                               # Isolated Builder + Signed APT Repo
   ```
3. Verify zero mandatory failures:
   ```bash
   sudo hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-compliance.json
   echo "Exit code: $?"
   ```
