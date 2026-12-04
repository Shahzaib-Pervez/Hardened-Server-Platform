<#
.SYNOPSIS
  Hardened Server Platform (HSP) — Ready-to-Open VMware Workstation Lab Generator.
  Creates UEFI + Secure Boot VMware Workstation VMs (.vmx + growable .vmdk disks)
  with segmented virtual NICs (VMnet-App / VMnet-Mgmt / VMnet-Private) and attached
  CIDATA Autoinstall seed ISOs for:
    - hsp-gw    (Role A: Hardened Nginx TLS Web Gateway)
    - hsp-mgmt  (Role C: Management Bastion, hsp-collect, hsp-ai-bridge, Backups)
    - hsp-db    (Role B: Private PostgreSQL Database Tier)
    - hsp-build (Isolated Build & GPG-Signed APT Repository Node)

.PARAMETER UbuntuIsoPath
  Optional path to Ubuntu Server 24.04 LTS ISO (ubuntu-24.04.x-live-server-amd64.iso).
  If provided, automatically attaches it to CD/DVD 1 of every VM for instant unattended boot.

.PARAMETER DownloadUbuntuIso
  If specified, downloads official Ubuntu 24.04.2 Live Server ISO to vmware\iso\.

.PARAMETER LaunchVMware
  If specified, opens hsp-gw.vmx directly in VMware Workstation after generation.
#>
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$UbuntuIsoPath = "",
    [switch]$DownloadUbuntuIso,
    [switch]$LaunchVMware,
    [string]$VMwareDir = "C:\Program Files (x86)\VMware\VMware Workstation"
)

$ErrorActionPreference = "Stop"
$VdiskMgr = Join-Path $VMwareDir "vmware-vdiskmanager.exe"
$VMwareExe = Join-Path $VMwareDir "vmware.exe"

if (-not (Test-Path $VdiskMgr)) {
    throw "vmware-vdiskmanager.exe not found at $VdiskMgr."
}

$IsoDir = Join-Path $ProjectRoot "vmware\iso"
$VmsDir = Join-Path $ProjectRoot "vmware\vms"
$SeedDir = Join-Path $ProjectRoot "vmware\seed-isos"
New-Item -ItemType Directory -Force -Path $IsoDir, $VmsDir, $SeedDir | Out-Null

# Optional official Ubuntu 24.04 LTS download
if ($DownloadUbuntuIso -and [string]::IsNullOrWhiteSpace($UbuntuIsoPath)) {
    $UbuntuIsoPath = Join-Path $IsoDir "ubuntu-24.04.2-live-server-amd64.iso"
    if (-not (Test-Path $UbuntuIsoPath)) {
        $url = "https://releases.ubuntu.com/24.04/ubuntu-24.04.2-live-server-amd64.iso"
        Write-Host "[HSP-VMWARE] Downloading Ubuntu Server 24.04 LTS from $url ..."
        Invoke-WebRequest -Uri $url -OutFile $UbuntuIsoPath -UseBasicParsing
    }
}

# Ensure CIDATA seed ISOs are freshly built
& (Join-Path $PSScriptRoot "build-seed-isos.ps1") -ProjectRoot $ProjectRoot

$VmSpecs = @(
    @{
        Name = "hsp-gw"
        Display = "HSP - Role A Web Gateway (Ubuntu 24.04 LTS)"
        Vcpus = 2
        MemMB = 2048
        DiskGB = "32GB"
        Nic0Type = "nat"       # App Network (untrusted ingress + outbound updates)
        Nic1Type = "hostonly"  # Management Network (SSH restricted)
        Nic2Type = "custom"    # Private App-DB VLAN (optional)
    },
    @{
        Name = "hsp-mgmt"
        Display = "HSP - Role C Management Bastion & AI (Ubuntu 24.04 LTS)"
        Vcpus = 2
        MemMB = 4096
        DiskGB = "40GB"
        Nic0Type = "hostonly"  # Management Network ONLY
        Nic1Type = "nat"       # Optional controlled outbound update/LLM access
        Nic2Type = ""
    },
    @{
        Name = "hsp-db"
        Display = "HSP - Role B Private PostgreSQL DB (Ubuntu 24.04 LTS)"
        Vcpus = 2
        MemMB = 2048
        DiskGB = "32GB"
        Nic0Type = "hostonly"  # Management Network (SSH/Logs)
        Nic1Type = "custom"    # Private App-DB VLAN ONLY (zero public ingress)
        Nic2Type = ""
    },
    @{
        Name = "hsp-build"
        Display = "HSP - Isolated Builder & Signed APT Repo (Ubuntu 24.04 LTS)"
        Vcpus = 2
        MemMB = 4096
        DiskGB = "40GB"
        Nic0Type = "nat"       # Controlled build dependency fetch
        Nic1Type = "hostonly"  # Publish signed APT repo to Mgmt Net
        Nic2Type = ""
    }
)

foreach ($spec in $VmSpecs) {
    $vmName = $spec.Name
    $vmFolder = Join-Path $VmsDir $vmName
    New-Item -ItemType Directory -Force -Path $vmFolder | Out-Null

    $vmdkPath = Join-Path $vmFolder "$vmName.vmdk"
    if (-not (Test-Path $vmdkPath)) {
        Write-Host "[HSP-VMWARE] Creating thin-provisioned $($spec.DiskGB) VMDK for $vmName..."
        & $VdiskMgr -c -s $spec.DiskGB -a lsilogic -t 0 $vmdkPath | Out-Null
    }

    $seedIso = Join-Path $SeedDir "$vmName-cidata.iso"
    $isoAttach = if ($UbuntuIsoPath -and (Test-Path $UbuntuIsoPath)) { (Resolve-Path $UbuntuIsoPath).Path } else { "" }
    $isoStartConnected = if ($isoAttach) { "TRUE" } else { "FALSE" }
    $isoFileEntry = if ($isoAttach) { $isoAttach } else { "auto detect" }
    $isoDevType = if ($isoAttach) { "cdrom-image" } else { "cdrom-raw" }

    $nicLines = @(
        "ethernet0.present = `"TRUE`"",
        "ethernet0.virtualDev = `"vmxnet3`"",
        "ethernet0.connectionType = `"$($spec.Nic0Type)`"",
        "ethernet0.addressType = `"generated`"",
        "ethernet0.startConnected = `"TRUE`""
    )
    if ($spec.Nic1Type) {
        $nicLines += @(
            "ethernet1.present = `"TRUE`"",
            "ethernet1.virtualDev = `"vmxnet3`"",
            "ethernet1.connectionType = `"$($spec.Nic1Type)`"",
            "ethernet1.addressType = `"generated`"",
            "ethernet1.startConnected = `"TRUE`""
        )
        if ($spec.Nic1Type -eq "custom") {
            $nicLines += "ethernet1.vnet = `"VMnet2`""
        }
    }
    if ($spec.Nic2Type) {
        $nicLines += @(
            "ethernet2.present = `"TRUE`"",
            "ethernet2.virtualDev = `"vmxnet3`"",
            "ethernet2.connectionType = `"$($spec.Nic2Type)`"",
            "ethernet2.vnet = `"VMnet2`"",
            "ethernet2.addressType = `"generated`"",
            "ethernet2.startConnected = `"TRUE`""
        )
    }

    $vmxContent = @"
.encoding = "windows-1252"
config.version = "8"
virtualHW.version = "21"
displayName = "$($spec.Display)"
guestOS = "ubuntu-64"
annotation = "Hardened Server Platform (HSP) v1.0.0-rc1 | Role: $vmName | UEFI Secure Boot | Ubuntu Server 24.04 LTS"

# Firmware: UEFI + Secure Boot (Ubuntu signed shim/GRUB2/kernel)
firmware = "efi"
uefi.secureBoot.enabled = "TRUE"

# Compute & Memory
numvcpus = "$($spec.Vcpus)"
cpuid.coresPerSocket = "$($spec.Vcpus)"
memsize = "$($spec.MemMB)"

# Storage (SCSI Thin-Provisioned VMDK)
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "$vmName.vmdk"

# CD/DVD 1 (sata0:0): Ubuntu Server 24.04 LTS Live Server ISO
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "$isoDevType"
sata0:0.fileName = "$isoFileEntry"
sata0:0.startConnected = "$isoStartConnected"

# CD/DVD 2 (sata0:1): HSP Cloud-Init Autoinstall CIDATA Seed ISO (embeds user-data + /hsp/ source)
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "$seedIso"
sata0:1.startConnected = "TRUE"

# Segmented Virtual Network Interfaces
$($nicLines -join "`r`n")

# Minimal Hardware Attack Surface (Disable sound, floppy, printer, USB auto-mount)
floppy0.present = "FALSE"
sound.present = "FALSE"
serial0.present = "FALSE"
parallel0.present = "FALSE"
isolation.tools.hgfs.disable = "TRUE"
tools.syncTime = "TRUE"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
vmci0.present = "TRUE"
hpet0.present = "TRUE"
"@

    $vmxPath = Join-Path $vmFolder "$vmName.vmx"
    Set-Content -Path $vmxPath -Value $vmxContent -Encoding ASCII
    Write-Host "  READY: $vmxPath"
}

Write-Host ""
Write-Host "========================================================================"
Write-Host " VMware Workstation Lab Ready in: $VmsDir"
Write-Host " Open any .vmx file in VMware Workstation (File -> Open):"
Write-Host "   1. vmware\vms\hsp-gw\hsp-gw.vmx       (Role A: Hardened Web Gateway)"
Write-Host "   2. vmware\vms\hsp-mgmt\hsp-mgmt.vmx   (Role C: Management Bastion & AI)"
Write-Host "   3. vmware\vms\hsp-db\hsp-db.vmx       (Role B: Private PostgreSQL DB)"
Write-Host "   4. vmware\vms\hsp-build\hsp-build.vmx (Isolated Builder & Signed APT)"
if (-not $UbuntuIsoPath) {
    Write-Host ""
    Write-Host " NOTE: Attach Ubuntu Server 24.04 LTS ISO to CD/DVD (SATA 0:0) or re-run:"
    Write-Host "   .\vmware\setup-vmware-lab.ps1 -DownloadUbuntuIso"
}
Write-Host "========================================================================"

if ($LaunchVMware -and (Test-Path $VMwareExe)) {
    Start-Process -FilePath $VMwareExe -ArgumentList "`"$(Join-Path $VmsDir 'hsp-gw\hsp-gw.vmx')`""
}
