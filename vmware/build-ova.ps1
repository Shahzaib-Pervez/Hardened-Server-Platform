<#
.SYNOPSIS
  Export a provisioned HSP VMware Workstation VM (.vmx) to a portable .ova appliance.
  Requires VMware OVF Tool (ovftool.exe).
#>
param(
    [ValidateSet("hsp-gw", "hsp-mgmt", "hsp-db", "hsp-build")]
    [string]$VmName = "hsp-gw",
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
)

$ErrorActionPreference = "Stop"
$ovftool = Get-Command ovftool -ErrorAction SilentlyContinue
if (-not $ovftool) {
    $cand = "C:\Program Files\VMware\VMware OVF Tool\ovftool.exe"
    if (Test-Path $cand) { $ovftool = $cand } else {
        throw "ovftool.exe not found. Download VMware OVF Tool or export via VMware Workstation -> File -> Export to OVF."
    }
}

$vmxPath = Join-Path $ProjectRoot "vmware\vms\$VmName\$VmName.vmx"
$outDir = Join-Path $ProjectRoot "vmware\ova"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$ovaPath = Join-Path $outDir "$VmName-ubuntu2404-hsp-1.0.ova"

Write-Host "[HSP-OVA] Exporting $vmxPath -> $ovaPath ..."
& $ovftool --acceptAllEulas --shaAlgorithm=SHA256 $vmxPath $ovaPath
(Get-FileHash -Algorithm SHA256 $ovaPath).Hash.ToLower() | Set-Content -Encoding ASCII "$ovaPath.sha256"
Write-Host "[HSP-OVA] Export complete: $ovaPath"
