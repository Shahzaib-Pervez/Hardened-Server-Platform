<#
.SYNOPSIS
  Hardened Server Platform (HSP) — Build Cloud-Init Autoinstall CIDATA Seed ISOs on Windows.
  Uses VMware Workstation's bundled mkisofs.exe to generate genuine ISO-9660/Joliet/RockRidge
  CIDATA volumes containing user-data, meta-data, AND the complete HSP source tree (/hsp/).
#>
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$MkisofsPath = "C:\Program Files (x86)\VMware\VMware Workstation\mkisofs.exe"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $MkisofsPath)) {
    throw "mkisofs.exe not found at $MkisofsPath. Install VMware Workstation or pass -MkisofsPath."
}

$SeedOutDir = Join-Path $ProjectRoot "vmware\seed-isos"
New-Item -ItemType Directory -Force -Path $SeedOutDir | Out-Null

$Roles = @("hsp-gw", "hsp-mgmt", "hsp-db", "hsp-build")

foreach ($vm in $Roles) {
    $stageDir = Join-Path $env:TEMP "hsp-cidata-$vm"
    if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
    New-Item -ItemType Directory -Force -Path (Join-Path $stageDir "hsp") | Out-Null

    # Copy cloud-init user-data and meta-data to ISO root
    $aiDir = Join-Path $ProjectRoot "build\autoinstall\$vm"
    Copy-Item (Join-Path $aiDir "user-data") -Destination (Join-Path $stageDir "user-data")
    Copy-Item (Join-Path $aiDir "meta-data") -Destination (Join-Path $stageDir "meta-data")

    # Embed HSP source code, policies, scripts, and tests into /hsp/ on the seed ISO
    foreach ($sub in @("src", "profiles", "policy", "build", "ansible", "management", "scripts", "tests", "evidence", "docs")) {
        $srcPath = Join-Path $ProjectRoot $sub
        if (Test-Path $srcPath) {
            Copy-Item -Recurse -Force $srcPath -Destination (Join-Path $stageDir "hsp\$sub")
        }
    }
    foreach ($f in @("Makefile", "SECURITY.md", "README.md")) {
        $fp = Join-Path $ProjectRoot $f
        if (Test-Path $fp) { Copy-Item $fp -Destination (Join-Path $stageDir "hsp\$f") }
    }

    $isoPath = Join-Path $SeedOutDir "$vm-cidata.iso"
    if (Test-Path $isoPath) { Remove-Item -Force $isoPath }

    Write-Host "[HSP-VMWARE] Building CIDATA Autoinstall seed ISO: $isoPath"
    & $MkisofsPath -output $isoPath -volid CIDATA -joliet -rock -quiet $stageDir
    if ($LASTEXITCODE -ne 0) {
        throw "mkisofs failed for $vm with exit code $LASTEXITCODE"
    }

    $hash = (Get-FileHash -Algorithm SHA256 $isoPath).Hash.ToLower()
    "$hash  $vm-cidata.iso" | Set-Content -Encoding ASCII "$isoPath.sha256"
    Remove-Item -Recurse -Force $stageDir
    Write-Host "  OK: $isoPath (SHA-256: $hash)"
}

Write-Host "[HSP-VMWARE] All 4 CIDATA Autoinstall seed ISOs generated successfully."
