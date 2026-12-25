<#
.SYNOPSIS
    Build (and optionally test-sign) the SbxFlt.sys kernel minifilter driver (P3.4).

.DESCRIPTION
    Run from a Visual Studio x64 Native Tools / WDK Developer PowerShell prompt.
    Produces driver\build\SbxFlt.sys and copies driver\SbxFlt.inf alongside it.
    Pass -Sign to create/reuse a local test certificate, generate SbxFlt.cat, and
    sign both files for use inside a dedicated VM with test-signing enabled.
#>
[CmdletBinding()]
param(
    [switch]$Sign,
    [string]$OutDir = (Join-Path $PSScriptRoot "build"),
    [string]$WdkRoot = "C:\Program Files (x86)\Windows Kits\10"
)

$ErrorActionPreference = "Stop"

function Find-LatestWdkVersion {
    param([string]$Root)
    $incRoot = Join-Path $Root "Include"
    if (-not (Test-Path $incRoot)) {
        return $null
    }
    Get-ChildItem -Path $incRoot -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName "km\fltKernel.h") } |
        Sort-Object Name -Descending |
        Select-Object -First 1 -ExpandProperty Name
}

$cl = Get-Command cl.exe -ErrorAction SilentlyContinue
if (-not $cl) {
    throw "cl.exe not found. Run this script from a Visual Studio x64 Native Tools prompt."
}

$wdkVer = Find-LatestWdkVersion -Root $WdkRoot
if (-not $wdkVer) {
    throw "Windows Driver Kit (km\fltKernel.h) not found under '$WdkRoot'."
}

$kmInc = Join-Path $WdkRoot "Include\$wdkVer\km"
$sharedInc = Join-Path $WdkRoot "Include\$wdkVer\shared"
$kmLib = Join-Path $WdkRoot "Lib\$wdkVer\km\x64"

if (-not (Test-Path (Join-Path $kmLib "fltMgr.lib"))) {
    throw "fltMgr.lib not found under '$kmLib'."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$src = Join-Path $PSScriptRoot "SbxFlt.c"
$obj = Join-Path $OutDir "SbxFlt.obj"
$sys = Join-Path $OutDir "SbxFlt.sys"
$infSrc = Join-Path $PSScriptRoot "SbxFlt.inf"
$infDst = Join-Path $OutDir "SbxFlt.inf"

Write-Host "Building SbxFlt.sys using WDK $wdkVer..."
& cl.exe /nologo /c /kernel /GS- /W4 /O2 /Zi `
    /D_AMD64_ /DAMD64 /D_WIN64 `
    "/I$kmInc" "/I$sharedInc" `
    "/Fo$obj" $src
if ($LASTEXITCODE -ne 0) {
    throw "cl.exe failed with exit code $LASTEXITCODE"
}

& link.exe /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /OPT:REF /OPT:ICF `
    "/LIBPATH:$kmLib" `
    "/OUT:$sys" `
    $obj fltMgr.lib ntoskrnl.lib hal.lib
if ($LASTEXITCODE -ne 0) {
    throw "link.exe failed with exit code $LASTEXITCODE"
}

Copy-Item -Force $infSrc $infDst
Write-Host "Built: $sys"

if ($Sign) {
    $certName = "CN=SbxFlt Test Cert"
    $cert = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -eq $certName } |
        Select-Object -First 1
    if (-not $cert) {
        Write-Host "Creating self-signed test certificate '$certName'..."
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $certName `
            -CertStoreLocation "Cert:\CurrentUser\My"
    }

    $signtool = Get-ChildItem -Path (Join-Path $WdkRoot "bin") -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -like "*\x64\signtool.exe" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if (-not $signtool) {
        throw "signtool.exe not found under '$WdkRoot\bin'."
    }

    & $signtool.FullName sign /v /fd SHA256 /s My /n "SbxFlt Test Cert" $sys
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed on $sys"
    }

    $inf2cat = Get-ChildItem -Path (Join-Path $WdkRoot "bin") -Filter Inf2Cat.exe -Recurse -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($inf2cat) {
        & $inf2cat.FullName "/driver:$OutDir" /os:10_X64
        if ($LASTEXITCODE -ne 0) {
            throw "Inf2Cat failed"
        }
        $cat = Join-Path $OutDir "SbxFlt.cat"
        & $signtool.FullName sign /v /fd SHA256 /s My /n "SbxFlt Test Cert" $cat
        if ($LASTEXITCODE -ne 0) {
            throw "signtool failed on $cat"
        }
    } else {
        Write-Warning "Inf2Cat.exe not found; skipped catalog generation."
    }
}
