param(
    [string]$Version = "v1.2.0"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

Write-Host "==> Step 1: Running build.ps1 (UI + Go tests + MyProxifier.exe)..."
& "$root\scripts\build.ps1"
if ($LASTEXITCODE -ne 0) { throw "build.ps1 failed" }

Write-Host "==> Step 2: Packaging release ZIP ($Version)..."
$releaseDir = "$root\release"
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
$zipName = "MyProxifier-$Version-windows-amd64.zip"
$zipPath = Join-Path $releaseDir $zipName
$shaPath = Join-Path $releaseDir "SHA256SUMS.txt"

$items = @(
    @("$root\dist\MyProxifier.exe", "MyProxifier.exe"),
    @("$root\third_party\wintun\wintun\bin\amd64\wintun.dll", "wintun.dll"),
    @("$root\third_party\xray\xray.exe", "xray.exe"),
    @("$root\third_party\xray\geoip.dat", "geoip.dat"),
    @("$root\third_party\xray\geosite.dat", "geosite.dat"),
    @("$root\README.md", "README.md"),
    @("$root\LICENSE", "LICENSE")
)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
$zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($pair in $items) {
        if (-not (Test-Path $pair[0])) { throw "Missing required release file: $($pair[0])" }
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $pair[0], $pair[1], [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
} finally {
    $zip.Dispose()
}

$hash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLower()
"$hash  $zipName" | Out-File -Encoding ascii $shaPath

$sizeMB = [Math]::Round((Get-Item $zipPath).Length / 1MB, 2)
Write-Host "Release package ready: $zipPath ($sizeMB MB)"
Write-Host "SHA256: $hash"
