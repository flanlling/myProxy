param(
    [switch]$NoUAC
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$goExe = if (Test-Path "$root\.tools\go\bin\go.exe") { "$root\.tools\go\bin\go.exe" } else { "go" }
if (Test-Path "$root\.tools\gopath") {
    $env:GOPATH = "$root\.tools\gopath"
}

Write-Host "[1/4] Checking TypeScript types..."
& "$root\ui\node_modules\.bin\tsc.cmd" --noEmit -p "$root\ui\tsconfig.json"
if ($LASTEXITCODE -ne 0) { throw "TypeScript check failed" }

Write-Host "[2/4] Bundling frontend assets..."
New-Item -ItemType Directory -Force -Path "$root\ui\dist" | Out-Null
& "$root\ui\node_modules\@esbuild\win32-x64\esbuild.exe" "$root\ui\src\main.tsx" --bundle --minify --format=iife --jsx=automatic --target=es2020 --define:process.env.NODE_ENV='\"production\"' --outfile="$root\ui\dist\app.js"
if ($LASTEXITCODE -ne 0) { throw "Frontend bundle failed" }

Write-Host "[3/4] Running Go test suite..."
Push-Location $root
$sysoDst = "$root\rsrc_windows_amd64.syso"
if (Test-Path $sysoDst) { Remove-Item $sysoDst -Force }
& $goExe test ./...
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "Go tests failed" }

Write-Host "[4/4] Building MyProxifier.exe..."
New-Item -ItemType Directory -Force -Path "$root\dist" | Out-Null

$sysoSrc = "$root\build\windows\rsrc_windows_amd64.syso"
try {
    if (-not $NoUAC -and (Test-Path $sysoSrc)) {
        Copy-Item $sysoSrc $sysoDst -Force
    }
    $env:CGO_ENABLED = "0"
    & $goExe build -tags "desktop,production" -ldflags="-H windowsgui -s -w" -o "$root\dist\MyProxifier.exe" .
    if ($LASTEXITCODE -ne 0) { throw "Go build failed" }
} finally {
    if (Test-Path $sysoDst) { Remove-Item $sysoDst -Force }
}

function Copy-IfDifferent($src, $dst) {
    if (-not (Test-Path $src)) { return }
    if ((Test-Path $dst) -and ((Get-Item $src).Length -eq (Get-Item $dst).Length)) { return }
    Copy-Item $src $dst -Force
}

Copy-IfDifferent "$root\third_party\wintun\wintun\bin\amd64\wintun.dll" "$root\dist\wintun.dll"
foreach ($xrayFile in @("xray.exe", "geoip.dat", "geosite.dat")) {
    Copy-IfDifferent "$root\third_party\xray\$xrayFile" "$root\dist\$xrayFile"
}
Pop-Location

Write-Host "Build complete! Deliverable ready in: $root\dist\"
