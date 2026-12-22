param(
    [string]$Version = "1.1.0",
    [string]$RustToolchain = "",
    [switch]$Offline
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$ScriptsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptsDir
$RustDir = Join-Path $RepoRoot "rust-engine"
$GoDir = Join-Path $RepoRoot "go-daemon"
$ExtDir = Join-Path $RepoRoot "js-extension"
$RulesDir = Join-Path $RepoRoot "rules"
$DistRoot = Join-Path $RepoRoot "dist"
$BundleDir = Join-Path $DistRoot "hybrid-adblocker"
$ZipPath = Join-Path $DistRoot "hybrid-adblocker-v$Version-win64.zip"
$HostName = "com.hybrid.adblocker"

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
    $env:PATH = "$cargoBin;$env:PATH"
}

if ([string]::IsNullOrWhiteSpace($RustToolchain)) {
    $installedToolchains = & rustup toolchain list 2>&1
    if ($installedToolchains -match "stable-x86_64-pc-windows-gnu") {
        $RustToolchain = "stable-x86_64-pc-windows-gnu"
    } else {
        $RustToolchain = "stable-x86_64-pc-windows-msvc"
    }
}

Write-Host "=== [1/6] Compiling rust-engine (--release) with $RustToolchain ==="
Push-Location $RustDir
try {
    $cargoArgs = @("+$RustToolchain", "build", "--release")
    if ($Offline) { $cargoArgs += "--offline" }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "Rust release build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$DllSrc = Join-Path $RustDir "target\release\filter_engine.dll"
if (-not (Test-Path $DllSrc)) {
    throw "Missing compiled DLL: $DllSrc"
}

Write-Host "=== [2/6] Preparing clean release bundle at $BundleDir ==="
if (Test-Path $BundleDir) {
    Remove-Item -Path $BundleDir -Recurse -Force
}
if (Test-Path $ZipPath) {
    Remove-Item -Path $ZipPath -Force
}
New-Item -ItemType Directory -Path $BundleDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $BundleDir "rules") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $BundleDir "js-extension") -Force | Out-Null

Write-Host "=== [3/6] Compiling stripped go-daemon (adblocker.exe) ==="
Push-Location $GoDir
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    & go build -ldflags="-s -w" -o (Join-Path $BundleDir "adblocker.exe") .
    if ($LASTEXITCODE -ne 0) { throw "Go release build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "=== [4/6] Staging binaries, rules, extension, scripts, and README.md ==="
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$LearnedRulesSrc = Join-Path $RulesDir "learned_rules.txt"
if (-not (Test-Path $LearnedRulesSrc)) {
    $learnedHeader = @"
! Title: hybrid-adblocker Auto-Learned Rules
! Automatically updated by go-daemon LEARN_DOMAIN background worker.
! Protected domains (googlevideo.com, youtube.com, ytimg.com, googleapis.com) are never added.
"@
    [System.IO.File]::WriteAllText($LearnedRulesSrc, $learnedHeader + "`n", $utf8NoBom)
}

Copy-Item $DllSrc (Join-Path $BundleDir "filter_engine.dll") -Force
Copy-Item (Join-Path $RulesDir "blocklist.txt") (Join-Path $BundleDir "rules\blocklist.txt") -Force
Copy-Item (Join-Path $RulesDir "whitelist.txt") (Join-Path $BundleDir "rules\whitelist.txt") -Force
Copy-Item $LearnedRulesSrc (Join-Path $BundleDir "rules\learned_rules.txt") -Force

foreach ($f in @("manifest.json", "guard_core.js", "content_guard.js", "adaptive_yt.js", "yt_bridge.js", "background.js", "popup.html", "popup.js")) {
    Copy-Item (Join-Path $ExtDir $f) (Join-Path $BundleDir "js-extension\$f") -Force
}

Copy-Item (Join-Path $RepoRoot "install.ps1") (Join-Path $BundleDir "install.ps1") -Force
Copy-Item (Join-Path $RepoRoot "uninstall.ps1") (Join-Path $BundleDir "uninstall.ps1") -Force
Copy-Item (Join-Path $RepoRoot "README.md") (Join-Path $BundleDir "README.md") -Force
if (Test-Path (Join-Path $RepoRoot "LICENSE")) {
    Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $BundleDir "LICENSE") -Force
}

# Verify packaged binary with --dry-run --self-test before generating checksums
Write-Host "=== [5/6] Running release bundle --dry-run --self-test & generating SHA-256 checksums.txt ==="
$BundledExe = Join-Path $BundleDir "adblocker.exe"
$BundledRules = Join-Path $BundleDir "rules"
& $BundledExe --dry-run --self-test --rules $BundledRules
if ($LASTEXITCODE -ne 0) { throw "Packaged adblocker.exe self-test failed with exit code $LASTEXITCODE" }

$filesToHash = @(
    "adblocker.exe",
    "filter_engine.dll",
    "rules\blocklist.txt",
    "rules\whitelist.txt",
    "rules\learned_rules.txt",
    "install.ps1",
    "uninstall.ps1",
    "README.md",
    "LICENSE",
    "js-extension\manifest.json",
    "js-extension\guard_core.js",
    "js-extension\content_guard.js",
    "js-extension\adaptive_yt.js",
    "js-extension\yt_bridge.js",
    "js-extension\background.js",
    "js-extension\popup.html",
    "js-extension\popup.js"
)

$checksumLines = New-Object System.Collections.Generic.List[string]
foreach ($relPath in $filesToHash) {
    $fullPath = Join-Path $BundleDir $relPath
    $hash = (Get-FileHash -Path $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $unixRel = $relPath.Replace("\", "/")
    $checksumLines.Add("$hash  $unixRel")
}

$ChecksumsPath = Join-Path $BundleDir "checksums.txt"
$DistChecksumsPath = Join-Path $DistRoot "checksums.txt"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($ChecksumsPath, $checksumLines, $utf8NoBom)

Write-Host "=== [6/6] Compressing release archive $ZipPath ==="
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $BundleDir,
    $ZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

$zipInfo = Get-Item $ZipPath
$zipHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$releaseChecksumLines = New-Object System.Collections.Generic.List[string]
$releaseChecksumLines.Add("$zipHash  $($zipInfo.Name)")
foreach ($line in $checksumLines) {
    $releaseChecksumLines.Add($line)
}
[System.IO.File]::WriteAllLines($DistChecksumsPath, $releaseChecksumLines, $utf8NoBom)
Write-Host "Release package ready: $($zipInfo.FullName) ($($zipInfo.Length) bytes)"
Write-Host "Release checksums:     $DistChecksumsPath"
