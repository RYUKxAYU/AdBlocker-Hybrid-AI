param(
    [string]$ExtensionId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    [string]$RustToolchain = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RustDir = Join-Path $RepoRoot "rust-engine"
$GoDir = Join-Path $RepoRoot "go-daemon"
$ExtDir = Join-Path $RepoRoot "js-extension"
$RulesDir = Join-Path $RepoRoot "rules"
$DistDir = Join-Path $RepoRoot "dist"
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

Write-Host "=== [1/4] Building Rust Core Engine ($RustToolchain) ==="
Push-Location $RustDir
try {
    & cargo "+$RustToolchain" build --release
    if ($LASTEXITCODE -ne 0) { throw "Rust release build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$DllSrc = Join-Path $RustDir "target\release\filter_engine.dll"
if (-not (Test-Path $DllSrc)) {
    throw "Expected DLL not found: $DllSrc"
}

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
Copy-Item $DllSrc (Join-Path $DistDir "filter_engine.dll") -Force
Copy-Item $DllSrc (Join-Path $GoDir "filter_engine.dll") -Force

Write-Host "=== [2/4] Building Go Windows Orchestrator (GOOS=windows GOARCH=amd64 CGO_ENABLED=0) ==="
Push-Location $GoDir
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    & go build -o (Join-Path $DistDir "adblocker.exe") .
    if ($LASTEXITCODE -ne 0) { throw "Go build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "=== [3/4] Copying rules, extension, and generating Native Messaging manifests ==="
$LearnedRulesSrc = Join-Path $RulesDir "learned_rules.txt"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path $LearnedRulesSrc)) {
    $learnedHeader = @"
! Title: hybrid-adblocker Auto-Learned Rules
! Automatically updated by go-daemon LEARN_DOMAIN background worker.
! Protected domains (googlevideo.com, youtube.com, ytimg.com, googleapis.com) are never added.
"@
    [System.IO.File]::WriteAllText($LearnedRulesSrc, $learnedHeader + "`n", $utf8NoBom)
}

$DistRules = Join-Path $DistDir "rules"
New-Item -ItemType Directory -Path $DistRules -Force | Out-Null
Copy-Item (Join-Path $RulesDir "*") $DistRules -Force

$DistExt = Join-Path $DistDir "js-extension"
New-Item -ItemType Directory -Path $DistExt -Force | Out-Null
foreach ($f in @("manifest.json", "guard_core.js", "content_guard.js", "adaptive_yt.js", "yt_bridge.js", "background.js", "popup.html", "popup.js")) {
    Copy-Item (Join-Path $ExtDir $f) (Join-Path $DistExt $f) -Force
}

$ExeDistPath = Join-Path $DistDir "adblocker.exe"
$ManifestDistPath = Join-Path $DistDir "$HostName.json"
$RegDistPath = Join-Path $DistDir "register_native_host.reg"

$manifestObj = [ordered]@{
    name            = $HostName
    description     = "Hybrid AdBlocker AI Native Messaging Host (Rust + Go)"
    path            = $ExeDistPath
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ManifestDistPath, ($manifestObj | ConvertTo-Json -Depth 4), $utf8NoBom)

$escapedManifest = $ManifestDistPath.Replace("\", "\\")
$regContent = @"
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts\$HostName]
@="$escapedManifest"

[HKEY_CURRENT_USER\Software\Microsoft\Edge\NativeMessagingHosts\$HostName]
@="$escapedManifest"
"@
[System.IO.File]::WriteAllText($RegDistPath, $regContent, $utf8NoBom)

Write-Host "=== [4/4] Running adblocker.exe --dry-run --self-test ==="
& $ExeDistPath --dry-run --self-test --rules $DistRules
if ($LASTEXITCODE -ne 0) { throw "Self-test failed with exit code $LASTEXITCODE" }

Write-Host "Build completed successfully in $DistDir"
