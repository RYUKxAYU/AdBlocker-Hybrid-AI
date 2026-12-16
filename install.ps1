param(
    [string]$ExtensionId = "",
    [switch]$InstallScheduledTask,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$BundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$HostName = "com.hybrid.adblocker"
$ExePath = Join-Path $BundleRoot "adblocker.exe"
$ManifestPath = Join-Path $BundleRoot "$HostName.json"
$RegFilePath = Join-Path $BundleRoot "register_native_host.reg"

if (-not (Test-Path $ExePath)) {
    Write-Warning "adblocker.exe was not found next to install.ps1 ($ExePath). Run build.ps1 or package_release.ps1 first."
}

if ([string]::IsNullOrWhiteSpace($ExtensionId)) {
    $ExtensionId = Read-Host "Enter your unpacked Chrome/Edge Extension ID (32 lowercase letters a-p)"
}
$ExtensionId = $ExtensionId.Trim().ToLowerInvariant()
if ($ExtensionId -notmatch '^[a-p]{32}$') {
    Write-Warning "Extension ID '$ExtensionId' does not match the standard 32-character Chromium ID format (a-p). Continuing anyway."
}

$manifestObj = [ordered]@{
    name            = $HostName
    description     = "Hybrid AdBlocker AI Native Messaging Host (Rust + Go)"
    path            = $ExePath
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 4

$escapedManifestForReg = $ManifestPath.Replace("\", "\\")
$regContent = @"
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts\$HostName]
@="$escapedManifestForReg"

[HKEY_CURRENT_USER\Software\Microsoft\Edge\NativeMessagingHosts\$HostName]
@="$escapedManifestForReg"
"@

if ($DryRun) {
    Write-Host "[dry-run] Would write Native Messaging manifest to: $ManifestPath"
    Write-Host $manifestJson
    Write-Host "[dry-run] Would write registry file to: $RegFilePath"
    Write-Host "[dry-run] Would register HKCU Chrome & Edge NativeMessagingHosts keys for $HostName"
} else {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ManifestPath, $manifestJson, $utf8NoBom)
    [System.IO.File]::WriteAllText($RegFilePath, $regContent, $utf8NoBom)
    Write-Host "Wrote Native Messaging manifest: $ManifestPath"
    Write-Host "Wrote Registry export file:      $RegFilePath"

    $regKeys = @(
        "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
        "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName"
    )
    foreach ($key in $regKeys) {
        if (-not (Test-Path $key)) {
            New-Item -Path $key -Force | Out-Null
        }
        Set-ItemProperty -Path $key -Name "(default)" -Value $ManifestPath
        Write-Host "Registered Native Messaging key: $key"
    }
}

$shouldCreateTask = $InstallScheduledTask.IsPresent
if (-not $shouldCreateTask -and -not $DryRun) {
    $reply = Read-Host "Create a Windows Scheduled Task to start adblocker.exe at logon? (y/N)"
    if ($reply -match '^(y|yes)$') {
        $shouldCreateTask = $true
    }
}

if ($shouldCreateTask) {
    $taskName = "HybridAdBlockerDaemon"
    $rulesDir = Join-Path $BundleRoot "rules"
    $argsList = "--rules `"$rulesDir`""
    if ($DryRun) {
        Write-Host "[dry-run] Would register Scheduled Task '$taskName' running: $ExePath $argsList"
    } else {
        $action = New-ScheduledTaskAction -Execute $ExePath -Argument $argsList -WorkingDirectory $BundleRoot
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
        Write-Host "Registered Windows Scheduled Task: $taskName"
    }
}

Write-Host "Installation complete."
