param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$HostName = "com.hybrid.adblocker"
$TaskName = "HybridAdBlockerDaemon"

Write-Host "Restoring automatic DHCP DNS on Windows network adapters..."
$adapters = @()
if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
    try {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" } | Select-Object -ExpandProperty Name)
    } catch {
        $adapters = @()
    }
}
if ($adapters.Count -eq 0) {
    $adapters = @("Wi-Fi", "Ethernet")
}

foreach ($adapter in $adapters) {
    if ($DryRun) {
        Write-Host "[dry-run] Would run: netsh interface ip set dns name=`"$adapter`" dhcp"
    } else {
        & netsh interface ip set dns "name=$adapter" dhcp | Out-Null
        Write-Host "Restored DHCP DNS on adapter: $adapter"
    }
}

$regKeys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName"
)
foreach ($key in $regKeys) {
    if ($DryRun) {
        Write-Host "[dry-run] Would remove registry key if present: $key"
    } elseif (Test-Path $key) {
        Remove-Item -Path $key -Recurse -Force
        Write-Host "Removed registry key: $key"
    }
}

if ($DryRun) {
    Write-Host "[dry-run] Would unregister Scheduled Task if present: $TaskName"
} elseif (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Deleted Windows Scheduled Task: $TaskName"
    }
}

Write-Host "Uninstall complete."
