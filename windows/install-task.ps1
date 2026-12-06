# Installs (or updates) the guard as a task that starts with Windows, as SYSTEM.
# Run from an elevated PowerShell, from this folder. Safe to run again to update.
# An existing config.json in ProgramData is never overwritten.
$ErrorActionPreference = 'Stop'

$target = Join-Path $env:ProgramData 'open77-ddos'
$exe = Join-Path $target 'open77-ddos.exe'
New-Item -ItemType Directory -Force -Path $target | Out-Null

# The exe cannot be replaced while it runs: stop any running copy first.
Stop-ScheduledTask -TaskName 'open77-ddos' -ErrorAction SilentlyContinue
Stop-Process -Name 'open77-ddos' -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Copy-Item (Join-Path $PSScriptRoot 'open77-ddos.exe') $target -Force
$config = Join-Path $target 'config.json'
if (-not (Test-Path $config)) { Copy-Item (Join-Path $PSScriptRoot 'config.json') $config }

# schtasks defaults would kill the guard after 3 days and never restart it: use explicit settings.
$action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $target
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'open77-ddos' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'open77-ddos'

Write-Host "Installed in $target and started."
Write-Host "Edit $config, then run restart-task.ps1 to apply the changes."
