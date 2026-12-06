# Restarts the guard so it reads the edited config.json. Run from an elevated PowerShell.
Stop-ScheduledTask -TaskName 'open77-ddos' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Start-ScheduledTask -TaskName 'open77-ddos'
Write-Host "open77-ddos restarted."
