# Restarts the guard so it reads the edited config.json. Run from an elevated PowerShell.
Stop-ScheduledTask -TaskName 'open77-ddos' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
foreach ($rule in 'open77-ddos-ban-tcp', 'open77-ddos-ban-udp') {
    netsh advfirewall firewall delete rule name=$rule | Out-Null
}
Start-ScheduledTask -TaskName 'open77-ddos'
Write-Host "open77-ddos restarted."
