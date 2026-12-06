# Stops and removes the startup task and the firewall rules created by the guard.
# Run from an elevated PowerShell. State and logs are kept in %ProgramData%\open77-ddos.
Stop-ScheduledTask -TaskName 'open77-ddos' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'open77-ddos' -Confirm:$false -ErrorAction SilentlyContinue
Stop-Process -Name 'open77-ddos' -Force -ErrorAction SilentlyContinue
foreach ($rule in 'open77-ddos-ban-tcp', 'open77-ddos-ban-udp') {
    netsh advfirewall firewall delete rule name=$rule | Out-Null
}
Write-Host "Removed. State and logs remain in $env:ProgramData\open77-ddos."
