# Installs (or updates) the guard as a task that starts with Windows, as SYSTEM.
# Run from an elevated PowerShell, from this folder. Safe to run again to update.
# An existing config.json in ProgramData is never overwritten.
$ErrorActionPreference = 'Stop'

$target = Join-Path $env:ProgramData 'open77-ddos'
$exe = Join-Path $target 'open77-ddos.exe'
$admin = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = [System.Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principalCheck.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell.'
}
$trusted = @($admin.Value, $system.Value, $identity.User.Value)
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($admin)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($admin, $system)) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}

function Get-TrustedOwnerAcl($item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point: $($item.FullName)"
    }
    $itemAcl = Get-Acl -LiteralPath $item.FullName
    if ($itemAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        throw "Untrusted owner: $($item.FullName)"
    }
    return $itemAcl
}

function Assert-NoUntrustedAccess($item, $itemAcl, [System.Security.AccessControl.FileSystemRights]$rights) {
    foreach ($entry in $itemAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($entry.IdentityReference.Value -notin $trusted -and $entry.AccessControlType -eq 'Allow' -and
            ($entry.FileSystemRights -band $rights) -and -not ($entry.PropagationFlags -band 'InheritOnly')) {
            throw "Untrusted write access: $($item.FullName)"
        }
    }
}

function Assert-TrustedInstallItem($item) {
    $itemAcl = Get-TrustedOwnerAcl $item
    Assert-NoUntrustedAccess $item $itemAcl 'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    if ($itemAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq $identity.User.Value) {
        $itemAcl.SetOwner($admin)
        Set-Acl -LiteralPath $item.FullName -AclObject $itemAcl
    }
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force) {
            Assert-TrustedInstallItem $child
        }
    }
}

$programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if ($env:ProgramData -ne $programData) {
    throw 'ProgramData must be the Windows system directory and must not be a reparse point.'
}
$programDataItem = Get-Item -LiteralPath $programData -Force
if ($programDataItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'ProgramData must not be a reparse point.'
}
Assert-NoUntrustedAccess $programDataItem (Get-Acl -LiteralPath $programData) 'DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
$existing = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
if ($existing) {
    if (-not $existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unsafe installation directory: $target"
    }
} else {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [IO.Directory]::CreateDirectory($target, $acl) | Out-Null
    } else {
        [IO.FileSystemAclExtensions]::CreateDirectory($acl, $target) | Out-Null
    }
}
$existing = Get-Item -LiteralPath $target -Force
$existingAcl = Get-TrustedOwnerAcl $existing
Assert-NoUntrustedAccess $existing $existingAcl 'Delete,ChangePermissions,TakeOwnership'
Set-Acl -LiteralPath $target -AclObject $acl
Assert-TrustedInstallItem $existing

$ipSource = Join-Path $PSScriptRoot 'ip'
$ipFiles = @(Get-ChildItem -LiteralPath $ipSource -File | Where-Object { $_.Name -cmatch '^[a-z]{2}\.json$' })
if (-not $ipFiles -or ((Get-Item -LiteralPath $ipSource).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($ipFiles | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) {
    throw 'Missing or unsafe bundled country data.'
}

# The exe cannot be replaced while it runs: stop any running copy first.
Stop-ScheduledTask -TaskName 'open77-ddos' -ErrorAction SilentlyContinue
Stop-Process -Name 'open77-ddos' -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
foreach ($rule in 'open77-ddos-ban-tcp', 'open77-ddos-ban-udp') {
    netsh advfirewall firewall delete rule name=$rule | Out-Null
}

$sourceExe = Join-Path $PSScriptRoot 'open77-ddos.exe'
if ($sourceExe -ne $exe) { Copy-Item -LiteralPath $sourceExe -Destination $target -Force }
$ipTarget = Join-Path $target 'ip'
if ($ipSource -ne $ipTarget) {
    New-Item -ItemType Directory -Force -Path $ipTarget | Out-Null
    foreach ($file in $ipFiles) { Copy-Item -LiteralPath $file.FullName -Destination $ipTarget -Force }
    foreach ($file in Get-ChildItem -LiteralPath $ipTarget -File) {
        if ($file.Name -cmatch '^[a-z]{2}\.json$' -and $file.Name -notin $ipFiles.Name) {
            Remove-Item -LiteralPath $file.FullName -Force
        }
    }
}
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
