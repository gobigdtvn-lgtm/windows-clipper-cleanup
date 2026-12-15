<#
.SYNOPSIS
Registers a one-time logon scheduled task that runs postboot-check.ps1 so the
next reboot leaves evidence whether the clipboard hijacker returned.

.DESCRIPTION
Run elevated (Administrator). Creates the task "ClipperCleanupPostBootCheck"
for the current user at logon, highest privileges. Remove it later with:
  Unregister-ScheduledTask -TaskName ClipperCleanupPostBootCheck -Confirm:$false

.PARAMETER Elevate
If not already elevated, relaunch this script elevated (UAC prompt).
#>
[CmdletBinding()]
param([switch]$Elevate)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    if ($Elevate) {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"')
        ) | Out-Null
        exit 0
    }
    Write-Host "This script must run elevated. Open PowerShell as Administrator and re-run, or pass -Elevate." -ForegroundColor Red
    exit 1
}

$taskName = 'ClipperCleanupPostBootCheck'
$checkScript = Join-Path $PSScriptRoot 'postboot-check.ps1'
if (-not (Test-Path -LiteralPath $checkScript)) { Write-Host ("missing: " + $checkScript) -ForegroundColor Red; exit 1 }

$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $checkScript + '"')
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -StartWhenAvailable

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
$t = Get-ScheduledTask -TaskName $taskName
Write-Host ("registered: " + $t.TaskName + " state=" + $t.State)
Write-Host ("writes: " + (Join-Path $env:ProgramData 'clipper-cleanup\postboot.log'))
Write-Host "Reboot and log in as the same user, then read that file."
