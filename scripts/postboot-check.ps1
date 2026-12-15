<#
.SYNOPSIS
Post-logon check for the clipboard hijacker. Run by the scheduled task that
install-postboot-check.ps1 registers, or manually after a reboot.

.DESCRIPTION
Waits 25 seconds, then appends a snapshot to
%ProgramData%\clipper-cleanup\postboot.log: clipboard canary, process tree,
Defender exclusions, Tamper Protection / real-time protection state.
Exit code 0 = clean, 2 = indicators found.
#>
[CmdletBinding()]
param(
    [int]$WaitSeconds = 25,
    [string]$TestAddress = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'
)

$ErrorActionPreference = 'SilentlyContinue'
$logDir = Join-Path $env:ProgramData 'clipper-cleanup'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$logFile = Join-Path $logDir 'postboot.log'

function L([string]$m) {
    $line = (Get-Date -Format o) + " " + $m
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
    Write-Host $m
}

$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
L ("=== postboot check ===")
L ("boot=" + $boot + " user=" + $env:USERNAME + " admin=" + (
    (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)))

Start-Sleep -Seconds $WaitSeconds

$bad = 0
$orig = $null
try { $orig = Get-Clipboard -Raw } catch { }
try {
    Set-Clipboard -Value $TestAddress -ErrorAction Stop
    Start-Sleep -Seconds 5
    $now = (Get-Clipboard -Raw).Trim()
    if ($now -eq $TestAddress) { L "clip=CLEAN" }
    else { L ("clip=CHANGED -> " + $now); $bad++ }
    if ($null -ne $orig) { Set-Clipboard -Value $orig }
} catch { L ("clip test skipped: " + $_.Exception.Message) }

$procs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'rundll32|AMDRSServ|ctfmon' })
L ("procs=" + (($procs | ForEach-Object { $_.Name + ':' + $_.ProcessId + '<-' + $_.ParentProcessId + ' [' + $_.CommandLine + ']' }) -join ' ; '))
$bare = 0
foreach ($p in @($procs | Where-Object { $_.Name -eq 'rundll32.exe' })) {
    if ((("" + $p.CommandLine).Trim()) -match '\\rundll32\.exe"?\s*$') { $bare++ }
}
L ("noarg_rundll32=" + $bare)
if ($bare -gt 0) { $bad++ }

try {
    $pref = Get-MpPreference -ErrorAction Stop
    L ("excl_procs=" + (($pref.ExclusionProcess | Where-Object { $_ }) -join ';') + " excl_paths=" + (($pref.ExclusionPath | Where-Object { $_ }) -join ';'))
    if (@($pref.ExclusionProcess | Where-Object { $_ }).Count -gt 0 -or @($pref.ExclusionPath | Where-Object { $_ }).Count -gt 0) { $bad++ }
} catch { L ("excl err: " + $_.Exception.Message) }

try {
    $st = Get-MpComputerStatus -ErrorAction Stop
    L ("tp=" + $st.IsTamperProtected + " rtp=" + $st.RealTimeProtectionEnabled)
    if (-not $st.IsTamperProtected -or -not $st.RealTimeProtectionEnabled) { $bad++ }
} catch { }

# policy-hive exclusions (the ones Remove-MpPreference does not clear)
foreach ($k in @(
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions'
)) {
    if (-not (Test-Path -LiteralPath $k)) { continue }
    try {
        $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
        $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
        if ($vals.Count -gt 0) { L ("policy_excl " + $k + " -> " + ($vals -join ';')); $bad++ }
    } catch { }
}

L ("result=" + $(if ($bad -eq 0) { 'CLEAN' } else { 'INDICATORS(' + $bad + ')' }))
L "=== done"

# one-time task: remove itself so it does not run on every logon
try { Unregister-ScheduledTask -TaskName 'ClipperCleanupPostBootCheck' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
if ($bad -eq 0) { exit 0 } else { exit 2 }
