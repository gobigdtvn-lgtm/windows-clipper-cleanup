<#
.SYNOPSIS
Removes a Windows clipboard hijacker's process and Microsoft Defender
exclusions (including policy-hive exclusions that Remove-MpPreference ignores).

.DESCRIPTION
Run elevated (Administrator). Use -DryRun first to see what would change.
A log is written to %ProgramData%\clipper-cleanup\cleanup-<time>.log.

.PARAMETER Elevate
If not already elevated, relaunch this script elevated (UAC prompt).

.PARAMETER DryRun
Print what would be deleted; change nothing.

.PARAMETER KillParents
Also stop the parent process of a suspicious rundll32 (ctfmon or AMDRSServ).

.PARAMETER RemoveAllPolicyExclusions
Delete every value under the policy Processes, Paths and Extensions keys, not
just known-bad names. WARNING: on a domain/Intune-managed PC this removes
exclusions your admin set; ask your admin instead.

.PARAMETER KnownBadProcesses
Process names to remove from the policy/local exclusion lists.

.PARAMETER WaitSeconds
Seconds between setting the test address and reading the clipboard back.

.PARAMETER TestAddress
A bech32 address used only as a clipboard canary.
#>
[CmdletBinding()]
param(
    [switch]$Elevate,
    [switch]$DryRun,
    [switch]$KillParents,
    [switch]$RemoveAllPolicyExclusions,
    [string[]]$KnownBadProcesses = @('cttune.exe', 'svchost.exe'),
    [int]$WaitSeconds = 4,
    [string]$TestAddress = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'
)

$ErrorActionPreference = 'SilentlyContinue'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    if ($Elevate) {
        # Forward every other switch/parameter to the elevated copy.
        $fwd = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
        foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Key -eq 'Elevate') { continue }
            if ($kv.Value -is [switch]) { if ($kv.Value) { $fwd += ('-' + $kv.Key) } }
            else { $fwd += ('-' + $kv.Key); $fwd += ($kv.Value -join ',') }
        }
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $fwd | Out-Null
        exit 0
    }
    Write-Host "This script must run elevated. Open PowerShell as Administrator and re-run, or pass -Elevate." -ForegroundColor Red
    exit 1
}

$script:fail = 0

# --- log ---------------------------------------------------------------------
$logDir = Join-Path $env:ProgramData 'clipper-cleanup'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$logFile = Join-Path $logDir ("cleanup-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".log")
function Log([string]$m) {
    $line = (Get-Date -Format o) + " " + $m
    Write-Host $m
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
}

$known = @($KnownBadProcesses | ForEach-Object { $_.ToLower() })
$policyProc = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes'
$policyUX = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX configuration'

Log ("=== windows-clipper-cleanup remove === host=" + $env:COMPUTERNAME + " user=" + $env:USERNAME + " dryrun=" + $DryRun)

# --- 0. before-state ---------------------------------------------------------
Log "--- before: exclusion-like registry values"
foreach ($k in @($policyProc, 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes')) {
    if (Test-Path -LiteralPath $k) {
        try {
            $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
            $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
            if ($vals.Count -gt 0) { Log ("  " + $k + " : " + ($vals -join '; ')) }
            else { Log ("  " + $k + " : (empty)") }
        } catch { Log ("  " + $k + " : unreadable (" + $_.Exception.Message + ")") }
    }
}
if (Test-Path -LiteralPath $policyUX) {
    $ux = Get-ItemProperty -LiteralPath $policyUX
    if ($null -ne $ux.Notification_Suppress) { Log ("  " + $policyUX + " Notification_Suppress=" + $ux.Notification_Suppress) }
}

# --- 1. clipboard canary before ---------------------------------------------
$orig = $null
try { $orig = Get-Clipboard -Raw } catch { }
try {
    Set-Clipboard -Value $TestAddress -ErrorAction Stop
    Start-Sleep -Seconds $WaitSeconds
    $now = (Get-Clipboard -Raw).Trim()
    if ($now -eq $TestAddress) { Log "clipboard before: CLEAN" } else { Log ("clipboard before: CHANGED -> " + $now) }
    if ($null -ne $orig) { Set-Clipboard -Value $orig }
} catch { Log ("clipboard before: test skipped (" + $_.Exception.Message + ")") }

# --- 2. stop suspicious no-argument rundll32 --------------------------------
Log "--- suspicious rundll32.exe"
$rundll = @(Get-CimInstance Win32_Process -Filter "Name='rundll32.exe'")
$foundSusp = $false
foreach ($p in $rundll) {
    $cmd = ("" + $p.CommandLine).Trim()
    if ($cmd -notmatch '\\rundll32\.exe"?\s*$') { continue }
    $foundSusp = $true
    $par = Get-CimInstance Win32_Process -Filter ("ProcessId=" + [int]$p.ParentProcessId)
    Log ("  suspicious rundll32 pid=" + $p.ProcessId + " cmd=[" + $cmd + "] parent=" + $(if ($par) { $par.Name + "(" + $par.ProcessId + ")" } else { "(exited)" }))
    if ($DryRun) { Log ("  DRYRUN would stop pid " + $p.ProcessId) }
    else {
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Log ("  stopped pid " + $p.ProcessId) }
        catch { Log ("  stop failed pid " + $p.ProcessId + ": " + $_.Exception.Message) }
        $safeParents = @('ctfmon.exe', 'AMDRSServ.exe', 'cmd.exe')
        if ($KillParents -and $par -and ($safeParents -contains $par.Name)) {
            if ($DryRun) { Log ("  DRYRUN would stop parent " + $par.ProcessId) }
            else {
                try { Stop-Process -Id $par.ProcessId -Force -ErrorAction Stop; Log ("  stopped parent " + $par.ProcessId + " " + $par.Name) }
                catch { Log ("  stop parent failed: " + $_.Exception.Message); $script:fail++ }
            }
        } elseif ($KillParents -and $par) {
            Log ("  not killing parent " + $par.Name + " (not in safe-parent list: ctfmon.exe, AMDRSServ.exe, cmd.exe)")
        }
    }
}
if (-not $foundSusp) { Log "  none running" }

# --- 3. delete policy-hive exclusions (works with Tamper Protection ON) -----
Log "--- policy-hive exclusions"
$policyRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
foreach ($sub in @('Processes', 'Paths', 'Extensions')) {
    $k = Join-Path $policyRoot $sub
    if (-not (Test-Path -LiteralPath $k)) { continue }
    $item = Get-ItemProperty -LiteralPath $k
    $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
    if ($vals.Count -eq 0) { Log ("  policy " + $sub + " key: (empty)"); continue }
    foreach ($name in $vals) {
        $isBad = $false
        if ($sub -eq 'Processes') { $isBad = $RemoveAllPolicyExclusions -or ($known -contains $name.ToLower()) }
        elseif ($RemoveAllPolicyExclusions) { $isBad = $true }
        if (-not $isBad) { Log ("  keeping policy " + $sub + " exclusion (not in known-bad list): " + $name); continue }
        if ($DryRun) { Log ("  DRYRUN would delete policy " + $sub + " exclusion: " + $name); continue }
        try {
            Remove-ItemProperty -LiteralPath $k -Name $name -ErrorAction Stop
            Log ("  deleted policy " + $sub + " exclusion: " + $name)
        } catch {
            Log ("  FAILED to delete policy " + $sub + " exclusion " + $name + ": " + $_.Exception.Message)
            Log "  -> if this persists, use the WinRE offline hive edit from SKILL.md"
            $script:fail++
        }
    }
}

if (Test-Path -LiteralPath $policyUX) {
    $ux = Get-ItemProperty -LiteralPath $policyUX
    if ($null -ne $ux.Notification_Suppress) {
        if ($DryRun) { Log "  DRYRUN would delete UX configuration\Notification_Suppress" }
        else {
            try { Remove-ItemProperty -LiteralPath $policyUX -Name 'Notification_Suppress' -ErrorAction Stop; Log "  deleted UX configuration\Notification_Suppress" }
            catch { Log ("  FAILED to delete Notification_Suppress: " + $_.Exception.Message) }
        }
    }
}

# --- 4. local preferences (best effort; Tamper Protection may no-op) --------
Log "--- Remove-MpPreference (local preferences)"
if ($DryRun) {
    Log ("  DRYRUN would call Remove-MpPreference -ExclusionProcess " + ($KnownBadProcesses -join ', '))
} else {
    try {
        Remove-MpPreference -ExclusionProcess $KnownBadProcesses -ErrorAction Stop
        Log ("  Remove-MpPreference called for: " + ($KnownBadProcesses -join ', '))
    } catch { Log ("  Remove-MpPreference error: " + $_.Exception.Message) }
}

# --- 5. after-state ----------------------------------------------------------
Log "--- after: registry state"
foreach ($k in @($policyProc, 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes')) {
    if (Test-Path -LiteralPath $k) {
        try {
            $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
            $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
            if ($vals.Count -gt 0) { Log ("  " + $k + " : " + ($vals -join '; ')) }
            else { Log ("  " + $k + " : (empty)") }
        } catch { Log ("  " + $k + " : unreadable (" + $_.Exception.Message + ")") }
    }
}
try { Log ("  Get-MpPreference.ExclusionProcess: [" + ((Get-MpPreference).ExclusionProcess -join '; ') + "]") } catch { Log ("  Get-MpPreference failed: " + $_.Exception.Message) }

# --- 6. clipboard canary after ----------------------------------------------
try {
    Set-Clipboard -Value $TestAddress -ErrorAction Stop
    Start-Sleep -Seconds $WaitSeconds
    $now2 = (Get-Clipboard -Raw).Trim()
    if ($now2 -eq $TestAddress) { Log "clipboard after: CLEAN" } else { Log ("clipboard after: CHANGED -> " + $now2); $script:fail++ }
    if ($null -ne $orig) { Set-Clipboard -Value $orig }
} catch { }

Log ("log written to " + $logFile)
Log "=== done. Next: run verify-clean.ps1, then the reboot test (install-postboot-check.ps1). If indicators return, see SKILL.md step 5."
if ($script:fail -gt 0) { Log ("DONE WITH " + $script:fail + " FAILURE(S)"); exit 2 } else { exit 0 }
