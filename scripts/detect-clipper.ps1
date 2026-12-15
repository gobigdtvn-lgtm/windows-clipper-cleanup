<#
.SYNOPSIS
Detects a Windows clipboard Bitcoin-address hijacker ("clipper") and its
Defender exclusion tampering.

.DESCRIPTION
Read-only detection. Run as a normal user for the clipboard and process
checks; run elevated (Administrator) to also read Defender exclusions.
Exit code 0 = no indicators, 2 = indicators found.

.PARAMETER WaitSeconds
Seconds between setting the test address and reading the clipboard back.

.PARAMETER TestAddress
A bech32 address used only as a clipboard canary. Default is a widely
circulated example address; do not use it as a wallet. Note the canary
overwrites non-text clipboard content (images/files) and restores only text.
#>
[CmdletBinding()]
param(
    [int]$WaitSeconds = 4,
    [string]$TestAddress = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'
)

$ErrorActionPreference = 'SilentlyContinue'
$script:bad = 0

function Say([string]$m) { Write-Host $m }
function Ok([string]$m) { Write-Host ("[+] " + $m) -ForegroundColor Green }
function Flag([string]$m) { Write-Host ("[!] " + $m) -ForegroundColor Red; $script:bad++ }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

$admin = Test-Admin
Say "=== windows-clipper-cleanup detect ==="
Say ("host: " + $env:COMPUTERNAME + "  user: " + $env:USERNAME + "  admin: " + $admin)

# --- 1. Clipboard canary -----------------------------------------------------
Say "`n[1] Clipboard canary"
$orig = $null
try { $orig = Get-Clipboard -Raw } catch { }
$clipSet = $true
try { Set-Clipboard -Value $TestAddress -ErrorAction Stop } catch {
    $clipSet = $false
    Say ("  could not set clipboard (" + $_.Exception.Message + ") - skipping clipboard test")
}
if ($clipSet) {
    Start-Sleep -Seconds $WaitSeconds
    $now = $null
    try { $now = (Get-Clipboard -Raw).Trim() } catch { }
    if ($null -eq $now -or $now -eq '') {
        Say "  clipboard unreadable after the wait - inconclusive"
    } elseif ($now -eq $TestAddress) {
        Ok ("clipboard intact after $WaitSeconds s (CLEAN)")
    } else {
        Flag ("clipboard CHANGED to: '" + $now + "' (HIJACKED?)")
    }
    try { if ($null -ne $orig) { Set-Clipboard -Value $orig } } catch { }
}

# --- 2. rundll32.exe inventory ----------------------------------------------
Say "`n[2] rundll32.exe processes"
$rundll = @(Get-CimInstance Win32_Process -Filter "Name='rundll32.exe'")
if ($rundll.Count -eq 0) {
    Ok "no rundll32.exe running"
}
foreach ($p in $rundll) {
    $ppid = [int]$p.ParentProcessId
    $par = Get-CimInstance Win32_Process -Filter "ProcessId=$ppid"
    $parName = if ($par) { $par.Name } else { '(exited)' }
    $cmd = ("" + $p.CommandLine).Trim()
    $exe = ("" + $p.ExecutablePath).Trim()
    if (-not $cmd -and -not $admin) {
        Say ("  pid=" + $p.ProcessId + " command line unavailable without elevation - re-run elevated to classify")
        continue
    }
    # A no-argument rundll32 has a command line that is just the image path.
    $noArgs = ($cmd -match '\\rundll32\.exe"?\s*$')
    $wow = ($cmd -match 'SysWOW64' -or $exe -match 'SysWOW64')
    $line = "pid=$($p.ProcessId) parent=$parName($ppid) cmd=[$cmd] created=$($p.CreationDate)"
    if ($noArgs) {
        Flag ("SUSPICIOUS no-argument rundll32" + $(if ($wow) { " (SysWOW64)" } else { "" }) + ": " + $line)
    } else {
        Say ("  " + $line)
    }
}

# --- 3. Host processes -------------------------------------------------------
Say "`n[3] ctfmon / AMDRSServ"
foreach ($n in @('ctfmon.exe', 'AMDRSServ.exe')) {
    $list = @(Get-CimInstance Win32_Process -Filter "Name='$n'")
    if ($list.Count -eq 0) { Say ("  " + $n + ": not running"); continue }
    foreach ($p in $list) {
        Say ("  " + $n + " pid=" + $p.ProcessId + " parent=" + $p.ParentProcessId + " cmd=[" + $p.CommandLine + "]")
    }
}

# --- 4. Defender exclusions (both hives) ------------------------------------
Say "`n[4] Microsoft Defender exclusions"
if ($admin) {
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $ep = @($pref.ExclusionProcess | Where-Object { $_ })
        $epat = @($pref.ExclusionPath | Where-Object { $_ })
        $eex = @($pref.ExclusionExtension | Where-Object { $_ })
        if (($ep.Count + $epat.Count + $eex.Count) -eq 0) {
            Ok "Get-MpPreference: no exclusions"
        } else {
            Flag ("Get-MpPreference exclusions: processes=[" + ($ep -join '; ') + "] paths=[" + ($epat -join '; ') + "] ext=[" + ($eex -join '; ') + "]")
        }
    } catch {
        Say ("  Get-MpPreference failed: " + $_.Exception.Message)
    }
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        Say ("  TamperProtection=" + $st.IsTamperProtected + " RealTimeProtection=" + $st.RealTimeProtectionEnabled + " AntivirusEnabled=" + $st.AntivirusEnabled)
    } catch { }
} else {
    Say "  (not elevated: Get-MpPreference and the local exclusion hive are skipped)"
}

$hives = @(
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
)
foreach ($hive in $hives) {
    foreach ($sub in @('Processes', 'Paths', 'Extensions', 'TemporaryPaths')) {
        $k = Join-Path $hive $sub
        if (-not (Test-Path -LiteralPath $k)) { continue }
        try {
            $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
            $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
            if ($vals.Count -gt 0) {
                Flag ("registry " + $k + " : " + ($vals -join '; '))
            } else {
                Say ("  registry " + $k + " : (empty)")
            }
        } catch {
            Say ("  registry " + $k + " : unreadable (" + $_.Exception.Message + ")")
        }
    }
}

# --- 5. Defender notification policy ----------------------------------------
$uxKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX configuration'
try {
    $ux = Get-ItemProperty -LiteralPath $uxKey -ErrorAction Stop
    if ($null -ne $ux.Notification_Suppress -and [int]$ux.Notification_Suppress -ne 0) {
        Flag ("policy Notification_Suppress=" + $ux.Notification_Suppress + " (Defender notifications suppressed)")
    }
} catch { }

# --- summary -----------------------------------------------------------------
Say ""
if ($script:bad -eq 0) {
    Ok "no indicators found"
    exit 0
} else {
    Write-Host ("[!] " + $script:bad + " indicator(s) found - see above") -ForegroundColor Red
    exit 2
}
