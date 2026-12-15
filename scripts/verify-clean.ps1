<#
.SYNOPSIS
Verifies a Windows machine is clean of the clipboard hijacker.

.DESCRIPTION
Run elevated (Administrator). Prints a PASS/FAIL checklist:
  1. clipboard canary stays intact
  2. no no-argument rundll32.exe running
  3. Defender exclusions are empty (local preferences + local/policy hives)
  4. Tamper Protection and real-time protection are on
Exit code 0 = all pass, 2 = at least one FAIL.
#>
[CmdletBinding()]
param(
    [int]$WaitSeconds = 4,
    [string]$TestAddress = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'
)

$ErrorActionPreference = 'SilentlyContinue'
$script:fail = 0

function Check([bool]$ok, [string]$msg) {
    if ($ok) { Write-Host ("[PASS] " + $msg) -ForegroundColor Green }
    else { Write-Host ("[FAIL] " + $msg) -ForegroundColor Red; $script:fail++ }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

$admin = Test-Admin
Write-Host "=== windows-clipper-cleanup verify ==="
if (-not $admin) { Write-Host "[WARN] not elevated - exclusion checks will fail; re-run as Administrator" -ForegroundColor Yellow }

# 1. clipboard canary
$clipOk = $false
$orig = $null
try { $orig = Get-Clipboard -Raw } catch { }
try {
    Set-Clipboard -Value $TestAddress -ErrorAction Stop
    Start-Sleep -Seconds $WaitSeconds
    $now = (Get-Clipboard -Raw).Trim()
    $clipOk = ($now -eq $TestAddress)
    if ($null -ne $orig) { Set-Clipboard -Value $orig }
} catch { }
Check $clipOk ("clipboard canary intact after $WaitSeconds s")

# 2. no no-argument rundll32
$bare = @()
foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='rundll32.exe'")) {
    $cmd = ("" + $p.CommandLine).Trim()
    if ($cmd -match '\\rundll32\.exe"?\s*$') { $bare += $p }
}
Check ($bare.Count -eq 0) ("no no-argument rundll32.exe running (found " + $bare.Count + ")")

# 3. exclusions
$exclOk = $true
if ($admin) {
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $count = @($pref.ExclusionProcess | Where-Object { $_ }).Count + @($pref.ExclusionPath | Where-Object { $_ }).Count + @($pref.ExclusionExtension | Where-Object { $_ }).Count
        Check ($count -eq 0) ("Get-MpPreference exclusions empty (count=" + $count + ")")
        if ($count -ne 0) { $exclOk = $false }
    } catch { Check $false ("Get-MpPreference readable: " + $_.Exception.Message); $exclOk = $false }
} else { Check $false "Get-MpPreference requires elevation"; $exclOk = $false }

foreach ($k in @(
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes',
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions'
)) {
    if (-not (Test-Path -LiteralPath $k)) { continue }
    try {
        $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
        $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
        Check ($vals.Count -eq 0) ("registry empty: " + $k + $(if ($vals.Count -gt 0) { " -> " + ($vals -join '; ') } else { "" }))
        if ($vals.Count -ne 0) { $exclOk = $false }
    } catch {
        Check $false ("registry readable: " + $k + " (" + $_.Exception.Message + ")")
        $exclOk = $false
    }
}

# 4. protections
if ($admin) {
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        Check ([bool]$st.IsTamperProtected) ("Tamper Protection is ON")
        Check ([bool]$st.RealTimeProtectionEnabled) ("Real-time protection is ON")
    } catch { Check $false ("Get-MpComputerStatus failed: " + $_.Exception.Message) }
} else {
    Check $false "Tamper Protection / real-time protection require elevation"
}

Write-Host ""
if ($script:fail -eq 0) {
    Write-Host "[PASS] all checks passed" -ForegroundColor Green
    exit 0
} else {
    Write-Host ("[FAIL] " + $script:fail + " check(s) failed") -ForegroundColor Red
    exit 2
}
