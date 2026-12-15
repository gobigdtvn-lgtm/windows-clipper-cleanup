---
name: windows-clipper-cleanup
description: Detect, remove, and verify removal of a Windows clipboard Bitcoin-address hijacker (KMSAuto / Defender Control bundles) and its Microsoft Defender exclusions, including policy-hive exclusions that Remove-MpPreference does not clear. Use when a pasted Bitcoin address differs from the copied one (often same first ~6 characters), a no-argument SysWOW64 rundll32.exe runs under ctfmon.exe, AMDRSServ.exe or cmd.exe /C AMDRSServ.exe, or Defender exclusions fail to delete with "Requested registry access is not allowed". Not a general malware remover.
---

# Windows clipboard hijacker cleanup

A Windows 11 incident-response skill for a class of clipboard "clipper" malware
that ships with cracked activators (KMSAuto / Defender Control). It does four
things:

1. Detect the hijacker from the clipboard and process tree.
2. Remove its Microsoft Defender exclusions, including the ones that are locked.
3. Verify the machine is clean and survives a reboot.
4. Tell you when to stop patching and reinstall instead.

Scripts are PowerShell 5.1+ and live in `scripts/`. Read the whole file before
running anything.

## Observed outcome (source incident; not a controlled test)

On the machine this skill came from (Windows 11 build 22631):

- While the policy-hive exclusions were in place, killing the no-argument
  rundll32 only bought minutes (it respawned under another parent), and a
  reboot brought the hijack back at logon.
- After deleting the policy-hive exclusion values (`cttune.exe`, `svchost.exe`)
  and `Notification_Suppress` with the elevated admin account, the hijacker
  did not respawn again (3 hours quiet before the next reboot). A reboot
  followed by 5 hours 20 minutes produced no clipboard change, no no-argument
  rundll32, empty exclusions, and only legitimate rundll32 launches in Sysmon.
- The deletion coincided with the hijacker stopping; this incident does not
  prove it was the cause, and the loader itself was never identified. The
  evidence that matters is the passing verification plus the reboot test, not
  a named file.
- That reboot also installed a Windows feature update (25H2, build 26200). The
  upgrade was not the fix: the runtime respawn had already stopped 3 hours
  before it. Whether the upgrade would also have removed the logon relaunch
  path cannot be determined from this incident; do not assume an upgrade
  replaces the cleanup.
- 5 h 20 min is a short observation window. Re-check after the next logon, at
  24 h, and at 72 h (`verify-clean.ps1` + `detect-clipper.ps1`, elevated).

## What this malware does

- A 32-bit `C:\Windows\SysWOW64\rundll32.exe` runs with **no command line
  arguments** and High integrity. Its parent is usually `ctfmon.exe`, or
  `AMDRSServ.exe`, or `cmd.exe /C AMDRSServ.exe`.
- It watches the clipboard and swaps Bitcoin addresses for a lookalike that
  keeps the first ~6 characters (example shape: `bc1qpnl2...` becomes another
  `bc1qpn...` address).
- It plants Microsoft Defender exclusions to hide itself and its loader:
  - process exclusions such as `cttune.exe`, `svchost.exe`, `rundll32.exe`,
    `regsvr32.exe`, `regasm.exe`, `msiexec.exe`, `dllhost.exe`;
  - path exclusions such as `C:\Users`, `C:\ProgramData`, `C:\WINDOWS\TEMP`,
    and paths pointing at the KMSAuto / Defender Control files themselves.
- It may also set `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\UX configuration\Notification_Suppress = 1`
  to silence Defender notifications.
- After you kill it, it respawns within minutes under a different trusted
  parent. After a reboot it often comes back at logon.
- In the observed incident no persistence was found in any common autorun
  location (Autoruns, Run keys, scheduled tasks, services and WMI consumers
  were all clean). It still came back at logon after a reboot, so something
  persistent - not a common autorun - relaunches it in a less-visible way (for
  example a text-service/COM registration loaded by ctfmon, or a modified AMD
  task). Absence in Autoruns is not proof of absence.

## Key facts that make this removable

These were observed on Windows 11 build 22631 during the incident; behaviour
can vary by build and management state.

- `Remove-MpPreference -ExclusionProcess ...` only clears the **local
  preferences** key. If the exclusion also exists under the **policy hive**
  (`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`),
  it reported success while the exclusion stayed in force. Always check both
  hives.
- With Tamper Protection ON, writes to
  `HKLM\SOFTWARE\Microsoft\Windows Defender\*` were blocked even for an
  elevated admin or SYSTEM (`Requested registry access is not allowed`).
  The `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\*` tree was **writable
  by an elevated admin** in that incident even with Tamper Protection on. Try
  the policy hive first.
- If the policy values still will not delete: use WinRE (or Safe Mode) offline
  hive editing. See "Fallback: offline hive edit" below.
- Killing the no-argument `rundll32.exe` alone is not enough; it respawned. If
  it respawns, note the parent shown by the detection script and kill the pair.
  (In the incident `AMDRSServ.exe` and `cmd.exe` were parents; verify any
  parent binary's signature before blaming it.)

## What did not work (source incident)

- Killing the no-argument `rundll32.exe`: it respawned within minutes under
  another parent (successive parents across respawns: `ctfmon.exe`, then
  `AMDRSServ.exe`, then `ctfmon.exe`).
- Killing the rundll32 together with its parent: the hijack still returned.
- A plain reboot: the hijack came back at logon while the policy exclusions
  were still in place.
- `Remove-MpPreference -ExclusionProcess ...`: reported success, policy
  exclusions stayed in force.
- Autoruns and the other persistence sweeps being clean: not proof of clean.
  No rogue autorun was ever found; the loader was never identified.

## Step 1 - Detect (no admin required)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\detect-clipper.ps1
```

The script:

- saves the current clipboard, sets a test BTC address, waits, and reads it
  back (restores your clipboard afterwards - text only; non-text clipboard
  content such as images/files will be lost);
- lists `rundll32.exe` processes and flags ones whose command line is just the
  image path (no arguments), showing parent name and PID;
- lists `ctfmon.exe` / `AMDRSServ.exe` processes;
- if run elevated, reads Defender exclusions from both the local and policy
  hives and checks Tamper Protection.

Run it **elevated when you can**: a non-elevated shell may not be able to read
the command line of a protected process, and the Defender checks need admin.
Exit code `0` = no indicators, `2` = indicators found.

## Step 2 - Remove (elevated)

Before changing anything, capture evidence if you can:

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'rundll32|ctfmon|AMDRSServ' } |
  Select-Object Name, ProcessId, ParentProcessId, CommandLine, CreationDate | Format-List
reg export "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions" "$env:TEMP\defender-excl-policy.reg"
reg export "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" "$env:TEMP\defender-excl-local.reg"
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\remove-clipper.ps1 -Elevate
```

What it does, in order:

1. Logs the before-state to `%ProgramData%\clipper-cleanup\cleanup-<time>.log`.
2. Stops any no-argument `SysWOW64 rundll32.exe`. With `-KillParents` it also
   stops the parent (`ctfmon.exe` restarts by itself; `AMDRSServ.exe` restarts
   via `RSServCmd.exe` at the next logon, so it may not restart right away).
3. Deletes the known-bad policy exclusion values (`cttune.exe`, `svchost.exe`
   by default; add more with `-KnownBadProcesses` or use
   `-RemoveAllPolicyExclusions` to clear every policy exclusion) and removes
   `Notification_Suppress`.
4. Tries `Remove-MpPreference` for the same names in the local preferences.
5. Re-reads both hives and prints what is left.

Useful switches:

- `-DryRun` - print what would be deleted, change nothing.
- `-KillParents` - also kill the parent of a suspicious rundll32. Only
  `ctfmon.exe`, `AMDRSServ.exe` and `cmd.exe` are ever killed; any other
  parent is left alone.
- `-RemoveAllPolicyExclusions` - clear every policy exclusion value in
  Processes, Paths and Extensions, not just the known-bad process names.
  **Do not use on a domain/Intune-managed PC** - it removes admin-set
  exclusions and policy may re-apply them; ask your admin instead.

## Step 3 - Verify

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-clean.ps1
```

Prints a PASS/FAIL checklist: clipboard clean, no no-argument rundll32,
Defender exclusions empty in both hives, Tamper Protection on, real-time
protection on. Exit code `0` = all pass.

Make sure Tamper Protection is ON before verifying (Windows Security > Virus &
threat protection > Manage settings); the scripts do not turn it on.

Optional but useful: install Sysmon before the reboot test
(`sysmon64.exe -accepteula -i`). Its Event ID 1 log records the parent of any
new rundll32 launch if the hijack comes back.

Then run a Defender full scan while protection is restored (elevated, 15-60
minutes):

```powershell
Start-MpScan -ScanType FullScan
```

Then do a **reboot test**:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-postboot-check.ps1 -Elevate
```

This registers a one-time logon task that runs `postboot-check.ps1` ~25 seconds
after the next logon of the current user and writes
`%ProgramData%\clipper-cleanup\postboot.log`: clipboard test, process tree,
exclusions (local + policy), Tamper Protection and real-time protection state.
The script removes its own scheduled task when it finishes, so it only runs
once. Reboot, log in, wait a minute, and read the file. After logon, also
re-run `detect-clipper.ps1` elevated and re-check the exclusions ~10 minutes
later - the hijacker can respawn within minutes, so a check 25 seconds after
logon may be too early.

If `postboot.log` says clipboard CLEAN, there is no no-argument rundll32, and
the exclusions are still empty, it had not returned at the 25 s check. Confirm
with the ~10-minute re-check and the 24 h / 72 h re-checks before concluding.

Two observed gotchas from the source incident:

- A clipboard test that errors with `Requested Clipboard operation did not
  succeed` right after logon is inconclusive (the desktop is still starting).
  Re-run `detect-clipper.ps1`; the source incident's task hit this at 25 s
  after logon and a manual re-test minutes later was CLEAN.
- Legitimate `rundll32.exe` launches observed here all carried arguments (for
  example
  `...rundll32.exe C:\Windows\system32\AppXDeploymentExtensions.OneCore.dll,ShellRefresh`
  or `...rundll32.exe streamci,StreamingDeviceSetup ...`). Only the no-argument
  `SysWOW64` one is the hijacker.
- `ctfmon.exe` launched with `/QuitInfo:...` by
  `svchost -s TextInputManagementService` was observed on build 26200 and
  appears normal. This ctfmon is normal, but a no-argument SysWOW64 rundll32
  child of it is still the indicator.
- `AMDRSServ.exe` started by `RSServCmd.exe` -> `cmd /C AMDRSServ.exe` is the
  normal AMD chain.

## Step 4 - Rotate what the clipboard exposed

Anything copied while the hijacker was live should be treated as exposed:
exchange API keys, wallet addresses, passwords, recovery phrases, tokens.
Reissue API keys (revoke the old ones), change passwords from a different
device, and move funds using an address verified on a clean device. Also check
the wallet's transaction history: funds may already have been stolen.

## Fallback: offline hive edit (WinRE)

If the policy hive also refuses the delete, boot to Windows Recovery
Environment and edit the offline hive:

```cmd
:: In WinRE (Troubleshoot > Advanced options > Command Prompt)
diskpart
list volume
exit
:: Find the drive that contains \Windows, then:
reg load HKLM\OFFLINE_SOFTWARE D:\Windows\System32\config\SOFTWARE
reg query "HKLM\OFFLINE_SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes"
reg delete "HKLM\OFFLINE_SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes" /v cttune.exe /f
reg delete "HKLM\OFFLINE_SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes" /v svchost.exe /f
reg delete "HKLM\OFFLINE_SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes" /v cttune.exe /f
reg delete "HKLM\OFFLINE_SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes" /v svchost.exe /f
reg unload HKLM\OFFLINE_SOFTWARE
wpeutil reboot
```

(Use the drive letter WinRE actually assigned; it is often `D:` or `E:`, not
`C:`. Delete both the local and policy copies of each bad value.)

## Step 5 - If it comes back

If the clipboard is hijacked again after a clean reboot, the loader is still
alive. Escalate in this order:

1. Collect evidence: `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational"`
   events 1, 8, 10, 25 (if Sysmon is installed), the parent of the new
   rundll32, and whether exclusions were re-added.
2. Run Microsoft Defender Offline Scan (elevated):
   `Start-MpWDOScan` (reboots into WinPE; 15-25 minutes).
3. If it returns after that, reinstall Windows. Before wiping: export every
   secret you need (the DPAPI-encrypted vault does NOT survive a reinstall),
   write wallet seed phrases on paper, and do not restore executables or
   AppData program settings from the old disk.

## Do not

- Do not run or download KMSAuto, Defender Control, or any "activator" again.
  That is the vector this malware ships with.
- Do not trust `Remove-MpPreference`'s "success" without re-reading both hives.
- Do not assume Autoruns being clean means the machine is clean.
- Do not skip the reboot test.

## Files

| File | Purpose |
|---|---|
| `scripts/detect-clipper.ps1` | Read-only detection (clipboard, processes, exclusions) |
| `scripts/remove-clipper.ps1` | Elevated cleanup of process + exclusions |
| `scripts/verify-clean.ps1` | PASS/FAIL verification checklist |
| `scripts/postboot-check.ps1` | Logon check that writes the post-reboot evidence |
| `scripts/install-postboot-check.ps1` | Registers the one-time logon task |
| `docs/INDICATORS.md` | Indicator list and observed behaviour |
