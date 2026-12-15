# Indicators

Collected from one observed Windows 11 (build 22631) incident, December 2026.
Use them as hints, not as a signature list.

## Process behaviour

- 32-bit `C:\Windows\SysWOW64\rundll32.exe` running with **no command line
  arguments** (CommandLine is just the image path) at High integrity.
  The file itself is the stock Microsoft-signed binary; the invocation is what
  is suspicious.
- Parent is `ctfmon.exe`, or `AMDRSServ.exe`, or `cmd.exe /C AMDRSServ.exe`.
- Killing the rundll32 stops the clipboard hijack for minutes, then a new
  no-argument rundll32 appears under a different trusted parent.
- After a reboot it comes back at logon under `ctfmon.exe`.
- No rogue Run key, scheduled task, service, WMI consumer, COM hijack or
  Autoruns entry was found in the observed incident; the loader was not
  identified. It still returned at logon after a reboot, so something less
  visible on disk relaunches it. Absence in Autoruns is not proof of absence.

## Clipboard behaviour

- Bitcoin addresses get replaced by a lookalike that preserves the first
  roughly 6 characters (bech32 vanity-prefix matching).
- Test canary used in this repo:
  `bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh` (a widely circulated example
  address; not a wallet we control).
- Swapped-to addresses observed in this incident (treat as untrusted, do not
  send funds):
  - `bc1qpn3w8tx8rqt4qgcum2jacm2t3yv0vt9znz3s74`
  - `bc1qxylcskkap2a9380zqstdu6pcne3703uu35gplv`

## Microsoft Defender exclusion tampering

Process exclusions observed (spread across local preferences and policy hive):

- `cttune.exe`
- `svchost.exe`
- `rundll32.exe`
- `regsvr32.exe`
- `regasm.exe`
- `msiexec.exe`
- `dllhost.exe`

Path exclusions observed:

- `C:\Users`
- `C:\ProgramData`
- `C:\WINDOWS\TEMP`
- `C:\Users\<user>\Downloads\KMSAuto (1).exe`
- `C:\Users\<user>\Downloads\KMSAuto_Files`
- `C:\Windows\System32\SECOPatcher.dll`
- `C:\Users\<user>\AppData\Local\Temp\dControl.exe`

Policy values observed:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`
  -> `cttune.exe` = 0, `svchost.exe` = 0
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\UX configuration`
  -> `Notification_Suppress` = 1
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection` = 4
  (disabled) when first checked (19:46, before the 19:50 reboot). After that
  reboot `Get-MpComputerStatus.IsTamperProtected` read True, and the
  policy-hive deletion at 20:22 was made with Tamper Protection ON.

The `KMSAuto` / `Defender Control` (`dControl.exe`) / `SECOPatcher.dll` names
point at cracked-activator tooling as the original vector. The files were
already gone from disk by the time the incident was handled.

## Why the exclusions would not delete

- `Remove-MpPreference -ExclusionProcess ...` only touches the local
  preferences hive. Policy-hive exclusions stay in force and the cmdlet still
  reports success.
- In this incident (build 22631), writes to
  `HKLM\SOFTWARE\Microsoft\Windows Defender\*` were blocked from an elevated
  admin PowerShell (`Requested registry access is not allowed`), including
  after ownership attempts. (SYSTEM and TrustedInstaller contexts were not
  tested.) The block was present while Tamper Protection was ON.
- In the observed incident the policy hive
  `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\*` was writable by an
  elevated admin **while Tamper Protection was on**. Deleting the policy values
  there cleared the remaining exclusions with `Get-MpPreference` then reporting
  an empty list.
- If that fails, the fallback is WinRE (or Safe Mode) offline hive editing.

## Not indicators (false-positive notes from the source incident)

- `rundll32.exe` **with arguments** is normal. Seen legitimately after boot:
  `...\rundll32.exe C:\Windows\system32\AppXDeploymentExtensions.OneCore.dll,ShellRefresh`,
  `...\rundll32.exe streamci,StreamingDeviceSetup ...`,
  `...\rundll32.exe "C:\WINDOWS\SYSTEM32\EDGEHTML.dll",#141 ...`,
  `...\rundll32.exe C:\WINDOWS\system32\acproxy.dll,PerformAutochkOperations`.
  Only the no-argument `SysWOW64\rundll32.exe` is the hijacker.
- `ctfmon.exe` launched by `C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s TextInputManagementService`
  with a command line such as `/QuitInfo:0000000000000314;0000000000000318;`
  (High integrity at logon, System integrity later) - observed on build 26200
  and appears normal. This ctfmon is normal, but a no-argument SysWOW64
  rundll32 child of it is still the indicator.
- `AMDRSServ.exe` started by `RSServCmd.exe` -> `cmd.exe /C AMDRSServ.exe` -
  the normal AMD startup chain.

## Observed outcome after cleanup (source incident, not a controlled test)

After the policy-hive exclusions were deleted and the no-arg rundll32 killed,
the hijacker did not respawn (3 h quiet before reboot); this coincidence does
not prove the deletion was the cause. A reboot that also installed Windows 11
25H2 (build 26200) was followed by 5 h 20 min of clean checks: clipboard canary
CLEAN, no no-arg rundll32, exclusions empty, Tamper Protection and real-time
protection on, and Sysmon showed only legitimate rundll32 launches. The upgrade
was not the fix - the runtime respawn had already stopped 3 h before it; the
incident cannot say whether the upgrade would also have removed the logon
relaunch path. 5 h 20 min is a short window: re-check at the next logon, 24 h
and 72 h.
