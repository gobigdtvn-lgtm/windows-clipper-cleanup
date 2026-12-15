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
  (disabled) at the time of the incident

The `KMSAuto` / `Defender Control` (`dControl.exe`) / `SECOPatcher.dll` names
point at cracked-activator tooling as the original vector. The files were
already gone from disk by the time the incident was handled.

## Why the exclusions would not delete

- `Remove-MpPreference -ExclusionProcess ...` only touches the local
  preferences hive. Policy-hive exclusions stay in force and the cmdlet still
  reports success.
- Tamper Protection blocks writes to `HKLM\SOFTWARE\Microsoft\Windows Defender\*`
  even for elevated admins, SYSTEM, or TrustedInstaller
  (`Requested registry access is not allowed`).
- In the observed incident the policy hive
  `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\*` was writable by an
  elevated admin **while Tamper Protection was on**. Deleting the policy values
  there cleared the remaining exclusions with `Get-MpPreference` then reporting
  an empty list.
- If that fails, the fallback is WinRE (or Safe Mode) offline hive editing.
