# windows-clipper-cleanup

An agent skill + PowerShell toolkit that detects and removes a Windows
clipboard Bitcoin-address hijacker (the "clipper" class that ships with
KMSAuto / Defender Control bundles) and its locked Microsoft Defender
exclusions.

Free. MIT licensed. Copy it, fork it, improve it.

## The problem it solves

- Your clipboard Bitcoin address gets replaced by a lookalike that keeps the
  first ~6 characters.
- A no-argument 32-bit `SysWOW64\rundll32.exe` keeps respawning under
  `ctfmon.exe` or `AMDRSServ.exe`, even after you kill it, and comes back at
  logon after a reboot.
- Defender exclusions (`cttune.exe`, `svchost.exe`, ...) will not delete even
  in an elevated shell: `Requested registry access is not allowed`, and
  `Remove-MpPreference` says "success" while the exclusions stay.
- The reason: the exclusions live in the Defender **policy hive**
  (`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`),
  which `Remove-MpPreference` does not touch. That policy key is writable by an
  elevated admin even with Tamper Protection on - the local
  `HKLM\SOFTWARE\Microsoft\Windows Defender\...` key is not.

## Quick start

```powershell
# 1. Detect (read-only; non-admin OK)
powershell -ExecutionPolicy Bypass -File scripts\detect-clipper.ps1

# 2. Remove (elevated; -DryRun first if you like)
powershell -ExecutionPolicy Bypass -File scripts\remove-clipper.ps1 -Elevate -DryRun
powershell -ExecutionPolicy Bypass -File scripts\remove-clipper.ps1 -Elevate

# 3. Verify
powershell -ExecutionPolicy Bypass -File scripts\verify-clean.ps1

# 4. Arm the reboot test, reboot, log in, read %ProgramData%\clipper-cleanup\postboot.log
powershell -ExecutionPolicy Bypass -File scripts\install-postboot-check.ps1 -Elevate
```

`SKILL.md` is the agent-skill version (frontmatter `name` / `description`) with
the full decision path, including the WinRE offline-hive fallback and what to
do if the hijack returns after a reboot.

Notes:
- The clipboard canary overwrites non-text clipboard content (images/files);
  only text is restored afterwards.
- `-RemoveAllPolicyExclusions` is for personal machines only. On a
  domain/Intune-managed PC, ask your admin instead.
- Run a Defender full scan (`Start-MpScan -ScanType FullScan`) before the
  reboot test.

## Files

| File | What it does |
|---|---|
| `SKILL.md` | Agent skill: detection, removal, verification, escalation |
| `scripts/detect-clipper.ps1` | Clipboard canary, no-arg rundll32 finder, exclusion reader (both hives) |
| `scripts/remove-clipper.ps1` | Elevates, kills the suspicious process, deletes policy-hive exclusions + Notification_Suppress, tries Remove-MpPreference, logs everything |
| `scripts/verify-clean.ps1` | PASS/FAIL checklist: clipboard, process, exclusions, Tamper Protection, real-time protection |
| `scripts/postboot-check.ps1` | Logs clipboard + process + protection state after logon |
| `scripts/install-postboot-check.ps1` | Registers the one-time logon task (`ClipperCleanupPostBootCheck`) |
| `docs/INDICATORS.md` | Observed process/clipboard/exclusion indicators |

## Scope and honesty

- These scripts remove the running clipper process and its Defender
  exclusions. They do **not** identify or remove an unknown in-memory loader.
- If the clipboard is hijacked again after a clean reboot, the loader is still
  alive. Escalate: Defender Offline Scan (`Start-MpWDOScan`), then reinstall
  Windows. Export secrets and wallet seed phrases first: DPAPI-encrypted vaults
  do not survive a reinstall.
- Tested on Windows 11 build 22631 (PowerShell 5.1). Use at your own risk; read
  the scripts before running them.
- Not affiliated with Microsoft, AMD, or any antivirus vendor.
- Reviewed with Claude Opus 5.5; its review (and the edits applied from it) is
  logged in the author's incident notes.

## License

MIT - see `LICENSE`.
