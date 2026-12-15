# windows-clipper-cleanup

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-11-0078D6?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Agent Skill](https://img.shields.io/badge/agent%20skill-SKILL.md-blue)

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

## Observed outcome (source incident; not a controlled test)

- While the policy exclusions were live, killing the no-arg rundll32 only
  bought minutes (it respawned under another parent) and a reboot brought the
  hijack back at logon.
- After the policy-hive exclusions (`cttune.exe`, `svchost.exe`) and
  `Notification_Suppress` were deleted with an elevated admin, the hijacker did
  not respawn (3 h quiet), and a reboot + 5 h 20 min later the clipboard was
  still clean, no no-arg rundll32 had returned, exclusions stayed empty, and
  Sysmon showed only legitimate rundll32 launches. The deletion coincided with
  the hijacker stopping; the incident does not prove it was the cause.
- That reboot also installed a Windows feature update (25H2, build 26200). The
  upgrade was not the fix: the runtime respawn had already stopped 3 h before
  it (whether it would also have removed the logon path is unknown; do not
  assume an upgrade replaces cleanup).
- The loader was never identified; the passing verify + reboot test is the
  evidence, not a named file. 5 h 20 min is a short window: re-check at the
  next logon, 24 h and 72 h.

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

[SKILL.md](SKILL.md) is the agent-skill version (frontmatter `name` / `description`) with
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
| [`SKILL.md`](SKILL.md) | Agent skill: detection, removal, verification, escalation |
| [`scripts/detect-clipper.ps1`](scripts/detect-clipper.ps1) | Clipboard canary, no-arg rundll32 finder, exclusion reader (both hives) |
| [`scripts/remove-clipper.ps1`](scripts/remove-clipper.ps1) | Elevates, kills the suspicious process, deletes policy-hive exclusions + Notification_Suppress, tries Remove-MpPreference, logs everything |
| [`scripts/verify-clean.ps1`](scripts/verify-clean.ps1) | PASS/FAIL checklist: clipboard, process, exclusions, Tamper Protection, real-time protection |
| [`scripts/postboot-check.ps1`](scripts/postboot-check.ps1) | Logs clipboard + process + protection state after logon |
| [`scripts/install-postboot-check.ps1`](scripts/install-postboot-check.ps1) | Registers the one-time logon task (`ClipperCleanupPostBootCheck`) |
| [`docs/INDICATORS.md`](docs/INDICATORS.md) | Observed process/clipboard/exclusion indicators |

## Scope and honesty

- These scripts remove the running clipper process and its Defender
  exclusions. They do **not** identify or remove the unknown loader (it
  survived reboots, so something persistent relaunches it).
- If the clipboard is hijacked again after a clean reboot, the loader is still
  alive. Escalate: Defender Offline Scan (`Start-MpWDOScan`), then reinstall
  Windows. Export secrets and wallet seed phrases first: DPAPI-encrypted vaults
  do not survive a reinstall.
- Removal tested on Windows 11 build 22631; detection and verification were
  also run on 26200 (25H2). PowerShell 5.1. Use at your own risk; read the
  scripts before running them.
- Not affiliated with Microsoft, AMD, or any antivirus vendor.
- Pre-publication review pass ran through the author's `claude_worker`
  (Claude Opus 5.5); notes kept in the author's incident records.

## License

MIT - see [`LICENSE`](LICENSE).

## Related

Related paid tool from the same author: [SealKey](https://github.com/gobigdtvn-lgtm/sealkey-core),
a Windows DPAPI secret vault (public source demo; packaged build $3 at
[Gumroad](https://leftclawplanner.gumroad.com/l/sealkey)). This repository
stays free and MIT licensed regardless.
