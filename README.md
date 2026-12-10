# ProcSweep

[![tests](https://github.com/Tilblivelse/ProcSweep/actions/workflows/test.yml/badge.svg)](https://github.com/Tilblivelse/ProcSweep/actions/workflows/test.yml)

> **Status: beta.** Detection is tested on a real Windows 11 PC, and kill / fix / quarantine / undo pass an automated end-to-end test on a fresh Windows VM on every push. Scoring is heuristic: start in report-only mode and check findings (VirusTotal links are in the report) before using `-Kill` or `-Fix`. The optional YARA and MalwareBazaar engines and `tools/Update-Intel.ps1` are **experimental**.

ProcSweep is a PowerShell tool for Windows that finds malicious processes, persistence and security tampering. It scores everything by behaviour and explains each hit. It changes nothing unless you ask it to, and every change it makes can be undone.

It is inspired by tools like RKill, but takes a different approach: preview first, heuristics instead of a name list, and reversible repairs. It is not affiliated with BleepingComputer or RKill.

## What it checks

**Processes.** Injected code (executable PE images in private, file-less memory). Broken, missing or untrusted signatures. Running from Temp, AppData roots, Public, the Recycle Bin or alternate data streams. System-binary masquerading and look-alike names. Wrong parents for system processes. Office/PDF apps spawning shells. Encoded or downloading PowerShell. LOLBin abuse (mshta, regsvr32, certutil, rundll32, bitsadmin, wmic). Ransomware commands (shadow-copy deletion, log wiping). Unsigned DLLs loaded from user folders. Browsers started with remote debugging or unpacked extensions (cookie theft, ChromeLoader). Remote-access tools (AnyDesk, ScreenConnect, Quick Assist...). Internet connections.

**Persistence.** Run/RunOnce keys (all loaded users), Startup folders, scheduled tasks, services, drivers, WMI event subscriptions, IFEO debugger hijacks, SilentProcessExit, accessibility backdoors (sethc, utilman), Winlogon Shell/Userinit/Taskman, AppInit/AppCert DLLs, BootExecute, LSA packages, netsh helpers, Active Setup, print monitors, time providers, screensavers, PowerShell profiles, per-user COM hijacks, hidden scheduled tasks (deleted security descriptor), services hidden from the Service Control Manager, recently dropped executables.

**History.** Microsoft Defender detections (30 days), script blocks PowerShell itself logged as suspicious, services installed in the last 7 days, cleared event logs.

**Tampering.** Task Manager/Regedit/CMD policies, Defender policies, exclusions and real-time protection, file associations, hosts file, proxy/PAC, DNS, firewall, UAC, test signing, security services, deleted Safe Mode keys, force-installed browser extensions, tampered browser shortcuts.

**Hardening posture.** Microsoft vulnerable-driver blocklist, memory integrity (HVCI), LSA protection.

## Detection layers

| Layer | Source | Default |
|---|---|---|
| Behaviour heuristics | Built-in scoring rules | On |
| Known bad drivers | [LOLDrivers](https://www.loldrivers.io) hash list, shipped offline in `intel/` | On (`-NoIntel` to skip) |
| Hash reputation | [MalwareBazaar](https://bazaar.abuse.ch) lookup of flagged files (hashes only) | Opt-in: `-HashLookup` |
| Signatures, files and memory | [YARA](https://github.com/VirusTotal/yara) with any rule set, e.g. [YARA Forge](https://yarahq.github.io/) | Opt-in: `-YaraPath`, `-YaraRules` |

Every finding is tagged with [MITRE ATT&CK](https://attack.mitre.org) technique IDs.

### How scoring works

Each process and autostart entry collects points from independent signals: signature state, file location, masquerading or look-alike names, parent process, command-line patterns, injected DLLs, network activity, intel and YARA matches. A valid Microsoft signature subtracts points. Items scoring 30 or more are listed; 70 or more are actionable with `-Kill` / `-Fix`. One weak signal never crosses the action line on its own.

## Usage

**Easiest:** double-click `ProcSweep.cmd`. It runs in report-only mode, asks for administrator rights, and opens `report.html` when it finishes.

From a PowerShell window:

```powershell
# Report only (default, changes nothing)
powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1

# Act on high-scoring items (asks you to type YES first)
powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1 -Kill -Fix
```

| Parameter | Default | Meaning |
|---|---|---|
| `-Kill` | off | Suspend, then terminate processes scoring at or above `-KillScore`, plus their children; kills respawns for 9 s |
| `-Quarantine` | off | With `-Kill`: move killed non-Microsoft executables to `backup\quarantine` as `<sha256>.bin` |
| `-Fix` | off | Repair findings scoring at or above `-KillScore` |
| `-Force` | off | Skip the YES confirmations |
| `-Quick` | off | Skip DLL scan, COM hijacks and dropped-file sweep |
| `-KillScore` | 70 | Action threshold |
| `-ReportScore` | 30 | Listing threshold |
| `-TrustPath` | | Semicolon-separated folders to treat as trusted, e.g. `'D:\Dev;C:\Tools'` |
| `-OutDir` | `%USERPROFILE%\ProcSweep-Reports` | Log folder (kept out of OneDrive on purpose) |
| `-NoElevate` | off | Do not relaunch as administrator |
| `-NoIntel` | off | Skip the LOLDrivers check |
| `-HashLookup` | off | MalwareBazaar lookup; needs a free abuse.ch Auth-Key in the user environment variable `MALWAREBAZAAR_KEY` |
| `-YaraPath` | | Path to `yara64.exe` |
| `-YaraRules` | | Path to a `.yar` rules file or compiled `.yarc` |

**Optional extra engines** (both off by default, experimental):

- *Hash reputation:* get a free Auth-Key at [auth.abuse.ch](https://auth.abuse.ch), then store it once as a user environment variable named `MALWAREBAZAAR_KEY` (Windows Settings > System > About > Advanced system settings > Environment Variables), open a new window and add `-HashLookup`. Only file hashes are sent.
- *YARA:* download `yara64.exe` from the [YARA releases](https://github.com/VirusTotal/yara/releases) and a rule set such as YARA Forge core, then add `-YaraPath <path to yara64.exe> -YaraRules <path to rules .yar>`.


Refresh the driver list with `tools\Update-Intel.ps1`.

## Output

Each run writes to `%USERPROFILE%\ProcSweep-Reports\<timestamp>\`:

- `report.html`: readable report with ATT&CK and VirusTotal links
- `report.txt`: everything shown on screen
- `findings.json`: machine-readable results
- `backup\` and `undo.ps1`: only when changes were made

Exit codes: `0` nothing to report, `1` items to review, `2` high-score items remain. Useful for scheduled runs.

## Safety design

- Report-only by default; actions need `-Kill`/`-Fix` and a typed `YES`.
- Never kills its own process tree or verified Windows system processes, and re-checks each PID's start time so a reused PID is never hit.
- Targets are suspended before they are killed, so watchdog pairs cannot restart each other.
- Registry keys are exported before changes. Tasks and services are disabled, not deleted. Startup files and quarantined executables are moved, not deleted.
- On domain-joined PCs, policy settings are reported but not auto-fixed.

## Limitations

- Heuristic scoring produces false positives. Check findings (the report includes VirusTotal links) before acting.
- Malware that blocks `powershell.exe` stops ProcSweep from running at all.
- Detection keywords in the script are written as regex character classes (`ams[i]utils`) so AMSI and script-block logging do not mistake ProcSweep for an attack script. Some antivirus products may still flag it; check before whitelisting.
- Requires Windows PowerShell 5.1 and a working WMI/CIM layer.
- Not a replacement for an antivirus or EDR. Follow up with a full scan.
- Do not run on managed work devices; leave those to your IT or security team.

## Development

See [DEVELOPING.md](DEVELOPING.md). Unit tests: `Invoke-Pester .\tests`. End-to-end tests (kill, fix, quarantine, undo) run automatically on a throw-away Windows VM through GitHub Actions on every push; locally they can run in Windows Sandbox or a VM.

## Credits

Vulnerable-driver data from the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) project (Apache-2.0). Hash reputation from abuse.ch MalwareBazaar.

## Stability

Beta: parameters, exit codes (0 / 1 / 2) and the `findings.json` layout may still change. From 1.0 they will only change in a new major version.

## Security

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities privately and how to verify releases.

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty.
