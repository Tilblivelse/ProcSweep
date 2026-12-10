# ProcSweep

> **Status: alpha, not yet tested on real systems.** Use report-only mode. Do not run `-Kill` or `-Fix` on a machine you care about until this warning is gone.

ProcSweep is a PowerShell tool for Windows that finds malicious processes, persistence and security tampering. It scores everything by behaviour and explains each hit. It changes nothing unless you ask it to, and every change it makes can be undone.

It is inspired by tools like RKill, but takes a different approach: preview first, heuristics instead of a name list, and reversible repairs. It is not affiliated with BleepingComputer or RKill.

## What it checks

**Processes.** Broken, missing or untrusted signatures. Running from Temp, AppData roots, Public, the Recycle Bin or alternate data streams. System-binary masquerading and look-alike names. Wrong parents for system processes. Office/PDF apps spawning shells. Encoded or downloading PowerShell. LOLBin abuse (mshta, regsvr32, certutil, rundll32, bitsadmin, wmic). Ransomware commands (shadow-copy deletion, log wiping). Unsigned DLLs loaded from user folders. Internet connections.

**Persistence.** Run/RunOnce keys (all loaded users), Startup folders, scheduled tasks, services, drivers, WMI event subscriptions, IFEO debugger hijacks, SilentProcessExit, accessibility backdoors (sethc, utilman), Winlogon Shell/Userinit/Taskman, AppInit/AppCert DLLs, BootExecute, LSA packages, netsh helpers, per-user COM hijacks, recently dropped executables.

**Tampering.** Task Manager/Regedit/CMD policies, Defender policies, exclusions and real-time protection, file associations, hosts file, proxy/PAC, DNS, firewall, UAC, test signing, security services, deleted Safe Mode keys.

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

Run from a PowerShell window. It asks for administrator rights itself.

```powershell
# Report only (default, changes nothing)
powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1

# Act on high-scoring items (asks you to type YES first)
powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1 -Kill -Fix
```

| Parameter | Default | Meaning |
|---|---|---|
| `-Kill` | off | Terminate processes scoring at or above `-KillScore`, plus their children, then kill respawns for 9 s |
| `-Fix` | off | Repair findings scoring at or above `-KillScore` |
| `-Force` | off | Skip the YES confirmations |
| `-Quick` | off | Skip DLL scan, COM hijacks and dropped-file sweep |
| `-KillScore` | 70 | Action threshold |
| `-ReportScore` | 30 | Listing threshold |
| `-TrustPath` | | Semicolon-separated folders to treat as trusted, e.g. `'D:\Dev;C:\Tools'` |
| `-OutDir` | `Desktop\ProcSweep` | Log folder |
| `-NoElevate` | off | Do not relaunch as administrator |
| `-NoIntel` | off | Skip the LOLDrivers check |
| `-HashLookup` | off | MalwareBazaar lookup; needs a free abuse.ch Auth-Key in the user environment variable `MALWAREBAZAAR_KEY` |
| `-YaraPath` | | Path to `yara64.exe` |
| `-YaraRules` | | Path to a `.yar` rules file or compiled `.yarc` |

```powershell
# Full run with YARA (files + process memory) and hash reputation
[Environment]::SetEnvironmentVariable('MALWAREBAZAAR_KEY', '<your key>', 'User')   # once, then open a new window
powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1 -HashLookup -YaraPath C:\Tools\yara64.exe -YaraRules C:\Tools\yara-rules-core.yar
```

Refresh the driver list with `tools\Update-Intel.ps1`.

## Output

Each run writes to `Desktop\ProcSweep\<timestamp>\`:

- `report.txt`: everything shown on screen
- `findings.json`: machine-readable results
- `backup\` and `undo.ps1`: only when changes were made

## Safety design

- Report-only by default; actions need `-Kill`/`-Fix` and a typed `YES`.
- Never kills its own process tree or verified Windows system processes.
- Registry keys are exported before changes. Tasks and services are disabled, not deleted. Startup files are moved, not deleted.
- On domain-joined PCs, policy settings are reported but not auto-fixed.

## Limitations

- Heuristic scoring produces false positives. Check findings (the report includes VirusTotal links) before acting.
- Malware that blocks `powershell.exe` stops ProcSweep from running at all.
- Requires Windows PowerShell 5.1 and a working WMI/CIM layer.
- Not a replacement for an antivirus or EDR. Follow up with a full scan.
- Do not run on managed work devices; leave those to your IT or security team.

## Development

See [DEVELOPING.md](DEVELOPING.md). Unit tests: `Invoke-Pester .\tests`. Detection tests in a VM: `tests\Invoke-TestTraces.ps1 -Plant` / `-Remove`.

## Credits

Vulnerable-driver data from the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) project (Apache-2.0). Hash reputation from abuse.ch MalwareBazaar.

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty.
