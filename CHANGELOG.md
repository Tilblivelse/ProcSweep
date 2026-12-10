# Changelog

## 0.3.5-alpha
- Unit tests: 32/32 pass on Windows PowerShell 5.1.
- Quarantine and respawn watch now also cover Microsoft-signed binaries copied outside Windows/Program Files (e.g. ping.exe renamed to svchost.exe in Temp).
- New `tests\Invoke-SandboxTest.ps1`: automatic end-to-end test of kill, fix, quarantine and undo, in Windows Sandbox or GitHub Actions.
- New GitHub Actions workflow: parse check, unit tests and the end-to-end test on a fresh Windows VM on every push.
- End-to-end test no longer hangs: the planted endless ping is started through WMI so it inherits no handles; every test phase has a hard time limit.
- Test trace 7 uses a longer encoded command so it reaches the action score.

## 0.3.4-alpha
- Log-clear check only counts events from the Eventlog provider (another component also writes System event 104, which caused false alarms).

## 0.3.3-alpha
- Suspicious-PowerShell check judges whole script blocks (all logged parts) and skips Windows-generated CIM wrappers.
- Log-clear finding reads user and log name from the event properties (was blank).

## 0.3.2-alpha
First real-machine run. Fixes:
- ATT&CK tags printed as "System.String[]" (and were missing from report.html).
- Suspicious-PowerShell check counted ProcSweep's own activity and Windows' auto-generated CIM modules.
- Log-clear finding now names which logs were cleared and by whom; only security-relevant logs score high.
- Dropped-file sweep skips ProcSweep copies and recognises NSIS uninstaller temp copies.
- Reports now go to %USERPROFILE%\ProcSweep-Reports instead of the (often OneDrive-synced) Desktop.

## 0.3.1-alpha
- Fixed a PowerShell 5.1 parse error in Get-EditDistance (2-D array index inside a method call).
- New `ProcSweep.cmd`: double-click to run; opens `report.html` when done (`-NoOpen` to skip).
- New `tools\Check.ps1`: reports every parse error in the project, then runs the tests.

## 0.3.0-alpha
- Kill: suspends all targets first (defeats watchdog pairs), re-checks PID start time before acting, reports "already gone" separately.
- New `-Quarantine`: moves killed non-Microsoft executables to `backup\quarantine\<sha256>.bin`; undoable.
- New autostart checks: Active Setup, print monitors, time providers, screensavers, PowerShell profiles.
- New history checks: Defender detections (30 days), PowerShell-flagged suspicious script blocks (4104 warnings), services installed in 7 days, cleared event logs.
- New `report.html` with ATT&CK and VirusTotal links (strict CSP, all data HTML-encoded).
- Exit codes 0 / 1 / 2 for scheduled use.
- Detection keywords rewritten as regex character classes so AMSI does not flag ProcSweep itself; ProcSweep's own script blocks are ignored in the 4104 check.
- Undo lines for moved files use `[IO.File]::Move` (no wildcard surprises).
- More unit tests (HTML escaping, technique links, PID reuse, keyword matching).

## 0.2.0-alpha
- LOLDrivers offline hash list, optional YARA (files + memory) and MalwareBazaar lookups.
- MITRE ATT&CK technique tags on every finding.
- Safe Mode key, driver blocklist, HVCI and LSA protection checks.
- Pester unit tests, VM test-trace kit, intel updater.

## 0.1.0-alpha
- First version: heuristic process scoring, kill with respawn watch, persistence and tamper checks, reversible fixes, undo script.
