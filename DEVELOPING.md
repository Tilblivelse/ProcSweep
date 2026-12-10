# Developing ProcSweep

## Release checklist
- [x] `powershell -ExecutionPolicy Bypass -File .\tools\Check.ps1` passes (parses every script, then runs Pester) - 32/32 on 2026-12-10
- [ ] `Invoke-ScriptAnalyzer .\ProcSweep.ps1 -Severity Error,Warning` clean (or justified)
- [x] `Invoke-Pester .\tests -Output Detailed` passes (Pester 5: `Install-Module Pester -MinimumVersion 5.0 -Force -SkipPublisherCheck -Scope CurrentUser`)
- [x] Report-only run on a personal Windows 11 machine; tune false positives (0.3.1-0.3.4)
- [ ] Clean Windows VM baseline: report-only should list almost nothing at score 70+
- [x] GitHub Actions run green (`.github/workflows/test.yml`: unit tests + end-to-end on a fresh Windows VM) - 0.4.1, 2026-12-10
- [ ] (optional, Pro only) Windows Sandbox end-to-end: `tests\Invoke-SandboxTest.ps1` (via a .wsb file) plants traces, runs `-Kill -Fix -Quarantine -Force`, runs `undo.ps1`, all checks PASS
- [ ] (alternative) VM snapshot: `tests\Invoke-TestTraces.ps1 -Plant`, then `ProcSweep.ps1 -Kill -Fix -Quarantine -Force`; all 7 traces handled
- [x] Check that Defender does not flag `ProcSweep.ps1` or the tests on load (AMSI); open `report.html` and check it renders
- [x] Report-only run of 0.4.x (memory scan, browser and remote-access checks) on a personal PC; no new false positives (0.4.1)
- [x] Run the generated `undo.ps1`; traces come back (covered by the CI end-to-end test)
- [ ] `tools\Update-Intel.ps1` runs on Windows PowerShell 5.1
- [ ] YARA run with YARA Forge core rules on the VM (file and memory)
- [x] Alpha warning replaced by beta status (0.5.0-beta)
- [ ] 1.0: YARA run, Update-Intel run, real MalwareBazaar lookup, ScriptAnalyzer clean, report-only runs on 2-3 other PCs, a few weeks of real use without false kills
- [ ] Repo hardening still open: commit signing with YubiKey, branch/tag rulesets, private vulnerability reporting, secret scanning

## Roadmap
1. Atomic Red Team coverage run in a VM; record detected / missed per ATT&CK technique in `docs/coverage.md`
2. Move rules (locations, command-line patterns, ATT&CK map) into data files so they can be updated without code changes
3. Memory scanning of flagged processes with PE-sieve / HollowsHunter (optional, like YARA)
4. Event-log hunting with Hayabusa + Sigma rules (what already ran and exited)
5. LOLBAS list import to replace the hand-written LOLBin list
6. Authentihash matching for LOLDrivers (catches re-signed driver copies)
7. Browser extension and Office add-in inventory
8. Signed-but-revoked / leaked code-signing certificate list

## Rules
- Target Windows PowerShell 5.1; `.ps1` files are UTF-8 with BOM and CRLF.
- Never delete: disable, move or back up, and add an undo line.
- Never run data as code (no Invoke-Expression); external tools get argument arrays.
- Validate everything read from intel files, the registry and the network (hash format, IDs, names).
- Optional engines (YARA, hash lookup) stay opt-in and fail soft.
- Never commit real report output (hostnames, usernames, paths).
- Spell attack keywords as regex character classes (`ams[i]utils`) and split them with `+` in tests, so AMSI does not flag ProcSweep itself.

## Windows Sandbox test setup
Needs Windows Pro/Enterprise with Windows Sandbox enabled. Create a `.wsb` file (outside the repo; paths are machine-specific):

```xml
<Configuration>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>C:\path\to\ProcSweep</HostFolder><SandboxFolder>C:\ProcSweep</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\path\to\SandboxResults</HostFolder><SandboxFolder>C:\Results</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProcSweep\tests\Invoke-SandboxTest.ps1</Command></LogonCommand>
</Configuration>
```
Results land in `SandboxResults\results.txt` (PASS/FAIL per check) with ProcSweep's own reports.
