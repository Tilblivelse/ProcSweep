# Developing ProcSweep

## Alpha gate (before announcing the repo)
- [ ] `powershell -ExecutionPolicy Bypass -File .\tools\Check.ps1` passes (parses every script, then runs Pester)
- [ ] `Invoke-ScriptAnalyzer .\ProcSweep.ps1 -Severity Error,Warning` clean (or justified)
- [ ] `Invoke-Pester .\tests -Output Detailed` passes (Pester 5: `Install-Module Pester -MinimumVersion 5.0 -Force -SkipPublisherCheck -Scope CurrentUser`)
- [ ] Report-only run on a personal Windows 11 machine; tune false positives
- [ ] Clean Windows VM baseline: report-only should list almost nothing at score 70+
- [ ] VM snapshot: `tests\Invoke-TestTraces.ps1 -Plant`, then `ProcSweep.ps1 -Kill -Fix -Quarantine -Force`; all 7 traces handled
- [ ] Check that Defender does not flag `ProcSweep.ps1` or the tests on load (AMSI); open `report.html` and check it renders
- [ ] Run the generated `undo.ps1`; traces 2-7 come back; then `Invoke-TestTraces.ps1 -Remove`
- [ ] `tools\Update-Intel.ps1` runs on Windows PowerShell 5.1
- [ ] YARA run with YARA Forge core rules on the VM (file and memory)
- [ ] Remove the alpha warning from README.md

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
