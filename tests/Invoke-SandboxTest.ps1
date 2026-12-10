#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end test of -Kill / -Fix / -Quarantine and undo.ps1. Runs ONLY on a throw-away machine:
    inside Windows Sandbox, or on a GitHub Actions runner (see .github/workflows/test.yml).
.DESCRIPTION
    Started automatically by a .wsb file that maps the ProcSweep folder read-only to C:\ProcSweep and a
    writable results folder to C:\Results. Steps:
      1. plant the 7 test traces (tests\Invoke-TestTraces.ps1)
      2. run ProcSweep -Kill -Fix -Quarantine -Force
      3. check every trace was handled
      4. run the generated undo.ps1
      5. check traces 2-7 and the quarantined file came back
    Writes C:\Results\results.txt (PASS/FAIL per check) plus ProcSweep's own reports.
#>
$ErrorActionPreference = 'Continue'
$inSandbox = $env:USERNAME -eq 'WDAGUtilityAccount'
$inCI = $env:GITHUB_ACTIONS -eq 'true'
if ($inCI) {
    $src = Split-Path $PSScriptRoot -Parent
    $res = Join-Path $env:RUNNER_TEMP 'results'
    $work = Join-Path $env:RUNNER_TEMP 'PSWork'
} else {
    $src = 'C:\ProcSweep'
    $res = 'C:\Results'
    $work = 'C:\PSWork'
}
$lines = New-Object 'System.Collections.Generic.List[string]'
$pass = 0; $fail = 0; $skip = 0
function Note([string]$s) { $lines.Add($s); Write-Host $s }
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { $script:pass++; Note "  PASS  $Name" } else { $script:fail++; Note "  FAIL  $Name" }
}
function Skip([string]$Name, [string]$Why) { $script:skip++; Note "  SKIP  $Name ($Why)" }
function Save { [IO.File]::WriteAllLines((Join-Path $res 'results.txt'), [string[]]$lines, (New-Object System.Text.UTF8Encoding $false)) }

if (-not ($inSandbox -or $inCI)) { Write-Host 'Refusing: this script only runs inside Windows Sandbox or GitHub Actions.' -ForegroundColor Red; exit 1 }
[void][IO.Directory]::CreateDirectory($res)
Start-Transcript -Path (Join-Path $res 'transcript.txt') -Force | Out-Null

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Note "ProcSweep sandbox test  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  admin=$admin  PS=$($PSVersionTable.PSVersion)"
try { $mp = Get-MpComputerStatus -ErrorAction Stop; Note "Defender: running mode=$($mp.AMRunningMode) realtime=$($mp.RealTimeProtectionEnabled)" } catch { Note 'Defender: not available in this sandbox' }

# Work on a writable copy (the mapped folder is read-only)
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
Copy-Item -LiteralPath $src -Destination $work -Recurse
$ps = (Get-Process -Id $PID).Path

Note ''
Note '== 1. Plant traces'
# Output goes to a FILE, never a pipe: the planted 'ping -t' inherits the handle and would keep a pipe open forever
$plantLog = Join-Path $res 'plant.txt'
& $ps -NoProfile -ExecutionPolicy Bypass -File "$work\tests\Invoke-TestTraces.ps1" -Plant -IAmInAVM *> $plantLog
Get-Content -LiteralPath $plantLog -ErrorAction SilentlyContinue | ForEach-Object { Note "  $_" }
Start-Sleep -Seconds 3

$fake  = Join-Path $env:TEMP 'procsweep-test\svchost.exe'
$dir   = Join-Path $env:TEMP 'procsweep-test'
$run   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ifeo  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\procsweep-test-target.exe'
$pol   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
$hosts = "$env:windir\System32\drivers\etc\hosts"
function Get-State {
    $exclusions = @()
    try { $exclusions = @((Get-MpPreference -ErrorAction Stop).ExclusionPath) } catch { }
    $task = Get-ScheduledTask -TaskName 'ProcSweepTest' -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Running   = [bool](Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $fake })
        FileThere = Test-Path -LiteralPath $fake
        RunValue  = [bool](Get-ItemProperty -LiteralPath $run -Name 'ProcSweepTest' -ErrorAction SilentlyContinue)
        Ifeo      = [bool](Get-ItemProperty -LiteralPath $ifeo -Name 'Debugger' -ErrorAction SilentlyContinue)
        TaskMgr   = [bool](Get-ItemProperty -LiteralPath $pol -Name 'DisableTaskMgr' -ErrorAction SilentlyContinue)
        Hosts     = [bool](Select-String -LiteralPath $hosts -SimpleMatch '# procsweep-test' -Quiet)
        Exclusion = $exclusions -contains $dir
        TaskState = if ($task) { [string]$task.State } else { 'missing' }
    }
}

$before = Get-State
Note ''
Note '== 2. Traces present before ProcSweep'
Check 'fake svchost.exe running' $before.Running
Check 'Run value planted' $before.RunValue
Check 'IFEO debugger planted' $before.Ifeo
Check 'DisableTaskMgr planted' $before.TaskMgr
Check 'hosts redirect planted' $before.Hosts
$defenderOk = $before.Exclusion
if ($defenderOk) { Check 'Defender exclusion planted' $true } else { Skip 'Defender exclusion planted' 'Defender not available here' }
Check 'scheduled task planted (enabled)' ($before.TaskState -eq 'Ready')

Note ''
Note '== 3. ProcSweep -Kill -Fix -Quarantine -Force'
$out = Join-Path $res 'procsweep'
& $ps -NoProfile -ExecutionPolicy Bypass -File "$work\ProcSweep.ps1" -Kill -Fix -Quarantine -Force -NoOpen -NoElevate -OutDir $out *> (Join-Path $res 'procsweep-console.txt')
Note "  ProcSweep exit code: $LASTEXITCODE"
$runDir = Get-ChildItem -LiteralPath $out -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
Check 'report folder written' ([bool]$runDir)

$after = Get-State
Note ''
Note '== 4. Traces handled'
Check 'fake svchost.exe killed' (-not $after.Running)
Check 'fake svchost.exe quarantined (file moved)' (-not $after.FileThere)
Check 'Run value removed' (-not $after.RunValue)
Check 'IFEO debugger removed' (-not $after.Ifeo)
Check 'DisableTaskMgr removed' (-not $after.TaskMgr)
Check 'hosts redirect removed' (-not $after.Hosts)
if ($defenderOk) { Check 'Defender exclusion removed' (-not $after.Exclusion) } else { Skip 'Defender exclusion removed' 'not planted' }
Check 'scheduled task disabled' ($after.TaskState -eq 'Disabled')
$q = $null
if ($runDir) { $q = Get-ChildItem -LiteralPath (Join-Path $runDir.FullName 'backup\quarantine') -Filter '*.bin' -ErrorAction SilentlyContinue }
Check 'quarantine holds a <sha256>.bin' ([bool]$q)

Note ''
Note '== 5. undo.ps1'
$undo = if ($runDir) { Join-Path $runDir.FullName 'undo.ps1' } else { '' }
Check 'undo.ps1 written' ([bool]($undo -and (Test-Path -LiteralPath $undo)))
if ($undo -and (Test-Path -LiteralPath $undo)) {
    $undoLog = Join-Path $res 'undo.txt'
    & $ps -NoProfile -ExecutionPolicy Bypass -File $undo *> $undoLog
    Get-Content -LiteralPath $undoLog -ErrorAction SilentlyContinue | ForEach-Object { Note "  undo: $_" }
    Start-Sleep -Seconds 2
    $restored = Get-State
    Check 'undo: file back from quarantine' $restored.FileThere
    Check 'undo: Run value back' $restored.RunValue
    Check 'undo: IFEO debugger back' $restored.Ifeo
    Check 'undo: DisableTaskMgr back' $restored.TaskMgr
    Check 'undo: hosts redirect back' $restored.Hosts
    if ($defenderOk) { Check 'undo: Defender exclusion back' $restored.Exclusion } else { Skip 'undo: Defender exclusion back' 'not planted' }
    Check 'undo: scheduled task enabled again' ($restored.TaskState -eq 'Ready')
}

Note ''
Note "RESULT: $pass passed, $fail failed, $skip skipped"
Save
Stop-Transcript | Out-Null
if ($inCI -and $env:GITHUB_STEP_SUMMARY) {
    $md = @('## ProcSweep end-to-end test', '', '```') + $lines + @('```')
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $md -Encoding UTF8
}
if ($inCI) { if ($fail) { exit 1 } else { exit 0 } }
Write-Host ''
Write-Host "Results saved. You can close the sandbox now (everything in it is thrown away)." -ForegroundColor Cyan
