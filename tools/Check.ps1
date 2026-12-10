#requires -Version 5.1
<#
.SYNOPSIS
    Developer check: parses every .ps1 in the project (reports ALL syntax errors), then runs the Pester tests if Pester 5 is installed.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tools\Check.ps1
#>
$root = Split-Path $PSScriptRoot -Parent
$bad = 0
foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -Filter *.ps1) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    foreach ($e in $errs) {
        $bad++
        Write-Host ('{0}:{1}:{2}  {3}' -f $f.Name, $e.Extent.StartLineNumber, $e.Extent.StartColumnNumber, $e.Message) -ForegroundColor Red
    }
}
if ($bad) { Write-Host "$bad parse error(s)." -ForegroundColor Yellow; exit 1 }
Write-Host 'All scripts parse cleanly.' -ForegroundColor Green
$pester = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -ge 5 } | Select-Object -First 1
if (-not $pester) { Write-Host 'Pester 5 not installed - skipping tests (Install-Module Pester -MinimumVersion 5.0 -Force -SkipPublisherCheck -Scope CurrentUser).' -ForegroundColor Yellow; exit 0 }
Import-Module $pester
$r = Invoke-Pester -Path (Join-Path $root 'tests\ProcSweep.Tests.ps1') -Output Detailed -PassThru
if ($r.FailedCount) { exit 1 }
