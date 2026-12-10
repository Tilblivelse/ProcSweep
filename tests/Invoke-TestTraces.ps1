#requires -Version 5.1
<#
.SYNOPSIS
    Plants harmless malware-like traces for testing ProcSweep, and removes them again.
    FOR A DISPOSABLE VM ONLY. Take a snapshot first.

.DESCRIPTION
    -Plant creates:
      1. %TEMP%\procsweep-test\svchost.exe  (a copy of ping.exe, i.e. a masquerading binary) and starts it
      2. HKCU Run value 'ProcSweepTest' pointing at that file
      3. IFEO Debugger hijack for 'procsweep-test-target.exe'
      4. HKCU policy DisableTaskMgr = 1
      5. hosts line redirecting www.virustotal.com to 127.0.0.1
      6. Defender path exclusion for %TEMP%\procsweep-test
      7. Hidden scheduled task 'ProcSweepTest' running hidden, encoded PowerShell ('Start-Sleep -Seconds 1; exit')
      8. HKCU Chrome policy force-installing a fake extension from a non-store URL
    Expected: ProcSweep scores every item >= 70; -Kill -Fix handles them; undo.ps1 restores items 2-8.

    -Remove deletes all of the above (safe to run repeatedly).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Invoke-TestTraces.ps1 -Plant
    powershell -ExecutionPolicy Bypass -File .\tests\Invoke-TestTraces.ps1 -Remove
#>
[CmdletBinding()]
param([switch]$Plant, [switch]$Remove, [switch]$IAmInAVM)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an administrator PowerShell.' }
if ($Plant -eq $Remove) { throw 'Use exactly one of -Plant or -Remove.' }

$cs = Get-CimInstance Win32_ComputerSystem
$isVm = ("$($cs.Manufacturer) $($cs.Model)" -match 'VMware|VirtualBox|Virtual Machine|KVM|QEMU|Xen|Parallels|Hyper-V|innotek') -or ($env:USERNAME -eq 'WDAGUtilityAccount') -or ($env:GITHUB_ACTIONS -eq 'true')
if ($Plant -and -not $isVm -and -not $IAmInAVM) {
    throw "This does not look like a virtual machine ($($cs.Manufacturer) $($cs.Model)). Refusing to plant. Use -IAmInAVM only if you are sure."
}

$dir    = Join-Path $env:TEMP 'procsweep-test'
$fake   = Join-Path $dir 'svchost.exe'
$run    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ifeo   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\procsweep-test-target.exe'
$pol    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
$hosts  = "$env:windir\System32\drivers\etc\hosts"
$marker = '# procsweep-test'
$hostLine = "127.0.0.1 www.virustotal.com $marker"
$task   = 'ProcSweepTest'
$chromePol = 'HKCU:\Software\Policies\Google\Chrome\ExtensionInstallForcelist'
$done = 0; $failed = 0

function Step([string]$Name, [scriptblock]$Block) {
    try { & $Block; Write-Host "  ok    $Name" -ForegroundColor Green; $script:done++ }
    catch { Write-Host "  FAIL  $Name : $($_.Exception.Message)" -ForegroundColor Red; $script:failed++ }
}

if ($Plant) {
    Write-Host 'Planting test traces...' -ForegroundColor Cyan
    Step 'masquerading svchost.exe in Temp (running)' {
        [void][IO.Directory]::CreateDirectory($dir)
        Copy-Item -LiteralPath "$env:windir\System32\PING.EXE" -Destination $fake -Force
        # Start through WMI: the endless ping then inherits NO handles from this script or its caller
        # (a normal child would keep the caller's output pipe open forever).
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"{0}" -t 127.0.0.1' -f $fake) }
        if ($r.ReturnValue -ne 0) { throw "Win32_Process.Create returned $($r.ReturnValue)" }
    }
    Step 'HKCU Run value' {
        if (-not (Test-Path -LiteralPath $run)) { New-Item -Path $run -Force | Out-Null }   # missing on fresh accounts / CI runners
        Set-ItemProperty -LiteralPath $run -Name 'ProcSweepTest' -Value ('"{0}" -n 1 127.0.0.1' -f $fake)
    }
    Step 'IFEO debugger hijack' {
        if (-not (Test-Path -LiteralPath $ifeo)) { New-Item -Path $ifeo -Force | Out-Null }
        Set-ItemProperty -LiteralPath $ifeo -Name 'Debugger' -Value $fake
    }
    Step 'DisableTaskMgr policy' {
        if (-not (Test-Path -LiteralPath $pol)) { New-Item -Path $pol -Force | Out-Null }
        Set-ItemProperty -LiteralPath $pol -Name 'DisableTaskMgr' -Value 1 -Type DWord
    }
    Step 'hosts redirect' {
        if (-not (Select-String -LiteralPath $hosts -SimpleMatch $marker -Quiet)) { Add-Content -LiteralPath $hosts -Value $hostLine -Encoding ASCII }
    }
    Step 'Defender exclusion' { Add-MpPreference -ExclusionPath $dir }
    Step 'hidden scheduled task with encoded PowerShell' {
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep -Seconds 1; exit'))
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -EncodedCommand $enc"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $settings = New-ScheduledTaskSettingsSet -Hidden
        Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    }
    Step 'force-installed browser extension policy' {
        if (-not (Test-Path -LiteralPath $chromePol)) { New-Item -Path $chromePol -Force | Out-Null }
        Set-ItemProperty -LiteralPath $chromePol -Name '1' -Value 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://procsweep-test.invalid/update.xml'
    }
} else {
    Write-Host 'Removing test traces...' -ForegroundColor Cyan
    Step 'stop fake svchost' {
        Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $fake } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    }
    Step 'Run value' { Remove-ItemProperty -LiteralPath $run -Name 'ProcSweepTest' -ErrorAction SilentlyContinue }
    Step 'IFEO key' { if (Test-Path -LiteralPath $ifeo) { Remove-Item -LiteralPath $ifeo -Recurse -Force } }
    Step 'DisableTaskMgr' { Remove-ItemProperty -LiteralPath $pol -Name 'DisableTaskMgr' -ErrorAction SilentlyContinue }
    Step 'hosts line' {
        $kept = @([IO.File]::ReadAllLines($hosts) | Where-Object { $_ -notlike "*$marker*" })
        [IO.File]::WriteAllLines($hosts, [string[]]$kept, (New-Object System.Text.UTF8Encoding $false))
    }
    Step 'Defender exclusion' { Remove-MpPreference -ExclusionPath $dir -ErrorAction SilentlyContinue }
    Step 'scheduled task' { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
    Step 'browser extension policy' { Remove-ItemProperty -LiteralPath $chromePol -Name '1' -ErrorAction SilentlyContinue }
    Step 'test folder' { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
}
Write-Host ("Done: {0} ok, {1} failed" -f $done, $failed) -ForegroundColor Cyan
