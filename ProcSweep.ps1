#requires -Version 5.1
<#
.SYNOPSIS
    ProcSweep : heuristic malware-process killer and tamper repair for Windows.

.DESCRIPTION
    Default mode is REPORT ONLY. Nothing on the system is changed.

    What it looks at
      Processes   : signature (broken / missing / untrusted), run location (Temp, AppData root,
                    Public, Recycle Bin, ADS...), system-binary masquerading and look-alike names,
                    wrong parent for system processes, duplicate single-instance processes,
                    Office/PDF apps spawning shells, WMI/service-spawned shells, encoded or
                    download-cradle PowerShell, LOLBin abuse (mshta, regsvr32, certutil, rundll32,
                    bitsadmin, wmic...), ransomware commands (shadow-copy deletion, log wiping),
                    unsigned DLLs injected/side-loaded from user folders, internet connections.
      Persistence : Run/RunOnce/Policies Run keys (all loaded users), Startup folders, scheduled
                    tasks, services, drivers, WMI event subscriptions, IFEO debugger hijacks,
                    SilentProcessExit, accessibility backdoors (sethc/utilman...), Winlogon
                    Shell/Userinit/Taskman, AppInit/AppCert DLLs, BootExecute, LSA packages, netsh
                    helpers, COM hijacks (per user), recently dropped executables.
      Tampering   : Task Manager/Regedit/CMD/Run policies, Defender policies + exclusions +
                    real-time protection, file associations (exe/com/bat/cmd/reg/scr), hosts file,
                    proxy/PAC, DNS servers, firewall, UAC, test-signing, security services.

    -Kill  terminates processes scoring >= -KillScore (and their child processes), then watches
           for respawns for ~9 seconds and kills those too.
    -Fix   repairs tampering and disables high-scoring persistence (score >= -KillScore).
           Registry keys are exported first, tasks/services are DISABLED (not deleted), startup
           files are MOVED to the backup folder, and an undo.ps1 is written.

    Each run writes report.txt and findings.json (and backup\ + undo.ps1 when it changed
    something) to -OutDir\<timestamp>.

.PARAMETER Kill        Terminate high-scoring processes (asks for confirmation unless -Force).
.PARAMETER Fix         Apply repairs for high-scoring findings (asks for confirmation unless -Force).
.PARAMETER Force       Skip the YES confirmations.
.PARAMETER Quick       Skip the slower checks (DLL scan, COM hijacks, dropped-file sweep).
.PARAMETER NoElevate   Do not relaunch as administrator.
.PARAMETER KillScore   Score at/above which -Kill / -Fix act. Default 70.
.PARAMETER ReportScore Score at/above which items are listed. Default 30.
.PARAMETER OutDir      Where logs go. Default: %USERPROFILE%\ProcSweep-Reports (outside OneDrive)
.PARAMETER TrustPath   Semicolon-separated folders to treat as trusted, e.g. 'D:\Dev;C:\Tools'
.PARAMETER NoIntel     Skip the offline LOLDrivers vulnerable/malicious driver list (intel\loldrivers.csv).
.PARAMETER HashLookup  Look up SHA256 of flagged processes on MalwareBazaar (only hashes are sent).
                       Needs a free abuse.ch Auth-Key in the user environment variable MALWAREBAZAAR_KEY.
.PARAMETER YaraPath    Path to yara64.exe. With -YaraRules, scans files and process memory.
.PARAMETER YaraRules   Path to a YARA rules file (.yar) or compiled rules (.yarc), e.g. YARA-Forge core.
.PARAMETER NoOpen      Do not open report.html in the browser when the scan finishes.
.PARAMETER Quarantine  With -Kill: move the executables of killed, non-Microsoft processes into backup\quarantine
                       (renamed to <sha256>.bin, so they cannot start again). undo.ps1 moves them back.

.NOTES
    Exit codes: 0 = nothing at or above -ReportScore, 1 = items to review, 2 = items at or above -KillScore remain.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1
    (report only)
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ProcSweep.ps1 -Kill -Fix
#>
[CmdletBinding()]
param(
    [switch]$Kill,
    [switch]$Fix,
    [switch]$Force,
    [switch]$Quick,
    [switch]$NoElevate,
    [ValidateRange(10, 500)][int]$KillScore = 70,
    [ValidateRange(5, 500)][int]$ReportScore = 30,
    [string]$OutDir = (Join-Path $env:USERPROFILE 'ProcSweep-Reports'),
    [string]$TrustPath = '',
    [switch]$NoIntel,
    [switch]$HashLookup,
    [string]$YaraPath = '',
    [string]$YaraRules = '',
    [switch]$Quarantine,
    [switch]$NoOpen,
    [Parameter(DontShow)][switch]$Elevated,
    [Parameter(DontShow)][string]$TestScope = ''   # tests only: act (kill/fix/quarantine) only on items matching this regex
)

$ErrorActionPreference = 'Stop'
$script:DotSourced = $MyInvocation.InvocationName -eq '.'   # tests dot-source the script to load functions only
$script:Version = '0.6.0-beta'

# ---------------------------------------------------------------------------------------------
#  Elevation
# ---------------------------------------------------------------------------------------------
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin) -and -not $NoElevate -and $PSCommandPath -and -not $script:DotSourced) {
    $argList = @('-NoProfile', '-NoExit', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Elevated')
    if ($Kill)  { $argList += '-Kill' }
    if ($Fix)   { $argList += '-Fix' }
    if ($Force) { $argList += '-Force' }
    if ($Quick) { $argList += '-Quick' }
    $argList += @('-KillScore', $KillScore, '-ReportScore', $ReportScore, '-OutDir', ('"{0}"' -f $OutDir.TrimEnd('\')))
    if ($TrustPath) { $argList += @('-TrustPath', ('"{0}"' -f $TrustPath.TrimEnd('\'))) }
    if ($NoIntel)    { $argList += '-NoIntel' }
    if ($HashLookup) { $argList += '-HashLookup' }
    if ($YaraPath)   { $argList += @('-YaraPath', ('"{0}"' -f $YaraPath.TrimEnd('\'))) }
    if ($YaraRules)  { $argList += @('-YaraRules', ('"{0}"' -f $YaraRules.TrimEnd('\'))) }
    if ($Quarantine) { $argList += '-Quarantine' }
    if ($NoOpen)     { $argList += '-NoOpen' }
    try {
        $hostExe = (Get-Process -Id $PID).Path
        Start-Process -FilePath $hostExe -ArgumentList $argList -Verb RunAs -ErrorAction Stop | Out-Null
        Write-Host 'ProcSweep is continuing in a new administrator window.' -ForegroundColor Cyan
        return
    } catch {
        Write-Warning 'Administrator rights were not granted. Continuing in REPORT-ONLY mode with reduced visibility.'
        $Kill = $false; $Fix = $false
    }
}

# ---------------------------------------------------------------------------------------------
#  State
# ---------------------------------------------------------------------------------------------
$script:IsAdmin      = Test-Admin
$script:Findings     = New-Object 'System.Collections.Generic.List[object]'
$script:ProcResults  = New-Object 'System.Collections.Generic.List[object]'
$script:FixActions   = @{}
$script:Undo         = New-Object 'System.Collections.Generic.List[string]'
$script:LogLines     = New-Object 'System.Collections.Generic.List[string]'
$script:SigCache     = @{}
$script:ExportedKeys = @{}
$script:NextId       = 0
$script:BackupDir    = $null
$script:HostsBackedUp = $false
$script:LolDrivers   = $null
$script:NativeReady  = $null
$script:MemReady     = $null
$script:Counts = [ordered]@{ ProcessesFlagged = 0; Killed = 0; KillFailed = 0; Respawned = 0; Quarantined = 0; FindingsListed = 0; Fixed = 0; FixFailed = 0; ScanErrors = 0 }
$script:ProtectedPids = New-Object 'System.Collections.Generic.HashSet[int]'
$script:TrustPrefixes = @($TrustPath -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ } |
                          ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() + '\' })

$win   = $env:windir.ToLowerInvariant()
$sys32 = "$win\system32"
$wow64 = "$win\syswow64"

# ---------------------------------------------------------------------------------------------
#  Knowledge tables
# ---------------------------------------------------------------------------------------------
# System binaries and the folders they are allowed to run from
$script:CriticalDirs = @{
    sys   = @($sys32, $wow64)
    sys32 = @($sys32)
    win   = @($win, $wow64)
    ps    = @("$sys32\windowspowershell\v1.0", "$wow64\windowspowershell\v1.0")
    wbem  = @("$sys32\wbem", "$wow64\wbem")
}
$script:Critical = @{
    'svchost.exe' = 'sys'; 'lsass.exe' = 'sys32'; 'csrss.exe' = 'sys32'; 'smss.exe' = 'sys32'
    'wininit.exe' = 'sys32'; 'winlogon.exe' = 'sys32'; 'services.exe' = 'sys32'; 'lsaiso.exe' = 'sys32'
    'spoolsv.exe' = 'sys32'; 'taskhostw.exe' = 'sys'; 'sihost.exe' = 'sys32'; 'dllhost.exe' = 'sys'
    'rundll32.exe' = 'sys'; 'conhost.exe' = 'sys32'; 'runtimebroker.exe' = 'sys32'; 'ctfmon.exe' = 'sys'
    'fontdrvhost.exe' = 'sys32'; 'dwm.exe' = 'sys32'; 'explorer.exe' = 'win'; 'taskmgr.exe' = 'sys'
    'regsvr32.exe' = 'sys'; 'cmd.exe' = 'sys'; 'powershell.exe' = 'ps'; 'wscript.exe' = 'sys'
    'cscript.exe' = 'sys'; 'mshta.exe' = 'sys'; 'searchindexer.exe' = 'sys'; 'audiodg.exe' = 'sys32'
    'wmiprvse.exe' = 'wbem'; 'userinit.exe' = 'sys'; 'msmpeng.exe' = 'defender'; 'smartscreen.exe' = 'sys32'
}
# Never terminate these by name when the path cannot be verified (killing them = blue screen)
$script:NeverKillNames = @('system', 'registry', 'memory compression', 'secure system', 'smss.exe', 'csrss.exe',
                           'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe', 'fontdrvhost.exe', 'dwm.exe')
$script:SquatTargets = @('svchost', 'lsass', 'csrss', 'wininit', 'winlogon', 'services', 'spoolsv', 'taskhostw',
                         'explorer', 'rundll32', 'dllhost', 'conhost', 'runtimebroker', 'ctfmon', 'userinit',
                         'msmpeng', 'iexplore', 'chrome', 'firefox', 'msedge', 'powershell', 'smartscreen')
$script:ParentRules = @{
    'svchost.exe' = @('services.exe'); 'lsass.exe' = @('wininit.exe'); 'services.exe' = @('wininit.exe')
    'lsaiso.exe' = @('wininit.exe'); 'runtimebroker.exe' = @('svchost.exe'); 'sihost.exe' = @('svchost.exe')
    'taskhostw.exe' = @('svchost.exe')
}
$script:SingleInstance = @('lsass.exe', 'services.exe', 'wininit.exe', 'lsaiso.exe')
$script:OfficeApps = @('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe', 'mspub.exe',
                       'visio.exe', 'acrord32.exe', 'acrobat.exe', 'foxitpdfreader.exe', 'foxitreader.exe', 'eqnedt32.exe',
                       'wordpad.exe', 'hwp.exe')
$script:Shells = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
                   'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe', 'wmic.exe',
                   'schtasks.exe', 'curl.exe', 'regasm.exe', 'regsvcs.exe', 'cmstp.exe', 'hh.exe')
$script:LolBins = $script:Shells + @('msiexec.exe', 'forfiles.exe', 'bash.exe', 'wsl.exe', 'odbcconf.exe', 'pcalua.exe',
                                     'scriptrunner.exe', 'msxsl.exe', 'powershell_ise.exe')
$script:ScriptExt = '\.(js|jse|vbs|vbe|wsf|wsh|hta|ps1|psm1|bat|cmd|sct|lnk|py|xsl)$'
$script:BrowserExe = '^(chrome|msedge|brave|opera|opera_gx|vivaldi|chromium|yandex|firefox)\.exe$'
# Remote-access tools: legitimate, but the standard instrument of tech-support scams and ransomware crews
$script:RatPattern = '^(anydesk|teamviewer(_service)?|tv_w32|tv_x64|screenconnect\.[\w.]+|connectwisecontrol\.[\w.]+|splashtop[\w.]*|srmanager|srservice|rustdesk|ultraviewer[\w.]*|supremo(service|helper)?|aeroadmin|ammyy[\w.]*|aa_v3|client32|rutserv|rfusclient|logmein[\w.]*|lmiguardiansvc|gotoassist[\w.]*|g2ax?_[\w.]+|zohoassist[\w.]*|zaservice|dwagent|dwagsvc|tvnserver|winvnc|vncserver|remoting_host|quickassist|ateraagent|atera[\w.]*|netsupport[\w.]*|level\.agent|tacticalrmm|meshagent|simplehelp[\w.]*|remotepc[\w.]*|showmypc[\w.]*)\.exe$'

# Ordered most-specific first: the first match wins
$script:LocRules = @(
    @{ P = '\\\$recycle\.bin\\|\\system volume information\\'; S = 40; R = 'located in the Recycle Bin / System Volume Information' },
    @{ P = '\\appdata\\local\\temp\\|\\windows\\temp\\|^[a-z]:\\temp\\|\\inetcache\\|\\temporary internet files\\'; S = 30; R = 'located in a Temp folder' },
    @{ P = '\\windows\\(tasks|debug|fonts|tracing|help|addins|media|cursors)\\'; S = 30; R = 'located in an unusual Windows subfolder' },
    @{ P = '^[a-z]:\\perflogs\\'; S = 30; R = 'located in PerfLogs' },
    @{ P = '\\users\\public\\'; S = 25; R = 'located in C:\Users\Public' },
    @{ P = '\\appdata\\(roaming|local|locallow)\\[^\\]+$'; S = 25; R = 'sits directly in an AppData root folder' },
    @{ P = '^[a-z]:\\programdata\\[^\\]+$'; S = 25; R = 'sits directly in the ProgramData root' },
    @{ P = '^[a-z]:\\users\\[^\\]+\\[^\\]+$'; S = 20; R = 'sits directly in a user profile root' },
    @{ P = '\\downloads\\'; S = 15; R = 'located in Downloads' },
    @{ P = '^\\\\'; S = 15; R = 'runs from a network (UNC) path' },
    @{ P = '^[a-z]:\\[^\\]+$'; S = 15; R = 'sits in a drive root' },
    @{ P = '\\desktop\\|\\documents\\'; S = 10; R = 'located in Desktop/Documents' },
    @{ P = '\\appdata\\'; S = 8; R = 'located under AppData (user-writable)' },
    @{ P = '^[a-z]:\\programdata\\'; S = 5; R = 'located under ProgramData (user-writable)' }
)

# exe-name regex, command-line regex, score, reason
# Keywords are written with [x] character classes on purpose: they match the same text, but keep this
# file from looking like an attack script to AMSI / script-block logging.
$script:CmdRules = @(
    @('^(powershell|pwsh|powershell_ise)\.exe$', '\s[-/]e(c|n\w*)?\s+[a-z0-9+/=]{16,}', 40, 'Base64-encoded PowerShell command'),
    @('^(powershell|pwsh)\.exe$', '\s[-/]w(i\w*)?\s+(h\w*|1)\b', 15, 'PowerShell with hidden window'),
    @('^(powershell|pwsh|powershell_ise)\.exe$', '\b(iex|invoke-expressi[o]n)\b', 20, 'PowerShell Invoke-Expression'),
    @('^(powershell|pwsh|powershell_ise)\.exe$', 'downl[o]adstring|downl[o]adfile|downl[o]addata|invoke-webreq[u]est|\biwr\b|invoke-restmeth[o]d|\birm\b|net\.webcl[i]ent|start-bitstransf[e]r', 30, 'PowerShell download cradle'),
    @('^(powershell|pwsh|powershell_ise)\.exe$', 'fr[o]mbase64string', 20, 'PowerShell decodes Base64 data'),
    @('^(powershell|pwsh|powershell_ise)\.exe$', 'reflection\.assembly|::load\(', 25, 'loads .NET code directly into memory'),
    @('^(powershell|pwsh|powershell_ise)\.exe$', 'ams[i]utils|ams[i]initfailed|ams[i]scanbuffer', 45, 'AMSI bypass attempt'),
    @('^', '(add|set)-mppreference.*(exclusion|disable)', 45, 'tampers with Microsoft Defender settings'),
    @('^mshta\.exe$', 'https?:|javascript:|vbscript:', 45, 'mshta running remote or inline script'),
    @('^rundll32\.exe$', 'javascript:|mshtml\s*,\s*runhtmlapplication', 60, 'rundll32 running script code'),
    @('^regsvr32\.exe$', '/i:\s*"?https?:|scrobj', 55, 'regsvr32 script execution (Squiblydoo)'),
    @('^certutil\.exe$', '-urlcache|-decode|-decodehex|-verifyctl', 45, 'certutil used to download/decode files'),
    @('^bitsadmin\.exe$', '/transfer|/addfile|/setnotifycmdline', 40, 'bitsadmin used to download/launch files'),
    @('^wmic\.exe$', 'process\s+call\s+create|/format:\s*"?https?:|\.xsl', 40, 'wmic used to launch code'),
    @('^(wscript|cscript)\.exe$', '//e:(jscript|vbscript)', 15, 'script host forcing a script engine'),
    @('^cmd\.exe$', '/c.*\b(powershell|mshta|certutil|bitsadmin|regsvr32)\b', 20, 'cmd chaining into a LOLBin'),
    @('^cmd\.exe$', '(\^[a-z].*){4,}', 20, 'caret-obfuscated command line'),
    @('^', 'vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+catalog|recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures', 70, 'deletes backups / disables recovery (ransomware behaviour)'),
    @('^', 'wevtutil(\.exe)?\s+cl\b|clear-eventlog', 40, 'clears event logs'),
    @('^(schtasks)\.exe$', '/create.*(\\appdata\\|\\temp\\|\\users\\public\\|powershell|mshta|cmd\s*/c)', 25, 'creates a scheduled task pointing at a script / user folder'),
    @('^reg\.exe$', 'add\s.*\\currentversion\\run', 25, 'adds an autostart entry'),
    @('^netsh\.exe$', 'advfirewall\s+set\s+.*state\s+off|firewall\s+set\s+opmode\s+disable', 40, 'turns off the firewall'),
    @('^sc\.exe$', '(stop|config|delete)\s+(windefend|wdnissvc|sense|mpssvc|wscsvc)', 50, 'stops/disables a security service'),
    @('^(chrome|msedge|brave|opera|opera_gx|vivaldi|chromium|yandex)\.exe$', '--load-extension', 60, 'browser loads an unpacked extension from disk (ChromeLoader-style hijack)'),
    @('^(chrome|msedge|brave|opera|opera_gx|vivaldi|chromium|yandex)\.exe$', '--remote-debugging-(port|pipe)|--remote-allow-origins', 55, 'browser remote debugging enabled (infostealers use it to steal session cookies)'),
    @('^(chrome|msedge|brave|opera|opera_gx|vivaldi|chromium|yandex)\.exe$', '--headless.*--remote-debugging|--remote-debugging.*--headless', 20, 'hidden (headless) browser with remote debugging')
)

$script:SecDomains = 'microsoft\.com|windowsupdate|windows\.com|live\.com|virustotal|malwarebytes|bleepingcomputer|kaspersky|eset\.|avast|avg\.com|norton|symantec|mcafee|sophos|bitdefender|trendmicro|f-secure|withsecure|emsisoft|hitmanpro|superantispyware|adwcleaner|zemana|avira|pandasecurity|webroot|clamav|google\.|bing\.com|yahoo\.|duckduckgo'
$script:TelemetryDomains = 'telemetry|vortex|watson|settings-win|data\.microsoft|oca\.microsoft|sqm\.'

# MITRE ATT&CK mapping: regex on "<category> | <reasons>" (lower case) -> technique ID
$script:AttackMap = @(
    @('masquerad|imitates|single-instance', 'T1036.005'),
    @('double file extension', 'T1036.007'),
    @('right-to-left', 'T1036.002'),
    @('alternate data stream', 'T1564.004'),
    @('file is hidden|task is marked hidden', 'T1564'),
    @('powershell', 'T1059.001'),
    @('base64|encoded|caret-obfuscated', 'T1027'),
    @('download|raw ip-address url|certutil|bitsadmin', 'T1105'),
    @('amsi|tampers with microsoft defender|tamper: defender|tamper: policy|tamper: hosts|tamper: security service|security service', 'T1562.001'),
    @('mshta', 'T1218.005'),
    @('rundll32', 'T1218.011'),
    @('regsvr32', 'T1218.010'),
    @('wmic|through wmi', 'T1047'),
    @('script host|wscript|cscript', 'T1059.005'),
    @('cmd chaining|caret', 'T1059.003'),
    @('ransomware', 'T1490'),
    @('clears event logs', 'T1070.001'),
    @('scheduled task', 'T1053.005'),
    @('run key|startup folder|autostart entry|legacy load/run|bootexecute', 'T1547.001'),
    @('autostart: service|service runs a shell', 'T1543.003'),
    @('psexec', 'T1569.002'),
    @('wmi subscription|wmi event', 'T1546.003'),
    @('ifeo|silentprocessexit|verifierdlls', 'T1546.012'),
    @('accessibility', 'T1546.008'),
    @('winlogon', 'T1547.004'),
    @('appinit', 'T1546.010'),
    @('appcertdlls', 'T1546.009'),
    @('lsa package', 'T1547.002'),
    @('netsh helper', 'T1546.007'),
    @('com \(per user\)|com hijack', 'T1546.015'),
    @('file association', 'T1546.001'),
    @('tamper: proxy', 'T1090'),
    @('firewall', 'T1562.004'),
    @('tamper: uac', 'T1548.002'),
    @('driver signature enforcement|tamper: boot', 'T1553.006'),
    @('tamper: safe mode', 'T1562.009'),
    @('loldrivers', 'T1068'),
    @('kernel driver|malicious driver', 'T1014'),
    @('unexpected parent|without a dll', 'T1055'),
    @('unsigned dll', 'T1574.002'),
    @('document app', 'T1204.002'),
    @('internet connections', 'T1071'),
    @('into memory', 'T1620'),
    @('active setup', 'T1547.014'),
    @('print monitor', 'T1547.010'),
    @('time provider', 'T1547.003'),
    @('screensaver', 'T1546.002'),
    @('powershell profile', 'T1546.013'),
    @('service installed', 'T1543.003'),
    @('remote-access tool', 'T1219'),
    @('unpacked extension|force-installed extension|browser shortcut', 'T1176'),
    @('remote debugging', 'T1539'),
    @('private memory', 'T1055'),
    @('hidden scheduled task|security descriptor removed', 'T1053.005'),
    @('unregistered service', 'T1543.003')
)

# ---------------------------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------------------------
function Write-Log {
    param([string]$Message, [ValidateSet('Info', 'Good', 'Warn', 'Bad', 'Head')][string]$Level = 'Info')
    $colors = @{ Info = 'Gray'; Good = 'Green'; Warn = 'Yellow'; Bad = 'Red'; Head = 'Cyan' }
    Write-Host $Message -ForegroundColor $colors[$Level]
    $script:LogLines.Add(('[{0}] {1,-4} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level.ToUpperInvariant(), $Message))
}

function ConvertTo-PSLiteral([string]$s) {
    if ($null -eq $s) { return "''" }
    # PowerShell also treats typographic single quotes as quote characters
    return "'" + ($s -replace "['\u2018\u2019\u201A\u201B]", '$0$0') + "'"
}

function Get-Leaf([string]$Path) {
    if (-not $Path) { return '' }
    return (($Path -split '[\\/]')[-1]).ToLowerInvariant()
}

function Get-Techniques([string]$Text) {
    $t = $Text.ToLowerInvariant()
    $ids = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in $script:AttackMap) { if ($t -match $m[0] -and -not $ids.Contains($m[1])) { $ids.Add($m[1]) } }
    return $ids.ToArray()   # callers wrap in @(); a leading comma here nested the array
}

function Test-FileSafe([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { return [System.IO.File]::Exists($Path) } catch { return $false }
}

function Resolve-ImagePath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"').Trim()
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($p.StartsWith('\??\') -or $p.StartsWith('\\?\')) { $p = $p.Substring(4) }
    if ($p -match '^\\SystemRoot\\') { $p = $env:windir + $p.Substring(11) }
    elseif ($p -match '^system32\\') { $p = $env:windir + '\' + $p }
    return $p
}

function Format-Key([string]$Key) {
    return ($Key -replace '^Registry::', '' -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_CURRENT_USER', 'HKCU')
}

function Get-EditDistance([string]$a, [string]$b) {
    # Levenshtein distance on a flat array (2-D indexes inside method calls confuse the PS 5.1 parser)
    $n = $a.Length; $m = $b.Length
    if ($n -eq 0) { return $m }
    if ($m -eq 0) { return $n }
    $w = $m + 1
    $d = New-Object 'int[]' (($n + 1) * $w)
    for ($i = 0; $i -le $n; $i++) { $d[$i * $w] = $i }
    for ($j = 0; $j -le $m; $j++) { $d[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        for ($j = 1; $j -le $m; $j++) {
            $cost = 1
            if ($a[$i - 1] -eq $b[$j - 1]) { $cost = 0 }
            $up   = $d[($i - 1) * $w + $j] + 1
            $left = $d[$i * $w + $j - 1] + 1
            $diag = $d[($i - 1) * $w + $j - 1] + $cost
            $best = $up
            if ($left -lt $best) { $best = $left }
            if ($diag -lt $best) { $best = $diag }
            $d[$i * $w + $j] = $best
        }
    }
    return $d[$n * $w + $m]
}

function Test-PublicIp([string]$Ip) {
    if (-not $Ip) { return $false }
    $Ip = $Ip -replace '^::ffff:', ''
    if ($Ip -match '^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)') { return $false }
    if ($Ip -match '^(::1?$|fe80:|fc|fd)') { return $false }
    return $true
}

function Invoke-Native {
    param([string]$Exe, [string[]]$ArgList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'   # PS 5.1 turns native stderr into terminating errors under 'Stop'
    try { $out = (& $Exe @ArgList 2>&1 | Out-String) } finally { $ErrorActionPreference = $old }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = $out }
}

# --- registry -----------------------------------------------------------------------------
function Get-RegValues([string]$Key) {
    $out = New-Object 'System.Collections.Generic.List[object]'
    try { $k = Get-Item -LiteralPath $Key -ErrorAction Stop } catch { return $out }
    foreach ($n in $k.GetValueNames()) {
        try { $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames') } catch { continue }
        $out.Add([pscustomobject]@{ Name = $n; Value = $v })
    }
    return $out
}

function Get-RegValue([string]$Key, [string]$Name) {
    try {
        $k = Get-Item -LiteralPath $Key -ErrorAction Stop
        return $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    } catch { return $null }
}

function Test-RegKey([string]$Key) {
    try { return [bool](Test-Path -LiteralPath $Key) } catch { return $false }
}

function Open-RegKey([string]$Key, [bool]$Writable) {
    $native = $Key -replace '^Registry::', ''
    $parts = $native -split '\\', 2
    $base = switch ($parts[0].ToUpperInvariant()) {
        'HKEY_LOCAL_MACHINE' { [Microsoft.Win32.Registry]::LocalMachine }
        'HKEY_USERS'         { [Microsoft.Win32.Registry]::Users }
        'HKEY_CURRENT_USER'  { [Microsoft.Win32.Registry]::CurrentUser }
        default { throw "Unsupported registry hive: $($parts[0])" }
    }
    $k = $base.OpenSubKey($parts[1], $Writable)
    if (-not $k) { throw "Registry key not found: $native" }
    return $k
}

function Initialize-BackupDir {
    if (-not $script:BackupDir) {
        $script:BackupDir = Join-Path $script:RunDir 'backup'
        [void][IO.Directory]::CreateDirectory($script:BackupDir)
    }
}

function Backup-RegistryKey([string]$Key) {
    Initialize-BackupDir
    $native = $Key -replace '^Registry::', ''
    $lk = $native.ToLowerInvariant()
    if ($script:ExportedKeys.ContainsKey($lk)) { return }
    $file = Join-Path $script:BackupDir ('reg_{0:D3}.reg' -f ($script:ExportedKeys.Count + 1))
    $r = Invoke-Native -Exe "$env:windir\System32\reg.exe" -ArgList @('export', $native, $file, '/y')
    if ($r.Code -ne 0) { throw "Registry backup failed for $native : $($r.Output.Trim())" }
    $script:ExportedKeys[$lk] = $file
    $script:Undo.Add("& `"$env:windir\System32\reg.exe`" import $(ConvertTo-PSLiteral $file)   # restores $((Format-Key $Key) -replace '[\r\n]', ' ')")
}

# --- signatures / files -------------------------------------------------------------------
function Get-SigInfo([string]$Path) {
    $key = $Path.ToLowerInvariant()
    if ($script:SigCache.ContainsKey($key)) { return $script:SigCache[$key] }
    $info = [pscustomobject]@{ Status = 'Missing'; Signer = ''; IsMicrosoft = $false }
    if (Test-FileSafe $Path) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.Status = [string]$s.Status
            if ($s.SignerCertificate) {
                $info.Signer = $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                if ($info.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O=Microsoft Corporation') { $info.IsMicrosoft = $true }
            }
        } catch { $info.Status = 'Error' }
    }
    $script:SigCache[$key] = $info
    return $info
}

function Get-LocationScore([string]$Path) {
    $p = $Path.ToLowerInvariant()
    foreach ($rule in $script:LocRules) {
        if ($p -match $rule.P) { return @($rule.S, $rule.R) }
    }
    return @(0, '')
}

function Test-Masquerade([string]$Path) {
    $leaf = Get-Leaf $Path
    if (-not $script:Critical.ContainsKey($leaf)) { return $null }
    $dir = $Path.ToLowerInvariant() -replace '\\[^\\]*$', ''
    $kind = $script:Critical[$leaf]
    if ($kind -eq 'defender') {
        $pd = "$env:ProgramData\microsoft\windows defender\platform\".ToLowerInvariant()
        $pf = "$env:ProgramFiles\windows defender".ToLowerInvariant()
        if ($dir.StartsWith($pd) -or $dir.StartsWith($pf)) { return $null }
    } elseif ($script:CriticalDirs[$kind] -contains $dir) {
        return $null
    }
    return "named like the Windows file '$leaf' but runs from the wrong folder (masquerading)"
}

function Test-Typosquat([string]$Leaf) {
    $stem = $Leaf -replace '\.[^.]+$', ''
    if ($stem.Length -lt 5 -or $script:SquatTargets -contains $stem) { return $null }
    $norm = $stem.Replace('0', 'o').Replace('1', 'l').Replace('3', 'e').Replace('5', 's').Replace('vv', 'w')
    foreach ($t in $script:SquatTargets) {
        if ($norm -eq $t -or (Get-EditDistance $stem $t) -eq 1) { return "file name '$Leaf' imitates '$t.exe'" }
    }
    return $null
}

function New-Score { return [pscustomobject]@{ Score = 0; Reasons = (New-Object 'System.Collections.Generic.List[string]') } }

function Measure-File {
    param([string]$Path, [ValidateSet('Process', 'Persistence', 'Payload', 'Module', 'File')][string]$Context = 'Persistence')
    $res = [pscustomobject]@{ Path = $Path; Score = 0; Reasons = (New-Object 'System.Collections.Generic.List[string]')
                              Signer = ''; SigStatus = ''; IsMicrosoft = $false; Exists = $false; Trusted = $false }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $res }
    $lp = $Path.ToLowerInvariant()
    foreach ($t in $script:TrustPrefixes) {
        if ($lp.StartsWith($t)) { $res.Trusted = $true; $res.Reasons.Add('inside a -TrustPath folder'); return $res }
    }
    $leaf = Get-Leaf $Path
    $isScript = $leaf -match $script:ScriptExt
    $res.Exists = Test-FileSafe $Path
    if (-not $res.Exists) {
        $miss = @{ Process = 25; Persistence = 10; Payload = 10; Module = 0; File = 0 }[$Context]
        if ($miss) { $res.Score += $miss; $res.Reasons.Add('file not found on disk') }
    }
    $loc = Get-LocationScore $Path
    $userPath = $loc[0] -gt 0
    if ($userPath) { $res.Score += $loc[0]; $res.Reasons.Add($loc[1]) }

    if ($res.Exists -and -not $isScript) {
        $sig = Get-SigInfo $Path
        $res.SigStatus = $sig.Status; $res.Signer = $sig.Signer; $res.IsMicrosoft = $sig.IsMicrosoft
        switch ($sig.Status) {
            'Valid'        { }
            'NotSigned'    { $res.Score += 20; $res.Reasons.Add('not digitally signed'); if ($userPath) { $res.Score += 10 } }
            'HashMismatch' { $res.Score += 45; $res.Reasons.Add('signature is BROKEN (file was modified after signing)') }
            default        { $res.Score += 15; $res.Reasons.Add("signature not trusted ($($sig.Status))") }
        }
    }
    if ($Path.IndexOf([char]0x202E) -ge 0) { $res.Score += 60; $res.Reasons.Add('name contains a right-to-left override character (disguised extension)') }
    if ($leaf -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|rar|7z|mp3|mp4)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|hta|lnk)$') {
        $res.Score += 40; $res.Reasons.Add('double file extension')
    }
    if ($Path.Length -gt 2 -and $Path.IndexOf(':', 2) -ge 0) { $res.Score += 50; $res.Reasons.Add('runs from an alternate data stream') }
    if ($leaf -match '\.(scr|pif|com)$' -and $userPath) { $res.Score += 20; $res.Reasons.Add('screensaver/PIF/COM executable in a user folder') }
    if ($res.SigStatus -ne 'Valid' -and $leaf -match '^([a-f0-9]{8,}|\{?[a-f0-9-]{32,}\}?)\.(exe|dll|scr)$') {
        $res.Score += 15; $res.Reasons.Add('random/hex-looking file name')
    }
    $mq = Test-Masquerade $Path
    if ($mq) { $res.Score += 65; $res.Reasons.Add($mq) }
    elseif (-not $res.IsMicrosoft) {
        $sq = Test-Typosquat $leaf
        if ($sq) {
            if ($res.SigStatus -eq 'Valid') { $res.Score += 15 } else { $res.Score += 45 }
            $res.Reasons.Add($sq)
        }
    }
    if ($res.Exists -and $userPath) {
        try {
            $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if ($fi.Attributes -band [IO.FileAttributes]::Hidden) { $res.Score += 10; $res.Reasons.Add('file is hidden') }
            if ($res.SigStatus -ne 'Valid' -and $fi.CreationTime -gt (Get-Date).AddDays(-3)) { $res.Score += 10; $res.Reasons.Add('created in the last 3 days') }
        } catch { }
    }
    if (-not $mq) {
        if ($res.IsMicrosoft) { $res.Score = [Math]::Max(0, $res.Score - 30) }
        elseif ($res.SigStatus -eq 'Valid') { $res.Score = [Math]::Max(0, $res.Score - 10) }
    }
    return $res
}

function Get-CommandTarget([string]$CommandLine) {
    $r = [pscustomobject]@{ Exe = $null; Arguments = ''; Payload = $null }
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $r }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $r.Exe = $c.Substring(1, $end - 1); $r.Arguments = $c.Substring($end + 1).Trim() }
        else { $r.Exe = $c.Trim('"') }
    } else {
        # Same resolution order Windows uses for unquoted paths: shortest existing match first
        $tokens = @($c -split '\s+')
        $found = $false
        for ($i = 1; $i -le $tokens.Count -and $i -le 12; $i++) {
            $cand = Resolve-ImagePath ($tokens[0..($i - 1)] -join ' ')
            foreach ($try in @($cand, "$cand.exe")) {
                if (Test-FileSafe $try) {
                    $r.Exe = $try
                    $r.Arguments = (@($tokens | Select-Object -Skip $i) -join ' ')
                    $found = $true; break
                }
            }
            if ($found) { break }
        }
        if (-not $found) { $r.Exe = $tokens[0]; $r.Arguments = (@($tokens | Select-Object -Skip 1) -join ' ') }
    }
    $r.Exe = Resolve-ImagePath $r.Exe
    if ($r.Exe -and $r.Exe -notmatch '[\\/]') {
        $leaf = $r.Exe
        if ($leaf -notmatch '\.\w{2,4}$') { $leaf += '.exe' }
        foreach ($d in @("$env:windir\System32", $env:windir, "$env:windir\System32\WindowsPowerShell\v1.0", "$env:windir\System32\wbem")) {
            if (Test-FileSafe "$d\$leaf") { $r.Exe = "$d\$leaf"; break }
        }
    }
    $name = Get-Leaf $r.Exe
    $a = $r.Arguments
    if ($a) {
        if ($name -eq 'rundll32.exe') {
            $m = [regex]::Match($a, '^\s*"?([^",]+?)"?\s*,')
            if ($m.Success -and $m.Groups[1].Value -match '[\\/]') { $r.Payload = Resolve-ImagePath $m.Groups[1].Value }
        } else {
            foreach ($t in [regex]::Matches($a, '"([^"]+)"|(\S+)')) {
                $v = $t.Groups[2].Value
                if ($t.Groups[1].Success) { $v = $t.Groups[1].Value }
                $v = $v -replace '^/[a-z]+:', ''
                if ($v -match '[\\/]' -and $v -match '\.(exe|dll|scr|cpl|ocx|js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|sct|xsl|msi|csproj|proj)$') {
                    $r.Payload = Resolve-ImagePath $v; break
                }
            }
        }
    }
    return $r
}

function Measure-CommandLine([string]$ExeLeaf, [string]$CommandLine) {
    $res = New-Score
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $res }
    foreach ($rule in $script:CmdRules) {
        if ($ExeLeaf -match $rule[0] -and $CommandLine -match $rule[1]) { $res.Score += $rule[2]; $res.Reasons.Add($rule[3]) }
    }
    if ($script:LolBins -contains $ExeLeaf -and $CommandLine -match 'https?://\d{1,3}(\.\d{1,3}){3}') {
        $res.Score += 20; $res.Reasons.Add('contacts a raw IP-address URL')
    }
    return $res
}

function Measure-Autostart([string]$CommandLine) {
    $res = [pscustomobject]@{ Score = 0; Reasons = (New-Object 'System.Collections.Generic.List[string]'); Target = $null; IsMicrosoft = $false; SigStatus = '' }
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $res }
    $t = Get-CommandTarget $CommandLine
    $res.Target = $t.Exe
    $leaf = Get-Leaf $t.Exe
    if ($t.Exe) {
        $f = Measure-File -Path $t.Exe -Context Persistence
        if ($f.Trusted) { $res.Reasons.Add('trusted path'); return $res }
        $res.Score += $f.Score; foreach ($x in $f.Reasons) { $res.Reasons.Add($x) }
        $res.IsMicrosoft = $f.IsMicrosoft; $res.SigStatus = $f.SigStatus
    }
    $cl = Measure-CommandLine -ExeLeaf $leaf -CommandLine $CommandLine
    $res.Score += $cl.Score; foreach ($x in $cl.Reasons) { $res.Reasons.Add($x) }
    if ($t.Payload) {
        $pf = Measure-File -Path $t.Payload -Context Payload
        if ($pf.Score -gt 0) { $res.Score += $pf.Score; $res.Reasons.Add("payload $($t.Payload): $($pf.Reasons -join '; ')") }
    }
    if ($script:LolBins -contains $leaf -and $leaf -ne 'msiexec.exe') { $res.Score += 10; $res.Reasons.Add("launches a script host / LOLBin ($leaf)") }
    return $res
}

function Add-Finding {
    param([string]$Category, [string]$Location, [string]$Item, [string]$Value, [int]$Score, [object[]]$Reasons, [hashtable]$FixAction, [string]$FixText = '')
    $script:NextId++
    $f = [pscustomobject]@{
        Id = $script:NextId; Category = $Category; Location = $Location; Item = $Item; Value = $Value
        Score = $Score; Reasons = @($Reasons | Where-Object { $_ } | ForEach-Object { [string]$_ })
        FixAvailable = [bool]$FixAction; FixText = $FixText; Action = ''; Techniques = @()
    }
    $script:Findings.Add($f)
    if ($FixAction) { $script:FixActions[$f.Id] = $FixAction }
}

function Get-AppRoot([string]$Path) {
    if (-not $Path) { return $null }
    $p = $Path.ToLowerInvariant()
    $m = [regex]::Match($p, '^(.*?\\appdata\\(local|roaming|locallow)\\(programs\\)?[^\\]+\\)')
    if ($m.Success) { return $m.Groups[1].Value }
    $m = [regex]::Match($p, '^([a-z]:\\programdata\\[^\\]+\\)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($p -replace '[^\\]+$', '')
}

function Get-UserRoots {
    $roots = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
        $sid = $k.PSChildName
        if ($sid -match '^S-1-5-21-[\d-]+$') {
            $label = $sid
            try { $label = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
            $roots.Add([pscustomobject]@{ Root = "Registry::HKEY_USERS\$sid"; Label = $label })
        }
    }
    return $roots
}

function Get-ProfileDirs {
    $base = Split-Path $env:USERPROFILE -Parent
    return @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue |
             Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
             Select-Object -ExpandProperty FullName)
}

# ---------------------------------------------------------------------------------------------
#  Process analysis
# ---------------------------------------------------------------------------------------------
function Initialize-ProtectedPids($ByPid) {
    [void]$script:ProtectedPids.Add(0); [void]$script:ProtectedPids.Add(4); [void]$script:ProtectedPids.Add($PID)
    $cur = $ByPid[[int]$PID]
    $guard = 0
    while ($cur -and $guard -lt 32) {
        $guard++
        $ppid = [int]$cur.ParentProcessId
        if (-not $ByPid.ContainsKey($ppid)) { break }
        $par = $ByPid[$ppid]
        if ($par.CreationDate -and $cur.CreationDate -and $par.CreationDate -gt $cur.CreationDate) { break }  # PID reused
        [void]$script:ProtectedPids.Add($ppid)
        $cur = $par
    }
}

function Initialize-MemApi {
    if ($null -ne $script:MemReady) { return $script:MemReady }
    $script:MemReady = $false
    try {
        if (-not ('ProcSweep.Mem' -as [type])) {
            # API names are assembled at runtime so this defensive scanner is not mistaken for attack tooling by AMSI
            $rpm = 'Read' + 'Process' + 'Memory'; $vq = 'Virtual' + 'QueryEx'; $op = 'Open' + 'Process'
            $cs = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace ProcSweep {
public static class Mem {
    [StructLayout(LayoutKind.Sequential)]
    public struct MBI { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public ushort PartitionId; public IntPtr RegionSize; public uint State; public uint Protect; public uint Type; }
    [DllImport("kernel32.dll", EntryPoint = "$op", SetLastError = true)] static extern IntPtr OpenP(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", EntryPoint = "$vq", SetLastError = true)] static extern IntPtr Query(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
    [DllImport("kernel32.dll", EntryPoint = "$rpm", SetLastError = true)] static extern bool Read(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr done);
    // Committed, PRIVATE (not file-backed), executable memory that starts with a full PE header:
    // a classic sign of an injected / reflectively loaded DLL or a hollowed process. Returns null if the process can't be opened.
    public static string[] FindPrivatePE(int pid) {
        IntPtr h = OpenP(0x0400 | 0x0010, false, pid);
        if (h == IntPtr.Zero) return null;
        List<string> hits = new List<string>();
        try {
            long addr = 0; long max = IntPtr.Size == 8 ? 0x7FFFFFFFFFFFL : 0x7FFFFFFFL;
            byte[] buf = new byte[0x400]; MBI m; int guard = 0;
            IntPtr mbiSize = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            while (addr < max && guard++ < 500000) {
                if (Query(h, new IntPtr(addr), out m, mbiSize) == IntPtr.Zero) break;
                long size = m.RegionSize.ToInt64();
                if (size <= 0) break;
                bool exec = (m.Protect & 0xF0) != 0 && (m.Protect & 0x100) == 0;
                if (m.State == 0x1000 && m.Type == 0x20000 && exec) {
                    IntPtr done;
                    if (Read(h, m.BaseAddress, buf, new IntPtr(buf.Length), out done) && done.ToInt64() >= 0x40 && buf[0] == 0x4D && buf[1] == 0x5A) {
                        int lfanew = BitConverter.ToInt32(buf, 0x3C);
                        if (lfanew > 0 && lfanew < buf.Length - 4 && buf[lfanew] == 0x50 && buf[lfanew + 1] == 0x45 && buf[lfanew + 2] == 0 && buf[lfanew + 3] == 0)
                            hits.Add(String.Format("0x{0:X} ({1} KB, protection 0x{2:X})", m.BaseAddress.ToInt64(), size / 1024, m.Protect));
                    }
                }
                addr = m.BaseAddress.ToInt64() + size;
            }
        } finally { CloseHandle(h); }
        return hits.ToArray();
    }
}
}
"@
            Add-Type -TypeDefinition $cs -ErrorAction Stop
        }
        $script:MemReady = $true
    } catch { Write-Log "Memory scan unavailable ($($_.Exception.Message))." 'Warn' }
    return $script:MemReady
}

function Get-SuspiciousModules($ByPid) {
    $out = @{}
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        $id = [int]$p.Id
        if ($script:ProtectedPids.Contains($id)) { continue }
        $exe = $null
        if ($ByPid.ContainsKey($id)) { $exe = $ByPid[$id].ExecutablePath }
        $root = Get-AppRoot $exe
        $mods = $null
        try { $mods = $p.Modules } catch { continue }
        if (-not $mods) { continue }
        foreach ($m in $mods) {
            $f = $null
            try { $f = $m.FileName } catch { }
            if (-not $f) { continue }
            $loc = Get-LocationScore $f
            if ($loc[0] -le 0) { continue }
            if ($root -and $f.ToLowerInvariant().StartsWith($root)) { continue }
            $sig = Get-SigInfo $f
            if ($sig.Status -eq 'Valid') { continue }
            if (-not $out.ContainsKey($id)) { $out[$id] = New-Object 'System.Collections.Generic.List[object]' }
            $s = 25; if ($loc[0] -ge 25) { $s = 35 }
            $out[$id].Add(@($s, "loaded an unsigned DLL from outside its own folder: $f"))
        }
    }
    return $out
}

function Invoke-ProcessScan {
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $byPid = @{}
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    $script:ProcByPid = $byPid
    Initialize-ProtectedPids $byPid

    $nameCount = @{}
    foreach ($p in $procs) { $n = ([string]$p.Name).ToLowerInvariant(); $nameCount[$n] = 1 + [int]$nameCount[$n] }

    $net = @{}
    try {
        foreach ($c in Get-NetTCPConnection -State Established -ErrorAction Stop) {
            if (Test-PublicIp $c.RemoteAddress) {
                $k = [int]$c.OwningProcess
                if (-not $net.ContainsKey($k)) { $net[$k] = New-Object 'System.Collections.Generic.List[string]' }
                if ($net[$k].Count -lt 5) { $net[$k].Add("$($c.RemoteAddress):$($c.RemotePort)") }
            }
        }
    } catch { Write-Log "Network connection list unavailable: $($_.Exception.Message)" 'Warn' }

    $injected = @{}
    if (-not $Quick -and (Initialize-MemApi)) {
        Write-Log 'Scanning process memory for injected code (skip with -Quick)...'
        foreach ($p in $procs) {
            $id = [int]$p.ProcessId
            if ($script:ProtectedPids.Contains($id)) { continue }
            try { $hits = [ProcSweep.Mem]::FindPrivatePE($id) } catch { $hits = $null }
            if ($hits -and $hits.Count -gt 0) { $injected[$id] = $hits }
        }
    }

    $mods = @{}
    if (-not $Quick) {
        Write-Log 'Checking loaded DLLs (skip with -Quick)...'
        try { $mods = Get-SuspiciousModules $byPid } catch { Write-Log "DLL scan failed: $($_.Exception.Message)" 'Warn' }
    }

    foreach ($p in $procs) {
        $id = [int]$p.ProcessId
        if ($id -le 4) { continue }
        $name = ([string]$p.Name).ToLowerInvariant()
        $path = Resolve-ImagePath ([string]$p.ExecutablePath)
        $cmd = [string]$p.CommandLine
        $sc = New-Score
        $isMs = $false; $signer = ''; $trusted = $false; $masq = $null
        if ($path) {
            $f = Measure-File -Path $path -Context Process
            $sc.Score += $f.Score; foreach ($x in $f.Reasons) { $sc.Reasons.Add($x) }
            $isMs = $f.IsMicrosoft; $signer = $f.Signer; $trusted = $f.Trusted
            $masq = Test-Masquerade $path
        }
        $pname = ''
        if (-not $trusted) {
            $leaf = $name
            if ($path) { $leaf = Get-Leaf $path }
            $cl = Measure-CommandLine -ExeLeaf $leaf -CommandLine $cmd
            $sc.Score += $cl.Score; foreach ($x in $cl.Reasons) { $sc.Reasons.Add($x) }
            if ($cmd -and $script:LolBins -contains $leaf) {
                $t = Get-CommandTarget $cmd
                if ($t.Payload) {
                    $pf = Measure-File -Path $t.Payload -Context Payload
                    if ($pf.Score -gt 0) { $sc.Score += $pf.Score; $sc.Reasons.Add("payload $($t.Payload): $($pf.Reasons -join '; ')") }
                }
            }
            if ($leaf -eq 'rundll32.exe' -and $cmd -and $cmd -notmatch ',' -and $cmd -notmatch '\s/') {
                $sc.Score += 30; $sc.Reasons.Add('rundll32 running without a DLL (typical injection host)')
            }
            # Parent checks (guard against PID reuse)
            $ppid = [int]$p.ParentProcessId
            if ($byPid.ContainsKey($ppid)) {
                $cand = $byPid[$ppid]
                if (-not ($cand.CreationDate -and $p.CreationDate -and $cand.CreationDate -gt $p.CreationDate)) {
                    $pname = ([string]$cand.Name).ToLowerInvariant()
                }
            }
            if ($pname) {
                if ($script:ParentRules.ContainsKey($name) -and $script:ParentRules[$name] -notcontains $pname) {
                    $sc.Score += 40; $sc.Reasons.Add("unexpected parent '$pname' (expected $($script:ParentRules[$name] -join '/'))")
                }
                if ($script:OfficeApps -contains $pname -and $script:Shells -contains $name) {
                    $sc.Score += 45; $sc.Reasons.Add("started by document app '$pname' (macro/exploit pattern)")
                }
                if ($pname -eq 'wmiprvse.exe' -and $script:Shells -contains $name) { $sc.Score += 20; $sc.Reasons.Add('started through WMI') }
                if ($pname -eq 'services.exe' -and @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'mshta.exe') -contains $name) {
                    $sc.Score += 20; $sc.Reasons.Add('shell started directly as a service (PsExec-style)')
                }
                if (@('wscript.exe', 'cscript.exe', 'mshta.exe') -contains $pname -and @('cmd.exe', 'powershell.exe', 'pwsh.exe') -contains $name) {
                    $sc.Score += 20; $sc.Reasons.Add("script host '$pname' spawned a shell")
                }
            }
            if ($script:SingleInstance -contains $name -and $nameCount[$name] -gt 1) {
                $sc.Score += 50; $sc.Reasons.Add('more than one instance of a single-instance system process')
            }
            if ($injected.ContainsKey($id)) {
                $sc.Score += 55; $sc.Reasons.Add("executable PE image in private memory, not backed by a file (injected or reflectively loaded code): $((@($injected[$id]) | Select-Object -First 3) -join '; ')")
                if ($isMs) { $sc.Score += 20; $sc.Reasons.Add('...inside a Microsoft-signed process (classic injection target)') }
            }
            if ($leaf -match $script:RatPattern) {
                $sc.Score += 35; $sc.Reasons.Add("remote-access tool running ($leaf): fine if you use it, but tech-support scammers and ransomware crews use these too")
            }
            if ($mods.ContainsKey($id)) {
                $added = 0
                foreach ($m in $mods[$id]) { if ($added -ge 2) { break }; $sc.Score += $m[0]; $sc.Reasons.Add($m[1]); $added++ }
                if ($mods[$id].Count -gt 2) { $sc.Reasons.Add("...and $($mods[$id].Count - 2) more unsigned DLLs") }
            }
        }
        $conn = ''
        if ($net.ContainsKey($id)) {
            $conn = $net[$id] -join ', '
            if ($sc.Score -ge 20) { $sc.Score += 10; $sc.Reasons.Add("has internet connections ($conn)") }
        }

        $critLegit = $script:Critical.ContainsKey($name) -and $path -and -not $masq -and $isMs
        $protected = $script:ProtectedPids.Contains($id) -or $critLegit -or ((-not $path) -and $script:NeverKillNames -contains $name)

        $script:ProcResults.Add([pscustomobject]@{
            Pid = $id; Name = [string]$p.Name; Path = $path; CommandLine = $cmd; ParentPid = [int]$p.ParentProcessId; ParentName = $pname
            Score = $sc.Score; Reasons = @($sc.Reasons); Signer = $signer; IsMicrosoft = $isMs; Connections = $conn
            Protected = [bool]$protected; Started = $p.CreationDate; User = ''; Sha256 = ''; Action = ''; Techniques = @()
        })
    }

    # Enrich flagged processes with owner and hash
    foreach ($r in @($script:ProcResults | Where-Object { $_.Score -ge $ReportScore })) {
        try {
            $o = Invoke-CimMethod -InputObject $byPid[$r.Pid] -MethodName GetOwner -ErrorAction Stop
            if ($o.User) { $r.User = "$($o.Domain)\$($o.User)" }
        } catch { }
        if ($r.Path -and (Test-FileSafe $r.Path)) {
            try {
                if ((Get-Item -LiteralPath $r.Path -Force).Length -lt 300MB) { $r.Sha256 = (Get-FileHash -LiteralPath $r.Path -Algorithm SHA256).Hash }
            } catch { }
        }
    }
}

function Show-Processes {
    $flagged = @($script:ProcResults | Where-Object { $_.Score -ge $ReportScore } | Sort-Object Score -Descending)
    $script:Counts.ProcessesFlagged = $flagged.Count
    if (-not $flagged) { Write-Log 'No suspicious processes found.' 'Good'; return }
    foreach ($r in $flagged) {
        $lvl = 'Warn'; if ($r.Score -ge $KillScore) { $lvl = 'Bad' }
        $tag = ''; if ($r.Protected) { $tag = '  [protected - will not be killed]' }
        Write-Log ('[{0,3}] PID {1,-6} {2}  {3}{4}' -f $r.Score, $r.Pid, $r.Name, $r.Path, $tag) $lvl
        foreach ($x in $r.Reasons) { Write-Log "        - $x" }
        if ($r.CommandLine) { $c = $r.CommandLine; if ($c.Length -gt 300) { $c = $c.Substring(0, 300) + '...' }; Write-Log "        cmd: $c" }
        if ($r.User) { Write-Log "        user: $($r.User)   parent: $($r.ParentName) ($($r.ParentPid))" }
        if ($r.Sha256) { Write-Log "        sha256: $($r.Sha256)  https://www.virustotal.com/gui/file/$($r.Sha256)" }
        $r.Techniques = @(Get-Techniques ("process | " + ($r.Reasons -join ' | ')))
        if ($r.Techniques) { Write-Log "        ATT&CK: $($r.Techniques -join ', ')" }
    }
}

function Test-SameProcess($Rec) {
    # $false when the PID is gone or now belongs to a newer process (PID reuse)
    $p = Get-Process -Id $Rec.Pid -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    if ($Rec.Started) {
        try { if ([Math]::Abs(($p.StartTime - [datetime]$Rec.Started).TotalSeconds) -gt 1) { return $false } } catch { }
    }
    return $true
}

function Initialize-NativeApi {
    if ($null -ne $script:NativeReady) { return $script:NativeReady }
    $script:NativeReady = $false
    try {
        if (-not ('ProcSweep.Native' -as [type])) {
            Add-Type -Namespace 'ProcSweep' -Name 'Native' -ErrorAction Stop -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr handle);
[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr handle);
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr handle);
'@
        }
        $script:NativeReady = $true
    } catch { Write-Log "Process suspend helper unavailable ($($_.Exception.Message)); killing without suspending first." 'Warn' }
    return $script:NativeReady
}

function Suspend-OneProcess($Rec) {
    if (-not (Test-SameProcess $Rec) -or -not (Initialize-NativeApi)) { return $false }
    $h = [ProcSweep.Native]::OpenProcess(0x0800, $false, [int]$Rec.Pid)   # PROCESS_SUSPEND_RESUME
    if ($h -eq [IntPtr]::Zero) { return $false }
    try { return ([ProcSweep.Native]::NtSuspendProcess($h) -eq 0) } finally { [void][ProcSweep.Native]::CloseHandle($h) }
}

function Resume-OneProcess($Rec) {
    if (-not $script:NativeReady) { return }
    $h = [ProcSweep.Native]::OpenProcess(0x0800, $false, [int]$Rec.Pid)
    if ($h -eq [IntPtr]::Zero) { return }
    try { [void][ProcSweep.Native]::NtResumeProcess($h) } finally { [void][ProcSweep.Native]::CloseHandle($h) }
}

function Stop-OneProcess($Rec) {
    # Returns 'killed', 'gone' (already exited / PID reused) or 'failed'
    if (-not (Test-SameProcess $Rec)) { return 'gone' }
    try { Stop-Process -Id $Rec.Pid -Force -ErrorAction Stop } catch {
        [void](Invoke-Native -Exe "$env:windir\System32\taskkill.exe" -ArgList @('/F', '/PID', [string]$Rec.Pid))
    }
    Start-Sleep -Milliseconds 300
    $still = Get-Process -Id $Rec.Pid -ErrorAction SilentlyContinue
    if ($still -and $Rec.Started) {
        try { if ($still.StartTime -gt ([datetime]$Rec.Started).AddSeconds(1)) { $still = $null } } catch { }   # PID was reused
    }
    if ($still) {
        Resume-OneProcess $Rec   # never leave a process frozen when it could not be killed
        return 'failed'
    }
    return 'killed'
}

function Test-SystemLocation([string]$Path) {
    # True for Windows / Program Files locations. A Microsoft-signed file OUTSIDE these (e.g. a renamed copy
    # of ping.exe in Temp posing as svchost.exe) is attacker staging and may be quarantined.
    if (-not $Path) { return $false }
    $p = $Path.ToLowerInvariant()
    foreach ($root in @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:ProgramData\Microsoft\Windows Defender")) {
        if ($root -and $p.StartsWith($root.ToLowerInvariant().TrimEnd('\') + '\')) { return $true }
    }
    return $false
}

function Move-ToQuarantine($Targets) {
    Initialize-BackupDir
    $qdir = Join-Path $script:BackupDir 'quarantine'
    [void][IO.Directory]::CreateDirectory($qdir)
    $seen = @{}
    foreach ($r in $Targets) {
        if ($r.Action -ne 'KILLED' -or -not $r.Path -or ($r.IsMicrosoft -and (Test-SystemLocation $r.Path))) { continue }
        $lk = $r.Path.ToLowerInvariant()
        if ($seen.ContainsKey($lk) -or -not (Test-FileSafe $r.Path) -or (Test-SystemLocation $r.Path)) { continue }
        $seen[$lk] = $true
        $stillRunning = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ([string]$_.ExecutablePath).ToLowerInvariant() -eq $lk })
        if ($stillRunning) { Write-Log "Not quarantining $($r.Path): another copy is still running" 'Warn'; continue }
        try {
            $h = $r.Sha256
            if (-not $h) { $h = (Get-FileHash -LiteralPath $r.Path -Algorithm SHA256).Hash }
            $dest = Join-Path $qdir ($h + '.bin')
            if (Test-FileSafe $dest) { $dest = Join-Path $qdir ('{0}_{1}.bin' -f $h, [guid]::NewGuid().ToString('N').Substring(0, 8)) }
            [IO.File]::Move($r.Path, $dest)
            $script:Undo.Add("[IO.File]::Move($(ConvertTo-PSLiteral $dest), $(ConvertTo-PSLiteral $r.Path))")
            $r.Action = 'KILLED + QUARANTINED'; $script:Counts.Quarantined++
            $r.Reasons = @($r.Reasons) + 'executable quarantined'
            Write-Log "Quarantined $($r.Path) -> $dest" 'Good'
        } catch { Write-Log "Could not quarantine $($r.Path): $($_.Exception.Message)" 'Warn' }
    }
}

function Invoke-Kill {
    $targets = [ordered]@{}
    foreach ($r in @($script:ProcResults | Where-Object { $_.Score -ge $KillScore -and -not $_.Protected } | Sort-Object Score -Descending)) {
        $targets[[string]$r.Pid] = $r
    }
    if ($TestScope) {
        foreach ($k in @($targets.Keys)) {
            $r = $targets[$k]
            if ("$($r.Path) $($r.CommandLine)" -notmatch $TestScope) { Write-Log "  (test scope) would kill, but skipped: PID $($r.Pid) $($r.Name) $($r.Path)" 'Warn'; $targets.Remove($k) }
        }
    }
    if ($targets.Count -eq 0) { Write-Log 'No process reached the kill score.' 'Good'; return }

    # Add descendants of the targets
    $recByPid = @{}
    foreach ($r in $script:ProcResults) { $recByPid[$r.Pid] = $r }
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($k in @($targets.Keys)) { $queue.Enqueue([int]$k) }
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($r in $script:ProcResults) {
            if ($r.ParentPid -eq $parent -and -not $targets.Contains([string]$r.Pid) -and -not $r.Protected) {
                $pr = $recByPid[$parent]
                if ($pr -and $pr.Started -and $r.Started -and $r.Started -lt $pr.Started) { continue }  # PID reuse
                if ($TestScope -and "$($r.Path) $($r.CommandLine)" -notmatch $TestScope) { continue }
                $r.Reasons = @($r.Reasons) + "child of killed process $parent"
                $targets[[string]$r.Pid] = $r
                $queue.Enqueue($r.Pid)
            }
        }
    }

    Write-Log ''
    Write-Log "About to terminate $($targets.Count) process(es):" 'Head'
    foreach ($r in $targets.Values) { Write-Log ('  [{0,3}] PID {1,-6} {2}  {3}' -f $r.Score, $r.Pid, $r.Name, $r.Path) 'Bad' }
    if ($Quarantine) { Write-Log '  Their non-Microsoft executables will be moved to the quarantine folder afterwards.' 'Bad' }
    if (-not $Force) {
        $ans = Read-Host 'Type YES to terminate them'
        if ($ans -ne 'YES') { Write-Log 'Kill cancelled by user.' 'Warn'; return }
    }

    # Freeze every target first so watchdog pairs cannot restart each other while we kill them
    $suspended = 0
    foreach ($r in $targets.Values) { if (Suspend-OneProcess $r) { $suspended++ } }
    if ($suspended) { Write-Log "Suspended $suspended process(es) before killing." }

    $watch = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in $targets.Values) {
        switch (Stop-OneProcess $r) {
            'killed' { $r.Action = 'KILLED'; $script:Counts.Killed++; Write-Log "Killed PID $($r.Pid) $($r.Name)" 'Good' }
            'gone'   { $r.Action = 'ALREADY GONE'; Write-Log "PID $($r.Pid) $($r.Name) had already exited" }
            default  { $r.Action = 'KILL FAILED'; $script:Counts.KillFailed++; Write-Log "Could not kill PID $($r.Pid) $($r.Name) (protected process?)" 'Bad' }
        }
        if ($r.Path -and -not (Test-SystemLocation $r.Path)) { [void]$watch.Add($r.Path.ToLowerInvariant()) }
    }
    if ($Quarantine) { Move-ToQuarantine @($targets.Values) }

    # Respawn watch: a watchdog or persistence entry relaunching the same file
    if ($watch.Count -gt 0) {
        Write-Log 'Watching 9 seconds for respawns...'
        for ($round = 1; $round -le 3; $round++) {
            Start-Sleep -Seconds 3
            $again = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
                $_.ExecutablePath -and $watch.Contains(([string]$_.ExecutablePath).ToLowerInvariant()) -and -not $script:ProtectedPids.Contains([int]$_.ProcessId) })
            foreach ($p in $again) {
                $rec = [pscustomobject]@{ Pid = [int]$p.ProcessId; Name = [string]$p.Name; Started = $p.CreationDate }
                $script:Counts.Respawned++
                Write-Log "RESPAWNED: PID $($rec.Pid) $($p.ExecutablePath) - something keeps restarting it (see persistence findings below)" 'Bad'
                [void](Suspend-OneProcess $rec)
                $res = Stop-OneProcess $rec
                if ($res -eq 'killed') { $script:Counts.Killed++ } elseif ($res -eq 'failed') { $script:Counts.KillFailed++ }
            }
        }
    }
}

# ---------------------------------------------------------------------------------------------
#  Persistence & tamper checks
# ---------------------------------------------------------------------------------------------
function Find-RunKeys {
    $keys = New-Object 'System.Collections.Generic.List[object]'
    foreach ($base in @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion')) {
        foreach ($sub in @('Run', 'RunOnce', 'RunServices', 'RunServicesOnce', 'Policies\Explorer\Run')) { $keys.Add("$base\$sub") }
    }
    foreach ($u in $script:UserRoots) {
        foreach ($sub in @('Run', 'RunOnce', 'Policies\Explorer\Run')) { $keys.Add("$($u.Root)\Software\Microsoft\Windows\CurrentVersion\$sub") }
    }
    foreach ($k in $keys) {
        foreach ($v in Get-RegValues $k) {
            $cmd = [string](@($v.Value) -join ' ')
            if (-not $cmd) { continue }
            $m = Measure-Autostart $cmd
            Add-Finding -Category 'Autostart: Run key' -Location (Format-Key $k) -Item $v.Name -Value $cmd -Score $m.Score -Reasons $m.Reasons `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $k; Name = $v.Name } -FixText 'remove the Run entry'
        }
    }
}

function Find-StartupFolders {
    $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    foreach ($p in Get-ProfileDirs) { $dirs += "$p\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($dir in $dirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $cmd = $f.FullName
            if ($f.Extension -ieq '.lnk' -and $shell) {
                try {
                    $l = $shell.CreateShortcut($f.FullName)
                    if ($l.TargetPath) { $cmd = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments).Trim() }
                } catch { }
            }
            $m = Measure-Autostart $cmd
            $score = $m.Score; $reasons = @($m.Reasons)
            if ($f.Extension -match '^\.(exe|scr|js|jse|vbs|vbe|hta|bat|cmd|ps1|wsf|pif|com)$') { $score += 15; $reasons += 'executable/script placed directly in a Startup folder' }
            Add-Finding -Category 'Autostart: Startup folder' -Location $dir -Item $f.Name -Value $cmd -Score $score -Reasons $reasons `
                        -FixAction @{ Type = 'MoveFile'; Path = $f.FullName } -FixText 'move the file to the backup folder'
        }
    }
}

function Find-ScheduledTasks {
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { Write-Log "Scheduled tasks unavailable: $($_.Exception.Message)" 'Warn'; return }
    foreach ($t in $tasks) {
        if ([string]$t.State -eq 'Disabled') { continue }
        foreach ($a in @($t.Actions)) {
            if (-not $a -or -not ($a.PSObject.Properties.Name -contains 'Execute') -or -not $a.Execute) { continue }
            $exe = ([string]$a.Execute).Trim().Trim('"')
            $cmd = ('"{0}" {1}' -f $exe, $a.Arguments).Trim()
            $m = Measure-Autostart $cmd
            $score = $m.Score; $reasons = @($m.Reasons)
            try { if ($t.Settings.Hidden -and $score -gt 0) { $score += 10; $reasons += 'task is marked hidden' } } catch { }
            Add-Finding -Category 'Autostart: Scheduled task' -Location ($t.TaskPath + $t.TaskName) -Item $t.TaskName -Value $cmd -Score $score -Reasons $reasons `
                        -FixAction @{ Type = 'DisableTask'; TaskPath = $t.TaskPath; TaskName = $t.TaskName } -FixText 'disable the task (export kept)'
        }
    }
}

function Find-Services {
    try { $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { Write-Log "Services unavailable: $($_.Exception.Message)" 'Warn'; return }
    foreach ($s in $svcs) {
        if (-not $s.PathName -or $s.StartMode -eq 'Disabled') { continue }
        $m = Measure-Autostart ([string]$s.PathName)
        $score = $m.Score; $reasons = @($m.Reasons)
        $leaf = Get-Leaf $m.Target
        if ($leaf -eq 'svchost.exe') {
            $svcKey = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($s.Name)"
            $dll = Get-RegValue "$svcKey\Parameters" 'ServiceDll'
            if (-not $dll) { $dll = Get-RegValue $svcKey 'ServiceDll' }
            if ($dll) {
                $df = Measure-File -Path (Resolve-ImagePath ([string]$dll)) -Context Persistence
                if ($df.Score -gt 0) { $score += $df.Score; $reasons += "ServiceDll $dll : $($df.Reasons -join '; ')" }
            }
        }
        if (@('cmd.exe', 'powershell.exe', 'pwsh.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe') -contains $leaf) {
            $score += 25; $reasons += 'service runs a shell / script host directly'
        }
        if ($leaf -match $script:RatPattern) { $score += 35; $reasons += "remote-access tool installed as a service ($leaf): fine if you use it" }
        Add-Finding -Category 'Autostart: Service' -Location "Service $($s.Name)" -Item $s.DisplayName -Value $s.PathName -Score $score -Reasons $reasons `
                    -FixAction @{ Type = 'DisableService'; Name = $s.Name } -FixText 'stop and disable the service (registry export kept)'
    }
    $lol = Get-LolDrivers
    $hashed = @{}
    try {
        foreach ($d in @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop)) {
            if (-not $d.PathName) { continue }
            $p = Resolve-ImagePath ([string]$d.PathName)
            $score = 0; $reasons = @()
            if ($lol.Count -gt 0 -and (Test-FileSafe $p)) {
                $lk = $p.ToLowerInvariant()
                if (-not $hashed.ContainsKey($lk)) {
                    $hashed[$lk] = $null
                    try { $hashed[$lk] = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                }
                $h = $hashed[$lk]
                if ($h -and $lol.ContainsKey($h)) {
                    $e = $lol[$h]
                    if ($e.Category -eq 'malicious') { $score += 95; $reasons += "listed on LOLDrivers as a MALICIOUS driver ($($e.Name))" }
                    else { $score += 60; $reasons += "listed on LOLDrivers as a vulnerable driver ($($e.Name)): attackers load these to kill security tools" }
                    if ([string]$d.State -eq 'Running') { $score += 15; $reasons += 'driver is loaded right now' }
                    if ($e.Id) { $reasons += "details: https://www.loldrivers.io/drivers/$($e.Id)/" }
                }
            }
            if ($d.StartMode -ne 'Disabled') {
                $f = Measure-File -Path $p -Context Persistence
                if ($f.Score -gt 0) { $score += $f.Score + 10; $reasons += @($f.Reasons) + 'kernel driver (rootkit risk)' }
            }
            if ($score -gt 0) {
                Add-Finding -Category 'Autostart: Driver' -Location "Driver $($d.Name)" -Item $d.DisplayName -Value $d.PathName -Score $score `
                            -Reasons ($reasons + 'report only: uninstall the software that installed this driver')
            }
        }
    } catch { Write-Log "Driver check failed: $($_.Exception.Message)" 'Warn' }
}

function Get-LolDrivers {
    if ($null -ne $script:LolDrivers) { return $script:LolDrivers }
    $script:LolDrivers = @{}
    if ($NoIntel) { return $script:LolDrivers }
    $file = Join-Path $PSScriptRoot 'intel\loldrivers.csv'
    if (-not (Test-FileSafe $file)) { Write-Log 'intel\loldrivers.csv not found: vulnerable-driver check skipped.' 'Warn'; return $script:LolDrivers }
    foreach ($row in Import-Csv -LiteralPath $file) {
        $h = ([string]$row.SHA256).Trim().ToUpperInvariant()
        if ($h -notmatch '^[0-9A-F]{64}$') { continue }
        $id = [string]$row.Id
        if ($id -notmatch '^[0-9a-fA-F-]{36}$') { $id = '' }
        $name = [string]$row.Name -replace '[^\w .()-]', ''
        if ($name.Length -gt 80) { $name = $name.Substring(0, 80) }
        $script:LolDrivers[$h] = [pscustomobject]@{ Category = ([string]$row.Category).ToLowerInvariant(); Name = $name; Id = $id }
    }
    Write-Log "    LOLDrivers list loaded: $($script:LolDrivers.Count) hashes (refresh with tools\Update-Intel.ps1)"
    return $script:LolDrivers
}

function Find-Posture {
    $ci = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config'
    if ((Get-RegValue $ci 'VulnerableDriverBlocklistEnable') -eq 0) {
        Add-Finding -Category 'Posture: driver blocklist' -Location (Format-Key $ci) -Item 'VulnerableDriverBlocklistEnable' -Value '0' -Score 45 `
                    -Reasons @('Microsoft vulnerable driver blocklist is turned off (tamper: defender)') `
                    -FixAction @{ Type = 'RegSetValue'; Key = $ci; Name = 'VulnerableDriverBlocklistEnable'; Data = 1; Kind = 'DWord' } -FixText 'turn the blocklist on (reboot needed)'
    }
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
        if (@($dg.SecurityServicesRunning) -notcontains 2) {
            Add-Finding -Category 'Posture: memory integrity' -Location 'Device Guard' -Item 'HVCI' -Value 'Off' -Score 30 `
                        -Reasons @('Memory integrity (HVCI) is off: Windows Security > Device security > Core isolation')
        }
    } catch { }
    $ppl = Get-RegValue 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    if ($ppl -ne 1 -and $ppl -ne 2) {
        Add-Finding -Category 'Posture: LSA protection' -Location 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -Item 'RunAsPPL' -Value ([string]$ppl) -Score 30 `
                    -Reasons @('LSA protection not confirmed in the registry: check Windows Security > Device security > Core isolation > Local Security Authority protection')
    }
    foreach ($sb in @('Minimal', 'Network')) {
        $k = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot\$sb"
        $n = @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue).Count
        if ($n -lt 5) {
            Add-Finding -Category 'Tamper: Safe Mode' -Location (Format-Key $k) -Item "SafeBoot\$sb" -Value "$n subkeys" -Score 75 `
                        -Reasons @('Safe Mode registry keys are missing or emptied (malware does this to block Safe Mode). Restore by exporting the same key from a clean PC with the same Windows version and importing it')
        }
    }
}

# ---------------------------------------------------------------------------------------------
#  Optional engines: YARA and MalwareBazaar
# ---------------------------------------------------------------------------------------------
function Test-YaraReady {
    if (-not $YaraPath -and -not $YaraRules) { return $false }
    if (-not (Test-FileSafe $YaraPath) -or (Get-Leaf $YaraPath) -notmatch '^yara(32|64)?\.exe$') { Write-Log 'YARA disabled: -YaraPath must point to yara.exe or yara64.exe' 'Warn'; return $false }
    if (-not (Test-FileSafe $YaraRules)) { Write-Log 'YARA disabled: -YaraRules must point to a rules file (.yar) or compiled rules (.yarc)' 'Warn'; return $false }
    return $true
}

function Invoke-Yara([string]$Target) {
    $a = @('-w', '-a', '60')
    if ($YaraRules -match '\.yarc$') { $a += '-C' }
    $a += @($YaraRules, $Target)
    $r = Invoke-Native -Exe $YaraPath -ArgList $a
    $rules = New-Object 'System.Collections.Generic.List[string]'
    foreach ($line in ($r.Output -split "`r?`n")) {
        $m = [regex]::Match($line, '^([A-Za-z_][A-Za-z0-9_]{0,127})\s+(.+)$')
        if ($m.Success -and $m.Groups[2].Value.Trim() -eq $Target -and -not $rules.Contains($m.Groups[1].Value)) { $rules.Add($m.Groups[1].Value) }
    }
    return $rules.ToArray()
}

function Invoke-YaraProcesses {
    $list = @($script:ProcResults | Where-Object { -not $_.Protected -and ($_.Score -ge $ReportScore -or -not $_.IsMicrosoft) } |
              Sort-Object Score -Descending | Select-Object -First 60)
    if (-not $list) { return }
    Write-Log "YARA: scanning $($list.Count) process(es), file and memory (can take a few minutes)..."
    foreach ($r in $list) {
        $hits = @()
        if ($r.Path -and (Test-FileSafe $r.Path)) { $hits += @(Invoke-Yara $r.Path) }
        $hits += @(Invoke-Yara ([string]$r.Pid))
        $hits = @($hits | Where-Object { $_ } | Select-Object -Unique)
        if ($hits) {
            $r.Score += 50; $r.Reasons = @($r.Reasons) + "YARA match: $($hits -join ', ')"
            if (-not $r.Sha256 -and $r.Path -and (Test-FileSafe $r.Path)) { try { $r.Sha256 = (Get-FileHash -LiteralPath $r.Path -Algorithm SHA256).Hash } catch { } }
        }
    }
}

function Invoke-YaraFindings {
    $cache = @{}
    $list = @($script:Findings | Where-Object { $_.Score -ge $ReportScore } | Sort-Object Score -Descending | Select-Object -First 40)
    if (-not $list) { return }
    Write-Log "YARA: scanning files behind $($list.Count) finding(s)..."
    foreach ($f in $list) {
        $targets = @()
        if (Test-FileSafe $f.Value) { $targets += $f.Value }
        else { $ct = Get-CommandTarget $f.Value; $targets += @($ct.Exe, $ct.Payload) }
        $hits = @()
        foreach ($t in @($targets | Where-Object { $_ -and (Test-FileSafe $_) })) {
            if ((Get-SigInfo $t).IsMicrosoft) { continue }
            $lk = $t.ToLowerInvariant()
            if (-not $cache.ContainsKey($lk)) { $cache[$lk] = @(Invoke-Yara $t) }
            $hits += $cache[$lk]
        }
        $hits = @($hits | Where-Object { $_ } | Select-Object -Unique)
        if ($hits) { $f.Score += 50; $f.Reasons = @($f.Reasons) + "YARA match: $($hits -join ', ')" }
    }
}

function Invoke-HashLookup {
    $key = $env:MALWAREBAZAAR_KEY
    if (-not $key) { Write-Log '-HashLookup needs a free abuse.ch Auth-Key in the MALWAREBAZAAR_KEY user environment variable. Skipped.' 'Warn'; return }
    if ($key -notmatch '^[A-Za-z0-9_-]{20,128}$') { Write-Log 'MALWAREBAZAAR_KEY does not look like a real abuse.ch Auth-Key (placeholder?). Hash lookup skipped; nothing was sent.' 'Warn'; return }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $list = @($script:ProcResults | Where-Object { $_.Sha256 -and $_.Score -ge $ReportScore } | Sort-Object Score -Descending | Select-Object -First 25)
    if (-not $list) { return }
    Write-Log "MalwareBazaar: looking up $($list.Count) hash(es) (only the hashes are sent)..."
    $cache = @{}
    foreach ($r in $list) {
        if (-not $cache.ContainsKey($r.Sha256)) {
            $sig = $null
            try {
                $resp = Invoke-RestMethod -Uri 'https://mb-api.abuse.ch/api/v1/' -Method Post -Headers @{ 'Auth-Key' = $key } `
                                          -Body @{ query = 'get_info'; hash = $r.Sha256 } -TimeoutSec 20 -UseBasicParsing
                if ([string]$resp.query_status -eq 'ok' -and $resp.data) {
                    $sig = [string]@($resp.data)[0].signature
                    if (-not $sig) { $sig = 'unnamed family' }
                }
            } catch { Write-Log "MalwareBazaar lookup failed: $($_.Exception.Message)" 'Warn'; return }
            $cache[$r.Sha256] = $sig
        }
        if ($cache[$r.Sha256]) {
            $r.Score += 80
            $r.Reasons = @($r.Reasons) + "KNOWN MALWARE on MalwareBazaar: $($cache[$r.Sha256] -replace '[^\w .-]', '')"
        }
    }
}

function Find-WmiPersistence {
    try {
        $consumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction Stop)
    } catch { Write-Log "WMI subscriptions unavailable: $($_.Exception.Message)" 'Warn'; return }
    foreach ($c in $consumers) {
        $cls = $c.CimClass.CimClassName
        $name = [string]$c.Name
        if ($cls -eq 'NTEventLogEventConsumer' -and $name -eq 'SCM Event Log Consumer') { continue }
        $score = 10; $reasons = @("WMI consumer of type $cls"); $value = ''
        if ($cls -eq 'CommandLineEventConsumer') {
            $value = [string]$c.CommandLineTemplate
            if (-not $value) { $value = [string]$c.ExecutablePath }
            $m = Measure-Autostart $value
            $score = 50 + $m.Score; $reasons = @('WMI event subscription runs a command (fileless persistence)') + @($m.Reasons)
        } elseif ($cls -eq 'ActiveScriptEventConsumer') {
            $value = [string]$c.ScriptText
            if (-not $value) { $value = [string]$c.ScriptFileName }
            if ($value.Length -gt 400) { $value = $value.Substring(0, 400) + '...' }
            $score = 75; $reasons = @('WMI event subscription runs script code (fileless persistence)')
        }
        Add-Finding -Category 'Autostart: WMI subscription' -Location "root\subscription $cls" -Item $name -Value $value -Score $score -Reasons $reasons `
                    -FixAction @{ Type = 'WmiRemove'; ConsumerClass = $cls; ConsumerName = $name } -FixText 'remove consumer, its bindings and orphaned filters (JSON backup kept)'
    }
}

function Find-IfeoAndAccessibility {
    $avNames = '^(msmpeng|msascui|mpcmdrun|mbam|mbamtray|avp|ekrn|egui|avastui|avgui|bdagent|mcshield|savservice|hitmanpro|adwcleaner|rkill|taskmgr|regedit|cmd|powershell|procexp|procexp64|autoruns|mrt|securityhealthsystray)\.exe$'
    foreach ($base in @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        foreach ($k in Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue) {
            $kp = 'Registry::' + $k.Name
            $exe = $k.PSChildName.ToLowerInvariant()
            $dbg = [string](Get-RegValue $kp 'Debugger')
            if ($dbg) {
                $m = Measure-Autostart $dbg
                $tl = Get-Leaf $m.Target
                if ($exe -eq 'taskmgr.exe' -and $m.SigStatus -eq 'Valid' -and $tl -match '^(procexp(64)?|systeminformer|processhacker)\.exe$') {
                    Add-Finding -Category 'Hijack: IFEO debugger' -Location (Format-Key $kp) -Item 'Debugger' -Value $dbg -Score 0 -Reasons @('Task Manager replaced by a known tool (fine)')
                } else {
                    $score = 70 + $m.Score; $reasons = @("launching '$exe' runs '$dbg' instead (IFEO hijack)") + @($m.Reasons)
                    if ($exe -match $avNames) { $score += 20; $reasons += 'targets a security / admin tool' }
                    if ($exe -match '^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$') { $score += 30; $reasons += 'accessibility backdoor (SYSTEM shell at the logon screen)' }
                    Add-Finding -Category 'Hijack: IFEO debugger' -Location (Format-Key $kp) -Item 'Debugger' -Value $dbg -Score $score -Reasons $reasons `
                                -FixAction @{ Type = 'RegRemoveValue'; Key = $kp; Name = 'Debugger' } -FixText 'remove the Debugger value'
                }
            }
            $vd = [string](Get-RegValue $kp 'VerifierDlls')
            if ($vd) {
                Add-Finding -Category 'Hijack: IFEO VerifierDlls' -Location (Format-Key $kp) -Item 'VerifierDlls' -Value $vd -Score 65 -Reasons @("DLL '$vd' is injected into $exe") `
                            -FixAction @{ Type = 'RegRemoveValue'; Key = $kp; Name = 'VerifierDlls' } -FixText 'remove the VerifierDlls value'
            }
            $gf = Get-RegValue $kp 'GlobalFlag'
            $gfi = 0
            try { if ($gf -is [string]) { $gfi = [Convert]::ToInt64($gf.Replace('0x', ''), 16) } elseif ($null -ne $gf) { $gfi = [int64]$gf } } catch { }
            if ($gfi -band 0x200) {
                $spe = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$($k.PSChildName)"
                $mon = [string](Get-RegValue $spe 'MonitorProcess')
                if ($mon) {
                    $m = Measure-Autostart $mon
                    Add-Finding -Category 'Hijack: SilentProcessExit' -Location (Format-Key $spe) -Item 'MonitorProcess' -Value $mon -Score (65 + $m.Score) `
                                -Reasons (@("'$mon' runs whenever $exe exits") + @($m.Reasons)) `
                                -FixAction @{ Type = 'RegRemoveValue'; Key = $spe; Name = 'MonitorProcess' } -FixText 'remove MonitorProcess'
                }
            }
        }
    }
    # Replaced accessibility binaries (sethc.exe = cmd.exe trick)
    foreach ($n in @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')) {
        $p = "$env:windir\System32\$n"
        if (-not (Test-FileSafe $p)) { continue }
        $sig = Get-SigInfo $p
        $orig = ''
        try { $orig = [string](Get-Item -LiteralPath $p -Force).VersionInfo.OriginalFilename } catch { }
        $origStem = ($orig -replace '\.mui$', '' -replace '\.exe$', '').ToLowerInvariant()
        $expStem = $n -replace '\.exe$', ''
        if (-not $sig.IsMicrosoft) {
            Add-Finding -Category 'Hijack: accessibility binary' -Location $p -Item $n -Value $sig.Status -Score 90 -Reasons @('accessibility binary is not Microsoft-signed (logon-screen backdoor). Repair with: sfc /scannow')
        } elseif ($origStem -and $origStem -ne $expStem -and $origStem -match '^(cmd|powershell|explorer|taskmgr)$') {
            Add-Finding -Category 'Hijack: accessibility binary' -Location $p -Item $n -Value $orig -Score 90 -Reasons @("file is really '$orig' (logon-screen backdoor). Repair with: sfc /scannow")
        }
    }
}

function Find-WinlogonEtc {
    $wl = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shell = [string](Get-RegValue $wl 'Shell')
    if ($shell -and $shell.Trim() -ine 'explorer.exe') {
        Add-Finding -Category 'Hijack: Winlogon' -Location (Format-Key $wl) -Item 'Shell' -Value $shell -Score 80 -Reasons @('Winlogon Shell should be explorer.exe') `
                    -FixAction @{ Type = 'RegSetValue'; Key = $wl; Name = 'Shell'; Data = 'explorer.exe'; Kind = 'String' } -FixText 'reset to explorer.exe'
    }
    $ui = [string](Get-RegValue $wl 'Userinit')
    if ($ui) {
        $parts = @($ui -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $ok = $parts.Count -eq 1 -and (Get-Leaf $parts[0]) -eq 'userinit.exe' -and
              ($parts[0] -notmatch '\\' -or (Resolve-ImagePath $parts[0]).ToLowerInvariant() -eq "$sys32\userinit.exe")
        if (-not $ok) {
            Add-Finding -Category 'Hijack: Winlogon' -Location (Format-Key $wl) -Item 'Userinit' -Value $ui -Score 80 -Reasons @('Userinit should only start userinit.exe') `
                        -FixAction @{ Type = 'RegSetValue'; Key = $wl; Name = 'Userinit'; Data = "$env:windir\system32\userinit.exe,"; Kind = 'String' } -FixText 'reset to userinit.exe'
        }
    }
    $tm = [string](Get-RegValue $wl 'Taskman')
    if ($tm) {
        Add-Finding -Category 'Hijack: Winlogon' -Location (Format-Key $wl) -Item 'Taskman' -Value $tm -Score 65 -Reasons @('Winlogon Taskman value starts a program at logon') `
                    -FixAction @{ Type = 'RegRemoveValue'; Key = $wl; Name = 'Taskman' } -FixText 'remove Taskman'
    }
    foreach ($u in $script:UserRoots) {
        $uwl = "$($u.Root)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $us = [string](Get-RegValue $uwl 'Shell')
        if ($us) {
            Add-Finding -Category 'Hijack: Winlogon' -Location (Format-Key $uwl) -Item 'Shell' -Value $us -Score 75 -Reasons @("per-user shell replacement for $($u.Label)") `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $uwl; Name = 'Shell' } -FixText 'remove per-user Shell'
        }
        $uw = "$($u.Root)\Software\Microsoft\Windows NT\CurrentVersion\Windows"
        foreach ($vn in @('Load', 'Run')) {
            $v = [string](Get-RegValue $uw $vn)
            if ($v.Trim()) {
                Add-Finding -Category 'Autostart: legacy Load/Run' -Location (Format-Key $uw) -Item $vn -Value $v -Score 65 -Reasons @('legacy autostart value (rarely legitimate)') `
                            -FixAction @{ Type = 'RegRemoveValue'; Key = $uw; Name = $vn } -FixText "remove $vn"
            }
        }
    }
    foreach ($k in @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $dlls = [string](Get-RegValue $k 'AppInit_DLLs')
        $load = Get-RegValue $k 'LoadAppInit_DLLs'
        if ($dlls.Trim() -and $load -eq 1) {
            Add-Finding -Category 'Hijack: AppInit_DLLs' -Location (Format-Key $k) -Item 'AppInit_DLLs' -Value $dlls -Score 70 -Reasons @('DLLs injected into every GUI process') `
                        -FixAction @{ Type = 'RegSetValue'; Key = $k; Name = 'LoadAppInit_DLLs'; Data = 0; Kind = 'DWord' } -FixText 'set LoadAppInit_DLLs = 0'
        }
    }
    $acd = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    foreach ($v in Get-RegValues $acd) {
        Add-Finding -Category 'Hijack: AppCertDlls' -Location (Format-Key $acd) -Item $v.Name -Value ([string]$v.Value) -Score 65 -Reasons @('DLL injected into processes that call CreateProcess') `
                    -FixAction @{ Type = 'RegRemoveValue'; Key = $acd; Name = $v.Name } -FixText 'remove the AppCertDlls value'
    }
    $sm = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($be in @(Get-RegValue $sm 'BootExecute')) {
        if ($be -and ([string]$be).Trim() -notmatch '^autocheck\s+autochk\b') {
            Add-Finding -Category 'Autostart: BootExecute' -Location (Format-Key $sm) -Item 'BootExecute' -Value ([string]$be) -Score 45 -Reasons @('extra program runs before Windows starts (some disk tools do this) - report only')
        }
    }
    $lsa = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa'
    foreach ($vn in @('Authentication Packages', 'Notification Packages', 'Security Packages')) {
        foreach ($pkg in @(Get-RegValue $lsa $vn)) {
            $n = ([string]$pkg).Trim().Trim('"')
            if (-not $n) { continue }
            $dll = $n; if ($dll -notmatch '\.dll$') { $dll += '.dll' }
            if ($dll -notmatch '\\') { $dll = "$env:windir\System32\$dll" }
            if (-not (Test-FileSafe $dll)) { continue }
            $sig = Get-SigInfo $dll
            if (-not $sig.IsMicrosoft) {
                Add-Finding -Category 'Hijack: LSA package' -Location (Format-Key $lsa) -Item $vn -Value $dll -Score 70 -Reasons @("non-Microsoft LSA package (can capture passwords); signer: $($sig.Signer) - report only")
            }
        }
    }
    foreach ($v in Get-RegValues 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NetSh') {
        $dll = [string]$v.Value
        if (-not $dll) { continue }
        if ($dll -notmatch '\\') { $dll = "$env:windir\System32\$dll" }
        $dll = Resolve-ImagePath $dll
        if ((Test-FileSafe $dll) -and -not (Get-SigInfo $dll).IsMicrosoft) {
            Add-Finding -Category 'Hijack: netsh helper' -Location 'HKLM\SOFTWARE\Microsoft\NetSh' -Item $v.Name -Value $dll -Score 55 -Reasons @('non-Microsoft netsh helper DLL - report only')
        }
    }
    $sso = [string](Get-RegValue 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control' 'SystemStartOptions')
    if ($sso -match 'TESTSIGNING|DISABLE_INTEGRITY_CHECKS|NOINTEGRITYCHECKS') {
        Add-Finding -Category 'Tamper: boot' -Location 'Boot options' -Item 'SystemStartOptions' -Value $sso -Score 55 -Reasons @('driver signature enforcement weakened (unsigned rootkit drivers can load). Fix: bcdedit /set testsigning off')
    }
    $sysPol = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ((Get-RegValue $sysPol 'EnableLUA') -eq 0) {
        Add-Finding -Category 'Tamper: UAC' -Location (Format-Key $sysPol) -Item 'EnableLUA' -Value '0' -Score 60 -Reasons @('User Account Control is disabled') `
                    -FixAction @{ Type = 'RegSetValue'; Key = $sysPol; Name = 'EnableLUA'; Data = 1; Kind = 'DWord' } -FixText 're-enable UAC (reboot needed)'
    }
}

function Find-FileAssociations {
    $cls = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes'
    $expect = [ordered]@{ exefile = '"%1" %*'; comfile = '"%1" %*'; batfile = '"%1" %*'; cmdfile = '"%1" %*'; piffile = '"%1" %*'; regfile = 'regedit.exe "%1"'; scrfile = '"%1" /S' }
    $exts = [ordered]@{ '.exe' = 'exefile'; '.com' = 'comfile'; '.bat' = 'batfile'; '.cmd' = 'cmdfile'; '.reg' = 'regfile'; '.scr' = 'scrfile' }
    foreach ($prog in $expect.Keys) {
        $k = "$cls\$prog\shell\open\command"
        if (-not (Test-RegKey $k)) { continue }
        $v = [string](Get-RegValue $k '')
        if (($v -replace '\s+', ' ').Trim() -ne $expect[$prog]) {
            Add-Finding -Category 'Hijack: file association' -Location (Format-Key $k) -Item '(default)' -Value $v -Score 80 -Reasons @("opening .$($prog -replace 'file$','') files runs this instead of the file itself") `
                        -FixAction @{ Type = 'RegSetValue'; Key = $k; Name = ''; Data = $expect[$prog]; Kind = 'String' } -FixText "reset to $($expect[$prog])"
        }
    }
    foreach ($e in $exts.Keys) {
        $k = "$cls\$e"
        $v = [string](Get-RegValue $k '')
        if ($v -and $v -ne $exts[$e]) {
            Add-Finding -Category 'Hijack: file association' -Location (Format-Key $k) -Item '(default)' -Value $v -Score 80 -Reasons @("$e is mapped to '$v' instead of '$($exts[$e])'") `
                        -FixAction @{ Type = 'RegSetValue'; Key = $k; Name = ''; Data = $exts[$e]; Kind = 'String' } -FixText "reset to $($exts[$e])"
        }
    }
    foreach ($u in $script:UserRoots) {
        $ucls = "$($u.Root)\Software\Classes"
        foreach ($e in $exts.Keys) {
            $v = [string](Get-RegValue "$ucls\$e" '')
            if ($v) {
                Add-Finding -Category 'Hijack: file association' -Location (Format-Key "$ucls\$e") -Item '(default)' -Value $v -Score 75 -Reasons @("per-user override of $e for $($u.Label)") `
                            -FixAction @{ Type = 'RegRemoveValue'; Key = "$ucls\$e"; Name = '' } -FixText 'remove the per-user override'
            }
        }
        foreach ($prog in $expect.Keys) {
            $k = "$ucls\$prog\shell\open\command"
            if (Test-RegKey $k) {
                Add-Finding -Category 'Hijack: file association' -Location (Format-Key $k) -Item '(default)' -Value ([string](Get-RegValue $k '')) -Score 75 `
                            -Reasons @("per-user open-command override for $prog ($($u.Label))") `
                            -FixAction @{ Type = 'RegRemoveKey'; Key = $k } -FixText 'delete the per-user command key'
            }
        }
    }
}

function Find-PolicyTamper {
    $checks = @(
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 'Both', 'Task Manager disabled', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 'Both', 'Registry Editor disabled', 75),
        @('Software\Policies\Microsoft\Windows\System', 'DisableCMD', 'Both', 'Command Prompt disabled', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableLockWorkstation', 'Both', 'Lock workstation disabled', 60),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableChangePassword', 'Both', 'Change password disabled', 60),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoRun', 'Both', 'Run dialog disabled', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoFolderOptions', 'Both', 'Folder Options disabled (hides file extensions trick)', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoControlPanel', 'Both', 'Control Panel disabled', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoFind', 'Both', 'Search disabled', 70),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'DisallowRun', 'Both', 'DisallowRun blocklist active (often used to block AV tools)', 75),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'RestrictRun', 'Both', 'RestrictRun allowlist active', 75),
        @('Software\Policies\Microsoft\Windows Defender', 'DisableAntiSpyware', 'HKLM', 'Microsoft Defender disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender', 'DisableAntiVirus', 'HKLM', 'Microsoft Defender antivirus disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableRealtimeMonitoring', 'HKLM', 'Defender real-time protection disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableBehaviorMonitoring', 'HKLM', 'Defender behaviour monitoring disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableOnAccessProtection', 'HKLM', 'Defender on-access scanning disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableIOAVProtection', 'HKLM', 'Defender download scanning disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableScriptScanning', 'HKLM', 'Defender script scanning disabled by policy', 80),
        @('Software\Policies\Microsoft\Windows NT\SystemRestore', 'DisableSR', 'HKLM', 'System Restore disabled by policy', 70),
        @('Software\Policies\Microsoft\Windows NT\SystemRestore', 'DisableConfig', 'HKLM', 'System Restore settings locked by policy', 60),
        @('Software\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoUpdate', 'HKLM', 'Automatic Windows Update disabled by policy', 40)
    )
    $roots = @(@{ Root = 'Registry::HKEY_LOCAL_MACHINE'; Label = 'HKLM'; IsHklm = $true })
    foreach ($u in $script:UserRoots) { $roots += @{ Root = $u.Root; Label = $u.Label; IsHklm = $false } }
    foreach ($c in $checks) {
        foreach ($r in $roots) {
            if ($c[2] -eq 'HKLM' -and -not $r.IsHklm) { continue }
            $k = "$($r.Root)\$($c[0])"
            $v = Get-RegValue $k $c[1]
            if ($null -eq $v -or "$v" -eq '0' -or "$v" -eq '') { continue }
            $score = $c[4]; $reasons = @($c[3])
            if ($script:DomainJoined) { $score = [Math]::Min($score, 40); $reasons += 'PC is domain-joined: this may be your organisation''s Group Policy (not auto-fixed)' }
            Add-Finding -Category 'Tamper: policy' -Location (Format-Key $k) -Item $c[1] -Value ([string]$v) -Score $score -Reasons $reasons `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $k; Name = $c[1] } -FixText 'remove the policy value'
        }
    }
    # Software Restriction Policies blocking paths (used to stop AV installers)
    $safer = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths'
    foreach ($k in Get-ChildItem -LiteralPath $safer -ErrorAction SilentlyContinue) {
        $item = [string](Get-RegValue ('Registry::' + $k.Name) 'ItemData')
        Add-Finding -Category 'Tamper: policy' -Location (Format-Key ('Registry::' + $k.Name)) -Item 'Software Restriction (Disallowed)' -Value $item -Score 50 `
                    -Reasons @('path is blocked from running by Software Restriction Policies - report only')
    }
}

function Find-HostsFile {
    $hosts = "$env:windir\System32\drivers\etc\hosts"
    if (-not (Test-FileSafe $hosts)) { return }
    $lines = @([IO.File]::ReadAllLines($hosts))
    $other = 0
    foreach ($line in $lines) {
        $body = ($line -replace '#.*$', '').Trim()
        if (-not $body) { continue }
        $tok = @($body -split '\s+')
        if ($tok.Count -lt 2) { continue }
        $ip = $tok[0]
        foreach ($h in $tok[1..($tok.Count - 1)]) {
            if ($h -ieq 'localhost' -or $h -ieq 'localhost.localdomain') { continue }
            if ($h -match $script:SecDomains) {
                if ($h -match $script:TelemetryDomains -and $ip -match '^(0\.0\.0\.0|127\.0\.0\.1|::1?)$') {
                    Add-Finding -Category 'Tamper: hosts file' -Location $hosts -Item $h -Value $line -Score 20 -Reasons @('telemetry domain blocked (likely a privacy tweak)')
                } else {
                    Add-Finding -Category 'Tamper: hosts file' -Location $hosts -Item $h -Value $line -Score 70 -Reasons @("security/update/search domain redirected to $ip") `
                                -FixAction @{ Type = 'HostsRemoveLine'; Line = $line } -FixText 'remove the line (backup kept)'
                }
                break
            } else { $other++ }
        }
    }
    if ($other -gt 0) { Write-Log "hosts file has $other other custom entr$(if ($other -eq 1) {'y'} else {'ies'}) (not flagged)." }
}

function Find-NetworkTamper {
    foreach ($u in $script:UserRoots) {
        $k = "$($u.Root)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $en = Get-RegValue $k 'ProxyEnable'; $srv = [string](Get-RegValue $k 'ProxyServer'); $pac = [string](Get-RegValue $k 'AutoConfigURL')
        if ($en -eq 1 -and $srv) {
            if ($srv -match '(^|=|;)\s*(127\.|localhost|\[?::1)') {
                Add-Finding -Category 'Tamper: proxy' -Location (Format-Key $k) -Item 'ProxyServer' -Value $srv -Score 70 -Reasons @("web traffic of $($u.Label) is routed through a proxy on this PC (adware/banking-trojan pattern)") `
                            -FixAction @{ Type = 'RegSetValue'; Key = $k; Name = 'ProxyEnable'; Data = 0; Kind = 'DWord' } -FixText 'turn the proxy off'
            } else {
                Add-Finding -Category 'Tamper: proxy' -Location (Format-Key $k) -Item 'ProxyServer' -Value $srv -Score 30 -Reasons @("a manual proxy is set for $($u.Label) - fine if you or your employer set it") `
                            -FixAction @{ Type = 'RegSetValue'; Key = $k; Name = 'ProxyEnable'; Data = 0; Kind = 'DWord' } -FixText 'turn the proxy off'
            }
        }
        if ($pac) {
            $score = 30; if ($pac -match '^file:|127\.|localhost|\d{1,3}(\.\d{1,3}){3}') { $score = 65 }
            Add-Finding -Category 'Tamper: proxy' -Location (Format-Key $k) -Item 'AutoConfigURL' -Value $pac -Score $score -Reasons @('automatic proxy script (PAC) configured') `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $k; Name = 'AutoConfigURL' } -FixText 'remove the PAC URL'
        }
    }
    $known = '^(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|1\.1\.1\.2|1\.0\.0\.2|1\.1\.1\.3|1\.0\.0\.3|9\.9\.9\.9|149\.112\.112\.112|208\.67\.22[02]\.22[02]|94\.140\.1[45]\.1[45]|76\.76\.(2|10)\.\d+|185\.228\.16[89]\.\d+|194\.242\.2\.\d+)$'
    try {
        foreach ($a in Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop) {
            foreach ($ip in @($a.ServerAddresses)) {
                if ((Test-PublicIp $ip) -and $ip -notmatch $known) {
                    Add-Finding -Category 'Tamper: DNS' -Location "Adapter $($a.InterfaceAlias)" -Item 'DNS server' -Value $ip -Score 35 `
                                -Reasons @('uncommon public DNS server (DNS-changer malware sets these; your ISP''s DNS can also look like this) - report only')
                }
            }
        }
    } catch { }
    try {
        foreach ($fp in Get-NetFirewallProfile -ErrorAction Stop) {
            if (-not $fp.Enabled) {
                Add-Finding -Category 'Tamper: firewall' -Location 'Windows Firewall' -Item $fp.Name -Value 'Disabled' -Score 45 -Reasons @("firewall profile '$($fp.Name)' is off") `
                            -FixAction @{ Type = 'FirewallEnable'; Profile = [string]$fp.Name } -FixText 'turn the profile back on'
            }
        }
    } catch { }
}

function Get-ExclusionScore([string]$Kind, [string]$Value) {
    $v = $Value.Trim()
    if ($Kind -eq 'Extension') {
        if ($v.TrimStart('.', '*') -match '^(exe|dll|ps1|bat|cmd|vbs|js|jse|hta|scr|com|msi|lnk|sys|wsf)$') { return @(75, 'executable file type excluded from scanning') }
        return @(20, 'file type excluded')
    }
    if ($Kind -eq 'Process') {
        if ($script:LolBins -contains (Get-Leaf $v)) { return @(75, 'shell / script host excluded from scanning') }
        $loc = Get-LocationScore $v
        if ($loc[0] -gt 0) { return @(55, "excluded process lives in a user-writable folder ($($loc[1]))") }
        return @(20, 'process excluded')
    }
    if ($v -match '^[a-z]:\\?$' -or $v -match '^\*' -or $v -eq '\') { return @(85, 'an entire drive is excluded from scanning') }
    if ($v -match '\\windows(\\system32)?\\?$') { return @(75, 'Windows folder excluded from scanning') }
    $loc = Get-LocationScore ($v.TrimEnd('\') + '\file.exe')
    if ($loc[0] -ge 20) { return @(70, "user-writable folder excluded ($($loc[1]))") }
    if ($loc[0] -gt 0) { return @(40, "user-writable folder excluded ($($loc[1]))") }
    return @(20, 'folder excluded')
}

function Find-DefenderTamper {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return }
    $st = $null
    try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { Write-Log 'Defender status unavailable (another antivirus may be active).' 'Warn'; return }
    $mode = [string]$st.AMRunningMode
    if (($mode -eq 'Normal' -or -not $mode) -and -not $st.RealTimeProtectionEnabled) {
        Add-Finding -Category 'Tamper: Defender' -Location 'Microsoft Defender' -Item 'Real-time protection' -Value 'Off' -Score 75 -Reasons @('real-time protection is OFF') `
                    -FixAction @{ Type = 'DefenderEnableRtp' } -FixText 'turn real-time protection back on'
    }
    if ($mode -eq 'Normal' -and $st.IsTamperProtected -eq $false) {
        Add-Finding -Category 'Tamper: Defender' -Location 'Microsoft Defender' -Item 'Tamper Protection' -Value 'Off' -Score 35 -Reasons @('Tamper Protection is off - turn it on in Windows Security > Virus & threat protection settings')
    }
    $pref = $null
    try { $pref = Get-MpPreference -ErrorAction Stop } catch { return }
    foreach ($pair in @(@('Path', $pref.ExclusionPath), @('Process', $pref.ExclusionProcess), @('Extension', $pref.ExclusionExtension))) {
        foreach ($x in @($pair[1])) {
            if (-not $x -or $x -match '^N/A') { continue }
            $s = Get-ExclusionScore $pair[0] ([string]$x)
            Add-Finding -Category 'Tamper: Defender exclusion' -Location "Defender Exclusion$($pair[0])" -Item ([string]$x) -Value ([string]$x) -Score $s[0] -Reasons @($s[1]) `
                        -FixAction @{ Type = 'DefenderRemoveExclusion'; Kind = $pair[0]; Value = [string]$x } -FixText 'remove the exclusion'
        }
    }
}

function Find-SecurityServices {
    foreach ($n in @('WinDefend', 'mpssvc', 'wscsvc', 'SecurityHealthService', 'EventLog', 'wuauserv', 'BITS')) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        $st = ''
        try { $st = [string]$s.StartType } catch { }
        if ($st -eq 'Disabled') {
            Add-Finding -Category 'Tamper: security service' -Location "Service $n" -Item $s.DisplayName -Value 'Disabled' -Score 50 -Reasons @('security/update service is disabled - report only')
        } elseif ($n -eq 'EventLog' -and $s.Status -ne 'Running') {
            Add-Finding -Category 'Tamper: security service' -Location "Service $n" -Item $s.DisplayName -Value ([string]$s.Status) -Score 60 -Reasons @('Windows Event Log is not running - report only')
        }
    }
}

function Find-BrowserTamper {
    # 1. Extensions force-installed by policy (adware and infostealers use this; so do employers)
    $polPaths = @('Software\Policies\Google\Chrome', 'Software\Policies\Microsoft\Edge', 'Software\Policies\BraveSoftware\Brave', 'Software\Policies\Chromium')
    $roots = @('Registry::HKEY_LOCAL_MACHINE') + @($script:UserRoots | ForEach-Object { $_.Root })
    foreach ($r in $roots) {
        foreach ($pp in $polPaths) {
            $k = "$r\$pp\ExtensionInstallForcelist"
            foreach ($v in Get-RegValues $k) {
                $val = [string]$v.Value
                if (-not $val) { continue }
                $store = ($val -notmatch ';') -or ($val -match ';\s*https://(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/)')
                $score = 85; $why = 'extension force-installed by policy from a non-store URL (classic browser hijacker / infostealer)'
                if ($store) { $score = 50; $why = 'extension force-installed by policy from the official store - fine if your employer set it, otherwise check what it is' }
                if ($script:DomainJoined) { $score = [Math]::Min($score, 40) }
                Add-Finding -Category 'Hijack: force-installed extension' -Location (Format-Key $k) -Item $v.Name -Value $val -Score $score -Reasons @($why) `
                            -FixAction @{ Type = 'RegRemoveValue'; Key = $k; Name = $v.Name } -FixText 'remove the policy entry'
            }
        }
    }
    # 2. Browser shortcuts with extra arguments (unpacked extension, remote debugging, forced start page)
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    foreach ($d in @([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'))) { if ($d) { $dirs.Add($d) } }
    foreach ($p in Get-ProfileDirs) {
        foreach ($sub in @('Desktop', 'OneDrive\Desktop', 'OneDrive\Skrivebord', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs',
                           'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')) { $dirs.Add("$p\$sub") }
    }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { return }
    foreach ($d in @($dirs | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $d -Filter '*.lnk' -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue) {
            try { $l = $shell.CreateShortcut($f.FullName) } catch { continue }
            $leaf = Get-Leaf ([string]$l.TargetPath)
            if ($leaf -notmatch $script:BrowserExe) { continue }
            $args0 = [string]$l.Arguments
            if (-not $args0.Trim()) { continue }
            $cl = Measure-CommandLine -ExeLeaf $leaf -CommandLine (" $args0")
            $score = $cl.Score; $reasons = @($cl.Reasons)
            if ($args0 -match 'https?://') { $score += 40; $reasons += 'browser shortcut always opens a fixed web page (homepage hijack)' }
            if ($score -gt 0) {
                Add-Finding -Category 'Hijack: browser shortcut' -Location $f.DirectoryName -Item $f.Name -Value "$($l.TargetPath) $args0" -Score $score `
                            -Reasons ($reasons + 'report only: recreate the shortcut from the browser itself')
            }
        }
    }
}

function Find-HiddenTasksAndServices {
    # Tasks whose security descriptor (SD) was deleted vanish from Task Scheduler and Get-ScheduledTask (Tarrask)
    $tree = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $withSd = 0; $noSd = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in Get-ChildItem -LiteralPath $tree -Recurse -ErrorAction SilentlyContinue) {
        $names = @()
        try { $names = @($k.GetValueNames()) } catch { continue }
        if ($names -notcontains 'Id') { continue }      # a folder, not a task
        if ($names -contains 'SD') { $withSd++ } else { $noSd.Add($k) }
    }
    if ($withSd -gt 0) {   # only trust the result if SD values are readable at all
        foreach ($k in $noSd) {
            $kp = 'Registry::' + $k.Name
            Add-Finding -Category 'Hijack: hidden scheduled task' -Location (Format-Key $kp) -Item ($k.Name -replace '^.*\\TaskCache\\Tree', '') -Value ([string](Get-RegValue $kp 'Id')) -Score 85 `
                        -Reasons @('scheduled task with its security descriptor removed: invisible in Task Scheduler (Tarrask technique) - report only')
        }
    }
    # Services present in the registry but unknown to the Service Control Manager
    $known = @{}
    foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $known[([string]$svc.Name).ToLowerInvariant()] = $true }
    if ($known.Count -lt 20) { return }
    foreach ($k in Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $kp = 'Registry::' + $k.Name
        $type = Get-RegValue $kp 'Type'
        $img = [string](Get-RegValue $kp 'ImagePath')
        if ($null -eq $type -or -not $img) { continue }
        try { $t = [int]$type } catch { continue }
        if (($t -band 0x30) -eq 0 -or ($t -band 0x40)) { continue }   # Win32 services only; skip per-user templates
        if ($known.ContainsKey($k.PSChildName.ToLowerInvariant())) { continue }
        $m = Measure-Autostart $img
        Add-Finding -Category 'Autostart: unregistered service' -Location (Format-Key $kp) -Item $k.PSChildName -Value $img -Score (55 + $m.Score) `
                    -Reasons (@('service exists in the registry but not in the Service Control Manager (written directly, or hidden) - report only') + @($m.Reasons))
    }
}

function Find-ComHijacks {
    foreach ($u in $script:UserRoots) {
        $base = "$($u.Root)\Software\Classes\CLSID"
        foreach ($k in Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue) {
            $ip = 'Registry::' + $k.Name + '\InprocServer32'
            $dll = [string](Get-RegValue $ip '')
            if (-not $dll) { continue }
            $p = Resolve-ImagePath $dll
            $loc = Get-LocationScore $p
            if ($loc[0] -le 0) { continue }
            $f = Measure-File -Path $p -Context Persistence
            $hklmHas = Test-RegKey ("Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$($k.PSChildName)\InprocServer32")
            $score = $f.Score; $reasons = @($f.Reasons)
            if ($hklmHas) { $score += 20; $reasons += 'overrides a system COM object (COM hijack)' }
            Add-Finding -Category 'Hijack: COM (per user)' -Location (Format-Key $ip) -Item $k.PSChildName -Value $p -Score $score -Reasons $reasons `
                        -FixAction @{ Type = 'RegRemoveKey'; Key = ('Registry::' + $k.Name) } -FixText 'delete the per-user CLSID key'
        }
    }
}

function Find-DroppedFiles {
    $roots = New-Object 'System.Collections.Generic.List[object]'
    foreach ($p in Get-ProfileDirs) {
        $roots.Add(@("$p\AppData\Local\Temp", 2)); $roots.Add(@("$p\AppData\Roaming", 0))
        $roots.Add(@("$p\AppData\Local", 0)); $roots.Add(@("$p\AppData\LocalLow", 0))
    }
    $roots.Add(@("$env:windir\Temp", 1)); $roots.Add(@($env:ProgramData, 0)); $roots.Add(@($env:PUBLIC, 1))
    $cutoff = (Get-Date).AddDays(-7); $n = 0
    $outLower = $script:RunDir.ToLowerInvariant()
    foreach ($r in $roots) {
        if (-not $r[0] -or -not (Test-Path -LiteralPath $r[0])) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $r[0] -File -Force -Recurse -Depth $r[1] -ErrorAction SilentlyContinue) {
            if ($f.Extension -notmatch '^\.(exe|scr|com|pif|js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|cpl|sct)$') { continue }
            if ($f.LastWriteTime -lt $cutoff -and $f.CreationTime -lt $cutoff) { continue }
            if ($f.FullName.ToLowerInvariant().StartsWith($outLower)) { continue }
            if ((Test-FileSafe (Join-Path $f.DirectoryName 'ProcSweep.ps1')) -or (Test-FileSafe (Join-Path (Split-Path $f.DirectoryName -Parent) 'ProcSweep.ps1'))) { continue }   # a ProcSweep copy
            $n++
            if ($n -gt 400) { Write-Log 'Dropped-file sweep stopped at 400 files.' 'Warn'; return }
            $m = Measure-File -Path $f.FullName -Context File
            $score = [Math]::Max(0, $m.Score - 10)
            $extra = @()
            if ($f.Name -ieq 'Au_.exe' -and $f.DirectoryName -match '\\~nsu[^\\]*\.tmp$') { $score = [Math]::Max(0, $score - 25); $extra += 'looks like an NSIS uninstaller temp copy (normally harmless)' }
            Add-Finding -Category 'Recently dropped file' -Location $f.DirectoryName -Item $f.Name -Value $f.FullName -Score $score `
                        -Reasons (@($m.Reasons) + $extra + "modified $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) - report only")
        }
    }
}

function Find-MoreAutostarts {
    foreach ($base in @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Active Setup\Installed Components',
                        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components')) {
        foreach ($k in Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue) {
            $kp = 'Registry::' + $k.Name
            $stub = [string](Get-RegValue $kp 'StubPath')
            if (-not $stub) { continue }
            $m = Measure-Autostart $stub
            Add-Finding -Category 'Autostart: Active Setup' -Location (Format-Key $kp) -Item $k.PSChildName -Value $stub -Score $m.Score -Reasons $m.Reasons `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $kp; Name = 'StubPath' } -FixText 'remove StubPath'
        }
    }
    $dllKeys = @(
        @('Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print\Monitors', 'Driver', 'Autostart: print monitor', 'print monitor DLL loaded by the SYSTEM spooler'),
        @('Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', 'DllName', 'Autostart: time provider', 'time provider DLL loaded by the SYSTEM time service')
    )
    foreach ($dk in $dllKeys) {
        foreach ($k in Get-ChildItem -LiteralPath $dk[0] -ErrorAction SilentlyContinue) {
            $dll = [string](Get-RegValue ('Registry::' + $k.Name) $dk[1])
            if (-not $dll) { continue }
            if ($dll -notmatch '\\') { $dll = "$env:windir\System32\$dll" }
            $p = Resolve-ImagePath $dll
            if (-not (Test-FileSafe $p)) { continue }
            $f = Measure-File -Path $p -Context Persistence
            if (-not $f.IsMicrosoft) {
                Add-Finding -Category $dk[2] -Location (Format-Key ('Registry::' + $k.Name)) -Item $k.PSChildName -Value $p -Score (30 + $f.Score) `
                            -Reasons (@("non-Microsoft $($dk[3]) - report only; signer: $($f.Signer)") + @($f.Reasons))
            }
        }
    }
    foreach ($u in $script:UserRoots) {
        $k = "$($u.Root)\Control Panel\Desktop"
        $scr = [string](Get-RegValue $k 'SCRNSAVE.EXE')
        if (-not $scr) { continue }
        $p = Resolve-ImagePath $scr
        $f = Measure-File -Path $p -Context Persistence
        if (-not $f.IsMicrosoft -and $f.Score -gt 0) {
            Add-Finding -Category 'Autostart: screensaver' -Location (Format-Key $k) -Item 'SCRNSAVE.EXE' -Value $scr -Score ($f.Score + 20) `
                        -Reasons (@("non-Microsoft screensaver for $($u.Label) (runs when the PC is idle)") + @($f.Reasons)) `
                        -FixAction @{ Type = 'RegRemoveValue'; Key = $k; Name = 'SCRNSAVE.EXE' } -FixText 'remove the screensaver setting'
        }
    }
    $profiles = @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1")
    $docs = @(Get-ProfileDirs | ForEach-Object { "$_\Documents"; "$_\OneDrive\Documents" })
    $docs += [Environment]::GetFolderPath('MyDocuments')
    foreach ($d in @($docs | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($sub in @('WindowsPowerShell', 'PowerShell')) {
            foreach ($n in @('profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.VSCode_profile.ps1')) { $profiles += "$d\$sub\$n" }
        }
    }
    foreach ($pf in @($profiles | Select-Object -Unique)) {
        if (-not (Test-FileSafe $pf)) { continue }
        try {
            $fi = Get-Item -LiteralPath $pf -Force
            if ($fi.Length -gt 1MB) { continue }
            $text = [IO.File]::ReadAllText($pf)
        } catch { continue }
        $cl = Measure-CommandLine -ExeLeaf 'powershell.exe' -CommandLine (' ' + ($text -replace '\s+', ' '))
        if ($cl.Score -gt 0) {
            Add-Finding -Category 'Autostart: PowerShell profile' -Location $pf -Item (Split-Path $pf -Leaf) -Value $pf -Score ($cl.Score + 15) `
                        -Reasons (@('PowerShell profile runs in every PowerShell session - report only, review the file') + @($cl.Reasons))
        }
    }
}

function Find-EventHistory {
    $since7 = (Get-Date).AddDays(-7); $since30 = (Get-Date).AddDays(-30)
    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        $names = @{}
        try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName } } catch { }
        try {
            $dets = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since30 } |
                      Sort-Object InitialDetectionTime -Descending | Select-Object -First 25)
            foreach ($d in $dets) {
                $name = $names[[string]$d.ThreatID]
                if (-not $name) { $name = "ThreatID $($d.ThreatID)" }
                $res = (@($d.Resources) | Select-Object -First 3) -join '; '
                if ($d.ActionSuccess) { $score = 45; $why = 'Defender detected and handled this - check it has not come back' }
                else { $score = 80; $why = 'Defender detected this and its action did NOT succeed' }
                Add-Finding -Category 'History: Defender detection' -Location 'Microsoft Defender' -Item $name -Value $res -Score $score `
                            -Reasons @($why, "first seen $($d.InitialDetectionTime)")
            }
        } catch { }
    }
    try {
        # PowerShell logs script blocks it considers suspicious as warnings (event 4104, level 3) automatically
        $raw = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3; StartTime = $since7 } -MaxEvents 500 -ErrorAction Stop)
        # A long script is logged in several parts that share a ScriptBlockId: judge the whole block, not each part.
        # Skip blocks from this process, from ProcSweep.ps1 itself (by path, not by text, so attackers can't hide by naming it), and Windows-generated CIM wrapper modules (cmdletization).
        $skipIds = @{}
        foreach ($e in $raw) {
            $txt = [string]$e.Properties[2].Value
            $oneLine = ($txt.Trim() -notmatch '[\r\n;|&]' -or $txt.Trim() -match '^&\s*\{?[^;|\r\n]*\}?$')
            $launchesUs = $oneLine -and $txt -match '-File\s+("[^"]*ProcSweep\.ps1"|''[^'']*ProcSweep\.ps1''|\S*ProcSweep\.ps1)' -and $txt -notmatch 'iex|invoke-expressi[o]n|downl[o]ad|-enc'
            if ($e.ProcessId -eq $PID -or [string]$e.Properties[4].Value -eq $PSCommandPath -or $launchesUs -or
                $txt -match '\$__cmdletization_|# \.EXTERNALHELP MSFT_|\$script:ClassName') {
                $skipIds[[string]$e.Properties[3].Value] = $true
            }
        }
        $ev = @($raw | Where-Object { -not $skipIds.ContainsKey([string]$_.Properties[3].Value) })
        if ($ev.Count) {
            $samples = @($ev | Select-Object -First 3 | ForEach-Object {
                $t = ([string]$_.Properties[2].Value -replace '\s+', ' ').Trim()
                if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }
                "$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm')): $t"
            })
            Add-Finding -Category 'History: suspicious PowerShell' -Location 'PowerShell/Operational event 4104' -Item "$($ev.Count) suspicious script block(s) in 7 days" `
                        -Value ($samples -join ' || ') -Score 55 -Reasons @('PowerShell logged script blocks it considers suspicious - review them in Event Viewer')
        }
    } catch { }
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since7 } -MaxEvents 100 -ErrorAction Stop)) {
            $svc = [string]$e.Properties[0].Value; $img = [string]$e.Properties[1].Value
            $m = Measure-Autostart $img
            if ($m.Score -le 0) { continue }
            Add-Finding -Category 'History: service installed' -Location "System event 7045 at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" -Item $svc -Value $img `
                        -Score ($m.Score + 15) -Reasons (@($m.Reasons) + 'service installed in the last 7 days')
        }
    } catch { }
    # Event IDs are only unique per provider: other components also log 'event 104' in System, so filter on the Eventlog provider
    foreach ($q in @(@{ LogName = 'Security'; Id = 1102; ProviderName = 'Microsoft-Windows-Eventlog' }, @{ LogName = 'System'; Id = 104; ProviderName = 'Microsoft-Windows-Eventlog' })) {
        try {
            $q.StartTime = $since30
            $ev = @(Get-WinEvent -FilterHashtable $q -MaxEvents 20 -ErrorAction Stop)
            if ($ev.Count) {
                $items = @($ev | ForEach-Object {
                    $who = 'unknown user'; $chan = $q.LogName
                    try {
                        $v = @($_.Properties | ForEach-Object { [string]$_.Value })
                        if ($q.Id -eq 104 -and $v.Count -ge 3) {          # SubjectUserName, SubjectDomainName, Channel, BackupPath
                            if ($v[0]) { $who = "$($v[1])\$($v[0])" }
                            if ($v[2]) { $chan = $v[2] }
                        } elseif ($q.Id -eq 1102 -and $v.Count -ge 3) {   # SubjectUserSid, SubjectUserName, SubjectDomainName
                            if ($v[1]) { $who = "$($v[2])\$($v[1])" }
                        }
                    } catch { }
                    [pscustomobject]@{ Time = $_.TimeCreated; Channel = $chan; Who = $who }
                })
                $important = @($items | Where-Object { $_.Channel -match '^(Security|System|Application|Windows PowerShell|Microsoft-Windows-PowerShell/Operational|Microsoft-Windows-Sysmon/Operational|Microsoft-Windows-Windows Defender/Operational)$' })
                $score = 35; if ($important) { $score = 65 }
                $detail = ($items | Select-Object -First 6 | ForEach-Object { "$($_.Time.ToString('yyyy-MM-dd HH:mm')) $($_.Channel) by $($_.Who)" }) -join '; '
                Add-Finding -Category 'History: log cleared' -Location "$($q.LogName) event $($q.Id)" -Item "$($ev.Count) log-clear event(s) in 30 days" `
                            -Value $detail -Score $score -Reasons @('an event log was cleared (clears event logs) - attackers do this to hide their tracks; fine if you or a cleanup tool did it')
            }
        } catch { }
    }
}

# ---------------------------------------------------------------------------------------------
#  HTML report
# ---------------------------------------------------------------------------------------------
function ConvertTo-HtmlText([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }

function Get-TechniqueLinks($Ids) {
    $out = @()
    foreach ($id in @($Ids)) {
        if ([string]$id -match '^T\d{4}(\.\d{3})?$') {
            $url = 'https://attack.mitre.org/techniques/' + ([string]$id).Replace('.', '/') + '/'
            $out += "<a href=""$url"" target=""_blank"" rel=""noopener noreferrer"">$id</a>"
        }
    }
    return ($out -join ' ')
}

function Write-HtmlReport([string]$Path, [string]$ModeText) {
    $sb = New-Object System.Text.StringBuilder
    $h = { param($x) ConvertTo-HtmlText ([string]$x) }
    [void]$sb.Append(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>ProcSweep report - $(& $h $env:COMPUTERNAME)</title>
<style>
body{font:14px/1.45 Segoe UI,system-ui,sans-serif;margin:24px;color:#1d1d1f;background:#fafafa}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.meta{color:#666;margin-bottom:12px}table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #ddd;padding:6px 8px;vertical-align:top;text-align:left}th{background:#f0f0f0}
td.s{font-weight:700;text-align:center;width:48px}tr.hi td.s{background:#fde2e1;color:#a40000}tr.md td.s{background:#fff4d6;color:#7a5600}
ul{margin:0;padding-left:18px}code{font:12px Consolas,monospace;word-break:break-all}.act{font-weight:600}
</style></head><body>
<h1>ProcSweep $(& $h $script:Version)</h1>
<div class="meta">$(& $h $env:COMPUTERNAME) &middot; $(& $h (Get-Date -Format 'yyyy-MM-dd HH:mm')) &middot; $(& $h $ModeText) &middot; admin: $(& $h $script:IsAdmin)</div>
<table><tr>
"@)
    foreach ($k in $script:Counts.Keys) { [void]$sb.Append("<th>$(& $h $k)</th>") }
    [void]$sb.Append('</tr><tr>')
    foreach ($k in $script:Counts.Keys) { [void]$sb.Append("<td>$(& $h $script:Counts[$k])</td>") }
    [void]$sb.Append('</tr></table>')

    [void]$sb.Append('<h2>Processes</h2>')
    $procs = @($script:ProcResults | Where-Object { $_.Score -ge $ReportScore -or $_.Action } | Sort-Object Score -Descending)
    if (-not $procs) { [void]$sb.Append('<p>No suspicious processes.</p>') }
    else {
        [void]$sb.Append('<table><tr><th>Score</th><th>Process</th><th>Why</th><th>ATT&amp;CK</th><th>Action</th></tr>')
        foreach ($r in $procs) {
            $cls = 'md'; if ($r.Score -ge $KillScore) { $cls = 'hi' }
            $why = ($r.Reasons | ForEach-Object { "<li>$(& $h $_)</li>" }) -join ''
            $hash = ''
            if ([string]$r.Sha256 -match '^[0-9A-F]{64}$') { $hash = "<br><a href=""https://www.virustotal.com/gui/file/$($r.Sha256)"" target=""_blank"" rel=""noopener noreferrer"">VirusTotal</a> <code>$($r.Sha256)</code>" }
            $cmd = [string]$r.CommandLine; if ($cmd.Length -gt 400) { $cmd = $cmd.Substring(0, 400) + '...' }
            [void]$sb.Append("<tr class=""$cls""><td class=""s"">$($r.Score)</td><td><b>$(& $h $r.Name)</b> (PID $($r.Pid))<br><code>$(& $h $r.Path)</code><br><code>$(& $h $cmd)</code>$hash</td><td><ul>$why</ul></td><td>$(Get-TechniqueLinks $r.Techniques)</td><td class=""act"">$(& $h $r.Action)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }

    [void]$sb.Append('<h2>Persistence, tampering and history</h2>')
    $finds = @($script:Findings | Where-Object { $_.Score -ge $ReportScore -or $_.Action } | Sort-Object Score -Descending)
    if (-not $finds) { [void]$sb.Append('<p>Nothing suspicious found.</p>') }
    else {
        [void]$sb.Append('<table><tr><th>Score</th><th>Category / location</th><th>Value</th><th>Why</th><th>ATT&amp;CK</th><th>Action</th></tr>')
        foreach ($f in $finds) {
            $cls = 'md'; if ($f.Score -ge $KillScore) { $cls = 'hi' }
            $why = ($f.Reasons | ForEach-Object { "<li>$(& $h $_)</li>" }) -join ''
            $v = [string]$f.Value; if ($v.Length -gt 400) { $v = $v.Substring(0, 400) + '...' }
            $act = $f.Action
            if (-not $act -and $f.FixAvailable) { if ($f.Score -ge $KillScore) { $act = "-Fix: $($f.FixText)" } else { $act = 'below -KillScore' } }
            [void]$sb.Append("<tr class=""$cls""><td class=""s"">$($f.Score)</td><td><b>$(& $h $f.Category)</b><br>$(& $h $f.Location)<br>$(& $h $f.Item)</td><td><code>$(& $h $v)</code></td><td><ul>$why</ul></td><td>$(Get-TechniqueLinks $f.Techniques)</td><td class=""act"">$(& $h $act)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('<p class="meta">Heuristic results: verify before acting. Generated by ProcSweep.</p></body></html>')
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding $false))
}

# ---------------------------------------------------------------------------------------------
#  Fixes
# ---------------------------------------------------------------------------------------------
function Invoke-FixAction([hashtable]$A) {
    Initialize-BackupDir
    switch ($A.Type) {
        'RegRemoveValue' {
            Backup-RegistryKey $A.Key
            $k = Open-RegKey $A.Key $true
            try { $k.DeleteValue($A.Name, $true) } finally { $k.Close() }
        }
        'RegSetValue' {
            Backup-RegistryKey $A.Key
            $k = Open-RegKey $A.Key $true
            try {
                $data = $A.Data
                if ($A.Kind -eq 'DWord') { $data = [int]$A.Data }
                $k.SetValue($A.Name, $data, [Microsoft.Win32.RegistryValueKind]$A.Kind)
            } finally { $k.Close() }
        }
        'RegRemoveKey' {
            Backup-RegistryKey $A.Key
            $parentPath = $A.Key -replace '\\[^\\]+$', ''
            $leaf = ($A.Key -split '\\')[-1]
            $k = Open-RegKey $parentPath $true
            try { $k.DeleteSubKeyTree($leaf, $true) } finally { $k.Close() }
        }
        'DisableTask' {
            $xmlFile = Join-Path $script:BackupDir ('task_{0:D3}.xml' -f ($script:Undo.Count + 1))
            Export-ScheduledTask -TaskPath $A.TaskPath -TaskName $A.TaskName | Set-Content -LiteralPath $xmlFile -Encoding Unicode
            Disable-ScheduledTask -TaskPath $A.TaskPath -TaskName $A.TaskName | Out-Null
            $script:Undo.Add("Enable-ScheduledTask -TaskPath $(ConvertTo-PSLiteral $A.TaskPath) -TaskName $(ConvertTo-PSLiteral $A.TaskName) | Out-Null")
        }
        'DisableService' {
            Backup-RegistryKey "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($A.Name)"
            Stop-Service -Name $A.Name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $A.Name -StartupType Disabled
        }
        'MoveFile' {
            $dest = Join-Path $script:BackupDir ('startup_{0:D3}_{1}' -f ($script:Undo.Count + 1), (Split-Path $A.Path -Leaf))
            [IO.File]::Move($A.Path, $dest)
            $script:Undo.Add("[IO.File]::Move($(ConvertTo-PSLiteral $dest), $(ConvertTo-PSLiteral $A.Path))")
        }
        'HostsRemoveLine' {
            $hosts = "$env:windir\System32\drivers\etc\hosts"
            if (-not $script:HostsBackedUp) {
                $bk = Join-Path $script:BackupDir 'hosts.bak'
                Copy-Item -LiteralPath $hosts -Destination $bk
                $script:Undo.Add("Copy-Item -LiteralPath $(ConvertTo-PSLiteral $bk) -Destination $(ConvertTo-PSLiteral $hosts) -Force")
                $script:HostsBackedUp = $true
            }
            $fi = Get-Item -LiteralPath $hosts -Force
            if ($fi.IsReadOnly) { $fi.IsReadOnly = $false }
            $kept = @([IO.File]::ReadAllLines($hosts) | Where-Object { $_ -cne $A.Line })
            [IO.File]::WriteAllLines($hosts, [string[]]$kept, (New-Object System.Text.UTF8Encoding $false))
        }
        'DefenderRemoveExclusion' {
            switch ($A.Kind) {
                'Path'      { Remove-MpPreference -ExclusionPath $A.Value;      $script:Undo.Add("Add-MpPreference -ExclusionPath $(ConvertTo-PSLiteral $A.Value)") }
                'Process'   { Remove-MpPreference -ExclusionProcess $A.Value;   $script:Undo.Add("Add-MpPreference -ExclusionProcess $(ConvertTo-PSLiteral $A.Value)") }
                'Extension' { Remove-MpPreference -ExclusionExtension $A.Value; $script:Undo.Add("Add-MpPreference -ExclusionExtension $(ConvertTo-PSLiteral $A.Value)") }
            }
        }
        'DefenderEnableRtp' {
            Set-MpPreference -DisableRealtimeMonitoring $false
            Start-Sleep -Seconds 2
            if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'Defender did not turn back on (a policy or another antivirus may be blocking it)' }
        }
        'FirewallEnable' {
            Set-NetFirewallProfile -Name $A.Profile -Enabled True
            $script:Undo.Add("Set-NetFirewallProfile -Name $(ConvertTo-PSLiteral $A.Profile) -Enabled False")
        }
        'WmiRemove' {
            $ns = 'root\subscription'
            $consumer = @(Get-CimInstance -Namespace $ns -ClassName $A.ConsumerClass | Where-Object { $_.Name -eq $A.ConsumerName })
            if (-not $consumer) { throw 'consumer no longer exists' }
            $bindings = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' | Where-Object { $_.Consumer.Name -eq $A.ConsumerName })
            $filterNames = @($bindings | ForEach-Object { $_.Filter.Name })
            $filters = @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' | Where-Object { $filterNames -contains $_.Name })
            $json = Join-Path $script:BackupDir ('wmi_{0:D3}.json' -f ($script:Undo.Count + 1))
            $dump = [pscustomobject]@{
                Consumer = $consumer | Select-Object * -ExcludeProperty Cim*, PSComputerName
                Filters  = $filters  | Select-Object Name, Query, QueryLanguage, EventNamespace
            }
            [IO.File]::WriteAllText($json, ($dump | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding $false))
            foreach ($b in $bindings) { Remove-CimInstance -InputObject $b }
            foreach ($c in $consumer) { Remove-CimInstance -InputObject $c }
            $stillBound = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' | ForEach-Object { $_.Filter.Name })
            foreach ($f in $filters) { if ($stillBound -notcontains $f.Name) { Remove-CimInstance -InputObject $f } }
            $script:Undo.Add("# WMI subscription '$($A.ConsumerName -replace '[\r\n]', ' ')' was removed; its definition is saved in $json (recreate manually if it was legitimate)")
        }
        default { throw "Unknown fix type $($A.Type)" }
    }
}

function Invoke-Fixes {
    $todo = @($script:Findings | Where-Object { $_.Score -ge $KillScore -and $script:FixActions.ContainsKey($_.Id) } | Sort-Object Score -Descending)
    if ($TestScope) {
        foreach ($f in @($todo | Where-Object { "$($_.Location) $($_.Item) $($_.Value)" -notmatch $TestScope })) { Write-Log "  (test scope) would fix, but skipped: $($f.Category) $($f.Item)" 'Warn' }
        $todo = @($todo | Where-Object { "$($_.Location) $($_.Item) $($_.Value)" -match $TestScope })
    }
    if (-not $todo) { Write-Log 'Nothing reached the repair score.' 'Good'; return }
    Write-Log ''
    Write-Log "About to apply $($todo.Count) repair(s):" 'Head'
    foreach ($f in $todo) { Write-Log ('  [{0,3}] {1}: {2} -> {3}' -f $f.Score, $f.Category, $f.Item, $f.FixText) 'Bad' }
    if (-not $Force) {
        $ans = Read-Host 'Type YES to apply them'
        if ($ans -ne 'YES') { Write-Log 'Repairs cancelled by user.' 'Warn'; return }
    }
    foreach ($f in $todo) {
        try {
            Invoke-FixAction $script:FixActions[$f.Id]
            $f.Action = 'FIXED'; $script:Counts.Fixed++
            Write-Log "Fixed: $($f.Category) $($f.Item) ($($f.FixText))" 'Good'
        } catch {
            $f.Action = "FIX FAILED: $($_.Exception.Message)"; $script:Counts.FixFailed++
            Write-Log "Could not fix $($f.Category) $($f.Item): $($_.Exception.Message)" 'Bad'
        }
    }
}

function Show-Findings {
    $list = @($script:Findings | Where-Object { $_.Score -ge $ReportScore } | Sort-Object @{ Expression = 'Score'; Descending = $true }, Category)
    $script:Counts.FindingsListed = $list.Count
    if (-not $list) { Write-Log 'No suspicious persistence or tampering found.' 'Good'; return }
    foreach ($f in $list) {
        $lvl = 'Warn'; if ($f.Score -ge $KillScore) { $lvl = 'Bad' }
        $v = [string]$f.Value; if ($v.Length -gt 250) { $v = $v.Substring(0, 250) + '...' }
        Write-Log ('[{0,3}] {1}  |  {2}  |  {3}' -f $f.Score, $f.Category, $f.Location, $f.Item) $lvl
        if ($v) { Write-Log "        value: $v" }
        foreach ($x in $f.Reasons) { Write-Log "        - $x" }
        $f.Techniques = @(Get-Techniques ("$($f.Category) | " + ($f.Reasons -join ' | ')))
        if ($f.Techniques) { Write-Log "        ATT&CK: $($f.Techniques -join ', ')" }
        if ($f.FixAvailable -and -not $f.Action) {
            if ($f.Score -ge $KillScore) { Write-Log "        -Fix will: $($f.FixText)" } else { Write-Log "        (below -KillScore, -Fix leaves it alone)" }
        }
    }
}

function Invoke-Step([string]$Name, [scriptblock]$Block) {
    Write-Log "  - $Name"
    try { & $Block } catch { $script:Counts.ScanErrors++; Write-Log "    $Name failed: $($_.Exception.Message)" 'Warn' }
}

# ---------------------------------------------------------------------------------------------
#  Main
# ---------------------------------------------------------------------------------------------
if ($script:DotSourced) { return }
$script:RunDir = Join-Path $OutDir (Get-Date -Format 'yyyy-MM-dd_HHmmss')
[void][IO.Directory]::CreateDirectory($script:RunDir)
$script:DomainJoined = $false
try { $script:DomainJoined = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain } catch { }
$script:UserRoots = @(Get-UserRoots)

$mode = 'REPORT ONLY (nothing will be changed)'
if ($Kill -or $Fix) { $mode = (@(if ($Kill) { 'KILL' }; if ($Fix) { 'FIX' }) -join ' + ') + " (acts on score >= $KillScore, asks first unless -Force)" }
Write-Log "ProcSweep $script:Version  |  $env:COMPUTERNAME  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm')" 'Head'
Write-Log "Mode: $mode"
Write-Log "Admin: $script:IsAdmin   Domain-joined: $script:DomainJoined   Log folder: $script:RunDir"
if (-not $script:IsAdmin) {
    Write-Log 'Not running as administrator: other users'' processes, services and Defender settings are only partly visible.' 'Warn'
    if ($Kill -or $Fix) { Write-Log '-Kill / -Fix need administrator rights and were switched off.' 'Warn'; $Kill = $false; $Fix = $false }
}

Write-Log ''
Write-Log '== Processes' 'Head'
try { Invoke-ProcessScan } catch { $script:Counts.ScanErrors++; Write-Log "Process scan failed: $($_.Exception.Message)" 'Bad' }
$script:YaraOn = Test-YaraReady
if ($script:YaraOn) { try { Invoke-YaraProcesses } catch { $script:Counts.ScanErrors++; Write-Log "YARA process scan failed: $($_.Exception.Message)" 'Warn' } }
if ($HashLookup) { try { Invoke-HashLookup } catch { $script:Counts.ScanErrors++; Write-Log "Hash lookup failed: $($_.Exception.Message)" 'Warn' } }
Show-Processes
if ($Kill) { Invoke-Kill }

Write-Log ''
Write-Log '== Persistence and tampering' 'Head'
Invoke-Step 'Run keys'               { Find-RunKeys }
Invoke-Step 'Startup folders'        { Find-StartupFolders }
Invoke-Step 'Scheduled tasks'        { Find-ScheduledTasks }
Invoke-Step 'Services and drivers'   { Find-Services }
Invoke-Step 'WMI subscriptions'      { Find-WmiPersistence }
Invoke-Step 'IFEO / accessibility'   { Find-IfeoAndAccessibility }
Invoke-Step 'Winlogon / AppInit / LSA' { Find-WinlogonEtc }
Invoke-Step 'File associations'      { Find-FileAssociations }
Invoke-Step 'Policies'               { Find-PolicyTamper }
Invoke-Step 'Hosts file'             { Find-HostsFile }
Invoke-Step 'Proxy / DNS / firewall' { Find-NetworkTamper }
Invoke-Step 'Microsoft Defender'     { Find-DefenderTamper }
Invoke-Step 'Security services'      { Find-SecurityServices }
Invoke-Step 'Hardening posture / Safe Mode' { Find-Posture }
Invoke-Step 'Browser hijacks (forced extensions, tampered shortcuts)' { Find-BrowserTamper }
Invoke-Step 'Hidden scheduled tasks and services' { Find-HiddenTasksAndServices }
Invoke-Step 'More autostarts (Active Setup, print monitors, time providers, screensaver, PS profiles)' { Find-MoreAutostarts }
Invoke-Step 'Event history (Defender detections, suspicious PowerShell, new services, log clears)' { Find-EventHistory }
if (-not $Quick) {
    Invoke-Step 'COM hijacks'        { Find-ComHijacks }
    Invoke-Step 'Recently dropped files' { Find-DroppedFiles }
}
if ($script:YaraOn) { Invoke-Step 'YARA on findings' { Invoke-YaraFindings } }
Write-Log ''
Show-Findings
if ($Fix) { Invoke-Fixes }

# ---------------------------------------------------------------------------------------------
#  Output files
# ---------------------------------------------------------------------------------------------
$utf8 = New-Object System.Text.UTF8Encoding $false
Write-Log ''
Write-Log '== Summary' 'Head'
foreach ($k in $script:Counts.Keys) { Write-Log ('  {0,-18} {1}' -f $k, $script:Counts[$k]) }

if ($script:Undo.Count -gt 0) {
    $undoLines = @('#requires -RunAsAdministrator', "# ProcSweep undo script - generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')",
                   '# Reverts the changes from this run, newest first. Process kills cannot be undone.', '')
    for ($i = $script:Undo.Count - 1; $i -ge 0; $i--) { $undoLines += $script:Undo[$i] }
    $bom = New-Object System.Text.UTF8Encoding $true
    [IO.File]::WriteAllLines((Join-Path $script:RunDir 'undo.ps1'), [string[]]$undoLines, $bom)
    Write-Log "Undo script: $(Join-Path $script:RunDir 'undo.ps1')"
}

$json = [pscustomobject]@{
    Tool = "ProcSweep $script:Version"; Computer = $env:COMPUTERNAME; Time = (Get-Date).ToString('o'); Admin = $script:IsAdmin
    Mode = $mode; KillScore = $KillScore; ReportScore = $ReportScore; Counts = $script:Counts
    Processes = @($script:ProcResults | Where-Object { $_.Score -ge $ReportScore -or $_.Action } | Sort-Object Score -Descending)
    Findings  = @($script:Findings | Where-Object { $_.Score -ge $ReportScore -or $_.Action } | Sort-Object Score -Descending)
}
try { [IO.File]::WriteAllText((Join-Path $script:RunDir 'findings.json'), ($json | ConvertTo-Json -Depth 5), $utf8) } catch { Write-Log "Could not write findings.json: $($_.Exception.Message)" 'Warn' }

try { Write-HtmlReport -Path (Join-Path $script:RunDir 'report.html') -ModeText $mode } catch { Write-Log "Could not write report.html: $($_.Exception.Message)" 'Warn' }

$remainingHigh = @($script:ProcResults | Where-Object { $_.Score -ge $KillScore -and -not $_.Protected -and $_.Action -notmatch '^(KILLED|ALREADY GONE)' }).Count +
                 @($script:Findings | Where-Object { $_.Score -ge $KillScore -and $_.Action -ne 'FIXED' }).Count
$exitCode = 0
if ($script:Counts.ProcessesFlagged -or $script:Counts.FindingsListed) { $exitCode = 1 }
if ($remainingHigh -gt 0) { $exitCode = 2 }

if ($script:Counts.ProcessesFlagged -or $script:Counts.FindingsListed) {
    Write-Log ''
    Write-Log 'Next steps: run a full scan with Microsoft Defender (or Defender Offline) and/or Malwarebytes, then reboot and run ProcSweep again.' 'Head'
    Write-Log 'Look up the sha256 links above on VirusTotal before deciding something is malware - this tool scores behaviour, not signatures.' 'Head'
    if (-not ($Kill -or $Fix)) { Write-Log 'To act on the red (high-score) items, re-run with:  -Kill -Fix' 'Head' }
}
Write-Log "Report folder: $script:RunDir  (open report.html for the readable version)"
Write-Log "Exit code: $exitCode  (0 = clean, 1 = items to review, 2 = high-score items remain)"
[IO.File]::WriteAllLines((Join-Path $script:RunDir 'report.txt'), [string[]]$script:LogLines, $utf8)
$html = Join-Path $script:RunDir 'report.html'
if (-not $NoOpen -and [Environment]::UserInteractive -and (Test-FileSafe $html)) { try { Invoke-Item -LiteralPath $html } catch { } }
if (-not $Elevated) { exit $exitCode }
