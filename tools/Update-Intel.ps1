#requires -Version 5.1
<#
.SYNOPSIS
    Refreshes intel\loldrivers.csv (known vulnerable / malicious Windows drivers) from loldrivers.io.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tools\Update-Intel.ps1
#>
[CmdletBinding()] param()
$ErrorActionPreference = 'Stop'
$out = Join-Path (Split-Path $PSScriptRoot -Parent) 'intel\loldrivers.csv'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$tmp = [IO.Path]::GetTempFileName()
try {
    Write-Host 'Downloading https://www.loldrivers.io/api/drivers.json ...'
    Invoke-WebRequest -Uri 'https://www.loldrivers.io/api/drivers.json' -OutFile $tmp -UseBasicParsing
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $data = $ser.DeserializeObject([IO.File]::ReadAllText($tmp))
    $rows = @{}
    foreach ($d in @($data)) {
        if (-not ($d -is [System.Collections.IDictionary])) { continue }
        $cat = ''; $id = ''; $name = ''
        if ($d.ContainsKey('Category')) { $cat = [string]$d['Category'] }
        if ($d.ContainsKey('Id')) { $id = [string]$d['Id'] }
        if ($d.ContainsKey('Tags') -and $d['Tags']) { $name = [string]@($d['Tags'])[0] }
        $name = $name -replace '[^\w .()-]', ''
        if ($name.Length -gt 80) { $name = $name.Substring(0, 80) }
        if ($id -notmatch '^[0-9a-fA-F-]{36}$') { $id = '' }
        if (-not $d.ContainsKey('KnownVulnerableSamples')) { continue }
        foreach ($s in @($d['KnownVulnerableSamples'])) {
            if (-not ($s -is [System.Collections.IDictionary]) -or -not $s.ContainsKey('SHA256')) { continue }
            $h = ([string]$s['SHA256']).Trim().ToUpperInvariant()
            if ($h -match '^[0-9A-F]{64}$' -and -not $rows.ContainsKey($h)) {
                $rows[$h] = [pscustomobject]@{ SHA256 = $h; Category = $cat; Name = $name; Id = $id }
            }
        }
    }
    if ($rows.Count -lt 500) { throw "Only $($rows.Count) hashes parsed - keeping the existing list." }
    $rows.Values | Sort-Object SHA256 | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding ASCII
    Write-Host "Updated $out with $($rows.Count) hashes." -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
}
