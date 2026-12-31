<#
.SYNOPSIS
Runs the accelerator and exports the chosen priorities to CSV, for example to import into ServiceNow or Jira.
.EXAMPLE
./scripts/Invoke-RiskAccelerator.ps1 -Priority P1,P2 -OpaPath C:\tools\opa.exe
#>
[CmdletBinding()]
param(
    [ValidateSet('P1', 'P2', 'P3', 'P4')][string[]]$Priority = @('P1'),
    [string]$OutDir = 'out',
    [string]$OpaPath
)
$ErrorActionPreference = 'Stop'

if ($OpaPath) {
    if (-not (Test-Path $OpaPath)) { throw "OPA not found at $OpaPath" }
    $env:OPA_BIN = (Resolve-Path $OpaPath).Path
}
& risk-accel run --out $OutDir | Out-Null
if ($LASTEXITCODE -ne 0) { throw "risk-accel failed with exit code $LASTEXITCODE" }

$rows = Get-Content (Join-Path $OutDir 'backlog.json') -Raw -Encoding utf8 | ConvertFrom-Json |
    Where-Object { $_.priority -in $Priority } |
    ForEach-Object {
        # A leading = + - or @ would run as a formula when the CSV is opened in Excel.
        $title = $_.finding.title -replace '^(?=[=+\-@])', "'"
        [pscustomobject]@{
            Priority = $_.priority; DueDays = $_.sla_days; Asset = $_.asset.name; Environment = $_.asset.environment
            Finding = $title; CVE = $_.finding.cve; CVSS = $_.finding.cvss; Reasons = $_.reasons -join '; '
        }
    }
$csv = Join-Path $OutDir 'tickets.csv'
$rows | Export-Csv $csv -NoTypeInformation -Encoding utf8
$rows | Format-Table Priority, DueDays, Asset, Finding -AutoSize
"$(@($rows).Count) findings written to $csv"
