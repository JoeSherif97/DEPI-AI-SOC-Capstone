#Requires -Version 5.1
<#
  Unit test for the Phase-1 size check (Compare-RoundedGiB in OpenObserve.Common.ps1).
  Pure arithmetic: reads no OpenObserve file and touches nothing.

  powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-InventoryUnits.ps1
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'OpenObserve.Common.ps1')

$script:pass = 0; $script:fail = 0
function Assert([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) { $script:pass++; Write-Host "PASS  $Name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL  $Name  $Detail" -ForegroundColor Red }
}
$inv = [Globalization.CultureInfo]::InvariantCulture
$current = [int64]1210084730          # exact bytes measured by Migrate (runtime\source_manifest.json)

$r = Compare-RoundedGiB -Bytes $current -RecordedGiB '1.127'
Assert '1,210,084,730 bytes rounds to 1.127 GiB'   ($r.GiB.ToString('0.000', $inv) -eq '1.127') $r.GiB
Assert '1,210,084,730 bytes rounds to 1.210 GB'    ($r.GB.ToString('0.000', $inv) -eq '1.210')  $r.GB
Assert '1.127 GiB and 1.210 GB recognised as the same size' $r.Match
Assert 'precision taken from the recorded text (3 decimals)' ($r.Decimals -eq 3)
Assert 'accepted range lower bound = 1,209,570,165' ($r.MinBytes -eq 1209570165) $r.MinBytes
Assert 'accepted range upper bound = 1,210,643,906' ($r.MaxBytes -eq 1210643906) $r.MaxBytes

Assert 'lower bound itself accepted'      (Compare-RoundedGiB -Bytes 1209570165 -RecordedGiB '1.127').Match
Assert 'one byte below range rejected'    (-not (Compare-RoundedGiB -Bytes 1209570164 -RecordedGiB '1.127').Match)
Assert 'upper bound itself accepted'      (Compare-RoundedGiB -Bytes 1210643906 -RecordedGiB '1.127').Match
Assert 'one byte above range rejected'    (-not (Compare-RoundedGiB -Bytes 1210643907 -RecordedGiB '1.127').Match)
Assert '1.127 decimal GB (1,127,000,000 bytes) is NOT 1.127 GiB' (-not (Compare-RoundedGiB -Bytes 1127000000 -RecordedGiB '1.127').Match)
Assert 'a 1 MiB change is detected'       (-not (Compare-RoundedGiB -Bytes ($current + 1048576) -RecordedGiB '1.127').Match)

# The old, mixed-unit comparison would have stopped the migration (regression proof).
$oldWouldFail = [math]::Abs(($current / 1e9) - 1.127) -gt 0.05
Assert 'old check (bytes/1e9 vs 1.127 GiB) was the false failure' $oldWouldFail

Write-Host ("RESULT: {0} passed, {1} failed" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
