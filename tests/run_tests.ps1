# Runs every test of tigr_asn1 from a clean checkout. Needs daomai on PATH or in $env:DAOMAI.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' }
$failed = 0
foreach ($test in 'tests/test_asn1.tg', 'tests/test_der_golden.tg', 'tests/test_pem.tg') {
    & $daomai run --path . $test
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
if ($failed -gt 0) { Write-Error "$failed test file(s) failed"; exit 1 }
'all tigr_asn1 tests passed'
