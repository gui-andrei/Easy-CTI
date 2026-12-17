[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
foreach ($name in @('dashboard','api')) {
    $pidFile = Join-Path $Root "run\$name.pid"
    if (-not (Test-Path $pidFile)) { continue }
    try { $processId = [int](Get-Content $pidFile -Raw) } catch { Remove-Item $pidFile -Force; continue }
    $proc = Get-Process -Id $processId -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $processId -ErrorAction SilentlyContinue
        try { Wait-Process -Id $processId -Timeout 5 -ErrorAction Stop } catch { Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}
Write-Host 'EASY CTI parado.'
