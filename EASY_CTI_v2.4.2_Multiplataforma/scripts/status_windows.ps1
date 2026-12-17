[CmdletBinding()]
param([switch]$Json)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) { throw 'Ambiente não instalado. Execute .\install_windows.ps1' }
$env:PYTHONPATH = $Root
$args = @('-m','cti','status')
if ($Json) { $args += '--json' }
& $Python @args
exit $LASTEXITCODE
