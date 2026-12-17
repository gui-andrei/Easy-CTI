[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourcePath,
    [switch]$KeepCurrentEnv
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Source = (Resolve-Path $SourcePath).Path
if ($Source -eq $Root) { throw 'A origem precisa ser uma instalação anterior diferente da pasta atual.' }
if (-not (Test-Path (Join-Path $Source 'data'))) { throw 'A origem não contém a pasta data.' }
foreach ($name in @('api','dashboard')) {
    $pidFile = Join-Path $Root "run\$name.pid"
    if (Test-Path $pidFile) {
        $processId = [int](Get-Content $pidFile -Raw)
        if (Get-Process -Id $processId -ErrorAction SilentlyContinue) { throw 'Pare o CTI atual antes da migração.' }
    }
}
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Backup = Join-Path $Root "backups\migration-$Stamp"
New-Item -ItemType Directory -Force -Path $Backup | Out-Null
if (Test-Path (Join-Path $Root 'data')) { Copy-Item (Join-Path $Root 'data') $Backup -Recurse -Force }
if (Test-Path (Join-Path $Root '.env')) { Copy-Item (Join-Path $Root '.env') $Backup -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'data') | Out-Null
Copy-Item (Join-Path $Source 'data\*') (Join-Path $Root 'data') -Recurse -Force
if (-not $KeepCurrentEnv -and (Test-Path (Join-Path $Source '.env'))) { Copy-Item (Join-Path $Source '.env') (Join-Path $Root '.env') -Force }
Write-Host "Migração concluída. Backup anterior: $Backup"
Write-Host 'Execute .\install_windows.ps1 e depois .\start_windows.cmd.'
