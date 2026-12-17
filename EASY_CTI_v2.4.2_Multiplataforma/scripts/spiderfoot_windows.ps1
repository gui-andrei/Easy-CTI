<#
.SYNOPSIS
  Auxiliar OPCIONAL do CTI (desde a v2.2.0): instala e executa o SpiderFoot 4.0 em pasta e ambiente virtual
  próprios, sempre vinculado a 127.0.0.1. O CTI funciona normalmente sem o SpiderFoot.
.EXAMPLE
  .\scripts\spiderfoot_windows.ps1 -Action Install
  .\scripts\spiderfoot_windows.ps1 -Action Start
  .\scripts\spiderfoot_windows.ps1 -Action Status
  .\scripts\spiderfoot_windows.ps1 -Action Stop
#>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Start', 'Stop', 'Status')]
    [string]$Action = 'Status',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'CTI-SpiderFoot'),
    [string]$Listen = '127.0.0.1:5001',
    [string]$Version = 'v4.0'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Listen -notmatch '^(127\.0\.0\.1|localhost):(\d{2,5})$') {
    throw 'Listen deve ser 127.0.0.1:PORTA ou localhost:PORTA (exposição remota bloqueada).'
}
$Port = [int]$Matches[2]
if ($Port -lt 1024 -or $Port -gt 65535) { throw "Porta inválida: $Port" }
$AppDir = Join-Path $InstallDir 'app'
$VenvPy = Join-Path $InstallDir 'venv\Scripts\python.exe'
$PidFile = Join-Path $InstallDir 'spiderfoot.pid'
$LogOut = Join-Path $InstallDir 'spiderfoot.log'
$LogErr = Join-Path $InstallDir 'spiderfoot.err.log'

function Get-BasePython {
    if (Get-Command py -ErrorAction SilentlyContinue) { return [pscustomobject]@{ Exe = 'py'; Args = @('-3') } }
    if (Get-Command python -ErrorAction SilentlyContinue) { return [pscustomobject]@{ Exe = 'python'; Args = @() } }
    throw 'Python 3 não encontrado. Instale pelo python.org (3.10 ou 3.11 recomendados para o SpiderFoot 4.0).'
}

function Test-SpiderFoot {
    try {
        $r = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/ping" -Headers @{ Accept = 'application/json' } -TimeoutSec 3
        if ($r -and $r[0] -eq 'SUCCESS') { Write-Host "SpiderFoot $($r[1]) respondendo em http://127.0.0.1:$Port"; return $true }
    } catch { }
    return $false
}

function Get-RunningProcess {
    if (-not (Test-Path $PidFile)) { return $null }
    $procId = [int](Get-Content $PidFile -Raw)
    return Get-Process -Id $procId -ErrorAction SilentlyContinue
}

switch ($Action) {
    'Install' {
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        if (-not (Test-Path (Join-Path $AppDir 'sf.py'))) {
            if (Get-Command git -ErrorAction SilentlyContinue) {
                git clone --depth 1 --branch $Version https://github.com/smicallef/spiderfoot.git $AppDir
                if ($LASTEXITCODE -ne 0) { throw 'Falha ao clonar o SpiderFoot.' }
            } else {
                $zip = Join-Path $InstallDir "spiderfoot-$Version.zip"
                Invoke-WebRequest -Uri "https://github.com/smicallef/spiderfoot/archive/refs/tags/$Version.zip" -OutFile $zip -UseBasicParsing
                Expand-Archive -Path $zip -DestinationPath $InstallDir -Force
                $extracted = Get-ChildItem -Path $InstallDir -Directory | Where-Object { $_.Name -like 'spiderfoot-*' } | Select-Object -First 1
                Move-Item -Path $extracted.FullName -Destination $AppDir
                Remove-Item $zip -Force
            }
        } else { Write-Host "SpiderFoot já presente em $AppDir" }
        $py = Get-BasePython
        $pyArgs = @($py.Args) + @('-m', 'venv', (Join-Path $InstallDir 'venv'))
        & $py.Exe @pyArgs
        if ($LASTEXITCODE -ne 0) { throw 'Falha ao criar o ambiente virtual do SpiderFoot.' }
        & $VenvPy -m pip install --upgrade pip wheel
        if ($LASTEXITCODE -ne 0) { throw 'Falha ao atualizar o pip do ambiente do SpiderFoot.' }
        & $VenvPy -m pip install --requirement (Join-Path $AppDir 'requirements.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Falha nas dependências do SpiderFoot 4.0 (2022). Use Python 3.10/3.11 ou Docker.' }
        Write-Host "SpiderFoot instalado em $InstallDir (separado do CTI)."
        Write-Host "No .env do CTI: CTI_SPIDERFOOT_ENABLED=true e CTI_SPIDERFOOT_URL=http://127.0.0.1:$Port"
    }
    'Start' {
        if (-not (Test-Path $VenvPy)) { throw 'Execute primeiro: -Action Install' }
        if (Get-RunningProcess) { Write-Host 'SpiderFoot já em execução.'; [void](Test-SpiderFoot); break }
        $p = Start-Process -FilePath $VenvPy -ArgumentList @('sf.py', '-l', $Listen) -WorkingDirectory $AppDir `
            -RedirectStandardOutput $LogOut -RedirectStandardError $LogErr -WindowStyle Hidden -PassThru
        Set-Content -Path $PidFile -Value $p.Id -Encoding ascii
        for ($i = 0; $i -lt 30; $i++) { if (Test-SpiderFoot) { exit 0 }; Start-Sleep -Seconds 1 }
        throw "SpiderFoot não respondeu em 30 s; consulte $LogErr"
    }
    'Stop' {
        $p = Get-RunningProcess
        if ($p) { Stop-Process -Id $p.Id -Force; Write-Host 'SpiderFoot encerrado.' } else { Write-Host 'SpiderFoot não está em execução por este script.' }
        Remove-Item $PidFile -ErrorAction SilentlyContinue
    }
    'Status' {
        $p = Get-RunningProcess
        if ($p) { Write-Host "PID $($p.Id) ativo" } else { Write-Host 'PID não registrado ou obsoleto' }
        if (-not (Test-SpiderFoot)) { Write-Host "SpiderFoot indisponível em 127.0.0.1:$Port"; exit 1 }
    }
}
