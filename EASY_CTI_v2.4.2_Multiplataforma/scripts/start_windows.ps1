[CmdletBinding()]
param(
    [switch]$ApiOnly,
    [switch]$DashboardOnly,
    [ValidateRange(5,300)][int]$TimeoutSeconds = 60,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $Root 'scripts\common_windows.ps1')
Import-CtiEnv (Join-Path $Root '.env')
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) { throw 'Ambiente não instalado. Execute .\install_windows.ps1' }
if ($ApiOnly -and $DashboardOnly) { throw 'Use somente -ApiOnly ou -DashboardOnly.' }
$HostAddress = if ($env:CTI_HOST) { $env:CTI_HOST } else { '127.0.0.1' }
$ApiPort = if ($env:CTI_API_PORT) { [int]$env:CTI_API_PORT } else { 8091 }
$UiPort = if ($env:CTI_DASHBOARD_PORT) { [int]$env:CTI_DASHBOARD_PORT } else { 8506 }
if ($ApiPort -eq $UiPort) { throw 'CTI_API_PORT e CTI_DASHBOARD_PORT precisam ser diferentes.' }
if ($HostAddress -notin @('127.0.0.1','localhost','::1') -and $env:CTI_ALLOW_REMOTE -ne 'true') { throw 'Exposição remota bloqueada.' }
$StartApi = -not $DashboardOnly
$StartUi = -not $ApiOnly -and $env:CTI_START_STREAMLIT -ne 'false'
@('data','logs','run') | ForEach-Object { New-Item -ItemType Directory -Force -Path (Join-Path $Root $_) | Out-Null }

function Test-CtiUrl([string]$Url, [switch]$ApiHealth) {
    try {
        if ($ApiHealth) {
            $response = Invoke-RestMethod -Uri $Url -TimeoutSec 2
            return $response.status -eq 'ok'
        }
        $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 2
        return $response.StatusCode -eq 200
    } catch { return $false }
}
function Wait-CtiUrl([string]$Url, [switch]$ApiHealth) {
    for ($i=0; $i -lt $TimeoutSeconds; $i++) {
        if (Test-CtiUrl -Url $Url -ApiHealth:$ApiHealth) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}
function Test-CtiPort([int]$Port) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $pending = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(500, $false)) { return $true }
        try { $client.EndConnect($pending); return $false } catch { return $true }
    } finally { $client.Close() }
}
function Clear-StalePid([string]$Name) {
    $pidFile = Join-Path $Root "run\$Name.pid"
    if (-not (Test-Path $pidFile)) { return }
    try { $oldPid = [int](Get-Content $pidFile -Raw) } catch { Remove-Item $pidFile -Force; return }
    if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) { return }
    Remove-Item $pidFile -Force
}
function Show-LogTail([string]$Name) {
    $path = Join-Path $Root "logs\$Name-error.log"
    if (Test-Path $path) { Write-Host "--- $Name-error.log (últimas linhas) ---"; Get-Content $path -Tail 20 }
}

Clear-StalePid 'api'
Clear-StalePid 'dashboard'
$env:PYTHONPATH = $Root
$env:CTI_API_URL = "http://127.0.0.1:$ApiPort"
$apiUrl = "http://127.0.0.1:$ApiPort/health"
$uiUrl = "http://127.0.0.1:$UiPort/_stcore/health"
$Api = $null
$Dash = $null
$apiReady = Test-CtiUrl -Url $apiUrl -ApiHealth
$ExpectedVersion = (Get-Content (Join-Path $Root 'VERSION') -Raw).Trim()
if ($StartApi -and $apiReady) {
    $runningVersion = $null
    try { $runningVersion = [string](Invoke-RestMethod -Uri $apiUrl -TimeoutSec 2).version } catch {}
    if ($runningVersion -ne $ExpectedVersion) {
        $owner = Get-NetTCPConnection -LocalPort $ApiPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        $detail = if ($owner) { " (PID $($owner.OwningProcess))" } else { '' }
        throw "Outra versão do EASY CTI ($runningVersion) já está rodando na porta $ApiPort$detail. Esta pasta é a versão $ExpectedVersion. Pare a versão antiga (stop_windows.cmd na pasta dela, ou Stop-Process -Id <PID>) ou altere CTI_API_PORT no .env."
    }
}
$uiReady = Test-CtiUrl -Url $uiUrl

if ($StartApi -and -not $apiReady) {
    if (-not (Test-CtiPort $ApiPort)) {
        $owner = Get-NetTCPConnection -LocalPort $ApiPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        $detail = if ($owner) { " PID $($owner.OwningProcess)" } else { '' }
        throw "A porta da API $ApiPort está ocupada$detail. Altere CTI_API_PORT no .env ou encerre o processo existente."
    }
    $Api = Start-Process -FilePath $Python -WorkingDirectory $Root -ArgumentList @('-m','uvicorn','cti.api:app','--host',$HostAddress,'--port',$ApiPort) -RedirectStandardOutput (Join-Path $Root 'logs\api.log') -RedirectStandardError (Join-Path $Root 'logs\api-error.log') -WindowStyle Hidden -PassThru
    Set-Content -NoNewline (Join-Path $Root 'run\api.pid') $Api.Id
} elseif ($StartApi -and $apiReady) {
    Write-Warning "A API do EASY CTI já responde na porta $ApiPort; o processo existente será reutilizado."
}

if ($StartUi -and -not $uiReady) {
    if (-not (Test-CtiPort $UiPort)) {
        Write-Warning "A porta do Streamlit $UiPort está ocupada. A API/HTML continuará disponível."
        $StartUi = $false
    } else {
        $Dash = Start-Process -FilePath $Python -WorkingDirectory $Root -ArgumentList @('-m','streamlit','run',(Join-Path $Root 'cti\dashboard.py'),'--server.address',$HostAddress,'--server.port',$UiPort,'--server.headless','true','--server.enableXsrfProtection','true','--browser.gatherUsageStats','false') -RedirectStandardOutput (Join-Path $Root 'logs\dashboard.log') -RedirectStandardError (Join-Path $Root 'logs\dashboard-error.log') -WindowStyle Hidden -PassThru
        Set-Content -NoNewline (Join-Path $Root 'run\dashboard.pid') $Dash.Id
    }
} elseif ($StartUi -and $uiReady) {
    Write-Warning "O Streamlit já responde na porta $UiPort; o processo existente será reutilizado."
}

if ($StartApi) {
    $apiReady = Wait-CtiUrl -Url $apiUrl -ApiHealth
    if (-not $apiReady) {
        if ($Dash) { Stop-Process -Id $Dash.Id -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $Root 'run\dashboard.pid') -Force -ErrorAction SilentlyContinue }
        if ($Api) { Stop-Process -Id $Api.Id -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $Root 'run\api.pid') -Force -ErrorAction SilentlyContinue }
        Show-LogTail 'api'
        throw 'A API não ficou pronta dentro do tempo limite.'
    }
}
if ($StartUi) {
    $uiReady = Wait-CtiUrl -Url $uiUrl
    if (-not $uiReady) {
        if ($Dash) { Stop-Process -Id $Dash.Id -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $Root 'run\dashboard.pid') -Force -ErrorAction SilentlyContinue }
        Show-LogTail 'dashboard'
        if ($DashboardOnly) { throw 'O Streamlit não ficou pronto dentro do tempo limite.' }
        Write-Warning 'O Streamlit não iniciou, mas a API e o dashboard HTML permanecem disponíveis.'
    }
}
Write-Host "Dashboard HTML: http://$HostAddress`:$ApiPort/dashboard"
Write-Host "API health:     http://$HostAddress`:$ApiPort/health"
Write-Host "API docs:       http://$HostAddress`:$ApiPort/docs"
if ($uiReady) { Write-Host "Streamlit:      http://$HostAddress`:$UiPort" }
# v2.4.1 — primeiro acesso no próprio dashboard: o script NÃO pede usuário nem senha; só avisa (e abre o navegador, se houver).
if ($apiReady) {
    $firstRun = $null
    try { $firstRun = (& $Python -m cti user-status --json 2>$null | Out-String) | ConvertFrom-Json } catch { $firstRun = $null }
    if ($firstRun -and $firstRun.needs_bootstrap -and $firstRun.auth_enabled) {
        $setupUrl = "http://$HostAddress`:$ApiPort/"
        Write-Host ''
        Write-Host "Primeiro acesso ao EASY CTI: abra $setupUrl — o próprio dashboard vai pedir para criar o usuário administrador e a senha."
        Write-Host '  (alternativa pelo terminal: .\.venv\Scripts\python.exe -m cti user-add <usuario> --admin)'
        if (-not $NoBrowser -and [Environment]::UserInteractive) { try { Start-Process $setupUrl | Out-Null } catch { Write-Verbose 'Navegador não aberto.' } }
    }
}
