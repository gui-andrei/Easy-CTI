[CmdletBinding()]
param([switch]$ValidateOnly, [switch]$Start, [switch]$InstallProjectDiscovery, [switch]$InstallProjectDiscoveryExtras)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
function Find-Python {
    # Corrigido na v1.1.0: a verificação de versão não imprime nada, então a função
    # devolve somente o caminho do python.exe (antes devolvia versão + caminho).
    $candidates = @()
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notlike '*WindowsApps*') { $candidates += $cmd.Source }
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        $fromLauncher = (& $py.Source -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
        if ($fromLauncher) { $candidates += $fromLauncher.Trim() }
    }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path $candidate)) { continue }
        & $candidate -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" *> $null
        if ($LASTEXITCODE -eq 0) { return [string]$candidate }
    }
    throw 'Python 3.10+ não encontrado. Instale pelo python.org e marque "Add Python to PATH".'
}
$Python = Find-Python
Write-Host "Python encontrado: $Python"
$required = @('requirements.txt','cti\api.py','scripts\start_windows.ps1','scripts\stop_windows.ps1','scripts\status_windows.ps1')
foreach ($item in $required) { if (-not (Test-Path (Join-Path $Root $item))) { throw "Arquivo obrigatório ausente: $item" } }
& $Python -m compileall -q (Join-Path $Root 'cti')
if ($LASTEXITCODE -ne 0) { throw 'Falha na compilação Python.' }
if ($ValidateOnly) { Write-Host 'Pré-validação concluída. Nenhum pacote foi instalado.'; exit 0 }
$Venv = Join-Path $Root '.venv'
if (-not (Test-Path (Join-Path $Venv 'Scripts\python.exe'))) { & $Python -m venv $Venv }
$VenvPython = Join-Path $Venv 'Scripts\python.exe'
& $VenvPython -m pip install --upgrade pip setuptools wheel
& $VenvPython -m pip install --requirement (Join-Path $Root 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Falha ao instalar dependências Python.' }
$EnvFile = Join-Path $Root '.env'
if (-not (Test-Path $EnvFile)) { Copy-Item (Join-Path $Root '.env.example') $EnvFile }
else {
    # Migração v1.0.0 -> v1.1.0: banco passa a se chamar data/cti.db
    $envText = Get-Content $EnvFile -Raw
    $newText = $envText -replace '(?m)^CTI_DB_PATH=data/cti_[A-Za-z0-9]+\.db\s*$', 'CTI_DB_PATH=data/cti.db'
    if ($newText -ne $envText) { Set-Content -Path $EnvFile -Value $newText -NoNewline; Write-Host 'Configuração do banco migrada para data/cti.db' }
}
@('data','logs','run') | ForEach-Object { New-Item -ItemType Directory -Force -Path (Join-Path $Root $_) | Out-Null }
$env:PYTHONPATH = $Root
& $VenvPython -m cti init-db | Out-Null
& $VenvPython -m cti doctor --no-port-check
if ($LASTEXITCODE -ne 0) { throw 'O diagnóstico pós-instalação encontrou erros.' }
$Identity = "$env:USERDOMAIN\$env:USERNAME"
try { & icacls.exe (Join-Path $Root 'data') /inheritance:r /grant:r "${Identity}:(OI)(CI)F" | Out-Null } catch { Write-Warning 'Não foi possível restringir a ACL da pasta data; revise as permissões manualmente.' }
Write-Host "EASY CTI instalado em: $Root"
Write-Host "Inicie com: .\start_windows.cmd"
Write-Host "Primeiro acesso ao EASY CTI: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha."
Write-Host '  (alternativa pelo terminal: .\.venv\Scripts\python.exe -m cti user-add <usuario> --admin)'
if ($InstallProjectDiscovery) {
    # Opcional: subfinder, dnsx, naabu, httpx, nuclei, tlsx, uncover, asnmap, vulnx e notify (ProjectDiscovery). Nada é executado contra alvos.
    try { & (Join-Path $Root 'scripts\projectdiscovery_windows.ps1') -Action Install } catch { Write-Warning 'Ferramentas ProjectDiscovery não instaladas; o CTI funciona sem elas.' }
} elseif ($InstallProjectDiscoveryExtras) {
    # Opcional (v2.4.0): só tlsx, uncover, asnmap, vulnx e notify. Nada é executado contra alvos.
    try { & (Join-Path $Root 'scripts\projectdiscovery_windows.ps1') -Action Install -Tools tlsx,uncover,asnmap,vulnx,notify } catch { Write-Warning 'Ferramentas não instaladas; o CTI funciona sem elas.' }
}
if ($Start) { & (Join-Path $Root 'scripts\start_windows.ps1') }
