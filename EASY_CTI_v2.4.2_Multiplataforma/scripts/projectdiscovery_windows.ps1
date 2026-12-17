# Instala subfinder, dnsx, naabu, httpx, nuclei e (v2.4.0) tlsx, uncover, asnmap, vulnx e notify (ProjectDiscovery, MIT)
# para o usuário atual em %LOCALAPPDATA%\ProjectDiscovery\bin, a partir das releases oficiais do GitHub com verificação
# SHA-256. NÃO executa nenhuma varredura, consulta ou notificação.
# Uso: .\scripts\projectdiscovery_windows.ps1 -Action Install|Status [-Tools tlsx,uncover,asnmap,vulnx,notify]
[CmdletBinding()]
param([ValidateSet('Install','Status')][string]$Action = 'Install',
      [ValidateSet('subfinder','dnsx','naabu','httpx','nuclei','tlsx','uncover','asnmap','vulnx','notify')][string[]]$Tools = @('subfinder','dnsx','naabu','httpx','nuclei','tlsx','uncover','asnmap','vulnx','notify'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Bin = Join-Path $env:LOCALAPPDATA 'ProjectDiscovery\bin'
# repositório de cada ferramenta (o cvemap foi renomeado para vulnx; a API antiga do cvemap foi descontinuada em 01/08/2025)
function Get-Repo([string]$t) { if ($t -eq 'vulnx') { 'vulnx' } else { $t } }
function Show-Status { foreach ($t in $Tools) { $p = Join-Path $Bin "$t.exe"; if ((Test-Path $p) -or (Get-Command "$t.exe" -ErrorAction SilentlyContinue)) { "OK  $t" } else { "--  $t (não instalado)" } } }
function Get-Latest([string]$t) {
    $r = Invoke-WebRequest -Uri "https://github.com/projectdiscovery/$(Get-Repo $t)/releases/latest" -MaximumRedirection 0 -ErrorAction SilentlyContinue -UseBasicParsing
    $loc = $r.Headers.Location; if (-not $loc) { throw "Versão de $t não encontrada" }
    return ($loc -split '/tag/v')[-1]
}
function Install-Tool([string]$t) {
    $ver = Get-Latest $t
    $zip = "${t}_${ver}_windows_amd64.zip"; $sums = "${t}_${ver}_checksums.txt"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("pd-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/projectdiscovery/$(Get-Repo $t)/releases/download/v$ver/$zip" -OutFile (Join-Path $tmp $zip)
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/projectdiscovery/$(Get-Repo $t)/releases/download/v$ver/$sums" -OutFile (Join-Path $tmp $sums)
        $expected = ((Get-Content (Join-Path $tmp $sums)) | Where-Object { $_ -match " $([regex]::Escape($zip))$" } | Select-Object -First 1).Split(' ')[0]
        $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $zip)).Hash.ToLower()
        if ($expected -ne $actual) { throw "Checksum inválido para $zip" }
        Expand-Archive -Path (Join-Path $tmp $zip) -DestinationPath $tmp -Force
        Copy-Item (Join-Path $tmp "$t.exe") (Join-Path $Bin "$t.exe") -Force
        Write-Host "Instalado: $t v$ver em $Bin"
    } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
}
if ($Action -eq 'Status') { Show-Status; exit 0 }
New-Item -ItemType Directory -Force -Path $Bin | Out-Null
foreach ($t in $Tools) { try { Install-Tool $t } catch { Write-Warning "$t não instalado ($($_.Exception.Message)); o CTI segue sem ele." } }
Write-Host "Nenhuma varredura, consulta ou notificação foi executada. Chaves (PDCP_API_KEY, uncover, webhooks do notify) vão no cofre do CTI."
Write-Host "Nenhuma varredura foi executada. Adicione $Bin ao PATH do usuário ou defina CTI_<FERRAMENTA>_PATH no .env."
Write-Host "naabu no Windows exige Npcap (npcap.com). Templates do nuclei: botão 'Atualizar templates do nuclei' no dashboard."
Show-Status
