#!/usr/bin/env bash
# Instala subfinder, dnsx, naabu, httpx, nuclei e (v2.4.0) tlsx, uncover, asnmap, vulnx e notify (ProjectDiscovery,
# licença MIT) para o usuário atual, em ~/.local/bin, a partir das releases oficiais do GitHub com verificação SHA-256.
# NÃO executa nenhuma varredura, consulta ou notificação.
# Uso: scripts/projectdiscovery_ubuntu.sh install|status [ferramenta ...]   (ex.: install tlsx uncover asnmap vulnx notify)
set -Eeuo pipefail
ACTION="${1:-install}"
BIN="${CTI_PD_BIN:-$HOME/.local/bin}"
ALL=(subfinder dnsx naabu httpx nuclei tlsx uncover asnmap vulnx notify)
shift || true
if [[ $# -gt 0 ]]; then
  TOOLS=()
  for t in "$@"; do [[ " ${ALL[*]} " == *" $t "* ]] || { echo "Ferramenta desconhecida: $t (use: ${ALL[*]})" >&2; exit 2; }; TOOLS+=("$t"); done
else
  TOOLS=("${ALL[@]}")
fi
# repositório de cada ferramenta (o cvemap foi renomeado para vulnx; a API antiga do cvemap foi descontinuada em 01/08/2025)
repo() { case "$1" in vulnx) echo vulnx ;; *) echo "$1" ;; esac; }
ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "Arquitetura não suportada: $ARCH" >&2; exit 1 ;; esac
status() { for t in "${TOOLS[@]}"; do if command -v "$t" >/dev/null 2>&1 || [[ -x "$BIN/$t" ]]; then echo "OK  $t"; else echo "--  $t (não instalado)"; fi; done; }
latest() { curl -fsSI "https://github.com/projectdiscovery/$(repo "$1")/releases/latest" | tr -d '\r' | awk -F'/tag/v' 'tolower($0) ~ /^location:/ {print $2}'; }
install_tool() {
  local t="$1" ver tmp zip sums
  ver="$(latest "$t")"; [[ -n "$ver" ]] || { echo "Não foi possível descobrir a versão de $t" >&2; return 1; }
  tmp="$(mktemp -d)"; zip="${t}_${ver}_linux_${ARCH}.zip"; sums="${t}_${ver}_checksums.txt"
  curl -fsSL -o "$tmp/$zip" "https://github.com/projectdiscovery/$(repo "$t")/releases/download/v${ver}/$zip"
  curl -fsSL -o "$tmp/$sums" "https://github.com/projectdiscovery/$(repo "$t")/releases/download/v${ver}/$sums"
  (cd "$tmp" && grep " $zip\$" "$sums" | sha256sum -c -) || { echo "Checksum inválido para $zip" >&2; rm -rf "$tmp"; return 1; }
  python3 -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[2], sys.argv[3])" "$tmp/$zip" "$t" "$tmp"
  install -m 0755 "$tmp/$t" "$BIN/$t"; rm -rf "$tmp"; echo "Instalado: $t v$ver em $BIN/$t"
}
case "$ACTION" in
  status) status ;;
  install)
    [[ $EUID -ne 0 ]] || { echo "Execute como usuário comum (sem root)." >&2; exit 1; }
    command -v curl >/dev/null || { echo "curl não encontrado" >&2; exit 1; }
    mkdir -p "$BIN"
    if command -v apt-get >/dev/null 2>&1; then sudo apt-get install -y libpcap0.8 unzip >/dev/null || true; fi  # naabu usa libpcap
    for t in "${TOOLS[@]}"; do install_tool "$t" || echo "[aviso] $t não instalado; o CTI segue sem ele."; done
    echo "Nenhuma varredura, consulta ou notificação foi executada. Chaves (PDCP_API_KEY, uncover, webhooks do notify) vão no cofre do CTI, nunca em arquivos de configuração das ferramentas."
    echo "Nenhuma varredura foi executada. Garanta $BIN no PATH ou defina CTI_<FERRAMENTA>_PATH no .env."
    echo "Templates do nuclei: use o botão 'Atualizar templates do nuclei' no dashboard (administrador) ou 'nuclei -update-templates'."
    status ;;
  *) echo "Uso: $0 install|status [ferramenta ...]" >&2; exit 2 ;;
esac
