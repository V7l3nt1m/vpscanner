#!/bin/bash
# ================================================================
#  install_go_tools.sh
#  Instala as ferramentas Go do VPScanner (assume que o Go já
#  está instalado):
#  subfinder, dnsx, httpx, gau, gowitness, hakrawler
#
#  USO:
#     chmod +x install_go_tools.sh
#     ./install_go_tools.sh
# ================================================================

set -uo pipefail

GREEN=$(tput setaf 2 2>/dev/null || true)
RED=$(tput setaf 1 2>/dev/null || true)
YELLOW=$(tput setaf 3 2>/dev/null || true)
CYAN=$(tput setaf 6 2>/dev/null || true)
BOLD=$(tput bold 2>/dev/null || true)
RESET=$(tput sgr0 2>/dev/null || true)

info()  { echo "${CYAN}[*]${RESET} $*"; }
ok()    { echo "${GREEN}[+]${RESET} $*"; }
warnl() { echo "${YELLOW}[!]${RESET} $*"; }
errl()  { echo "${RED}[x]${RESET} $*"; }

INSTALL_LOG="$(mktemp)"
FAILED=()
trap 'rm -f "$INSTALL_LOG"' EXIT

echo "${BOLD}=== Instalador das ferramentas Go do VPScanner ===${RESET}"
echo

if ! command -v go &> /dev/null; then
    errl "Go não encontrado no PATH. Instale o Go antes de rodar este script."
    exit 1
fi
ok "Go encontrado: $(go version)"

mkdir -p "$HOME/go/bin"
export PATH="$PATH:$HOME/go/bin"
if ! grep -q 'HOME/go/bin' "$HOME/.bashrc" 2>/dev/null; then
    echo 'export PATH=$PATH:$HOME/go/bin' >> "$HOME/.bashrc"
fi

# ---------------------------------------------------------------
# Ferramentas Go
# ---------------------------------------------------------------
go_install() {
    local name="$1" pkg="$2"
    if command -v "$name" &> /dev/null; then
        ok "$name já instalado."
        return 0
    fi
    info "Instalando $name via 'go install'..."
    if GOBIN="$HOME/go/bin" go install -v "$pkg" >> "$INSTALL_LOG" 2>&1; then
        ok "$name instalado."
    else
        errl "Falha ao instalar $name. Veja detalhes em: $INSTALL_LOG"
        FAILED+=("$name")
    fi
}

go_install "subfinder"   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
go_install "dnsx"        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
go_install "httpx"       "github.com/projectdiscovery/httpx/cmd/httpx@latest"
go_install "gau"         "github.com/lc/gau/v2/cmd/gau@latest"
go_install "gowitness"   "github.com/sensepost/gowitness@latest"
go_install "hakrawler"   "github.com/hakluke/hakrawler@latest"

# ---------------------------------------------------------------
# Resumo final
# ---------------------------------------------------------------
echo
echo "${BOLD}=== Verificação final das ferramentas Go ===${RESET}"
GO_TOOLS=(subfinder dnsx httpx gau gowitness hakrawler)
STILL_MISSING=()
for cmd in "${GO_TOOLS[@]}"; do
    if command -v "$cmd" &> /dev/null; then
        ok "$cmd"
    else
        errl "$cmd (ausente)"
        STILL_MISSING+=("$cmd")
    fi
done

echo
if [ "${#STILL_MISSING[@]}" -eq 0 ]; then
    echo "${GREEN}${BOLD}Todas as ferramentas Go foram instaladas com sucesso!${RESET}"
    echo
    warnl "Abra um novo terminal (ou rode: source ~/.bashrc) para carregar o PATH atualizado."
else
    echo "${YELLOW}${BOLD}Ferramentas ainda faltando: ${STILL_MISSING[*]}${RESET}"
    echo "Log detalhado em: $INSTALL_LOG (copie-o antes de fechar o terminal, pois é temporário)."
fi
