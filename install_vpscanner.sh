#!/bin/bash
# ================================================================
#  install_vpscanner.sh
#  Instalador de dependências do VPScanner
#  (subfinder, sublist3r, dnsx, httpx, gowitness, gau, uro, ripgrep,
#   hakrawler, jq, curl, host)
#
#  Testado em: Debian / Ubuntu / Kali (apt-get)
#  Requer: sudo
#
#  USO:
#     chmod +x install_vpscanner.sh
#     ./install_vpscanner.sh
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

GO_VERSION="1.22.4"
INSTALL_LOG="$(mktemp)"
FAILED=()

trap 'rm -f "$INSTALL_LOG"' EXIT

# ---------------------------------------------------------------
# 0. Checagens iniciais
# ---------------------------------------------------------------
if [ "$(id -u)" -eq 0 ]; then
    warnl "Rodando como root. Alguns passos (Go em \$HOME) usarão o HOME do root."
fi

if ! command -v apt-get &> /dev/null; then
    errl "Este instalador suporta apenas distros baseadas em Debian/Ubuntu (apt-get)."
    errl "Instale as dependências manualmente no seu sistema."
    exit 1
fi

if ! command -v sudo &> /dev/null; then
    errl "'sudo' não encontrado. Rode este script como root ou instale o sudo."
    exit 1
fi

echo "${BOLD}=== Instalador de dependências do VPScanner ===${RESET}"
echo

# ---------------------------------------------------------------
# 1. Pacotes de sistema via apt
# ---------------------------------------------------------------
info "Atualizando índice de pacotes (apt-get update)..."
sudo apt-get update -y >> "$INSTALL_LOG" 2>&1 || warnl "Falha ao atualizar índice de pacotes (seguindo mesmo assim)."

APT_PACKAGES=(
    curl
    git
    build-essential
    python3
    python3-pip
    python3-venv
    ripgrep       # fornece o comando 'rg'
    jq
    dnsutils      # fornece o comando 'host'
    chromium      # necessário para o gowitness tirar screenshots
    unzip
    wget
)

sudo apt-get install -y massdns >> "$INSTALL_LOG" 2>&1 || warnl "massdns indisponível no apt (opcional: só para o motor puredns)."
info "Instalando pacotes via apt: ${APT_PACKAGES[*]}"
if sudo apt-get install -y "${APT_PACKAGES[@]}" >> "$INSTALL_LOG" 2>&1; then
    ok "Pacotes apt instalados com sucesso."
else
    warnl "Alguns pacotes apt podem ter falhado. Tentando instalar chromium-browser como alternativa..."
    sudo apt-get install -y chromium-browser >> "$INSTALL_LOG" 2>&1 || true
fi

# ---------------------------------------------------------------
# 1b. Navegador para os screenshots (o chromium do apt no Ubuntu
#     costuma ser só um atalho para snap, que falha em muitos VPS)
# ---------------------------------------------------------------
browser_ok() {
    local c
    for c in google-chrome google-chrome-stable chromium chromium-browser; do
        if command -v "$c" &> /dev/null && "$c" --version >/dev/null 2>&1; then
            ok "Navegador para screenshots: $c"
            return 0
        fi
    done
    return 1
}
if ! browser_ok; then
    if [ "$(uname -m)" = "x86_64" ]; then
        info "Chromium funcional não encontrado. Instalando Google Chrome (.deb)..."
        if wget -q "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb" -O /tmp/chrome.deb \
            && sudo apt-get install -y /tmp/chrome.deb >> "$INSTALL_LOG" 2>&1; then
            rm -f /tmp/chrome.deb
            browser_ok || FAILED+=("chrome")
        else
            errl "Falha ao instalar o Google Chrome. Instale um Chrome/Chromium e, se preciso, defina CHROME_PATH."
            FAILED+=("chrome")
        fi
    else
        warnl "Instale um Chrome/Chromium para esta arquitetura (screenshots) e, se preciso, defina CHROME_PATH."
        FAILED+=("chrome")
    fi
fi

# ---------------------------------------------------------------
# 2. Go (necessário para subfinder, dnsx, httpx, gowitness, gau,
#    hakrawler)
# ---------------------------------------------------------------
install_go() {
    local arch
    case "$(uname -m)" in
        x86_64)  arch="amd64" ;;
        aarch64) arch="arm64" ;;
        armv7l)  arch="armv6l" ;;
        *) errl "Arquitetura $(uname -m) não suportada automaticamente para o Go."; return 1 ;;
    esac

    info "Baixando Go ${GO_VERSION} (${arch})..."
    local tarball="go${GO_VERSION}.linux-${arch}.tar.gz"
    if ! wget -q "https://go.dev/dl/${tarball}" -O "/tmp/${tarball}"; then
        errl "Falha ao baixar o Go."
        return 1
    fi

    sudo rm -rf /usr/local/go
    sudo tar -C /usr/local -xzf "/tmp/${tarball}"
    rm -f "/tmp/${tarball}"

    if ! grep -q '/usr/local/go/bin' "$HOME/.bashrc" 2>/dev/null; then
        echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> "$HOME/.bashrc"
    fi
    export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"
    ok "Go ${GO_VERSION} instalado em /usr/local/go."
}

if command -v go &> /dev/null; then
    ok "Go já instalado: $(go version)"
    export PATH="$PATH:$HOME/go/bin"
else
    install_go || FAILED+=("go")
fi

mkdir -p "$HOME/go/bin"
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"

# ---------------------------------------------------------------
# 3. Ferramentas Go (go install)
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

if command -v go &> /dev/null; then
    go_install "subfinder"  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    go_install "dnsx"       "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    go_install "httpx"      "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    go_install "gau"        "github.com/lc/gau/v2/cmd/gau@latest"
    go_install "gowitness"  "github.com/sensepost/gowitness@latest"
    go_install "hakrawler"  "github.com/hakluke/hakrawler@latest"
    go_install "nuclei"     "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    go_install "puredns"    "github.com/d3mondev/puredns/v2@latest"
else
    warnl "Go não disponível — pulando instalação das ferramentas Go."
    FAILED+=("subfinder" "dnsx" "httpx" "gau" "gowitness" "hakrawler")
fi

# ---------------------------------------------------------------
# 4. sublist3r e uro (Python)
# ---------------------------------------------------------------
PIP_CMD="pip3"
command -v pip3 &> /dev/null || PIP_CMD="pip"

if command -v sublist3r &> /dev/null; then
    ok "sublist3r já instalado."
else
    info "Instalando sublist3r..."
    SUB_DIR="/opt/sublist3r"
    if [ ! -d "$SUB_DIR" ]; then
        sudo git clone --depth 1 https://github.com/aboul3la/Sublist3r.git "$SUB_DIR" >> "$INSTALL_LOG" 2>&1
    fi
    if [ -d "$SUB_DIR" ]; then
        sudo "$PIP_CMD" install --break-system-packages -r "$SUB_DIR/requirements.txt" >> "$INSTALL_LOG" 2>&1
        sudo ln -sf "$SUB_DIR/sublist3r.py" /usr/local/bin/sublist3r
        sudo chmod +x "$SUB_DIR/sublist3r.py"
        if command -v sublist3r &> /dev/null; then
            ok "sublist3r instalado (link em /usr/local/bin/sublist3r)."
        else
            errl "Falha ao configurar sublist3r."
            FAILED+=("sublist3r")
        fi
    else
        errl "Falha ao clonar o repositório do sublist3r."
        FAILED+=("sublist3r")
    fi
fi

if command -v uro &> /dev/null; then
    ok "uro já instalado."
else
    info "Instalando uro via pip..."
    if "$PIP_CMD" install --break-system-packages --user uro >> "$INSTALL_LOG" 2>&1 \
        || "$PIP_CMD" install --user uro >> "$INSTALL_LOG" 2>&1; then
        if ! grep -q '.local/bin' "$HOME/.bashrc" 2>/dev/null; then
            echo 'export PATH=$PATH:$HOME/.local/bin' >> "$HOME/.bashrc"
        fi
        export PATH="$PATH:$HOME/.local/bin"
        ok "uro instalado."
    else
        errl "Falha ao instalar uro."
        FAILED+=("uro")
    fi
fi

# ---------------------------------------------------------------
# 5. Resumo final
# ---------------------------------------------------------------
echo
echo "${BOLD}=== Verificação final das dependências ===${RESET}"
ALL_DEPS=(subfinder sublist3r dnsx httpx gowitness gau hakrawler nuclei puredns massdns node npm)
STILL_MISSING=()
for cmd in "${ALL_DEPS[@]}"; do
    if command -v "$cmd" &> /dev/null; then
        ok "$cmd"
    else
        errl "$cmd (ausente)"
        STILL_MISSING+=("$cmd")
    fi
done

echo
if [ "${#STILL_MISSING[@]}" -eq 0 ]; then
    echo "${GREEN}${BOLD}Todas as dependências do VPScanner foram instaladas com sucesso!${RESET}"
    echo
    warnl "Abra um novo terminal (ou rode: source ~/.bashrc) para carregar o PATH atualizado."
else
    echo "${YELLOW}${BOLD}Dependências ainda faltando: ${STILL_MISSING[*]}${RESET}"
    echo "Verifique o log detalhado em: $INSTALL_LOG (copie-o antes de fechar o terminal, pois é temporário)."
    echo "Você pode tentar instalar essas ferramentas manualmente e rodar este script novamente."
fi

echo
info "Após garantir todas as dependências, rode o VPScanner com:"
echo "   ./vpscanner.sh <listadedominios.txt>"
