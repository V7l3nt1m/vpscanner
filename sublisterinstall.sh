#!/bin/bash
# ================================================================
#  install_sublist3r.sh
#  Instala o Sublist3r e deixa disponível como o comando "sublist3r"
#  em qualquer lugar do terminal.
#
#  USO:
#     chmod +x install_sublist3r.sh
#     ./install_sublist3r.sh
# ================================================================

set -uo pipefail

GREEN=$(tput setaf 2 2>/dev/null || true)
RED=$(tput setaf 1 2>/dev/null || true)
CYAN=$(tput setaf 6 2>/dev/null || true)
RESET=$(tput sgr0 2>/dev/null || true)

info() { echo "${CYAN}[*]${RESET} $*"; }
ok()   { echo "${GREEN}[+]${RESET} $*"; }
errl() { echo "${RED}[x]${RESET} $*"; }

SUB_DIR="/opt/sublist3r"
BIN_PATH="/usr/local/bin/sublist3r"

if ! command -v python3 &> /dev/null; then
    errl "python3 não encontrado. Instale com: sudo apt install python3 python3-pip"
    exit 1
fi

# 1. Clonar (ou atualizar) o repositório
if [ -d "$SUB_DIR" ]; then
    info "Repositório já existe em $SUB_DIR, atualizando..."
    sudo git -C "$SUB_DIR" pull
else
    info "Clonando Sublist3r para $SUB_DIR..."
    sudo git clone --depth 1 https://github.com/aboul3la/Sublist3r.git "$SUB_DIR"
fi

# 2. Instalar dependências Python (sem travar em versões antigas do requirements.txt)
info "Instalando dependências Python..."
if ! sudo pip3 install --break-system-packages -r "$SUB_DIR/requirements.txt" 2>/tmp/sublist3r_pip.log; then
    echo "${RED}Falha instalando via requirements.txt, tentando pacotes individuais...${RESET}"
    sudo pip3 install --break-system-packages requests dnspython argparse
fi

# 3. Criar o wrapper /usr/local/bin/sublist3r que sempre usa python3
info "Criando comando global 'sublist3r'..."
sudo tee "$BIN_PATH" > /dev/null <<EOF
#!/bin/bash
exec python3 "$SUB_DIR/sublist3r.py" "\$@"
EOF
sudo chmod +x "$BIN_PATH"
sudo chmod +x "$SUB_DIR/sublist3r.py"

# 4. Teste
echo
if command -v sublist3r &> /dev/null; then
    ok "Comando 'sublist3r' instalado em $BIN_PATH"
    info "Testando: sublist3r -h"
    sublist3r -h | head -5
else
    errl "Algo deu errado: $BIN_PATH não está no PATH."
    errl "Verifique se /usr/local/bin está no seu \$PATH (echo \$PATH)."
    exit 1
fi
