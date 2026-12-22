#!/bin/bash
# LEGADO: o orquestrador atual está em src/ (TypeScript). Este script não recebe mais melhorias.

# ================== VPScanner v2 ==================
# Recon automatizado para Bug Bounty & Pentest (apenas alvos AUTORIZADOS / em escopo)
# Autor: Valentim Prado (v7l3nt1m)
# HackerOne: https://hackerone.com/v7l3nt1m
#
# O que faz:
#   1. Enumeração de subdomínios (subfinder + sublist3r, em paralelo por domínio)
#   2. Filtro de escopo (só mantém o que pertence aos domínios dados; respeita --exclude)
#   3. Filtro DNS rápido (dnsx, opcional) para descartar NXDOMAIN antes do httpx
#   4. Hosts vivos (httpx em chunks paralelos, saída JSON)
#   5. Em paralelo: takeover (CNAME de 404), screenshots, wayback (gau+uro) e crawl (hakrawler)
#
# DEPENDÊNCIAS
#   obrigatórias: subfinder httpx jq curl host xargs flock
#   opcionais   : sublist3r dnsx gowitness gau uro rg hakrawler
#                 (se faltar uma opcional, só aquela etapa é ignorada)
#
# USO
#   ./vpscanner.sh <dominios.txt> [opções]
#     --profile gentle|balanced|fast   intensidade (padrão: balanced)
#     --screenshots smart|all|off      padrão: smart (só páginas distintas)
#     --max-screenshots N              padrão: 1500
#     --exclude <arquivo>              domínios fora de escopo (um por linha)
#     --no-wayback / --no-crawl        desliga a etapa
#     --max-retries N                  tentativas por comando (padrão 2; 0 = infinito)
# =================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="2.0"

wordlist="${1:-}"
[ $# -gt 0 ] && shift
profile="balanced"; screenshots="smart"; max_shots=1500; max_retries=2
exclude_file=""; do_wayback=true; do_crawl=true
while [ $# -gt 0 ]; do
    case "$1" in
        --profile)         profile="${2:-balanced}";    shift 2 || shift ;;
        --screenshots)     screenshots="${2:-smart}";   shift 2 || shift ;;
        --max-screenshots) max_shots="${2:-1500}";      shift 2 || shift ;;
        --max-retries)     max_retries="${2:-2}";       shift 2 || shift ;;
        --exclude)         exclude_file="${2:-}";       shift 2 || shift ;;
        --no-wayback)      do_wayback=false; shift ;;
        --no-crawl)        do_crawl=false; shift ;;
        --skip-ports)      shift ;;   # compatibilidade: scan de portas foi removido
        *)                 shift ;;
    esac
done
[[ "$max_retries" =~ ^[0-9]+$ ]] || max_retries=2
[[ "$max_shots" =~ ^[0-9]+$ ]] || max_shots=1500
case "$screenshots" in smart|all|off) ;; *) screenshots="smart" ;; esac

# ---------- perfis de desempenho ----------
# SF/SL = domínios processados em paralelo (subfinder / sublist3r)
# DNSX_T threads do dnsx | HX_T/HX_RL threads e req/s do httpx (divididos entre HX_PAR chunks)
# SHOT_T threads do gowitness | CNAME_PAR consultas CNAME simultâneas
# GAU_PAR domínios simultâneos no gau | HAK_PAR domínios simultâneos no hakrawler
case "$profile" in
    gentle)   SF_PAR=3;  SL_PAR=2;  DNSX_T=100; HX_T=30;  HX_RL=100;  HX_PAR=2; HX_TO=15; SHOT_T=4;  CNAME_PAR=20;  GAU_PAR=4;  GAU_T=5;  HAK_PAR=2 ;;
    fast)     SF_PAR=16; SL_PAR=8;  DNSX_T=600; HX_T=240; HX_RL=1500; HX_PAR=4; HX_TO=8;  SHOT_T=16; CNAME_PAR=100; GAU_PAR=16; GAU_T=20; HAK_PAR=10 ;;
    *)        profile="balanced"
              SF_PAR=8;  SL_PAR=5;  DNSX_T=300; HX_T=100; HX_RL=500;  HX_PAR=3; HX_TO=10; SHOT_T=8;  CNAME_PAR=50;  GAU_PAR=8;  GAU_T=10; HAK_PAR=5 ;;
esac
SL_ENGINES="${SL_ENGINES:-baidu,yahoo,netcraft,dnsdumpster,virustotal,threatcrowd,ssl,passivedns}"
DNS_PREFILTER_MIN=500   # só usa o filtro DNS se houver mais subdomínios que isso

GREEN=$(tput setaf 2 2>/dev/null || true)
RED=$(tput setaf 1 2>/dev/null || true)
YELLOW=$(tput setaf 3 2>/dev/null || true)
CYAN=$(tput setaf 6 2>/dev/null || true)
BLUE=$(tput setaf 4 2>/dev/null || true)
BOLD=$(tput bold 2>/dev/null || true)
RESET=$(tput sgr0 2>/dev/null || true)

# ================== SAÍDA AO VIVO (fd 3) ==================
# A linha de status ao vivo vai para /dev/tty (fd 3), nunca para o log.
if [ -t 1 ] && exec 3>/dev/tty 2>/dev/null; then LIVE=true; else exec 3>/dev/null; LIVE=false; fi

_clr()    { [ "$LIVE" = true ] && printf '\r\033[K' >&3; return 0; }
info()    { _clr; echo "${CYAN}[*]${RESET} $*"; }
ok()      { _clr; echo "${GREEN}[+]${RESET} $*"; }
warnl()   { _clr; echo "${YELLOW}[!]${RESET} $*"; }
errl()    { _clr; echo "${RED}[x]${RESET} $*"; }
section() { _clr; echo; echo "${BLUE}${BOLD}── $* ──${RESET}"; }
have()    { command -v "$1" >/dev/null 2>&1; }

draw_bar() {
    local pct="$1" width=24 filled bar="" i
    filled=$(( pct * width / 100 )); [ "$filled" -gt "$width" ] && filled=$width
    for ((i = 0; i < width; i++)); do [ "$i" -lt "$filled" ] && bar+="█" || bar+="░"; done
    echo "$bar"
}

if [ -z "$wordlist" ]; then
    sed -n '/^# USO/,/^# ====/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' | head -n -1
    exit 1
fi
[ -f "$wordlist" ] || { errl "Arquivo '$wordlist' não encontrado."; exit 1; }
[ -s "$wordlist" ] || { errl "Arquivo '$wordlist' está vazio."; exit 1; }
wordlist="$(cd "$(dirname "$wordlist")" && pwd)/$(basename "$wordlist")"
if [ -n "$exclude_file" ] && [ -f "$exclude_file" ]; then
    exclude_file="$(cd "$(dirname "$exclude_file")" && pwd)/$(basename "$exclude_file")"
else
    exclude_file=""
fi

# ================== DEPENDÊNCIAS ==================
missing=()
for cmd in subfinder httpx jq curl host xargs flock; do have "$cmd" || missing+=("$cmd"); done
if [ "${#missing[@]}" -gt 0 ]; then
    errl "Dependências obrigatórias em falta: ${missing[*]}"
    errl "Rode ./install_vpscanner.sh"
    exit 1
fi
HAVE_SL=$(have sublist3r && echo true || echo false)
HAVE_DNSX=$(have dnsx && echo true || echo false)
HAVE_SHOT=$(have gowitness && echo true || echo false)
HAVE_WB=$( (have gau && have uro && have rg) && echo true || echo false)
HAVE_HAK=$( (have hakrawler && have rg) && echo true || echo false)
[ "$HAVE_SL" = false ]   && warnl "sublist3r não encontrado: enumeração só com subfinder."
[ "$HAVE_DNSX" = false ] && warnl "dnsx não encontrado: filtro DNS ignorado (httpx resolve sozinho; mais lento em listas grandes)."
[ "$do_wayback" = true ] && [ "$HAVE_WB" = false ]  && { warnl "gau/uro/rg em falta: etapa wayback ignorada."; do_wayback=false; }
[ "$do_crawl" = true ]   && [ "$HAVE_HAK" = false ] && { warnl "hakrawler/rg em falta: etapa de crawl ignorada."; do_crawl=false; }
[ "$screenshots" != off ] && [ "$HAVE_SHOT" = false ] && { warnl "gowitness em falta: screenshots ignorados."; screenshots=off; }

[ -f "$SCRIPT_DIR/asciiArt.txt" ] && cat "$SCRIPT_DIR/asciiArt.txt"

# ================== ESTADO / PROGRESSO ==================
ST="$(mktemp -d)"; ERRLOG="$ST/err.log"; : > "$ERRLOG"
PROGRESS_FILE=""; START_TS=$(date +%s); TICKER_PID=""

PHASE_IDS=(enum resolve alive takeover shots wayback crawl)
declare -A PHASE_NAME=([enum]="Enumeração de subdomínios" [resolve]="Filtro DNS" [alive]="Hosts vivos (httpx)"
    [takeover]="Possível takeover (CNAME)" [shots]="Screenshots" [wayback]="Wayback (gau + uro)" [crawl]="Crawling (hakrawler)")
declare -A PHASE_W=([enum]=25 [resolve]=8 [alive]=30 [takeover]=5 [shots]=12 [wayback]=12 [crawl]=8)
for id in "${PHASE_IDS[@]}"; do echo pending > "$ST/p.$id.status"; echo 0 > "$ST/p.$id.total"; : > "$ST/p.$id.cnt"; done
echo running > "$ST/overall"

ph_begin()  { echo "${2:-0}" > "$ST/p.$1.total"; : > "$ST/p.$1.cnt"; date +%s > "$ST/p.$1.start"; echo running > "$ST/p.$1.status"; section "${PHASE_NAME[$1]}"; }
ph_total()  { echo "$2" > "$ST/p.$1.total"; }
ph_tick()   { echo . >> "$ST/p.$1.cnt"; }
ph_end()    { echo "${2:-ok}" > "$ST/p.$1.status"; date +%s > "$ST/p.$1.end"; }
ph_skip()   { echo skipped > "$ST/p.$1.status"; }
ph_detail() { echo "$2" > "$ST/p.$1.detail"; }
stat_set()  { echo "$2" > "$ST/s.$1"; }

# lê a 1ª linha de um ficheiro para a variável; se não existir, não faz nada (e não imprime erro)
rdf() { [ -f "$2" ] && read -r "$1" < "$2"; return 0; }

emit_progress() {
    [ -n "$PROGRESS_FILE" ] || return 0
    local id st total done_n start end detail w frac wsum=0 acc=0 now phases="" stats="" f k active=""
    now=$(date +%s)
    for id in "${PHASE_IDS[@]}"; do
        st=pending; total=0; start=0; end=0; detail=""
        rdf st "$ST/p.$id.status"; rdf total "$ST/p.$id.total"
        rdf start "$ST/p.$id.start"; rdf end "$ST/p.$id.end"; rdf detail "$ST/p.$id.detail"
        if [ "$id" = shots ] && [ "$st" = running ]; then
            done_n=$(find screenshots -maxdepth 1 -type f 2>/dev/null | wc -l)
        else
            done_n=$(wc -l < "$ST/p.$id.cnt" 2>/dev/null || echo 0)
        fi
        [ "$total" -gt 0 ] && [ "$done_n" -gt "$total" ] && done_n=$total
        w=${PHASE_W[$id]}
        case "$st" in
            ok|failed) frac=1000 ;;
            skipped)   frac=0; w=0 ;;
            running)   if [ "$total" -gt 0 ]; then frac=$(( done_n * 1000 / total )); else frac=0; fi
                       active+="${active:+ | }$id ${done_n}$([ "$total" -gt 0 ] && echo "/$total")" ;;
            *)         frac=0 ;;
        esac
        wsum=$(( wsum + w )); acc=$(( acc + w * frac ))
        phases+="${phases:+,}{\"id\":\"$id\",\"name\":\"${PHASE_NAME[$id]}\",\"status\":\"$st\",\"done\":$done_n,\"total\":$total,\"startedAt\":${start:-0},\"endedAt\":${end:-0},\"detail\":\"${detail}\"}"
    done
    PCT=0; [ "$wsum" -gt 0 ] && PCT=$(( acc / wsum / 10 ))
    [ "$(cat "$ST/overall" 2>/dev/null)" = finished ] && PCT=100
    ACTIVE="$active"
    # contadores ao vivo
    if [ -d .work ]; then stat_set found "$(cat .work/subfinder/*.txt .work/sublist3r/*.txt 2>/dev/null | wc -l)"; fi
    [ -f httpx.jsonl ] && stat_set alive "$(wc -l < httpx.jsonl)"
    for f in "$ST"/s.*; do [ -e "$f" ] || continue; k="${f##*/s.}"; rdf v "$f"; stats+="${stats:+,}\"$k\":${v:-0}"; done
    printf '{"version":2,"status":"%s","percent":%d,"startedAt":%d,"updatedAt":%d,"profile":"%s","phases":[%s],"stats":{%s}}\n' \
        "$(cat "$ST/overall")" "$PCT" "$START_TS" "$now" "$profile" "$phases" "$stats" > "$PROGRESS_FILE.tmp" \
        && mv -f "$PROGRESS_FILE.tmp" "$PROGRESS_FILE"
}

ticker_loop() {
    local last="" line PCT=0 ACTIVE=""
    while [ ! -f "$ST/.stop" ]; do
        emit_progress
        if [ "$LIVE" = true ]; then
            line="$(draw_bar "$PCT") ${PCT}%  ${ACTIVE:-...}"
            [ "$line" != "$last" ] && { printf '\r\033[K%s' "$line" >&3; last="$line"; }
        fi
        sleep 1
    done
}

stop_ticker() { [ -n "$TICKER_PID" ] && { : > "$ST/.stop"; wait "$TICKER_PID" 2>/dev/null; TICKER_PID=""; }; }

on_exit() {
    stop_ticker
    if [ "$(cat "$ST/overall" 2>/dev/null)" != finished ]; then
        echo aborted > "$ST/overall"
        local id s
        for id in "${PHASE_IDS[@]}"; do rdf s "$ST/p.$id.status"; [ "$s" = running ] && echo aborted > "$ST/p.$id.status"; done
    fi
    emit_progress
    _clr
    [ -s "$ERRLOG" ] && [ -n "$PROGRESS_FILE" ] && cp "$ERRLOG" "$(dirname "$PROGRESS_FILE")/errors.log" 2>/dev/null
    rm -rf "$ST"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ================== REDE / RETRY ==================
has_internet() {
    curl -s -o /dev/null -m 5 --head https://1.1.1.1 2>/dev/null && return 0
    curl -s -o /dev/null -m 5 --head https://dns.google 2>/dev/null && return 0
    timeout 5 bash -c 'echo > /dev/tcp/1.1.1.1/443' 2>/dev/null && return 0
    return 1
}
wait_for_internet() {
    local w=5
    while ! has_internet; do sleep "$w"; w=$(( w * 2 > 60 ? 60 : w * 2 )); done
}
# Executa "$@"; só testa a internet se o comando falhar (barato com muitos workers).
# Esgotadas as tentativas devolve 1 e o chamador segue em frente (a etapa é pulada).
run_with_check() {
    local attempt=0 limit="${RETRY_LIMIT:-$max_retries}" rc cmd="$*"
    while true; do
        attempt=$((attempt + 1))
        "$@" 2>>"$ERRLOG"; rc=$?
        [ "$rc" -eq 0 ] && return 0
        if ! has_internet; then
            warnl "Sem conexão (tentativa $attempt). Aguardando: ${cmd:0:90}"; wait_for_internet
        else
            warnl "Falhou (tentativa $attempt/$limit, exit=$rc): ${cmd:0:90}"
        fi
        [ "$limit" -ne 0 ] && [ "$attempt" -ge "$limit" ] && return 1
        sleep $(( attempt * 3 > 20 ? 20 : attempt * 3 ))
    done
}

# ================== LIMPEZA DE LISTAS ==================
clean_domains() { # stdin -> stdout
    sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\*\.//' \
        | tr '[:upper:]' '[:lower:]' | sed '/^$/d' | LC_ALL=C sort -u
}
clean_urls() { # stdin -> stdout (não mexe em maiúsculas: paths são case-sensitive)
    sed -e 's/\r$//' -e 's/[[:space:]]*$//' | sed '/^$/d' | LC_ALL=C sort -u
}
# Mantém só hostnames válidos que pertencem aos domínios-alvo e NÃO estão na lista de exclusão.
scope_filter() { # $1=alvos $2=exclusões(opcional); stdin -> stdout
    awk -v roots="$1" -v excl="${2:-}" '
    BEGIN {
        while ((getline l < roots) > 0) { gsub(/\r/,"",l); l=tolower(l); if (l!="") R[l]=1 }
        if (excl != "") while ((getline l < excl) > 0) { gsub(/\r/,"",l); l=tolower(l); sub(/^\*\./,"",l); if (l!="") X[l]=1 }
    }
    {
        h=$0
        if (h !~ /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/) next
        n=split(h, p, "."); inr=0; exc=0
        for (i=1;i<=n;i++) { s=p[i]; for (j=i+1;j<=n;j++) s=s "." p[j]; if (s in R) inr=1; if (s in X) exc=1 }
        if (inr && !exc) print h
    }'
}
safe_name() { echo "${1//[^A-Za-z0-9._-]/_}"; }

# ================== WORKERS (rodam dentro de xargs -P) ==================
enum_subfinder() {
    local d="$1" f="$WORK/subfinder/$(safe_name "$1").txt"
    run_with_check timeout 600 subfinder -d "$d" -es digitorus -silent -max-time 5 -o "$f" >/dev/null
    ph_tick enum
}
enum_sublist3r() {
    local d="$1" f="$WORK/sublist3r/$(safe_name "$1").txt"
    sleep "$(( RANDOM % 4 ))"
    RETRY_LIMIT=1 run_with_check timeout 300 sublist3r -d "$d" -n -e "$SL_ENGINES" -o "$f" >/dev/null
    ph_tick enum
}
resolve_chunk() {
    run_with_check dnsx -l "$1" -silent -t "$DNSX_CT" -retry 1 > "$1.out"
    ph_tick resolve
}
alive_chunk() {
    local c="$1"
    run_with_check httpx -l "$c" -silent -nc -json -t "$HX_CT" -rl "$HX_CRL" -timeout "$HX_TO" -retries 1 \
        -sc -title -tech-detect -web-server -ip -cdn -cl -o "$c.jsonl" >/dev/null
    [ -s "$c.jsonl" ] && flock "$ST/alive.lock" cat "$c.jsonl" >> httpx.jsonl
    ph_tick alive
}
cname_one() {
    local c
    c=$(host -t cname "$1" 2>/dev/null | awk '/alias for/{print $NF}' | sed 's/\.$//' | head -1)
    [ -n "$c" ] && echo "$1 -> $c"
    ph_tick takeover
    return 0
}
gau_domain() {
    local f="$WORK/gau/$(safe_name "$1").txt"
    run_with_check timeout 900 gau --threads "$GAU_T" --timeout 20 --retries 1 "$1" > "$f"
    ph_tick wayback
}
hak_domain() {
    local f="$WORK/hak/$(safe_name "$1").txt"
    printf 'https://%s\n' "$1" | RETRY_LIMIT=1 run_with_check timeout 420 hakrawler -i -u -subs -d 2 -t 8 > "$f"
    ph_tick crawl
}

# Divide um ficheiro em chunks e processa até $4 em paralelo com a função $5.
run_chunks() { # id infile chunk_size parallel worker
    local id="$1" in="$2" size="$3" par="$4" worker="$5" dir="$ST/chunks_$1" n
    mkdir -p "$dir"
    split -l "$size" -d -a 4 "$in" "$dir/c_"
    n=$(find "$dir" -name 'c_????' | wc -l)
    ph_total "$id" "$n"
    find "$dir" -name 'c_????' | sort | xargs -d '\n' -P "$par" -n1 bash -c '"$0" "$1"' "$worker"
}

export -f has_internet wait_for_internet run_with_check info ok warnl _clr safe_name ph_tick \
    enum_subfinder enum_sublist3r resolve_chunk alive_chunk cname_one gau_domain hak_domain
export ST ERRLOG max_retries LIVE GREEN RED YELLOW CYAN BLUE BOLD RESET

# ================== INÍCIO ==================
timestamp_dir="$(date +%Y%m%d_%H%M%S)"
mkdir -p "results_$timestamp_dir" && cd "results_$timestamp_dir" || exit 1
RES_DIR="$PWD"; PROGRESS_FILE="$RES_DIR/progress.json"
WORK="$RES_DIR/.work"; mkdir -p "$WORK"/{subfinder,sublist3r,gau,hak} raw
export WORK GAU_T DNSX_CT HX_CT HX_CRL HX_TO SL_ENGINES
LOGFILE="vpscanner.log"
exec > >(tee -a "$LOGFILE") 2>&1

clean_domains < "$wordlist" > targets.txt
TOTAL_DOMAINS=$(wc -l < targets.txt)
section "VPScanner $VERSION"
info "$TOTAL_DOMAINS domínio(s) | perfil=$profile | screenshots=$screenshots | wayback=$do_wayback | crawl=$do_crawl"
[ -n "$exclude_file" ] && info "Lista de exclusão (fora de escopo): $(grep -c . "$exclude_file") entrada(s)"
stat_set domains "$TOTAL_DOMAINS"
emit_progress
ticker_loop & TICKER_PID=$!

# ================== 1. ENUMERAÇÃO ==================
n_tasks=$TOTAL_DOMAINS; [ "$HAVE_SL" = true ] && n_tasks=$(( TOTAL_DOMAINS * 2 ))
ph_begin enum "$n_tasks"
info "subfinder: $SF_PAR domínios em paralelo$([ "$HAVE_SL" = true ] && echo " | sublist3r: $SL_PAR em paralelo")"
xargs -d '\n' -P "$SF_PAR" -n1 bash -c 'enum_subfinder "$1"' _ < targets.txt & pid_sf=$!
pid_sl=""
if [ "$HAVE_SL" = true ]; then
    xargs -d '\n' -P "$SL_PAR" -n1 bash -c 'enum_sublist3r "$1"' _ < targets.txt & pid_sl=$!
fi
wait "$pid_sf" 2>/dev/null; [ -n "$pid_sl" ] && wait "$pid_sl" 2>/dev/null

ph_detail enum "consolidando"
for tool in subfinder sublist3r; do
    cat "$WORK/$tool"/*.txt 2>/dev/null | sed 's/<BR>/\n/g' | clean_domains | scope_filter targets.txt "$exclude_file" > "raw/$tool.txt"
done
cat raw/*.txt targets.txt | scope_filter targets.txt "$exclude_file" | LC_ALL=C sort -u > final_subdomains.txt
RAW_TOTAL=$(cat "$WORK"/subfinder/*.txt "$WORK"/sublist3r/*.txt 2>/dev/null | clean_domains | wc -l)
TOTAL_SUBS=$(wc -l < final_subdomains.txt)
stat_set subdomains "$TOTAL_SUBS"; stat_set found "$TOTAL_SUBS"
ph_end enum
ok "$TOTAL_SUBS subdomínios em escopo (de $RAW_TOTAL únicos brutos) → final_subdomains.txt"
[ "$RAW_TOTAL" -gt "$TOTAL_SUBS" ] && info "$(( RAW_TOTAL - TOTAL_SUBS )) descartados por estarem fora de escopo / excluídos"

# ================== 2. FILTRO DNS ==================
cp final_subdomains.txt httpx_input.txt
if [ "$HAVE_DNSX" = true ] && [ "$TOTAL_SUBS" -gt "$DNS_PREFILTER_MIN" ]; then
    ph_begin resolve 0
    DNSX_CT=$(( DNSX_T / 3 > 50 ? DNSX_T / 3 : 50 )); export DNSX_CT
    run_chunks resolve final_subdomains.txt 5000 3 resolve_chunk
    cat "$ST"/chunks_resolve/*.out 2>/dev/null | LC_ALL=C sort -u > dns_resolved.txt
    if [ -s dns_resolved.txt ]; then
        cp dns_resolved.txt httpx_input.txt
        ok "DNS: $(wc -l < dns_resolved.txt)/$TOTAL_SUBS subdomínios resolvem"
    else
        warnl "dnsx não devolveu nada — usando a lista completa no httpx."
    fi
    stat_set resolved "$(wc -l < httpx_input.txt)"
    ph_end resolve
else
    ph_skip resolve; stat_set resolved "$TOTAL_SUBS"
fi

# ================== 3. HOSTS VIVOS ==================
INPUT_COUNT=$(wc -l < httpx_input.txt)
ph_begin alive 0
HX_CT=$(( HX_T / HX_PAR > 10 ? HX_T / HX_PAR : 10 )); HX_CRL=$(( HX_RL / HX_PAR > 10 ? HX_RL / HX_PAR : 10 )); export HX_CT HX_CRL
chunk=$(( INPUT_COUNT / (HX_PAR * 6) )); [ "$chunk" -lt 300 ] && chunk=300; [ "$chunk" -gt 5000 ] && chunk=5000
info "httpx: $INPUT_COUNT hosts | $HX_PAR chunks paralelos de ~$chunk | $HX_CT threads e $HX_CRL req/s por chunk | timeout ${HX_TO}s"
: > httpx.jsonl
[ "$INPUT_COUNT" -gt 0 ] && run_chunks alive httpx_input.txt "$chunk" "$HX_PAR" alive_chunk

JQ_TXT='fromjson? | select(.url) | "\(.url) [\(.status_code // "")] [\((.title // "") | gsub("[\r\n]+";" "))] [\(.webserver // "")]"'
jq -Rr "$JQ_TXT" httpx.jsonl | LC_ALL=C sort -u > subdomains_alive.txt
jq -Rr 'fromjson? | .url // empty' httpx.jsonl | LC_ALL=C sort -u > subwithHTTP.txt
cut -d/ -f3 subwithHTTP.txt | LC_ALL=C sort -u > subNoHttp.txt
jq -Rr 'fromjson? | select(.status_code==404) | .url' httpx.jsonl | LC_ALL=C sort -u > subdomains404.txt
cut -d/ -f3 subdomains404.txt | LC_ALL=C sort -u > subNoHttp404.txt
stat_set alive "$(wc -l < subwithHTTP.txt)"; stat_set status404 "$(wc -l < subdomains404.txt)"
ph_end alive
ok "$(wc -l < subwithHTTP.txt) hosts vivos (httpx.jsonl, subdomains_alive.txt)"

# ================== 4. ANÁLISE EM PARALELO ==================
SENSITIVE_EXT_RE='\.(php|js|jsp|asp|aspx|cgi|json|xml|log|sql|txt|env|bak|zip|tar|gz|tgz|conf|pem|crt|key|p12|pfx|csv|yml|ini|sh|db|sqlite|mdb|accdb)(\?|$)'
SENSITIVE_KEYWORD_RE='(phpinfo|debug|admin|config|setup|install|dump|sql|backup|\.git|\.env|\.svn|passwd|token|apikey|secret|private|id_rsa|ssh|example|docs|sample|shell|console|upload|temp|log|logs|db|database|error)[^/]*\.(php|jsp|asp|aspx|cgi|json|dist|xml|log|sql|js|txt|env|bak|zip|tar|gz|tgz|conf|pem|crt|key|p12|pfx|csv|yml|ini|sh|db|sqlite|mdb|accdb)?(\?|$)'
BINARY_EXCLUDE_RE='\.(jpg|jpeg|png|gif|svg|css|woff|ico|mp4|webp|ttf|eot)(\?|$)'

find_sensitive() { # src ext_out result_dir result_file
    rg -N -i -e "$SENSITIVE_EXT_RE" "$1" 2>/dev/null | LC_ALL=C sort -u > "$2" || true
    mkdir -p "$3"
    rg -N -i -e "$SENSITIVE_KEYWORD_RE" "$1" 2>/dev/null | rg -iv -e "$BINARY_EXCLUDE_RE" | LC_ALL=C sort -u > "$4" || true
}

branch_takeover() {
    if [ ! -s subNoHttp404.txt ]; then ph_skip takeover; : > cnames_detected404.txt; return; fi
    ph_begin takeover "$(wc -l < subNoHttp404.txt)"
    xargs -d '\n' -P "$CNAME_PAR" -n1 bash -c 'cname_one "$1"' _ < subNoHttp404.txt | LC_ALL=C sort -u > cnames_detected404.txt
    stat_set cnames "$(wc -l < cnames_detected404.txt)"
    ph_end takeover
    ok "$(wc -l < cnames_detected404.txt) CNAME(s) em hosts 404 → cnames_detected404.txt"
}

branch_shots() {
    if [ "$screenshots" = off ] || [ ! -s subwithHTTP.txt ]; then ph_skip shots; return; fi
    if [ "$screenshots" = smart ]; then
        # 1 screenshot por combinação (status, título, tamanho) e sem páginas de erro: evita milhares de páginas iguais
        jq -Rrn '[inputs | fromjson? | select(.url) | select((.status_code // 0) as $s | ($s != 400 and $s != 404 and $s != 410 and $s != 502 and $s != 503 and $s != 504))]
                 | unique_by([.status_code, .title, .content_length]) | .[].url' httpx.jsonl | head -n "$max_shots" > shots_input.txt
    else
        head -n "$max_shots" subwithHTTP.txt > shots_input.txt
    fi
    local n; n=$(wc -l < shots_input.txt)
    [ "$n" -eq 0 ] && { ph_skip shots; return; }
    ph_begin shots "$n"; mkdir -p screenshots
    local chrome="" c
    for c in /usr/bin/google-chrome /usr/bin/google-chrome-stable /usr/bin/chromium-browser /usr/bin/chromium /snap/bin/chromium; do
        [ -x "$c" ] && { chrome="$c"; break; }
    done
    export GOWITNESS_CHROME_FLAGS="--no-sandbox --disable-gpu --disable-dev-shm-usage --disable-setuid-sandbox --no-first-run --no-zygote"
    local args=(scan file -f shots_input.txt --screenshot-path screenshots --timeout 20)
    [ -n "$chrome" ] && args+=(--chrome-path "$chrome")
    info "gowitness: $n screenshot(s) ($screenshots, limite $max_shots) com $SHOT_T threads"
    RETRY_LIMIT=1 run_with_check gowitness "${args[@]}" --threads "$SHOT_T" >/dev/null \
        || RETRY_LIMIT=1 run_with_check gowitness "${args[@]}" >/dev/null
    stat_set screenshots "$(find screenshots -maxdepth 1 -type f | wc -l)"
    ph_end shots
    ok "Screenshots em screenshots/"
}

branch_wayback() {
    if [ "$do_wayback" != true ]; then ph_skip wayback; : > allwaybacksurls.txt; : > gauUrls.txt; mkdir -p resultsFiles; : > resultsFiles/sensitiveUrls.txt; : > extractedFilesExtensionWayback.txt; return; fi
    ph_begin wayback "$TOTAL_DOMAINS"
    xargs -d '\n' -P "$GAU_PAR" -n1 bash -c 'gau_domain "$1"' _ < targets.txt
    ph_detail wayback "filtrando"
    cat "$WORK"/gau/*.txt 2>/dev/null | clean_urls > allwaybacksurls.txt
    uro < allwaybacksurls.txt 2>>"$ERRLOG" | clean_urls > gauUrls.txt &
    local uro_pid=$!
    find_sensitive allwaybacksurls.txt extractedFilesExtensionWayback.txt resultsFiles resultsFiles/sensitiveUrls.txt
    wait "$uro_pid" 2>/dev/null
    stat_set wayback_raw "$(wc -l < allwaybacksurls.txt)"; stat_set wayback "$(wc -l < gauUrls.txt)"
    stat_set sensitive_wayback "$(wc -l < resultsFiles/sensitiveUrls.txt)"
    ph_end wayback
    ok "$(wc -l < allwaybacksurls.txt) URLs brutas, $(wc -l < gauUrls.txt) após uro, $(wc -l < resultsFiles/sensitiveUrls.txt) sensíveis"
}

branch_crawl() {
    if [ "$do_crawl" != true ]; then ph_skip crawl; : > urlshakrawler.txt; : > extractedFilesExtensionHak.txt; mkdir -p resultsFilesHak; : > resultsFilesHak/sensitiveUrlsHak.txt; return; fi
    ph_begin crawl "$TOTAL_DOMAINS"
    xargs -d '\n' -P "$HAK_PAR" -n1 bash -c 'hak_domain "$1"' _ < targets.txt
    cat "$WORK"/hak/*.txt 2>/dev/null | clean_urls > urlshakrawler.txt
    find_sensitive urlshakrawler.txt extractedFilesExtensionHak.txt resultsFilesHak resultsFilesHak/sensitiveUrlsHak.txt
    stat_set crawl "$(wc -l < urlshakrawler.txt)"; stat_set sensitive_crawl "$(wc -l < resultsFilesHak/sensitiveUrlsHak.txt)"
    ph_end crawl
    ok "$(wc -l < urlshakrawler.txt) URLs no crawl, $(wc -l < resultsFilesHak/sensitiveUrlsHak.txt) sensíveis"
}

info "Etapas independentes rodando ao mesmo tempo: takeover, screenshots, wayback e crawl"
branch_takeover & b1=$!
branch_shots    & b2=$!
branch_wayback  & b3=$!
branch_crawl    & b4=$!
wait "$b1" "$b2" "$b3" "$b4" 2>/dev/null   # espera só as etapas (o ticker continua a correr)

# ================== FINAL ==================
echo finished > "$ST/overall"
stop_ticker
rm -rf "$WORK"
emit_progress
echo
echo "${GREEN}${BOLD}[100%] $(draw_bar 100) Concluído em $(( $(date +%s) - START_TS ))s${RESET}"
section "RESULTADOS FINAIS"
row() { printf "  %-34s %s\n" "$1" "$2"; }
row "Subdomínios em escopo:"        "$(wc -l < final_subdomains.txt)"
row "Hosts vivos:"                  "$(wc -l < subwithHTTP.txt)"
row "Hosts com 404:"                "$(wc -l < subdomains404.txt)"
row "CNAMEs de 404 (takeover?):"    "$(wc -l < cnames_detected404.txt)"
row "URLs do wayback (uro):"        "$(wc -l < gauUrls.txt)"
row "URLs sensíveis (wayback):"     "$(wc -l < resultsFiles/sensitiveUrls.txt)"
row "URLs do crawl:"                "$(wc -l < urlshakrawler.txt)"
row "URLs sensíveis (crawl):"       "$(wc -l < resultsFilesHak/sensitiveUrlsHak.txt)"
echo
ok "Resultados em: $RES_DIR"
