# VPScanner v3

Recon para bug bounty com interface web. O orquestrador agora é **TypeScript** dentro do servidor Node: as ferramentas externas (subfinder, sublist3r, dnsx, httpx, gau, hakrawler, nuclei, gowitness) continuam a correr como subprocessos.

> **Use só em alvos autorizados.** A interface exige essa confirmação, aceita lista de fora de escopo e descarta tudo o que não pertence aos domínios dados.

## Arquitetura

| Tema | Como funciona |
|---|---|
| Pipeline em streaming | Cada subdomínio entra no DNS assim que aparece; o httpx sonda assim que resolve; takeover corre assim que há resultado. Wayback e crawl correm desde o início, em paralelo. Só os screenshots esperam o httpx acabar. |
| SQLite | Um `scan.db` por projeto (`runs/<id>/`). Paginação, filtros e gráficos são consultas SQL; nada é carregado em memória. |
| Tempo real | WebSocket por scan (`log`, `progress`, `scan`) e canal de lista. Não há `progress.json` nem polling. |
| Fila e checkpoint | Os estados vivem no banco (`dns`, `http`, `tk`, `shot`) e em `jobs`. **Parar** ou reiniciar o servidor deixa o scan *retomável*: o botão **Retomar** continua do ponto onde parou. |
| Limites de taxa | Três níveis: por programa (req/s do scan), por domínio-alvo e por IP. O httpx recebe lotes intercalados por IP, para nenhum servidor levar rajadas. Configure em *Limites de taxa*. |
| Wildcard DNS | Cada zona é sondada com 3 nomes aleatórios; respostas dentro do conjunto wildcard são descartadas (3 amostras por zona ficam). |
| Resolvedores | Por padrão o **`resolvers.txt` da pasta principal do projeto**, usado por `dnsx` e por `puredns`/`massdns` sem passar nada (comentários `#`, linhas vazias e repetidos são ignorados). Se não existir, cai para `resolvers.default.txt`. A lista do formulário tem prioridade sobre ambos. Motor alternativo `puredns` + `massdns` para listas enormes (não devolve IPs). |
| Takeover | Candidatos: CNAME pendente, host sem resposta ou 404. Verificação com `nuclei -tags takeover` **só se marcar a opção** (programa que permite scan automatizado). |
| Screenshots | **Ligados por padrão, para todos os hosts vivos** (`gowitness` + Chrome/Chromium; o painel avisa se faltar). Começam quando o httpx acaba. O modo *Inteligente* captura 1 por página distinta e descarta repetidas por hash perceptual (dHash, via `sharp`). Falhas pontuais são repetidas uma vez, e o log mostra o motivo de cada falha. `CHROME_PATH` força um navegador específico. |
| Wayback | `gau` com `wayback,commoncrawl` (env `GAU_PROVIDERS`), extensões filtradas, e deduplicação própria (substitui o `uro`). |

## Usar

```bash
./install_vpscanner.sh      # ferramentas
npm install
npm start                   # http://127.0.0.1:3001  (HOST= e PORT= mudam isto)
npm run typecheck           # tsc --noEmit
npm test                    # testes unitários (node:test)
```

Sem autenticação: mantenha em `127.0.0.1` ou atrás de túnel SSH/proxy com login.

## Notas

- Projetos criados nas versões 1/2 (sem `scan.db`) não aparecem na lista; os ficheiros ficam em `runs/`.
- `vpscanner.sh` é o CLI legado e não recebe mais melhorias.
- O hakrawler não tem limite de req/s próprio; a taxa do crawl é controlada só pelo número de threads do perfil.
