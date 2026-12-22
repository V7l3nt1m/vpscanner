// ── Utilidades ────────────────────────────────────────────────────
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => Number(n || 0).toLocaleString('pt');
const safeUrl = (u) => (/^https?:\/\//i.test(u) ? u : '#');
const debounce = (fn, ms = 300) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), { data, status: res.status });
  return data;
}
const post = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });

function dur(sec) {
  sec = Math.max(0, Math.round(sec));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h ? `${h}h ${m}min` : m ? `${m}min ${s}s` : `${s}s`;
}
const fmtDate = (ts) => (ts ? new Date(ts).toLocaleString('pt', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '');
const fmtSize = (b) => (!b ? '' : b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`);
const PROFILE_LABEL = { gentle: 'cuidadosa', balanced: 'equilibrada', fast: 'rápida' };

function statusInfo(s) {
  if (s.status === 'running') return { label: 'Em execução', cls: 'running' };
  if (s.status === 'stopped') return { label: 'Parado', cls: 'warn' };
  if (s.status === 'interrupted') return { label: 'Interrompido', cls: 'warn' };
  if (s.exitCode === 0) return { label: 'Concluído', cls: 'ok' };
  return { label: `Erro (exit ${s.exitCode})`, cls: 'bad' };
}

// ── Estado ────────────────────────────────────────────────────────
const state = {
  id: null, scan: null, summary: null, tab: 'overview', pollTimer: null, tick: 0,
  hosts: { page: 1, limit: 50, sort: 'status', dir: 'asc' },
  find: { kind: 'cnames', page: 1, limit: 50 },
  shots: { page: 1, limit: 24 },
  selectedFile: null, termScan: null,
};
const collapsed = new Set();

// ── Lista de projetos ─────────────────────────────────────────────
async function refreshList() {
  let list;
  try { list = await api('/api/scans'); } catch { return; }
  $('#scans-count').textContent = list.length;
  const ul = $('#scans-ul');
  ul.innerHTML = '';
  for (const s of list) {
    const st = statusInfo(s);
    const li = document.createElement('li');
    li.className = 'scan-item' + (s.id === state.id ? ' active' : '');
    li.tabIndex = 0;
    li.innerHTML = `
      <div class="n"><span class="dot ${st.cls}"></span><span>${esc(s.name || s.id.slice(0, 8))}</span></div>
      <div class="m"><span>${s.domains} domínio${s.domains === 1 ? '' : 's'}</span><span>${fmtDate(s.startedAt)}</span><span>${s.status === 'running' ? (s.percent ?? 0) + '%' : st.label}</span></div>
      ${s.status === 'running' ? `<div class="mini"><span style="width:${s.percent ?? 0}%"></span></div>` : ''}
      <button class="del" aria-label="Apagar ${esc(s.name || s.id.slice(0, 8))}" title="Apagar">✕</button>`;
    li.addEventListener('click', () => selectScan(s.id));
    li.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === li) selectScan(s.id); });
    $('.del', li).addEventListener('click', (e) => { e.stopPropagation(); askDelete(s); });
    ul.appendChild(li);
  }
}

// ── Diálogos ──────────────────────────────────────────────────────
function confirmDialog({ title, text, ok = 'Apagar' }) {
  const dlg = $('#confirm-dialog');
  $('#cf-title').textContent = title; $('#cf-text').textContent = text; $('#cf-ok').textContent = ok;
  dlg.returnValue = '';
  return new Promise((resolve) => { dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), { once: true }); dlg.showModal(); });
}

async function askDelete(s) {
  const name = s.name || s.id.slice(0, 8);
  const ok = await confirmDialog({
    title: `Apagar “${name}”?`,
    text: (s.status === 'running' ? 'O scan está em execução e será parado. ' : '') + 'Todos os resultados deste projeto serão removidos do disco. Não dá para desfazer.',
  });
  if (!ok) return;
  try { await api(`/api/scans/${s.id}`, { method: 'DELETE' }); } catch (e) { alert('Erro ao apagar: ' + e.message); }
  if (state.id === s.id) clearSelection();
  refreshList();
}

$('#clean-btn').addEventListener('click', async () => {
  const ok = await confirmDialog({ title: 'Limpar projetos concluídos?', text: 'Apaga todos os projetos que não estão em execução, com seus resultados. Não dá para desfazer.', ok: 'Limpar tudo' });
  if (!ok) return;
  await post('/api/scans-bulk-delete', { scope: 'finished' });
  if (state.scan && state.scan.status !== 'running') clearSelection();
  refreshList();
});

$$('dialog [data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));

// ── Novo scan ─────────────────────────────────────────────────────
const normDomain = (l) => l.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/^\*\./, '').replace(/:\d+$/, '').replace(/\.$/, '');
const DOMAIN_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const parseDomains = (t) => [...new Set(t.split(/[\n,;\s]+/).map(normDomain).filter(Boolean))];

function validateForm() {
  const list = parseDomains($('#f-domains').value);
  const bad = [...list, ...parseDomains($('#f-excluded').value)].filter((d) => !DOMAIN_RE.test(d));
  $('#f-count').innerHTML = `${list.length} domínio${list.length === 1 ? '' : 's'}` + (bad.length ? ` · <span style="color:var(--bad)">${bad.length} inválido(s): ${esc(bad.slice(0, 4).join(', '))}${bad.length > 4 ? '…' : ''}</span>` : '');
  $('#start-btn').disabled = !(list.length && !bad.length && $('#f-confirm').checked);
}
['#f-domains', '#f-excluded'].forEach((s) => $(s).addEventListener('input', validateForm));
$('#f-confirm').addEventListener('change', validateForm);
$('#f-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return;
  $('#f-domains').value = ($('#f-domains').value.trim() + '\n' + (await f.text())).trim();
  e.target.value = ''; validateForm();
});
$$('[data-open-new], #new-btn').forEach((b) => b.addEventListener('click', () => { $('#form-error').hidden = true; validateForm(); $('#new-dialog').showModal(); $('#f-name').focus(); }));

$('#scan-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#start-btn'); btn.disabled = true; btn.textContent = 'Iniciando…'; $('#form-error').hidden = true;
  try {
    const scan = await post('/api/scans', {
      name: $('#f-name').value.trim() || null, domains: $('#f-domains').value, excluded: $('#f-excluded').value, confirmScope: $('#f-confirm').checked,
      options: {
        profile: $('input[name=profile]:checked').value, screenshots: $('#f-shots').value, maxScreenshots: Number($('#f-maxshots').value),
        maxRetries: Number($('#f-retries').value), rate: Number($('#f-rate').value), targetRate: Number($('#f-trate').value),
        dnsEngine: $('#f-dns').value, takeoverVerify: $('#f-takeover').checked, resolvers: $('#f-resolvers').value, wayback: $('#f-wayback').checked, crawl: $('#f-crawl').checked,
      },
    });
    $('#new-dialog').close();
    $('#f-name').value = ''; $('#f-domains').value = ''; $('#f-excluded').value = ''; $('#f-confirm').checked = false;
    state.tab = 'overview';
    selectScan(scan.id);
  } catch (err) {
    const extra = err.data?.invalid ? `\nInválidos: ${err.data.invalid.join(', ')}` : '';
    $('#form-error').textContent = err.message + extra; $('#form-error').hidden = false;
  } finally { btn.textContent = 'Iniciar scan'; validateForm(); }
});

// ── Seleção e polling ─────────────────────────────────────────────
function clearSelection() {
  clearTimeout(state.pollTimer);
  Object.assign(state, { id: null, scan: null, summary: null });
  $('#project').hidden = true; $('#empty').hidden = false;
  if (ws) ws.close();
}

function selectScan(id) {
  clearTimeout(state.pollTimer);
  Object.assign(state, { id, scan: null, summary: null, tick: 0, selectedFile: null, termScan: null });
  state.hosts.page = 1; state.find.page = 1; state.shots.page = 1;
  $('#empty').hidden = true; $('#project').hidden = false;
  $('#download-btn').href = `/api/scans/${id}/download`;
  collapsed.clear();
  showTab(state.tab);
  refreshList();
  poll();
}

async function poll() {            // estado inicial; depois tudo chega por WebSocket (sem polling)
  const id = state.id; if (!id) return;
  let sc;
  try { sc = await api(`/api/scans/${id}`); } catch (e) { if (e.status === 404 && state.id === id) { clearSelection(); refreshList(); } return; }
  if (state.id !== id) return;
  state.scan = sc; renderHeader(); renderPhases(); await loadSummary();
  openScanWs(id);
}
let summaryTimer;
const wsUrl = (q) => `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws?${q}`;
function scheduleRefresh(immediate) {
  clearTimeout(summaryTimer);
  summaryTimer = setTimeout(() => {
    loadSummary();
    ({ hosts: loadHosts, findings: loadFindings, shots: loadShots, files: refreshFiles })[state.tab]?.();
  }, immediate ? 0 : 2500);
}
function openScanWs(id) {
  if (ws) { ws.onclose = null; ws.close(); }
  state.logBuf = [];
  ws = new WebSocket(wsUrl(`scanId=${id}`));
  ws.onmessage = (ev) => {
    if (state.id !== id) return;
    const m = JSON.parse(ev.data), live = term && state.termScan === id;
    if (m.t === 'hello') { state.scan = m.scan; state.logBuf = [...m.log]; if (live) { term.reset(); m.log.forEach((d) => term.write(d)); } renderHeader(); renderPhases(); }
    else if (m.t === 'log') { state.logBuf.push(m.d); if (state.logBuf.length > 3000) state.logBuf.splice(0, 500); if (live) term.write(m.d, () => term.scrollToBottom()); }
    else if (m.t === 'progress') { Object.assign(state.scan, { progress: m.progress, status: m.status }); renderHeader(); renderPhases(); scheduleRefresh(); }
    else if (m.t === 'scan') { state.scan = m.scan; renderHeader(); renderPhases(); scheduleRefresh(true); }
  };
  ws.onclose = () => { if (state.id === id) setTimeout(() => state.id === id && openScanWs(id), 2000); };
}
let listWs;
function openListWs() {
  listWs = new WebSocket(wsUrl('list=1'));
  listWs.onmessage = () => refreshListSoon();
  listWs.onclose = () => setTimeout(openListWs, 3000);
}
let listTimer; const refreshListSoon = () => { clearTimeout(listTimer); listTimer = setTimeout(refreshList, 300); };

// ── Cabeçalho e progresso geral ───────────────────────────────────
function renderHeader() {
  const s = state.scan, st = statusInfo(s), pg = s.progress;
  $('#p-title').textContent = s.name || s.id.slice(0, 8);
  const chip = $('#p-status'); chip.textContent = st.label; chip.className = 'chip ' + st.cls;
  const end = s.finishedAt || Date.now();
  $('#p-meta').textContent = `${s.domains} domínio${s.domains === 1 ? '' : 's'}${s.excluded ? ` (${s.excluded} fora de escopo)` : ''} · intensidade ${PROFILE_LABEL[s.options?.profile] || 'equilibrada'} · iniciado ${fmtDate(s.startedAt)} · ${dur((end - s.startedAt) / 1000)}`;
  $('#stop-btn').hidden = s.status !== 'running';
  $('#resume-btn').hidden = !['stopped', 'interrupted', 'failed'].includes(s.status);

  const finishedOk = s.status === 'finished' && s.exitCode === 0;
  const pct = finishedOk ? 100 : pg?.percent ?? 0;
  $('#o-pct').textContent = pct + '%';
  const fill = $('#o-fill'); fill.style.width = pct + '%';
  fill.className = 'fill' + (finishedOk ? ' ok' : st.cls === 'bad' ? ' bad' : st.cls === 'warn' ? ' warn' : '');
  let text = '';
  if (s.status === 'running') {
    const active = (pg?.phases || []).filter((p) => p.status === 'running').map((p) => p.name);
    text = active.length ? 'Agora: ' + active.join(', ') : 'Iniciando…';
    const el = (Date.now() - s.startedAt) / 1000;
    if (pct >= 8 && pct < 100) text += ` · restam ~${dur((el * (100 - pct)) / pct)} (estimativa)`;
  } else if (finishedOk) text = 'Scan concluído.';
  else if (s.status === 'stopped') text = 'Parado manualmente. Os resultados parciais estão disponíveis. Use Retomar para continuar do ponto onde parou.';
  else if (s.status === 'interrupted') text = 'O servidor foi reiniciado durante o scan. Os resultados parciais estão disponíveis. Use Retomar para continuar do ponto onde parou.';
  else text = 'O scan terminou com erro. Veja a aba Terminal e o errors.log nos ficheiros.';
  $('#o-text').textContent = text;
}

const PH_LABEL = { pending: 'Aguardando', running: 'Em execução', ok: 'Concluído', skipped: 'Ignorado', failed: 'Falhou', aborted: 'Interrompido' };
const PH_CHIP = { running: 'running', ok: 'ok', failed: 'bad', aborted: 'warn' };
const STAGE_A = ['enum', 'resolve', 'alive'];

function renderPhases() {
  const s = state.scan, pg = s.progress;
  const a = $('#phases-a'), b = $('#phases-b');
  if (!pg) {
    const msg = `<p class="muted">${s.status === 'running' ? 'Iniciando o scan…' : 'Este projeto foi criado numa versão antiga e não tem progresso detalhado. Os resultados estão nas outras abas.'}</p>`;
    a.innerHTML = msg; b.innerHTML = '';
    return;
  }
  const nowSec = Date.now() / 1000;
  const html = (p) => {
    const status = s.status !== 'running' && p.status === 'running' ? 'aborted' : p.status;
    const known = p.total > 0;
    const ratio = status === 'ok' ? 1 : known ? Math.min(1, p.done / p.total) : 0;
    const indet = status === 'running' && !known;
    const t = p.startedAt ? ((p.endedAt || (status === 'running' ? nowSec : p.startedAt)) - p.startedAt) : 0;
    const left = status === 'skipped' ? '—' : known ? `${num(p.done)} / ${num(p.total)}` : (p.detail || (status === 'ok' ? 'feito' : ''));
    return `<div class="phase ${status}">
      <div class="phase-top"><span class="phase-name">${esc(p.name)}</span><span class="chip ${PH_CHIP[status] || ''}">${PH_LABEL[status]}</span></div>
      <div class="track"><span class="fill ${status === 'ok' ? 'ok' : status === 'failed' ? 'bad' : ''}${indet ? ' indet' : ''}" style="width:${Math.round(ratio * 100)}%"></span></div>
      <div class="phase-info"><span>${esc(left)}</span><span>${t ? dur(t) : ''}</span></div></div>`;
  };
  a.innerHTML = pg.phases.filter((p) => STAGE_A.includes(p.id)).map(html).join('');
  b.innerHTML = pg.phases.filter((p) => !STAGE_A.includes(p.id)).map(html).join('');
}

// ── Resumo (KPIs e gráficos) ──────────────────────────────────────
async function loadSummary() {
  const id = state.id;
  let sum;
  try { sum = await api(`/api/scans/${id}/summary`); } catch { return; }
  if (state.id !== id) return;
  state.summary = sum;
  renderSummary();
}

const STATUS_COLORS = { '2xx': 'var(--ok)', '3xx': 'var(--accent)', '4xx': 'var(--warn)', '5xx': 'var(--bad)', outros: 'var(--muted)' };

function bars(el, items, { two = false } = {}) {
  if (!items?.length) { el.innerHTML = '<p class="nodata">Sem dados ainda.</p>'; return; }
  const max = Math.max(...items.map((i) => i.n ?? i.found ?? 0), 1);
  el.innerHTML = items.map((i) => {
    const v = i.n ?? i.found ?? 0;
    return `<div class="bar-row"><span class="bar-label" title="${esc(i.label ?? i.root)}">${esc(i.label ?? i.root)}</span>
      <span class="bar-track"><i style="width:${(v / max) * 100}%"></i>${two ? `<i class="b" style="width:${(i.alive / max) * 100}%"></i>` : ''}</span>
      <span class="bar-val">${two ? `${num(i.found)} / ${num(i.alive)}` : num(v)}</span></div>`;
  }).join('');
}

function renderSummary() {
  const sum = state.summary, pg = state.scan?.progress;
  const c = sum?.counts || {};
  const subs = c.subdomains || pg?.stats?.found || 0;
  const sens = (c.sensitive_wayback || 0) + (c.sensitive_crawl || 0);
  $('#kpis').innerHTML = [
    ['Subdomínios em escopo', subs], ['Resolvem no DNS', c.resolved || 0], ['Hosts vivos', c.alive || pg?.stats?.alive || 0], ['IPs únicos', c.uniqueIps || 0],
    ['CNAMEs em hosts 404', c.cnames || 0, c.cnames > 0], ['URLs sensíveis', sens, sens > 0], ['URLs históricas (uro)', c.wayback || 0], ['Screenshots', c.screenshots || 0],
  ].map(([l, v, alert]) => `<div class="kpi${alert ? ' alert' : ''}"><b>${num(v)}</b><span>${l}</span></div>`).join('');

  $('#t-hosts').textContent = c.alive ? num(c.alive) : '';
  $('#t-shots').textContent = c.screenshots ? num(c.screenshots) : '';
  $('#t-findings').textContent = (c.cnames || 0) + sens ? num((c.cnames || 0) + sens) : '';
  $('#f-n-cnames').textContent = c.cnames ? num(c.cnames) : ''; $('#f-n-wb').textContent = c.sensitive_wayback ? num(c.sensitive_wayback) : ''; $('#f-n-hak').textContent = c.sensitive_crawl ? num(c.sensitive_crawl) : '';

  // donut de status
  const g = sum?.groups, total = g ? Object.values(g).reduce((a, b) => a + b, 0) : 0;
  const st = $('#c-status');
  if (!total) st.innerHTML = '<p class="nodata">Sem dados ainda.</p>';
  else {
    const r = 46, C = 2 * Math.PI * r; let off = 0;
    const segs = Object.entries(g).filter(([, v]) => v).map(([k, v]) => {
      const len = (v / total) * C; const seg = `<circle cx="65" cy="65" r="${r}" fill="none" stroke="${STATUS_COLORS[k]}" stroke-width="18" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 65 65)"/>`;
      off += len; return seg;
    }).join('');
    st.innerHTML = `<div class="donut-wrap"><svg viewBox="0 0 130 130" role="img" aria-label="Distribuição de códigos HTTP">${segs}<text x="65" y="63" text-anchor="middle" fill="currentColor" font-size="18" font-weight="600">${num(total)}</text><text x="65" y="80" text-anchor="middle" fill="var(--muted)" font-size="10">hosts</text></svg>
      <ul class="legend">${Object.entries(g).filter(([, v]) => v).map(([k, v]) => `<li><i style="background:${STATUS_COLORS[k]}"></i>${k}<b>${num(v)}</b></li>`).join('')}</ul></div>`;
  }
  bars($('#c-roots'), sum?.roots, { two: true });
  bars($('#c-tech'), sum?.tech?.slice(0, 10));
  bars($('#c-servers'), sum?.servers);
  bars($('#c-cdn'), sum?.cdn);
  const sr = sum?.sources;
  bars($('#c-sources'), sr && (sr.subfinder || sr.sublist3r) ? [
    { label: 'Só subfinder', n: sr.onlySubfinder }, { label: 'Só sublist3r', n: sr.onlySublist3r }, { label: 'Ambos', n: sr.both },
  ] : []);

  // filtros dos hosts
  fillSelect($('#h-root'), 'Todos os domínios', (sum?.rootsList || []).map((r) => [r, r]));
  fillSelect($('#h-tech'), 'Todas as tecnologias', (sum?.tech || []).map((t) => [t.label, `${t.label} (${t.n})`]));
}

function fillSelect(sel, first, opts) {
  const cur = sel.value;
  sel.innerHTML = `<option value="">${first}</option>` + opts.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
  sel.value = opts.some(([v]) => v === cur) ? cur : '';
}

// ── Tabs ──────────────────────────────────────────────────────────
function showTab(name) {
  state.tab = name;
  $$('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  $$('.panel').forEach((p) => { p.hidden = p.dataset.panel !== name; });
  if (name === 'hosts') loadHosts();
  if (name === 'findings') loadFindings();
  if (name === 'shots') loadShots();
  if (name === 'terminal') openTerminal();
  if (name === 'files') refreshFiles();
}
$$('.tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));

function pager(el, total, st, reload) {
  const pages = Math.max(1, Math.ceil(total / st.limit));
  const from = total ? (st.page - 1) * st.limit + 1 : 0, to = Math.min(total, st.page * st.limit);
  el.innerHTML = `<span>${num(from)}–${num(to)} de ${num(total)}</span><div><button class="btn" data-p="-1" ${st.page <= 1 ? 'disabled' : ''}>Anterior</button><span style="align-self:center">${st.page} / ${pages}</span><button class="btn" data-p="1" ${st.page >= pages ? 'disabled' : ''}>Próxima</button></div>`;
  $$('button', el).forEach((b) => b.addEventListener('click', () => { st.page += Number(b.dataset.p); reload(); }));
}
const copy = (text) => navigator.clipboard?.writeText(text).catch(() => {});

// ── Hosts vivos ───────────────────────────────────────────────────
const H_COLS = [['status', 'Status'], ['url', 'URL'], ['title', 'Título'], ['server', 'Servidor'], [null, 'Tecnologias'], ['ip', 'IP'], ['len', 'Tamanho']];

function hostsQuery(extra = {}) {
  const h = state.hosts;
  return new URLSearchParams({ q: $('#h-q').value, status: $('#h-status').value, root: $('#h-root').value, tech: $('#h-tech').value, sort: h.sort, dir: h.dir, page: h.page, limit: h.limit, ...extra });
}

async function loadHosts() {
  const id = state.id;
  let r;
  try { r = await api(`/api/scans/${id}/hosts?${hostsQuery()}`); } catch { return; }
  if (state.id !== id) return;
  $('#h-export').href = `/api/scans/${id}/hosts?${hostsQuery({ format: 'txt' })}`;
  $('#h-export').setAttribute('download', 'hosts.txt');
  const h = state.hosts;
  const head = `<thead><tr>${H_COLS.map(([k, l]) => k ? `<th class="sortable" data-k="${k}">${l}${h.sort === k ? (h.dir === 'asc' ? ' ▲' : ' ▼') : ''}</th>` : `<th>${l}</th>`).join('')}</tr></thead>`;
  const body = r.rows.length ? r.rows.map((x) => `<tr>
      <td><span class="badge s${Math.floor(x.status / 100)}">${x.status || '—'}</span></td>
      <td class="mono url"><a href="${esc(safeUrl(x.url))}" target="_blank" rel="noopener noreferrer">${esc(x.url.replace(/\/$/, ''))}</a></td>
      <td class="wrap">${esc(x.title) || '<span class="muted">—</span>'}</td>
      <td>${esc(x.server)}</td>
      <td>${x.tech.slice(0, 3).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}${x.tech.length > 3 ? `<span class="tag" title="${esc(x.tech.slice(3).join(', '))}">+${x.tech.length - 3}</span>` : ''}</td>
      <td class="mono">${esc(x.ip)}${x.cdn ? ` <span class="tag">${esc(x.cdn)}</span>` : ''}</td>
      <td>${x.len ? fmtSize(x.len) : ''}</td></tr>`).join('')
    : `<tr><td colspan="7" class="empty-row">Nenhum host encontrado${state.scan?.status === 'running' ? ' até agora' : ''}.</td></tr>`;
  $('#h-table').innerHTML = head + `<tbody>${body}</tbody>`;
  $$('#h-table th.sortable').forEach((th) => th.addEventListener('click', () => {
    h.dir = h.sort === th.dataset.k && h.dir === 'asc' ? 'desc' : 'asc'; h.sort = th.dataset.k; h.page = 1; loadHosts();
  }));
  pager($('#h-pager'), r.total, h, loadHosts);
}
const reloadHosts = () => { state.hosts.page = 1; loadHosts(); };
$('#h-q').addEventListener('input', debounce(reloadHosts));
['#h-status', '#h-root', '#h-tech'].forEach((s) => $(s).addEventListener('change', reloadHosts));

// ── Achados ───────────────────────────────────────────────────────
const F_HELP = {
  cnames: 'Hosts que respondem 404 e têm CNAME. Se o destino é um serviço onde dá para registrar o nome (S3, GitHub Pages, Heroku…) e o recurso não existe mais, pode haver takeover. Confirme manualmente, dentro do escopo, antes de reportar.',
  sensitive_wayback: 'URLs históricas (Wayback/gau) com extensões ou palavras sensíveis. Muitas já não existem: valide cada uma antes de reportar.',
  sensitive_crawl: 'URLs encontradas no crawl com extensões ou palavras sensíveis. Confirme o impacto real antes de reportar.',
};
const CAT_CLASS = { 'verificado (nuclei)': 'red', segredos: 'red', backup: 'hot', 'serviço conhecido': 'hot' };

async function loadFindings() {
  const id = state.id, f = state.find;
  $('#f-help').textContent = F_HELP[f.kind];
  $$('#f-seg button').forEach((b) => b.classList.toggle('active', b.dataset.kind === f.kind));
  const p = new URLSearchParams({ file: f.kind, q: $('#f-q').value, cat: $('#f-cat').value, page: f.page, limit: f.limit });
  let r;
  try { r = await api(`/api/scans/${id}/lines?${p}`); } catch { return; }
  if (state.id !== id) return;
  const cur = $('#f-cat').value;
  $('#f-cat').innerHTML = '<option value="">Todas as categorias</option>' + Object.entries(r.cats).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<option value="${esc(k)}">${esc(k)} (${num(n)})</option>`).join('');
  $('#f-cat').value = cur;
  const tag = (c) => `<span class="tag ${CAT_CLASS[c] || ''}">${esc(c)}</span>`;
  let head, rows;
  if (f.kind === 'cnames') {
    head = '<tr><th>Host</th><th>CNAME</th><th>Serviço</th><th></th></tr>';
    rows = r.items.map((x) => `<tr><td class="mono">${esc(x.host)}</td><td class="mono">${esc(x.cname)}</td><td>${x.provider ? tag(x.provider).replace('class="tag ', 'class="tag hot ') : '<span class="muted">—</span>'}</td>
      <td class="row-actions"><button data-copy="${esc(x.host)}">Copiar host</button></td></tr>`);
  } else {
    head = '<tr><th>Categoria</th><th>URL</th><th></th></tr>';
    rows = r.items.map((x) => `<tr><td>${tag(x.cat)}</td><td class="mono url">${esc(x.url)}</td>
      <td class="row-actions"><button data-copy="${esc(x.url)}">Copiar</button><a href="${esc(safeUrl(x.url))}" target="_blank" rel="noopener noreferrer">Abrir</a></td></tr>`);
  }
  $('#f-table').innerHTML = `<thead>${head}</thead><tbody>${rows.join('') || `<tr><td colspan="4" class="empty-row">Nada por aqui${state.scan?.status === 'running' ? ' até agora' : ''}.</td></tr>`}</tbody>`;
  $$('#f-table [data-copy]').forEach((b) => b.addEventListener('click', () => { copy(b.dataset.copy); b.textContent = 'Copiado'; setTimeout(() => { b.textContent = f.kind === 'cnames' ? 'Copiar host' : 'Copiar'; }, 1200); }));
  pager($('#f-pager'), r.total, f, loadFindings);
}
$$('#f-seg button').forEach((b) => b.addEventListener('click', () => { state.find.kind = b.dataset.kind; state.find.page = 1; $('#f-cat').value = ''; loadFindings(); }));
$('#f-q').addEventListener('input', debounce(() => { state.find.page = 1; loadFindings(); }));
$('#f-cat').addEventListener('change', () => { state.find.page = 1; loadFindings(); });

// ── Screenshots ───────────────────────────────────────────────────
async function loadShots() {
  const id = state.id, sh = state.shots;
  let r;
  try { r = await api(`/api/scans/${id}/screenshots?${new URLSearchParams({ q: $('#s-q').value, page: sh.page, limit: sh.limit })}`); } catch { return; }
  if (state.id !== id) return;
  $('#s-grid').innerHTML = r.items.length ? r.items.map((x) => `<button class="shot" data-path="${esc(x.path)}" data-label="${esc(x.label)}">
      <img loading="lazy" src="/api/scans/${id}/file?path=${encodeURIComponent(x.path)}" alt=""><span title="${esc(x.label)}">${esc(x.label)}</span></button>`).join('')
    : '<p class="nodata">Nenhum screenshot ainda.</p>';
  $$('#s-grid .shot').forEach((b) => b.addEventListener('click', () => {
    $('#lb-img').src = `/api/scans/${id}/file?path=${encodeURIComponent(b.dataset.path)}`; $('#lb-label').textContent = b.dataset.label; $('#lightbox').showModal();
  }));
  pager($('#s-pager'), r.total, sh, loadShots);
}
$('#s-q').addEventListener('input', debounce(() => { state.shots.page = 1; loadShots(); }));

// ── Terminal ──────────────────────────────────────────────────────
let term, fitAddon, ws;
function openTerminal() {
  if (!term) {
    term = new Terminal({
      convertEol: true, fontFamily: "'IBM Plex Mono', monospace", fontSize: 12, lineHeight: 1.35, scrollback: 5000,
      theme: { background: '#0a0f18', foreground: '#d5ddec', cursor: '#5b9dff', selectionBackground: 'rgba(91,157,255,.3)' },
    });
    fitAddon = new FitAddon.FitAddon(); term.loadAddon(fitAddon); term.open($('#terminal'));
    window.addEventListener('resize', () => state.tab === 'terminal' && fitAddon.fit());
  }
  setTimeout(() => fitAddon.fit(), 30);
  if (state.termScan === state.id) return;
  state.termScan = state.id; connectWs();
}
function connectWs() { term.reset(); (state.logBuf || []).forEach((d) => term.write(d)); }

// ── Ficheiros ─────────────────────────────────────────────────────
const fileIcon = (n) => ({ txt: '📄', log: '📋', json: '{}', jsonl: '{}', png: '🖼', jpg: '🖼', jpeg: '🖼', webp: '🖼' }[n.split('.').pop().toLowerCase()] || '📄');

async function refreshFiles() {
  const id = state.id;
  let tree;
  try { tree = await api(`/api/scans/${id}/files`); } catch { return; }
  if (state.id !== id) return;
  const el = $('#file-tree'); el.innerHTML = '';
  if (!tree.length) { el.innerHTML = '<div class="placeholder">Sem ficheiros ainda…</div>'; return; }
  el.appendChild(renderTree(tree));
}

function renderTree(nodes) {
  const wrap = document.createElement('div');
  for (const n of nodes) {
    const d = document.createElement('div');
    if (n.type === 'dir') {
      d.className = 'tree-dir' + (collapsed.has(n.path) ? ' collapsed' : '');
      d.innerHTML = `<div class="lbl"><span>📁</span><span>${esc(n.name)}</span></div>`;
      $('.lbl', d).addEventListener('click', () => { collapsed.has(n.path) ? collapsed.delete(n.path) : collapsed.add(n.path); d.classList.toggle('collapsed'); });
      if (n.children?.length) { const c = document.createElement('div'); c.className = 'tree-children'; c.appendChild(renderTree(n.children)); d.appendChild(c); }
    } else {
      d.className = 'tree-file' + (n.path === state.selectedFile ? ' sel' : '');
      d.innerHTML = `<span>${fileIcon(n.name)}</span><span class="nm">${esc(n.name)}</span><span class="sz">${fmtSize(n.size)}</span>`;
      d.addEventListener('click', () => previewFile(n));
    }
    wrap.appendChild(d);
  }
  return wrap;
}

async function previewFile(n) {
  state.selectedFile = n.path;
  $$('#file-tree .tree-file').forEach((e) => e.classList.remove('sel'));
  const url = `/api/scans/${state.id}/file?path=${encodeURIComponent(n.path)}`;
  const box = $('#file-preview');
  const head = `<div class="pv-head">${esc(n.path)} · <a href="${url}" download="${esc(n.name)}">baixar</a></div>`;
  if (/\.(png|jpe?g|gif|webp)$/i.test(n.name)) { box.innerHTML = head + `<img src="${url}" alt="">`; return; }
  if ((n.size || 0) > 2_000_000) { box.innerHTML = head + '<div class="placeholder">Ficheiro grande demais para pré-visualizar. Use “baixar”.</div>'; return; }
  try {
    const text = await (await fetch(url)).text();
    box.innerHTML = head; const pre = document.createElement('pre'); pre.textContent = text || '(vazio)'; box.appendChild(pre);
  } catch { box.innerHTML = head + '<div class="placeholder">Não foi possível ler o ficheiro.</div>'; }
}

// ── Ações do cabeçalho ────────────────────────────────────────────
$('#stop-btn').addEventListener('click', async () => {
  if (!(await confirmDialog({ title: 'Parar o scan?', text: 'O scan é interrompido. Os resultados parciais ficam salvos.', ok: 'Parar' }))) return;
  await post(`/api/scans/${state.id}/stop`); poll();
});
$('#resume-btn').addEventListener('click', async () => {
  try { await post(`/api/scans/${state.id}/resume`); } catch (e) { alert(e.message); }
  poll(); refreshList();
});
$('#delete-btn').addEventListener('click', () => state.scan && askDelete(state.scan));
$('#rename-btn').addEventListener('click', async () => {
  const name = prompt('Nome do projeto:', state.scan?.name || '');
  if (name === null) return;
  await api(`/api/scans/${state.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: name.trim() }) });
  poll(); refreshList();
});

// ── Ferramentas instaladas ────────────────────────────────────────
async function checkTools() {
  try {
    const tools = await api('/api/tools');
    const miss = tools.filter((t) => !t.installed), req = miss.filter((t) => t.required), opt = miss.filter((t) => !t.required);
    const el = $('#tools-warn');
    if (req.length) { el.className = 'tools-warn'; el.innerHTML = `Faltam ferramentas obrigatórias: <b>${esc(req.map((t) => t.name).join(', '))}</b>. Rode <code>./install_vpscanner.sh</code>.`; el.hidden = false; }
    else if (opt.length) { el.className = 'tools-warn info'; el.innerHTML = 'Opcionais ausentes: ' + opt.map((t) => `<b>${esc(t.name)}</b> (${esc(t.impact)})`).join('; '); el.hidden = false; }
  } catch { /* ignora */ }
}

// ── Boot ──────────────────────────────────────────────────────────
refreshList(); checkTools();
openListWs();
setInterval(() => { if (!document.hidden) refreshList(); }, 60000);   // só como reserva; as atualizações vêm por WebSocket
