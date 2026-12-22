import express from 'express';
import { WebSocketServer } from 'ws';
import { spawn, execFile } from 'child_process';
import path from 'path';
import fs from 'fs';
import fsp from 'fs/promises';
import readline from 'readline';
import crypto from 'crypto';
import archiver from 'archiver';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.join(__dirname, 'vpscanner.sh');
const RUNS_DIR = path.join(__dirname, 'runs');
const META_FILE = path.join(RUNS_DIR, 'projects.json');

const MAX_CONCURRENT_SCANS = Number(process.env.MAX_CONCURRENT_SCANS) || 3;
const MAX_DOMAINS = Number(process.env.MAX_DOMAINS) || 1000;
const MAX_BUFFER_BYTES = 5 * 1024 * 1024;
const DOMAIN_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PROFILES = ['gentle', 'balanced', 'fast'];
const SHOT_MODES = ['smart', 'all', 'off'];

await fsp.mkdir(RUNS_DIR, { recursive: true });

/** @type {Map<string, any>} */
const scans = new Map();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const normDomain = (l) =>
  l.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/^\*\./, '').replace(/:\d+$/, '').replace(/\.$/, '');

// ── Persistência (escrita serializada + atómica) ───────────────────
let saveChain = Promise.resolve();
function saveProjects() {
  saveChain = saveChain.then(async () => {
    const list = [...scans.values()].map((s) => ({
      id: s.id, name: s.name, status: s.status, domains: s.domains, excluded: s.excluded,
      options: s.options, startedAt: s.startedAt, finishedAt: s.finishedAt, exitCode: s.exitCode,
    }));
    const tmp = META_FILE + '.tmp';
    await fsp.writeFile(tmp, JSON.stringify(list, null, 2), 'utf8');
    await fsp.rename(tmp, META_FILE);
  }).catch((e) => console.error('saveProjects:', e.message));
  return saveChain;
}

async function loadProjects() {
  let list = [];
  try { list = JSON.parse(await fsp.readFile(META_FILE, 'utf8')); } catch { return; }
  for (const p of list) {
    if (!UUID_RE.test(p.id || '')) continue;
    // O caminho é sempre recalculado: o "dir" guardado podia apontar para outra máquina/pasta.
    const dir = path.join(RUNS_DIR, p.id);
    if (!fs.existsSync(dir)) continue;
    const scan = {
      id: p.id, name: p.name || null,
      status: p.status === 'running' ? 'interrupted' : p.status,
      domains: p.domains || [], excluded: p.excluded || [],
      options: p.options || { profile: 'balanced', screenshots: 'smart', maxScreenshots: 1500, maxRetries: p.maxRetries ?? 2, wayback: true, crawl: true },
      startedAt: p.startedAt, finishedAt: p.finishedAt || (p.status === 'running' ? Date.now() : null), exitCode: p.exitCode ?? null,
      dir, buffer: [], bufferBytes: 0, clients: new Set(), proc: null,
    };
    try {
      const logPath = path.join(dir, 'vpscanner.log');
      const stat = await fsp.stat(logPath);
      const start = Math.max(0, stat.size - 500 * 1024);
      const fd = await fsp.open(logPath, 'r');
      const buf = Buffer.alloc(stat.size - start);
      await fd.read(buf, 0, buf.length, start);
      await fd.close();
      scan.buffer = [buf]; scan.bufferBytes = buf.length;
    } catch { /* sem log */ }
    scans.set(scan.id, scan);
  }
}
await loadProjects();

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const activeScansCount = () => [...scans.values()].filter((s) => s.status === 'running').length;

// ── Helpers de ficheiros ───────────────────────────────────────────
async function resultsDir(scan) {
  try {
    const dirs = (await fsp.readdir(scan.dir)).filter((n) => n.startsWith('results')).sort();
    return dirs.length ? path.join(scan.dir, dirs[dirs.length - 1]) : null;
  } catch { return null; }
}

async function readProgress(scan) {
  const now = Date.now();
  if (scan._pg && now - scan._pg.t < 1000) return scan._pg.v;
  let v = null;
  const rd = await resultsDir(scan);
  if (rd) { try { v = JSON.parse(await fsp.readFile(path.join(rd, 'progress.json'), 'utf8')); } catch { /* ainda não existe */ } }
  scan._pg = { t: now, v };
  return v;
}

async function* lines(file) {
  try { await fsp.access(file); } catch { return; }
  const rl = readline.createInterface({ input: fs.createReadStream(file), crlfDelay: Infinity });
  for await (const l of rl) yield l;
}

function countLines(file) {
  return new Promise((resolve) => {
    let n = 0, last = 10;
    const s = fs.createReadStream(file);
    s.on('data', (b) => { for (let i = 0; i < b.length; i++) if (b[i] === 10) n++; last = b[b.length - 1]; });
    s.on('end', () => resolve(n + (last !== 10 ? 1 : 0)));
    s.on('error', () => resolve(0));
  });
}

// cache por (nome, tamanho+mtime dos ficheiros): só recalcula quando algo muda
const memo = new Map();
async function memoize(name, files, fn) {
  const key = (await Promise.all(files.map((f) => fsp.stat(f).then((s) => `${s.size}:${s.mtimeMs}`).catch(() => 'x')))).join('|');
  const m = memo.get(name);
  if (m && m.key === key) return m.value;
  const value = fn();
  memo.delete(name); memo.set(name, { key, value });
  if (memo.size > 40) memo.delete(memo.keys().next().value);
  return value;
}
const dropMemo = (id) => { for (const k of [...memo.keys()]) if (k.startsWith(id)) memo.delete(k); };

function rootOf(host, rootSet) {
  const p = host.split('.');
  for (let i = 0; i < p.length - 1; i++) { const s = p.slice(i).join('.'); if (rootSet.has(s)) return s; }
  return '';
}

// ── Índice de hosts vivos (httpx.jsonl) ────────────────────────────
function getHosts(scan, rd) {
  const f = path.join(rd, 'httpx.jsonl');
  return memoize(`${scan.id}:hosts`, [f], async () => {
    const roots = new Set(scan.domains);
    const rows = [];
    for await (const line of lines(f)) {
      if (!line) continue;
      let j; try { j = JSON.parse(line); } catch { continue; }
      if (!j.url) continue;
      let host = ''; try { host = new URL(j.url).hostname; } catch { host = j.input || ''; }
      const ip = j.host_ip || (Array.isArray(j.a) && j.a[0]) || (/^[0-9a-f.:]+$/i.test(j.host || '') ? j.host : '') || '';
      rows.push({
        url: j.url, host, status: Number(j.status_code) || 0, title: String(j.title || '').trim().slice(0, 200),
        server: j.webserver || '', tech: Array.isArray(j.tech) ? j.tech : [], ip,
        cdn: j.cdn_name || (j.cdn === true ? 'sim' : ''), len: Number(j.content_length) || 0, root: rootOf(host, roots),
      });
    }
    return rows;
  });
}

const top = (map, n) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
const inc = (m, k) => m.set(k, (m.get(k) || 0) + 1);

async function buildSummary(scan, rd) {
  const rel = (p) => path.join(rd, p);
  const countFiles = {
    subdomains: 'final_subdomains.txt', resolved: 'httpx_input.txt', status404: 'subdomains404.txt', cnames: 'cnames_detected404.txt',
    wayback_raw: 'allwaybacksurls.txt', wayback: 'gauUrls.txt', sensitive_wayback: 'resultsFiles/sensitiveUrls.txt',
    crawl: 'urlshakrawler.txt', sensitive_crawl: 'resultsFilesHak/sensitiveUrlsHak.txt',
  };
  const counts = {};
  await Promise.all(Object.entries(countFiles).map(async ([k, f]) => {
    counts[k] = await memoize(`${scan.id}:cnt:${k}`, [rel(f)], () => countLines(rel(f)));
  }));
  const rows = await getHosts(scan, rd);
  counts.alive = rows.length;
  counts.domains = scan.domains.length;
  try { counts.screenshots = (await fsp.readdir(rel('screenshots'))).filter((n) => /\.(png|jpe?g|webp)$/i.test(n)).length; } catch { counts.screenshots = 0; }

  const status = new Map(), tech = new Map(), server = new Map(), cdn = new Map(), ips = new Set(), alivePerRoot = new Map();
  const groups = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, outros: 0 };
  for (const r of rows) {
    inc(status, r.status);
    const g = r.status >= 200 && r.status < 300 ? '2xx' : r.status < 400 && r.status >= 300 ? '3xx' : r.status >= 400 && r.status < 500 ? '4xx' : r.status >= 500 && r.status < 600 ? '5xx' : 'outros';
    groups[g]++;
    for (const t of r.tech) inc(tech, t);
    if (r.server) inc(server, r.server.split('/')[0]);
    if (r.cdn) inc(cdn, r.cdn);
    if (r.ip) ips.add(r.ip);
    if (r.root) inc(alivePerRoot, r.root);
  }
  counts.uniqueIps = ips.size;

  // subdomínios encontrados por domínio e por ferramenta
  const found = await memoize(`${scan.id}:found`, [rel('final_subdomains.txt'), rel('raw/subfinder.txt'), rel('raw/sublist3r.txt')], async () => {
    const roots = new Set(scan.domains), perRoot = new Map();
    for await (const l of lines(rel('final_subdomains.txt'))) { const r = rootOf(l, roots); if (r) inc(perRoot, r); }
    const sf = new Set(), sl = new Set();
    for await (const l of lines(rel('raw/subfinder.txt'))) sf.add(l);
    for await (const l of lines(rel('raw/sublist3r.txt'))) sl.add(l);
    let both = 0; for (const h of sf) if (sl.has(h)) both++;
    return { perRoot, sources: { subfinder: sf.size, sublist3r: sl.size, both, onlySubfinder: sf.size - both, onlySublist3r: sl.size - both } };
  });

  const roots = [...found.perRoot.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15)
    .map(([root, n]) => ({ root, found: n, alive: alivePerRoot.get(root) || 0 }));
  const rootsList = [...new Set([...found.perRoot.keys(), ...alivePerRoot.keys()])].sort();

  return {
    counts, groups, sources: found.sources, roots, rootsList,
    status: top(status, 12).map(([code, n]) => ({ code: Number(code), n })),
    tech: top(tech, 30).map(([label, n]) => ({ label, n })),
    servers: top(server, 10).map(([label, n]) => ({ label, n })),
    cdn: top(cdn, 8).map(([label, n]) => ({ label, n })),
  };
}

// ── Classificação de achados ───────────────────────────────────────
const TAKEOVER = [['s3.amazonaws.com', 'AWS S3'], ['amazonaws.com', 'AWS'], ['github.io', 'GitHub Pages'], ['herokuapp.com', 'Heroku'], ['herokudns.com', 'Heroku'],
  ['azurewebsites.net', 'Azure App Service'], ['cloudapp.net', 'Azure'], ['trafficmanager.net', 'Azure Traffic Manager'], ['blob.core.windows.net', 'Azure Blob'],
  ['cloudfront.net', 'CloudFront'], ['netlify.app', 'Netlify'], ['netlify.com', 'Netlify'], ['fastly.net', 'Fastly'], ['zendesk.com', 'Zendesk'],
  ['myshopify.com', 'Shopify'], ['ghost.io', 'Ghost'], ['surge.sh', 'Surge'], ['bitbucket.io', 'Bitbucket'], ['readme.io', 'Readme'], ['wordpress.com', 'WordPress.com'],
  ['tumblr.com', 'Tumblr'], ['unbouncepages.com', 'Unbounce'], ['helpscoutdocs.com', 'Help Scout'], ['pantheonsite.io', 'Pantheon'], ['statuspage.io', 'Statuspage'],
  ['uservoice.com', 'UserVoice'], ['webflow.io', 'Webflow'], ['vercel.app', 'Vercel'], ['elasticbeanstalk.com', 'Elastic Beanstalk'], ['wpengine.com', 'WP Engine'],
  ['freshdesk.com', 'Freshdesk'], ['strikingly.com', 'Strikingly'], ['cargocollective.com', 'Cargo']];
const providerOf = (cname) => (TAKEOVER.find(([s]) => cname === s || cname.endsWith('.' + s)) || [])[1] || '';

function classifyUrl(u) {
  if (/(\.(pem|key|p12|pfx|crt)|id_rsa|passwd|secret|token|apikey|\.env|\.git|\.svn)(\?|$|\/)/i.test(u)) return 'segredos';
  if (/(\.(bak|sql|zip|tar|gz|tgz|db|sqlite|mdb|accdb)|backup|dump)(\?|$|[/._-])/i.test(u)) return 'backup';
  if (/(\.(conf|ini|yml|xml)|config|setup|install)(\?|$|[/._-])/i.test(u)) return 'config';
  if (/(\.log|\/logs?\/|error)(\?|$|[/._-])/i.test(u)) return 'logs';
  if (/(admin|debug|phpinfo|console|shell|upload)/i.test(u)) return 'admin/debug';
  return 'outros';
}
const hostOfUrl = (u) => { try { return new URL(u).hostname; } catch { return ''; } };

const LIST_FILES = {
  cnames: 'cnames_detected404.txt', sensitive_wayback: 'resultsFiles/sensitiveUrls.txt',
  sensitive_crawl: 'resultsFilesHak/sensitiveUrlsHak.txt', subdomains: 'final_subdomains.txt',
};

// ── Scans: criar / listar ──────────────────────────────────────────
async function publicScan(s, withProgress = false) {
  const out = {
    id: s.id, name: s.name, status: s.status, domains: s.domains.length, excluded: s.excluded.length,
    options: s.options, startedAt: s.startedAt, finishedAt: s.finishedAt, exitCode: s.exitCode,
  };
  if (withProgress) out.progress = await readProgress(s);
  return out;
}

app.post('/api/scans', async (req, res) => {
  const { domains, excluded, name, confirmScope } = req.body || {};
  const o = req.body?.options || {};
  if (confirmScope !== true) return res.status(400).json({ error: 'Confirma que tens autorização para testar estes alvos (escopo do programa).' });
  if (typeof domains !== 'string' || !domains.trim()) return res.status(400).json({ error: 'Envia pelo menos um domínio.' });
  if (activeScansCount() >= MAX_CONCURRENT_SCANS) {
    return res.status(429).json({ error: `Já há ${MAX_CONCURRENT_SCANS} scan(s) em execução. Aguarda um terminar.` });
  }
  const parse = (txt) => [...new Set(String(txt || '').split(/[\n,;\s]+/).map(normDomain).filter(Boolean))];
  const list = parse(domains);
  const ex = parse(excluded);
  if (list.length === 0) return res.status(400).json({ error: 'Lista de domínios vazia.' });
  if (list.length > MAX_DOMAINS) return res.status(400).json({ error: `Máximo de ${MAX_DOMAINS} domínios por scan (recebi ${list.length}).` });
  const invalid = [...list, ...ex].filter((l) => !DOMAIN_RE.test(l));
  if (invalid.length) return res.status(400).json({ error: 'Alguns domínios não parecem válidos.', invalid });

  const options = {
    profile: PROFILES.includes(o.profile) ? o.profile : 'balanced',
    screenshots: SHOT_MODES.includes(o.screenshots) ? o.screenshots : 'smart',
    maxScreenshots: Math.min(20000, Math.max(1, parseInt(o.maxScreenshots, 10) || 1500)),
    maxRetries: Number.isFinite(Number(o.maxRetries)) ? Math.min(10, Math.max(0, parseInt(o.maxRetries, 10))) : 2,
    wayback: o.wayback !== false,
    crawl: o.crawl !== false,
  };

  const id = crypto.randomUUID();
  const dir = path.join(RUNS_DIR, id);
  await fsp.mkdir(dir, { recursive: true });
  await fsp.writeFile(path.join(dir, 'domains.txt'), list.join('\n') + '\n', 'utf8');
  const args = ['domains.txt', '--profile', options.profile, '--screenshots', options.screenshots,
    '--max-screenshots', String(options.maxScreenshots), '--max-retries', String(options.maxRetries)];
  if (ex.length) { await fsp.writeFile(path.join(dir, 'outofscope.txt'), ex.join('\n') + '\n', 'utf8'); args.push('--exclude', 'outofscope.txt'); }
  if (!options.wayback) args.push('--no-wayback');
  if (!options.crawl) args.push('--no-crawl');

  const scan = {
    id, name: (typeof name === 'string' && name.trim()) ? name.trim().slice(0, 80) : null,
    status: 'running', domains: list, excluded: ex, options, startedAt: Date.now(), finishedAt: null, exitCode: null,
    dir, buffer: [], bufferBytes: 0, clients: new Set(), proc: null, stopRequested: false,
  };
  scans.set(id, scan);
  await saveProjects();

  const fullCmd = ['bash', SCRIPT_PATH, ...args].map((a) => `'${String(a).replace(/'/g, `'\\''`)}'`).join(' ');
  // detached: o processo vira líder de grupo, para podermos parar/apagar TODAS as ferramentas filhas de uma vez
  const proc = spawn('script', ['-qec', fullCmd, '/dev/null'], {
    cwd: dir, detached: true,
    env: { ...process.env, COLUMNS: '120', LINES: '40', TERM: process.env.TERM || 'xterm-256color' },
  });
  scan.proc = proc;
  scan.done = new Promise((r) => proc.once('close', r));

  const onData = (chunk) => {
    scan.buffer.push(chunk); scan.bufferBytes += chunk.length;
    while (scan.bufferBytes > MAX_BUFFER_BYTES && scan.buffer.length > 1) scan.bufferBytes -= scan.buffer.shift().length;
    for (const ws of scan.clients) if (ws.readyState === ws.OPEN) ws.send(chunk);
  };
  proc.stdout.on('data', onData);
  proc.stderr.on('data', onData);
  proc.on('close', async (code) => {
    if (scan.deleted) return;
    scan.status = scan.stopRequested ? 'stopped' : 'finished';
    scan.exitCode = code; scan.finishedAt = Date.now(); scan._pg = null;
    onData(Buffer.from(`\r\n\r\n[web] processo terminou (exit code ${code})\r\n`));
    for (const ws of scan.clients) ws.close();
    await saveProjects();
  });
  proc.on('error', async (err) => {
    scan.status = 'finished'; scan.exitCode = -1; scan.finishedAt = Date.now();
    onData(Buffer.from(`\r\n[web] erro ao iniciar o processo: ${err.message}\r\n`));
    await saveProjects();
  });
  res.json(await publicScan(scan));
});

app.get('/api/scans', async (req, res) => {
  const list = [...scans.values()].sort((a, b) => b.startedAt - a.startedAt);
  res.json(await Promise.all(list.map(async (s) => {
    const o = await publicScan(s);
    if (s.status === 'running') { const pg = await readProgress(s); o.percent = pg?.percent ?? 0; }
    return o;
  })));
});

const getScan = (req, res) => {
  const s = scans.get(req.params.id);
  if (!s) { res.status(404).json({ error: 'scan não encontrado' }); return null; }
  return s;
};

// ── Ferramentas instaladas ─────────────────────────────────────────
const TOOLS = [
  ['subfinder', true], ['httpx', true], ['jq', true], ['curl', true], ['host', true],
  ['sublist3r', false, 'enumeração só com subfinder'], ['dnsx', false, 'filtro DNS desligado (mais lento com listas grandes)'],
  ['gowitness', false, 'sem screenshots'], ['gau', false, 'sem wayback'], ['uro', false, 'sem wayback'], ['rg', false, 'sem wayback/crawl'], ['hakrawler', false, 'sem crawl'],
];
let toolsCache = { t: 0, v: null };
app.get('/api/tools', async (req, res) => {
  if (Date.now() - toolsCache.t < 30000 && toolsCache.v) return res.json(toolsCache.v);
  const v = await Promise.all(TOOLS.map(([name, required, impact]) => new Promise((resolve) =>
    execFile('bash', ['-c', `command -v ${name}`], (err) => resolve({ name, required, impact: impact || '', installed: !err })))));
  toolsCache = { t: Date.now(), v };
  res.json(v);
});

app.get('/api/scans/:id', async (req, res) => { const s = getScan(req, res); if (s) res.json(await publicScan(s, true)); });

app.patch('/api/scans/:id', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  if (typeof req.body?.name === 'string') { s.name = req.body.name.trim().slice(0, 80) || null; await saveProjects(); }
  res.json(await publicScan(s));
});

function killScan(scan) {
  if (!scan.proc || scan.status !== 'running') return;
  scan.stopRequested = true;
  const pid = scan.proc.pid;
  try { process.kill(-pid, 'SIGTERM'); } catch { try { scan.proc.kill('SIGTERM'); } catch { /* já morreu */ } }
  setTimeout(() => { try { process.kill(-pid, 'SIGKILL'); } catch { /* já morreu */ } }, 6000).unref();
}

app.post('/api/scans/:id/stop', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  killScan(s);
  res.json({ ok: true });
});

// ── Apagar runs ────────────────────────────────────────────────────
async function deleteScan(scan) {
  if (!UUID_RE.test(scan.id) || path.dirname(scan.dir) !== RUNS_DIR) throw new Error('caminho inválido');
  scan.deleted = true;
  if (scan.status === 'running') { killScan(scan); await Promise.race([scan.done, sleep(8000)]); }
  for (const ws of scan.clients) ws.close(1000, 'scan apagado');
  scans.delete(scan.id); dropMemo(scan.id);
  await fsp.rm(scan.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
  await saveProjects();
}

app.delete('/api/scans/:id', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  try { await deleteScan(s); res.json({ ok: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/scans-bulk-delete', async (req, res) => {
  const { scope, ids } = req.body || {};
  const targets = [...scans.values()].filter((s) => (scope === 'finished' ? s.status !== 'running' : Array.isArray(ids) && ids.includes(s.id)));
  let n = 0;
  for (const s of targets) { try { await deleteScan(s); n++; } catch { /* segue */ } }
  res.json({ deleted: n });
});

// ── Dados para o dashboard ─────────────────────────────────────────
app.get('/api/scans/:id/summary', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const rd = await resultsDir(s);
  if (!rd) return res.json(null);
  try { res.json(await buildSummary(s, rd)); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/scans/:id/hosts', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const rd = await resultsDir(s);
  if (!rd) return res.json({ total: 0, rows: [] });
  const { q = '', status = '', tech = '', root = '', sort = 'status', dir = 'asc', format = '' } = req.query;
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const terms = String(q).toLowerCase().split(/\s+/).filter(Boolean);
  let rows = await getHosts(s, rd);
  rows = rows.filter((r) => {
    if (status) {
      if (/^\dxx$/.test(status)) { if (Math.floor(r.status / 100) !== Number(status[0])) return false; }
      else if (String(r.status) !== status) return false;
    }
    if (tech && !r.tech.includes(tech)) return false;
    if (root && r.root !== root) return false;
    if (terms.length) {
      const hay = `${r.url} ${r.title} ${r.server} ${r.ip} ${r.cdn} ${r.tech.join(' ')}`.toLowerCase();
      if (!terms.every((t) => hay.includes(t))) return false;
    }
    return true;
  });
  const key = ['url', 'status', 'title', 'server', 'ip', 'len'].includes(sort) ? sort : 'status';
  const mul = dir === 'desc' ? -1 : 1;
  rows = [...rows].sort((a, b) => (typeof a[key] === 'number' ? a[key] - b[key] : String(a[key]).localeCompare(String(b[key]))) * mul || a.url.localeCompare(b.url));
  if (format === 'txt') { res.type('text/plain').send(rows.map((r) => r.url).join('\n') + '\n'); return; }
  res.json({ total: rows.length, page, limit, rows: rows.slice((page - 1) * limit, page * limit) });
});

app.get('/api/scans/:id/lines', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const kind = String(req.query.file || '');
  if (!LIST_FILES[kind]) return res.status(400).json({ error: 'ficheiro inválido' });
  const rd = await resultsDir(s);
  if (!rd) return res.json({ total: 0, items: [] });
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const terms = String(req.query.q || '').toLowerCase().split(/\s+/).filter(Boolean);
  const catFilter = String(req.query.cat || '');
  const from = (page - 1) * limit;
  const items = []; const cats = {}; let total = 0;
  for await (const l of lines(path.join(rd, LIST_FILES[kind]))) {
    if (!l) continue;
    let item;
    if (kind === 'cnames') {
      const [host, cname = ''] = l.split(' -> ');
      item = { host, cname, provider: providerOf(cname), cat: providerOf(cname) ? 'serviço conhecido' : 'outros' };
    } else if (kind === 'subdomains') item = { host: l, cat: '' };
    else item = { url: l, host: hostOfUrl(l), cat: classifyUrl(l) };
    if (terms.length && !terms.every((t) => l.toLowerCase().includes(t))) continue;
    cats[item.cat] = (cats[item.cat] || 0) + 1;
    if (catFilter && item.cat !== catFilter) continue;
    if (total >= from && items.length < limit) items.push(item);
    total++;
  }
  if (kind === 'cnames') items.sort((a, b) => (b.provider ? 1 : 0) - (a.provider ? 1 : 0));
  res.json({ total, page, limit, items, cats });
});

app.get('/api/scans/:id/screenshots', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const rd = await resultsDir(s);
  if (!rd) return res.json({ total: 0, items: [] });
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 24));
  const q = String(req.query.q || '').toLowerCase();
  let names = [];
  try { names = (await fsp.readdir(path.join(rd, 'screenshots'))).filter((n) => /\.(png|jpe?g|webp)$/i.test(n)); } catch { /* sem pasta */ }
  names = names.filter((n) => n.toLowerCase().includes(q)).sort();
  const rel = path.relative(s.dir, rd);
  res.json({
    total: names.length, page, limit,
    items: names.slice((page - 1) * limit, page * limit).map((n) => ({
      path: `${rel}/screenshots/${n}`, label: n.replace(/\.(png|jpe?g|webp)$/i, '').replace(/^(https?)-{2,3}/, '$1://'),
    })),
  });
});

// ── Ficheiros de resultado ─────────────────────────────────────────
async function listTree(dir, base = '') {
  let entries;
  try { entries = await fsp.readdir(dir, { withFileTypes: true }); } catch { return []; }
  const out = [];
  for (const e of entries) {
    if (e.name.startsWith('.')) continue;
    const rel = base ? `${base}/${e.name}` : e.name;
    if (e.isDirectory()) {
      if (e.name === 'screenshots') {  // pasta com milhares de imagens: só o resumo (a galeria tem aba própria)
        const n = (await fsp.readdir(path.join(dir, e.name)).catch(() => [])).length;
        out.push({ name: `screenshots (${n})`, path: rel, type: 'dir', children: [] });
        continue;
      }
      out.push({ name: e.name, path: rel, type: 'dir', children: await listTree(path.join(dir, e.name), rel) });
    } else if (e.isFile()) {
      out.push({ name: e.name, path: rel, type: 'file', size: (await fsp.stat(path.join(dir, e.name))).size });
    }
  }
  return out.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
}

function safeJoin(base, rel) {
  const b = path.resolve(base), t = path.resolve(b, rel || '');
  if (t !== b && !t.startsWith(b + path.sep)) throw new Error('path traversal');
  return t;
}

app.get('/api/scans/:id/files', async (req, res) => { const s = getScan(req, res); if (s) res.json(await listTree(s.dir)); });

app.get('/api/scans/:id/file', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  let full;
  try { full = safeJoin(s.dir, String(req.query.path || '')); } catch { return res.status(400).json({ error: 'caminho inválido' }); }
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) return res.status(404).json({ error: 'ficheiro não encontrado' });
  if (/\.(html?|svg)$/i.test(full)) res.type('text/plain');  // nunca renderizar conteúdo vindo de alvos no nosso domínio
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.sendFile(full);
});

app.get('/api/scans/:id/download', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  res.attachment(`vpscanner_${(s.name || s.id.slice(0, 8)).replace(/[^a-zA-Z0-9_-]/g, '_')}.zip`);
  const archive = archiver('zip', { zlib: { level: 6 } });
  archive.on('error', (err) => res.status(500).end(String(err)));
  archive.pipe(res);
  archive.directory(s.dir, false);
  archive.finalize();
});

const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || '127.0.0.1';  // só local por padrão (não há autenticação)
const server = app.listen(PORT, HOST, () => console.log(`VPScanner Web em http://${HOST}:${PORT}`));

const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws, req) => {
  const id = new URL(req.url, 'http://localhost').searchParams.get('scanId');
  const scan = id && scans.get(id);
  if (!scan) { ws.close(1008, 'scan não encontrado'); return; }
  for (const chunk of scan.buffer) ws.send(chunk);
  if (scan.status === 'running') { scan.clients.add(ws); ws.on('close', () => scan.clients.delete(ws)); }
  else ws.close(1000, 'scan terminado');
});

// ao fechar o servidor, não deixar scans órfãos a correr
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { for (const s of scans.values()) if (s.status === 'running') killScan(s); setTimeout(() => process.exit(0), 300); });
}
