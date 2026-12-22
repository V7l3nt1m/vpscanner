import express from 'express';
import { WebSocketServer, type WebSocket } from 'ws';
import { execFile } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import crypto from 'node:crypto';
import archiver from 'archiver';
import { fileURLToPath } from 'node:url';
import { Scan, type Options } from './scan.js';
import { summary, hostsPage, linesPage, shotsPage } from './queries.js';
import { DOMAIN_RE, normDomain, findChrome } from './util.js';

const APP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RUNS_DIR = path.join(APP_DIR, 'runs');
const MAX_CONCURRENT_SCANS = Number(process.env.MAX_CONCURRENT_SCANS) || 3;
const MAX_DOMAINS = Number(process.env.MAX_DOMAINS) || 1000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
fs.mkdirSync(RUNS_DIR, { recursive: true });

const scans = new Map<string, Scan>();
const subs = new Map<string, Set<WebSocket>>();
const listClients = new Set<WebSocket>();
const send = (ws: WebSocket, m: unknown) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(m)); };
let listT: NodeJS.Timeout | null = null;
const notifyList = () => { listT ??= setTimeout(() => { listT = null; listClients.forEach((w) => send(w, { t: 'list' })); }, 500); };

function publicScan(s: Scan, withProgress = false) {
  const pg = withProgress ? s.progress() : s.lastProgress;
  return {
    id: s.id, name: s.name, status: s.status, domains: s.domains.length, excluded: s.excluded.length, options: s.options,
    startedAt: s.startedAt, finishedAt: s.finishedAt, exitCode: s.exitCode, percent: pg?.percent ?? 0, ...(withProgress ? { progress: pg } : {}),
  };
}
function register(s: Scan) {
  scans.set(s.id, s);
  const bc = (m: unknown) => subs.get(s.id)?.forEach((w) => send(w, m));
  s.on('log', (d: string) => bc({ t: 'log', d }));
  s.on('progress', (progress) => { bc({ t: 'progress', progress, status: s.status }); notifyList(); });
  s.on('status', () => { bc({ t: 'scan', scan: publicScan(s, true) }); notifyList(); });
}
for (const id of fs.readdirSync(RUNS_DIR)) {
  if (UUID_RE.test(id) && fs.existsSync(path.join(RUNS_DIR, id, 'scan.db'))) {
    try { const s = new Scan(id, path.join(RUNS_DIR, id)); register(s); } catch (e) { console.error('projeto ignorado', id, (e as Error).message); }
  }
}

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(APP_DIR, 'public')));
const active = () => [...scans.values()].filter((s) => s.status === 'running').length;
const getScan = (req: express.Request, res: express.Response) => {
  const s = scans.get(req.params.id);
  if (!s) res.status(404).json({ error: 'scan não encontrado' });
  return s;
};
const clampInt = (v: unknown, def: number, min: number, max: number) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Math.min(max, Math.max(min, Math.trunc(Number(v)))) : def);

app.post('/api/scans', async (req, res) => {
  const { domains, excluded, name, confirmScope } = req.body ?? {};
  const o = req.body?.options ?? {};
  if (confirmScope !== true) return res.status(400).json({ error: 'Confirma que tens autorização para testar estes alvos (escopo do programa).' });
  if (typeof domains !== 'string' || !domains.trim()) return res.status(400).json({ error: 'Envia pelo menos um domínio.' });
  if (active() >= MAX_CONCURRENT_SCANS) return res.status(429).json({ error: `Já há ${MAX_CONCURRENT_SCANS} scan(s) em execução. Aguarda um terminar.` });
  const parse = (t: unknown) => [...new Set(String(t ?? '').split(/[\n,;\s]+/).map(normDomain).filter(Boolean))];
  const list = parse(domains), ex = parse(excluded);
  if (!list.length) return res.status(400).json({ error: 'Lista de domínios vazia.' });
  if (list.length > MAX_DOMAINS) return res.status(400).json({ error: `Máximo de ${MAX_DOMAINS} domínios por scan (recebi ${list.length}).` });
  const invalid = [...list, ...ex].filter((d) => !DOMAIN_RE.test(d));
  if (invalid.length) return res.status(400).json({ error: 'Alguns domínios não parecem válidos.', invalid });
  const options: Options = {
    profile: ['gentle', 'balanced', 'fast'].includes(o.profile) ? o.profile : 'balanced',
    screenshots: ['smart', 'all', 'off'].includes(o.screenshots) ? o.screenshots : 'all',          // ligado por padrão, para todos os hosts vivos
    maxScreenshots: clampInt(o.maxScreenshots, 20000, 1, 20000), maxRetries: clampInt(o.maxRetries, 2, 1, 10),
    wayback: o.wayback !== false, crawl: o.crawl !== false,
    rate: clampInt(o.rate, 0, 0, 5000), targetRate: clampInt(o.targetRate, 0, 0, 1000),
    dnsEngine: o.dnsEngine === 'puredns' ? 'puredns' : 'dnsx', resolvers: String(o.resolvers ?? '').slice(0, 5000),
    takeoverVerify: o.takeoverVerify === true,
  };
  const id = crypto.randomUUID();
  const scan = Scan.create(id, path.join(RUNS_DIR, id), { name: typeof name === 'string' && name.trim() ? name.trim().slice(0, 80) : null, domains: list, excluded: ex, options });
  register(scan);
  await scan.start();
  res.json(publicScan(scan, true));
});

app.get('/api/scans', (_req, res) => res.json([...scans.values()].sort((a, b) => b.startedAt - a.startedAt).map((s) => publicScan(s))));
app.get('/api/scans/:id', (req, res) => { const s = getScan(req, res); if (s) res.json(publicScan(s, true)); });
app.patch('/api/scans/:id', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  if (typeof req.body?.name === 'string') { s.name = req.body.name.trim().slice(0, 80) || null; s.persist(); notifyList(); }
  res.json(publicScan(s));
});
app.post('/api/scans/:id/stop', async (req, res) => { const s = getScan(req, res); if (!s) return; await s.stop('stopped'); res.json({ ok: true }); });
app.post('/api/scans/:id/resume', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  if (s.status === 'running') return res.json(publicScan(s));
  if (active() >= MAX_CONCURRENT_SCANS) return res.status(429).json({ error: `Já há ${MAX_CONCURRENT_SCANS} scan(s) em execução.` });
  await s.start();
  res.json(publicScan(s, true));
});

async function deleteScan(s: Scan) {
  if (!UUID_RE.test(s.id) || path.dirname(s.dir) !== RUNS_DIR) throw new Error('caminho inválido');
  await s.stop('stopped');
  s.close(); scans.delete(s.id);
  subs.get(s.id)?.forEach((w) => w.close(1000, 'scan apagado')); subs.delete(s.id);
  await fsp.rm(s.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
  notifyList();
}
app.delete('/api/scans/:id', async (req, res) => {
  const s = getScan(req, res); if (!s) return;
  try { await deleteScan(s); res.json({ ok: true }); } catch (e) { res.status(500).json({ error: (e as Error).message }); }
});
app.post('/api/scans-bulk-delete', async (req, res) => {
  const { scope, ids } = req.body ?? {};
  const targets = [...scans.values()].filter((s) => (scope === 'finished' ? s.status !== 'running' : Array.isArray(ids) && ids.includes(s.id)));
  let n = 0;
  for (const s of targets) { try { await deleteScan(s); n++; } catch { /* segue */ } }
  res.json({ deleted: n });
});

// ── dados do dashboard (tudo consultas SQL) ─────────────────────────
app.get('/api/scans/:id/summary', (req, res) => { const s = getScan(req, res); if (s) res.json(summary(s.db, s.domains)); });
app.get('/api/scans/:id/hosts', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const r = hostsPage(s.db, req.query as Record<string, unknown>);
  if ('txt' in r) res.type('text/plain').send(r.txt); else res.json(r);
});
app.get('/api/scans/:id/lines', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  const kind = String(req.query.file ?? '');
  if (!['cnames', 'sensitive_wayback', 'sensitive_crawl', 'subdomains'].includes(kind)) return res.status(400).json({ error: 'ficheiro inválido' });
  res.json(linesPage(s.db, kind, req.query as Record<string, unknown>));
});
app.get('/api/scans/:id/screenshots', (req, res) => { const s = getScan(req, res); if (s) res.json(shotsPage(s.db, req.query as Record<string, unknown>)); });
app.post('/api/scans/:id/export', (req, res) => { const s = getScan(req, res); if (!s) return; s.exportFiles(); res.json({ ok: true }); });

// ── ferramentas instaladas ──────────────────────────────────────────
const TOOLS: [string, boolean, string?][] = [
  ['subfinder', true], ['httpx', true], ['sublist3r', false, 'enumeração só com subfinder'], ['dnsx', false, 'sem filtro DNS nem wildcard (mais lento com listas grandes)'],
  ['puredns', false, 'motor DNS alternativo para listas enormes (precisa de massdns)'], ['massdns', false, 'necessário para o puredns'],
  ['nuclei', false, 'candidatos de takeover não são verificados'], ['gowitness', false, 'sem screenshots'], ['gau', false, 'sem wayback'], ['hakrawler', false, 'sem crawl'],
  ['chrome', false, 'sem screenshots (o gowitness precisa de Chrome ou Chromium)'],
];
let toolsCache: { t: number; v: unknown } = { t: 0, v: null };
app.get('/api/tools', async (_req, res) => {
  if (Date.now() - toolsCache.t < 30000 && toolsCache.v) return res.json(toolsCache.v);
  const v = await Promise.all(TOOLS.map(([name, required, impact]) => name === 'chrome'
    ? findChrome().then((p) => ({ name, required, impact: impact ?? '', installed: !!p }))
    : new Promise((resolve) => execFile('which', [name], (err) => resolve({ name, required, impact: impact ?? '', installed: !err })))));
  toolsCache = { t: Date.now(), v };
  res.json(v);
});

// ── ficheiros ───────────────────────────────────────────────────────
async function listTree(dir: string, base = ''): Promise<unknown[]> {
  let entries; try { entries = await fsp.readdir(dir, { withFileTypes: true }); } catch { return []; }
  const out: { name: string; path: string; type: string; size?: number; children?: unknown[] }[] = [];
  for (const e of entries) {
    if (e.name.startsWith('.') || /^scan\.db(-wal|-shm)?$/.test(e.name)) continue;
    const rel = base ? `${base}/${e.name}` : e.name;
    if (e.isDirectory()) {
      if (e.name === 'screenshots') { const n = (await fsp.readdir(path.join(dir, e.name)).catch(() => [])).length; out.push({ name: `screenshots (${n})`, path: rel, type: 'dir', children: [] }); continue; }
      out.push({ name: e.name, path: rel, type: 'dir', children: await listTree(path.join(dir, e.name), rel) });
    } else if (e.isFile()) out.push({ name: e.name, path: rel, type: 'file', size: (await fsp.stat(path.join(dir, e.name))).size });
  }
  return out.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
}
const safeJoin = (base: string, rel: string) => {
  const b = path.resolve(base), t = path.resolve(b, rel || '');
  if (t !== b && !t.startsWith(b + path.sep)) throw new Error('path traversal');
  return t;
};
app.get('/api/scans/:id/files', async (req, res) => { const s = getScan(req, res); if (s) res.json(await listTree(s.dir)); });
app.get('/api/scans/:id/file', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  let full: string; try { full = safeJoin(s.dir, String(req.query.path ?? '')); } catch { return res.status(400).json({ error: 'caminho inválido' }); }
  if (/(^|[\\/])scan\.db/.test(full) || !fs.existsSync(full) || !fs.statSync(full).isFile()) return res.status(404).json({ error: 'ficheiro não encontrado' });
  if (/\.(html?|svg)$/i.test(full)) res.type('text/plain');            // nunca renderizar conteúdo vindo de alvos
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.sendFile(full);
});
app.get('/api/scans/:id/download', (req, res) => {
  const s = getScan(req, res); if (!s) return;
  try { s.exportFiles(); } catch { /* segue sem exportação */ }
  res.attachment(`vpscanner_${(s.name || s.id.slice(0, 8)).replace(/[^a-zA-Z0-9_-]/g, '_')}.zip`);
  const archive = archiver('zip', { zlib: { level: 6 } });
  archive.on('error', (err) => res.status(500).end(String(err)));
  archive.pipe(res);
  archive.glob('**/*', { cwd: s.dir, ignore: ['scan.db*', '.tmp/**'] });
  void archive.finalize();
});

// ── tempo real: um WebSocket por scan + um canal de lista ───────────
const PORT = Number(process.env.PORT) || 3001;
const HOST = process.env.HOST || '127.0.0.1';                       // só local por padrão (não há autenticação)
const server = app.listen(PORT, HOST, () => console.log(`VPScanner em http://${HOST}:${PORT}`));
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws, req) => {
  const u = new URL(req.url ?? '', 'http://localhost');
  if (u.searchParams.get('list')) { listClients.add(ws); ws.on('close', () => listClients.delete(ws)); return; }
  const id = u.searchParams.get('scanId') ?? '', s = scans.get(id);
  if (!s) return ws.close(1008, 'scan não encontrado');
  send(ws, { t: 'hello', scan: publicScan(s, true), log: s.tail() });
  (subs.get(id) ?? subs.set(id, new Set()).get(id)!).add(ws);
  ws.on('close', () => subs.get(id)?.delete(ws));
});

// ao fechar o servidor: parar com checkpoint (retomável), sem deixar processos órfãos
let closing = false;
for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, async () => {
    if (closing) return; closing = true;
    await Promise.all([...scans.values()].map((s) => s.stop('interrupted').catch(() => undefined)));
    process.exit(0);
  });
}
