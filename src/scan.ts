import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDb, getMeta, setMeta, type DB } from './db.js';
import {
  TokenBucket, Wildcards, runTool, hasTool, sleep, rootOf, parentOf, urlKey, classifyUrl, providerOf,
  dhash, hamming, isWildcardAnswer, HOST_RE, findChrome, parseResolvers, shotKey,
} from './util.js';

const APP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const now = () => Math.floor(Date.now() / 1000);
const ANSI_RE = /\x1b\[[0-9;]*m/g;
const FALLBACK_RESOLVERS = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'];

export type Status = 'running' | 'finished' | 'stopped' | 'interrupted' | 'failed';
export interface Options {
  profile: 'gentle' | 'balanced' | 'fast'; screenshots: 'smart' | 'all' | 'off'; maxScreenshots: number; maxRetries: number;
  wayback: boolean; crawl: boolean;
  rate: number;          // req/s por programa (0 = perfil)
  targetRate: number;    // req/s por domínio-alvo (0 = perfil)
  dnsEngine: 'dnsx' | 'puredns'; resolvers: string; takeoverVerify: boolean;
}
const PROFILES = {
  gentle:   { enumPar: 2,  dnsBatch: 300,  dnsRl: 150,  dnsPar: 1, httpPar: 1, httpT: 20,  httpBatch: 100, rps: 20,  targetRps: 5,  ipRps: 2,  shotT: 3,  gauPar: 2, gauT: 3,  hakPar: 1, hakT: 3 },
  balanced: { enumPar: 6,  dnsBatch: 1000, dnsRl: 600,  dnsPar: 2, httpPar: 2, httpT: 50,  httpBatch: 200, rps: 100, targetRps: 20, ipRps: 6,  shotT: 6,  gauPar: 4, gauT: 8,  hakPar: 3, hakT: 5 },
  fast:     { enumPar: 12, dnsBatch: 3000, dnsRl: 2000, dnsPar: 3, httpPar: 3, httpT: 150, httpBatch: 400, rps: 400, targetRps: 80, ipRps: 12, shotT: 12, gauPar: 8, gauT: 15, hakPar: 6, hakT: 10 },
} as const;

type PhaseState = { status: 'pending' | 'running' | 'ok' | 'skipped' | 'failed'; startedAt: number | null; endedAt: number | null };
const PHASES: [string, string, number][] = [
  ['enum', 'Enumeração de subdomínios', 25], ['resolve', 'Resolução DNS', 8], ['alive', 'Hosts vivos (httpx)', 30],
  ['takeover', 'Possível takeover (CNAME)', 5], ['shots', 'Screenshots', 12], ['wayback', 'Wayback (gau)', 12], ['crawl', 'Crawling (hakrawler)', 8],
];
export interface Progress {
  percent: number;
  phases: { id: string; name: string; status: string; total: number; done: number; detail: string; startedAt: number | null; endedAt: number | null }[];
}

interface DrainOpts<T> {
  par: number; size: number; wait: number; flushMs: number;
  pending: () => number; claim: (n: number) => T[]; run: (b: T[]) => Promise<void>; upstream: () => boolean;
}
type HostRow = { host: string; root: string };
type HttpRow = HostRow & { ip: string | null };
const n0 = (v: unknown) => Number(v ?? 0);

export class Scan extends EventEmitter {
  readonly db: DB;
  status: Status = 'interrupted';
  name: string | null = null; domains: string[] = []; excluded: string[] = []; options!: Options;
  startedAt = Date.now(); finishedAt: number | null = null; exitCode: number | null = null;
  lastProgress: Progress | null = null;

  private ac = new AbortController();
  private runP: Promise<void> | null = null;
  private stopAs: Status | null = null;
  private logStream: fs.WriteStream;
  private ring: string[] = [];
  private phases: Record<string, PhaseState> = {};
  private roots = new Set<string>(); private excl = new Set<string>();
  private prof: Record<keyof (typeof PROFILES)['balanced'], number> = { ...PROFILES.balanced };
  private tool: Record<string, boolean> = {};
  private sublister: string[] = [];
  private program = new TokenBucket(100);
  private rootBk = new Map<string, TokenBucket>(); private ipBk = new Map<string, TokenBucket>();
  private wild!: Wildcards; private wildKept = new Map<string, number>();
  private fails = new Map<string, number>();
  private hbuf: [string, string, string][] = []; private ubuf: [string, string, string, string, string][] = [];
  private flushT: NodeJS.Timeout | null = null; private progT: NodeJS.Timeout | null = null;
  private raw = { wayback: 0, crawl: 0 };
  private enumDone = false; private dnsDone = false; private httpDone = false;
  private httpCursor = 0; private hashes: [bigint, string][] = [];
  private wakeP!: Promise<void>; private wakeRes!: () => void;

  constructor(readonly id: string, readonly dir: string) {
    super();
    fs.mkdirSync(dir, { recursive: true });
    this.db = openDb(path.join(dir, 'scan.db'));
    this.logStream = fs.createWriteStream(path.join(dir, 'vpscanner.log'), { flags: 'a' });
    this.newWake();
    const g = (k: string) => getMeta(this.db, k);
    if (g('options')) {
      this.name = g('name') || null;
      this.domains = JSON.parse(g('domains') ?? '[]'); this.excluded = JSON.parse(g('excluded') ?? '[]');
      this.options = JSON.parse(g('options')!);
      this.status = (g('status') as Status) ?? 'interrupted';
      this.startedAt = Number(g('startedAt')) || Date.now(); this.finishedAt = g('finishedAt') ? Number(g('finishedAt')) : null;
      this.exitCode = g('exitCode') != null ? Number(g('exitCode')) : null;
      this.phases = JSON.parse(g('phases') ?? '{}');
      this.raw = { wayback: Number(g('raw_wayback')) || 0, crawl: Number(g('raw_crawl')) || 0 };
      if (this.status === 'running') this.status = 'interrupted';
    }
  }
  static create(id: string, dir: string, p: { name: string | null; domains: string[]; excluded: string[]; options: Options }) {
    const s = new Scan(id, dir);
    Object.assign(s, p, { status: 'interrupted' as Status });
    s.persist();
    return s;
  }
  persist() {
    this.db.transaction(() => {
      const m = (k: string, v: unknown) => setMeta(this.db, k, v ?? '');
      m('name', this.name); m('domains', this.domains); m('excluded', this.excluded); m('options', this.options);
      m('status', this.status); m('startedAt', String(this.startedAt)); m('finishedAt', this.finishedAt != null ? String(this.finishedAt) : '');
      if (this.exitCode != null) m('exitCode', String(this.exitCode));
      m('phases', this.phases); m('raw_wayback', String(this.raw.wayback)); m('raw_crawl', String(this.raw.crawl));
    })();
  }
  close() {
    for (const t of [this.flushT, this.progT]) if (t) clearTimeout(t);        // um timer pendente não pode tocar no banco já fechado
    this.flushT = this.progT = null;
    try { this.logStream.end(); this.db.close(); } catch { /* já fechado */ }
  }

  // ── log / eventos ───────────────────────────────────────────────
  log(msg: string, level: 'info' | 'ok' | 'warn' | 'err' = 'info') {
    const tag = { info: '[*]', ok: '[+]', warn: '[!]', err: '[x]' }[level];
    const col = { info: 36, ok: 32, warn: 33, err: 31 }[level];
    this.logStream.write(`${new Date().toISOString().slice(11, 19)} ${tag} ${msg}\n`);
    const line = `\x1b[${col}m${tag}\x1b[0m ${msg}\r\n`;
    this.ring.push(line); if (this.ring.length > 1500) this.ring.splice(0, 300);
    this.emit('log', line);
  }
  tail(): string[] {
    if (this.ring.length) return this.ring;
    try {
      const f = path.join(this.dir, 'vpscanner.log'), st = fs.statSync(f), len = Math.min(st.size, 200 * 1024);
      const fd = fs.openSync(f, 'r'), b = Buffer.alloc(len);
      fs.readSync(fd, b, 0, len, st.size - len); fs.closeSync(fd);
      return [b.toString('utf8').replace(/\n/g, '\r\n')];
    } catch { return []; }
  }
  private newWake() { this.wakeP = new Promise((r) => { this.wakeRes = r; }); }
  private notify() { const r = this.wakeRes; this.newWake(); r(); }
  private touch() {
    if (this.progT) return;
    this.progT = setTimeout(() => { this.progT = null; this.emit('progress', this.progress()); }, 400);
  }
  private ph(id: string): PhaseState { return (this.phases[id] ??= { status: 'pending', startedAt: null, endedAt: null }); }
  private phStart(id: string) { const p = this.ph(id); if (p.status === 'running') return; p.status = 'running'; p.startedAt ??= now(); p.endedAt = null; this.touch(); }
  private phEnd(id: string, st: PhaseState['status'] = 'ok') { const p = this.ph(id); p.status = st; p.startedAt ??= now(); p.endedAt = now(); this.persist(); this.touch(); }

  progress(): Progress {
    const h = this.db.prepare(`SELECT count(*) total, coalesce(sum(dns IN (1,2,3)),0) dnsDone, coalesce(sum(dns=1),0) resolved,
      coalesce(sum(dns=1 AND http IN (1,2)),0) httpDone, coalesce(sum(cname!=''),0) withCname, coalesce(sum(tk BETWEEN 1 AND 3),0) tkDone,
      coalesce(sum(tk>=2),0) cands, coalesce(sum(shot>0),0) shotSel, coalesce(sum(shot>=2),0) shotDone, coalesce(sum(http=1),0) alive FROM hosts`).get() as Record<string, number>;
    const jobs: Record<string, { n: number; d: number }> = {};
    for (const r of this.db.prepare(`SELECT kind, count(*) n, sum(status IN ('done','failed')) d FROM jobs GROUP BY kind`).all() as { kind: string; n: number; d: number }[]) jobs[r.kind] = { n: r.n, d: r.d };
    const sum = (ks: string[]) => ({ n: ks.reduce((a, k) => a + (jobs[k]?.n ?? 0), 0), d: ks.reduce((a, k) => a + (jobs[k]?.d ?? 0), 0) });
    const e = sum(['subfinder', 'sublist3r']);
    const v: Record<string, [number, number, string]> = {
      enum: [e.n, e.d, `${h.total} subdomínios`], resolve: [h.total, h.dnsDone, `${h.resolved} resolvem`],
      alive: [h.resolved, h.httpDone, `${h.alive} vivos`], takeover: [h.withCname, h.tkDone, `${h.cands} candidatos`],
      shots: [h.shotSel, h.shotDone, ''], wayback: [jobs.gau?.n ?? 0, jobs.gau?.d ?? 0, `${this.raw.wayback} URLs`], crawl: [jobs.crawl?.n ?? 0, jobs.crawl?.d ?? 0, `${this.raw.crawl} URLs`],
    };
    let acc = 0, wsum = 0;
    const phases = PHASES.map(([id, name, w]) => {
      const p = this.ph(id), [total, done, detail] = v[id];
      if (p.status !== 'skipped') { wsum += w; acc += w * (p.status === 'ok' ? 1 : total > 0 ? Math.min(1, done / total) : 0); }
      return { id, name, status: p.status, total, done, detail, startedAt: p.startedAt, endedAt: p.endedAt };
    });
    let percent = wsum ? Math.round((acc / wsum) * 100) : 0;
    if (this.status === 'running') percent = Math.min(99, percent); else if (this.status === 'finished' && this.exitCode === 0) percent = 100;
    return (this.lastProgress = { percent, phases });
  }

  // ── ciclo de vida ───────────────────────────────────────────────
  async start() {
    if (this.status === 'running') return;
    this.ac = new AbortController(); this.stopAs = null;
    this.resetInFlight();
    for (const p of Object.values(this.phases)) if (p.status !== 'skipped') { p.status = 'pending'; p.endedAt = null; }
    this.status = 'running'; this.exitCode = null; this.finishedAt = null; this.persist(); this.emit('status');
    this.runP = this.run().catch((e) => { this.log(`falha fatal: ${e?.stack ?? e}`, 'err'); this.exitCode = 1; });
    void this.runP.finally(() => this.finalize());
  }
  async stop(as: Status = 'stopped') {
    if (this.status !== 'running') return;
    this.stopAs = as; this.ac.abort(); this.notify();
    await this.runP;
  }
  private resetInFlight() {
    this.db.exec(`UPDATE hosts SET dns=0 WHERE dns=5; UPDATE hosts SET http=0 WHERE http=5; UPDATE hosts SET tk=0 WHERE tk=5;
      UPDATE hosts SET shot=1 WHERE shot=5; UPDATE jobs SET status='pending' WHERE status='running'; UPDATE jobs SET status='pending', attempts=0 WHERE status='failed'`);
  }
  private finalize() {
    this.flushHosts(); this.flushUrls();
    this.finishedAt = Date.now();
    if (this.stopAs) { this.status = this.stopAs; this.resetInFlight(); this.log(`scan ${this.stopAs} (pode retomar)`, 'warn'); }
    else { this.status = 'finished'; this.exitCode ??= 0; this.log('scan concluído', 'ok'); }
    try { this.exportFiles(); } catch (e) { this.log(`exportação falhou: ${(e as Error).message}`, 'warn'); }
    this.persist(); this.emit('progress', this.progress()); this.emit('status');
  }

  private async run() {
    const o = this.options;
    this.prof = { ...PROFILES[o.profile], rps: o.rate > 0 ? o.rate : PROFILES[o.profile].rps, targetRps: o.targetRate > 0 ? o.targetRate : PROFILES[o.profile].targetRps };
    this.program = new TokenBucket(this.prof.rps, Math.max(10, this.prof.rps));
    this.roots = new Set(this.domains); this.excl = new Set(this.excluded);
    this.enumDone = this.dnsDone = this.httpDone = false;
    for (const t of ['subfinder', 'httpx', 'dnsx', 'puredns', 'massdns', 'nuclei', 'gowitness', 'gau', 'hakrawler', 'sublist3r']) this.tool[t] = await hasTool(t);
    const bundled = path.join(APP_DIR, 'Sublist3r', 'sublist3r.py');
    this.sublister = this.tool.sublist3r ? ['sublist3r'] : fs.existsSync(bundled) && (await hasTool('python3')) ? ['python3', bundled] : [];
    for (const t of ['subfinder', 'httpx']) if (!this.tool[t]) { this.log(`${t} é obrigatório e não está instalado`, 'err'); this.exitCode = 1; return; }
    this.log(`perfil ${o.profile}: ${this.prof.rps} req/s por programa, ${this.prof.targetRps} req/s por domínio, ${this.prof.ipRps} req/s por IP`);

    fs.mkdirSync(this.tmp(), { recursive: true });
    this.writeResolvers();
    this.wild = new Wildcards((names) => this.probeDns(names));
    const seed = this.db.prepare(`INSERT OR IGNORE INTO hosts(host, root, sources, found_at) VALUES(?,?, 'input', ?)`);
    this.db.transaction(() => this.domains.forEach((d) => seed.run(d, d, now())))();

    await Promise.allSettled([this.enumStage(), this.dnsStage(), this.httpStage(), this.takeoverStage(), this.shotsStage(), this.waybackStage(), this.crawlStage()]
      .map((p) => p.catch((e) => this.log(`etapa falhou: ${e?.message ?? e}`, 'err'))));
  }
  private tmp() { return path.join(this.dir, '.tmp'); }
  /**
   * Resolvedores usados por dnsx e por puredns/massdns, sem ser preciso passar nada:
   * lista do formulário > `resolvers.txt` na pasta principal do projeto > `resolvers.default.txt` > lista interna.
   * O ficheiro é limpo (comentários, linhas vazias, lixo, repetidos) e copiado para a pasta do scan.
   */
  private writeResolvers() {
    let list = parseResolvers(this.options.resolvers ?? ''), src = 'lista do formulário';
    if (!list.length) {
      for (const name of ['resolvers.txt', 'resolvers.default.txt']) {
        const f = path.join(APP_DIR, name);
        if (!fs.existsSync(f)) continue;
        list = parseResolvers(fs.readFileSync(f, 'utf8')); src = name;
        if (list.length) break;
        this.log(`${name} não tem nenhum resolvedor válido (um IP por linha)`, 'warn');
      }
      if (src === 'resolvers.default.txt' && list.length) this.log(`resolvers.txt não encontrado em ${APP_DIR}; a usar resolvers.default.txt`, 'warn');
    }
    if (!list.length) { list = FALLBACK_RESOLVERS; src = 'lista interna'; }
    fs.writeFileSync(this.resolversFile, list.join('\n') + '\n');
    this.log(`${list.length} resolvedores DNS (${src}) para dnsx e puredns/massdns`);
  }
  private get resolversFile() { return path.join(this.dir, 'resolvers.txt'); }

  // ── infraestrutura de pool/fila ─────────────────────────────────
  private async drain<T>(o: DrainOpts<T>) {
    const active = new Set<Promise<void>>();
    let last = Date.now();
    while (!this.ac.signal.aborted) {
      const up = o.upstream();                          // ler ANTES de reivindicar: evita perder itens de última hora
      let batch: T[] = [];
      if (active.size < o.par) {
        const n = o.pending();
        if (n >= o.size || (n > 0 && (up || Date.now() - last >= o.flushMs))) { batch = o.claim(o.size); last = Date.now(); }
      }
      if (batch.length) {
        const p: Promise<void> = o.run(batch).catch((e) => this.log(`erro no lote: ${e?.message ?? e}`, 'err')).finally(() => { active.delete(p); this.notify(); this.touch(); });
        active.add(p); continue;
      }
      if (up && active.size === 0 && o.pending() === 0) break;
      await Promise.race([sleep(o.wait, this.ac.signal), this.wakeP, ...active]);
    }
    await Promise.all(active);
  }
  private claimJob(kind: string) {
    return this.db.prepare(`UPDATE jobs SET status='running', attempts=attempts+1 WHERE id=(SELECT id FROM jobs WHERE kind=? AND status='pending' LIMIT 1) RETURNING id, root, attempts`).get(kind) as { id: number; root: string; attempts: number } | undefined;
  }
  private async runJobs(kind: string, par: number, fn: (root: string) => Promise<boolean>) {
    this.db.transaction(() => { const st = this.db.prepare('INSERT OR IGNORE INTO jobs(kind, root) VALUES(?,?)'); for (const r of this.domains) st.run(kind, r); })();
    const max = Math.max(1, this.options.maxRetries), active = new Set<Promise<void>>();
    while (!this.ac.signal.aborted) {
      const job = active.size < par ? this.claimJob(kind) : undefined;
      if (job) {
        const p: Promise<void> = (async () => {
          let ok = false;
          try { ok = await fn(job.root); } catch (e) { this.log(`${kind} ${job.root}: ${(e as Error).message}`, 'warn'); }
          if (this.ac.signal.aborted) { this.db.prepare(`UPDATE jobs SET status='pending' WHERE id=?`).run(job.id); return; }
          if (!ok && job.attempts < max) { this.log(`${kind} ${job.root} falhou (tentativa ${job.attempts}/${max})`, 'warn'); await sleep(2000 * job.attempts, this.ac.signal); }
          this.db.prepare('UPDATE jobs SET status=? WHERE id=?').run(ok ? 'done' : job.attempts >= max ? 'failed' : 'pending', job.id);
        })().finally(() => { active.delete(p); this.touch(); });
        active.add(p); continue;
      }
      if (active.size === 0) break;
      await Promise.race(active);
    }
    await Promise.all(active);
  }
  private retryOrDrop(col: 'dns' | 'http', rows: HostRow[], failed: number, max = 3) {
    const set = this.db.prepare(`UPDATE hosts SET ${col}=? WHERE host=?`);
    this.db.transaction(() => rows.forEach((r) => {
      const k = `${col}:${r.host}`, n = (this.fails.get(k) ?? 0) + 1; this.fails.set(k, n);
      set.run(n >= max ? failed : 0, r.host);
    }))();
  }

  // ── ingestão em lote (host/URL) ─────────────────────────────────
  private ingestHost(raw: string, src: string) {
    const host = raw.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!HOST_RE.test(host)) return;
    const root = rootOf(host, this.roots);
    if (!root || rootOf(host, this.excl)) return;                // escopo + fora de escopo
    this.hbuf.push([host, root, src]);
    this.flushSoon();
  }
  private ingestUrl(raw: string, src: 'wayback' | 'crawl') {
    this.raw[src]++;
    const u = urlKey(raw.trim());
    if (!u || !rootOf(u.host, this.roots) || rootOf(u.host, this.excl)) return;
    this.ubuf.push([u.key, u.url, u.host, src, classifyUrl(u.url)]);
    this.flushSoon();
  }
  private flushSoon() {
    if (this.hbuf.length + this.ubuf.length >= 1000) return this.flushAll();
    this.flushT ??= setTimeout(() => this.flushAll(), 700);
  }
  private flushAll() { if (this.flushT) { clearTimeout(this.flushT); this.flushT = null; } this.flushHosts(); this.flushUrls(); }
  private flushHosts() {
    if (!this.hbuf.length) return;
    const rows = this.hbuf.splice(0), t = now();
    const st = this.db.prepare(`INSERT INTO hosts(host, root, sources, found_at) VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET sources = sources || ',' || excluded.sources
      WHERE instr(',' || sources || ',', ',' || excluded.sources || ',') = 0`);
    this.db.transaction(() => rows.forEach((r) => st.run(r[0], r[1], r[2], t)))();
    this.notify(); this.touch();
  }
  private flushUrls() {
    if (!this.ubuf.length) return;
    const rows = this.ubuf.splice(0);
    const st = this.db.prepare('INSERT OR IGNORE INTO urls(k, url, host, src, cat) VALUES(?,?,?,?,?)');
    this.db.transaction(() => rows.forEach((r) => st.run(...r)))();
    this.touch();
  }

  // ── 1. enumeração ───────────────────────────────────────────────
  private async enumStage() {
    this.phStart('enum');
    const kinds: [string, number][] = [['subfinder', this.prof.enumPar]];
    if (this.sublister.length) kinds.push(['sublist3r', Math.max(1, Math.ceil(this.prof.enumPar / 2))]); else this.log('sublist3r não encontrado: enumeração só com subfinder', 'warn');
    await Promise.all(kinds.map(([k, par]) => this.runJobs(k, par, (root) => this.enumJob(k, root))));
    this.flushAll(); this.enumDone = true; this.notify();
    this.log(`enumeração concluída: ${n0((this.db.prepare('SELECT count(*) n FROM hosts').get() as { n: number }).n)} hosts`, 'ok');
    if (!this.ac.signal.aborted) this.phEnd('enum');
  }
  private async enumJob(kind: string, root: string) {
    const signal = this.ac.signal;
    if (kind === 'subfinder') return (await runTool('subfinder', ['-d', root, '-silent', '-es', 'digitorus', '-timeout', '30'], { signal, timeoutMs: 15 * 60e3, onLine: (l) => this.ingestHost(l, 'subfinder') })) === 0;
    const engines = process.env.SL_ENGINES ?? 'baidu,yahoo,netcraft,dnsdumpster,virustotal,threatcrowd,ssl,passivedns';
    const [cmd, ...pre] = this.sublister;
    const code = await runTool(cmd, [...pre, '-d', root, '-n', '-t', '20', '-e', engines], {
      signal, timeoutMs: 5 * 60e3,
      // o Sublist3r por vezes junta vários hosts com <BR>
      onLine: (l) => l.replace(/\x1b\[[0-9;]*m/g, '').split(/<br>/i).map((x) => x.trim()).filter((x) => x && !/\s/.test(x)).forEach((x) => this.ingestHost(x, 'sublist3r')),
    });
    return code === 0;
  }

  // ── 2. DNS (dnsx / puredns) + wildcard ──────────────────────────
  private get dnsMode(): 'dnsx' | 'puredns' | 'off' {
    if (this.options.dnsEngine === 'puredns' && this.tool.puredns && this.tool.massdns) return 'puredns';
    return this.tool.dnsx ? 'dnsx' : 'off';
  }
  private dnsxArgs(extra: string[]) { return ['-silent', '-nc', '-json', '-r', this.resolversFile, '-retry', '2', ...extra]; }
  private async probeDns(names: string[]): Promise<string[][]> {
    const out: string[][] = [];
    await runTool('dnsx', this.dnsxArgs(['-a', '-t', '50']), { stdin: names.join('\n'), signal: this.ac.signal, timeoutMs: 60e3, onLine: (l) => { try { out.push(JSON.parse(l).a ?? []); } catch { /* linha inválida */ } } });
    return out;
  }
  private async dnsStage() {
    const mode = this.dnsMode;
    if (mode === 'off') { this.log('dnsx não encontrado: resolução DNS ignorada (o httpx resolve sozinho)', 'warn'); }
    this.phStart('resolve');
    const cnt = this.db.prepare('SELECT count(*) n FROM hosts WHERE dns=0'), claim = this.db.prepare(`UPDATE hosts SET dns=5 WHERE host IN (SELECT host FROM hosts WHERE dns=0 LIMIT ?) RETURNING host, root`);
    await this.drain<HostRow>({
      par: mode === 'puredns' ? 1 : this.prof.dnsPar, size: mode === 'puredns' ? 20000 : this.prof.dnsBatch, wait: 1000, flushMs: mode === 'puredns' ? 5000 : 1500,
      pending: () => n0((cnt.get() as { n: number }).n), claim: (n) => claim.all(n) as HostRow[], upstream: () => this.enumDone,
      run: (b) => (mode === 'off' ? this.dnsOff(b) : mode === 'puredns' ? this.dnsPuredns(b) : this.dnsDnsx(b)),
    });
    this.dnsDone = true; this.notify();
    if (!this.ac.signal.aborted) this.phEnd('resolve', mode === 'off' ? 'skipped' : 'ok');
  }
  private dnsOff(rows: HostRow[]) {
    const st = this.db.prepare('UPDATE hosts SET dns=1 WHERE host=?');
    this.db.transaction(() => rows.forEach((r) => st.run(r.host)))();
    return Promise.resolve();
  }
  private async dnsDnsx(rows: HostRow[]) {
    const ans = new Map<string, { a: string[]; cname: string[] }>();
    const code = await runTool('dnsx', this.dnsxArgs(['-a', '-cname', '-resp', '-t', String(Math.min(500, this.prof.dnsRl)), '-rl', String(this.prof.dnsRl)]), {
      stdin: rows.map((r) => r.host).join('\n'), signal: this.ac.signal,
      onLine: (l) => { try { const j = JSON.parse(l); ans.set(String(j.host).toLowerCase(), { a: j.a ?? [], cname: (j.cname ?? []).map((c: string) => c.toLowerCase().replace(/\.$/, '')) }); } catch { /* ignora */ } },
    });
    if (this.ac.signal.aborted) return;
    if (code !== 0 && ans.size === 0) return this.retryOrDrop('dns', rows, 2);
    // wildcard: sondar a zona-pai quando há ≥3 irmãos no lote (ou é um domínio raiz)
    const sib = new Map<string, number>();
    for (const r of rows) { const z = parentOf(r.host); if (z && rootOf(z, this.roots)) sib.set(z, (sib.get(z) ?? 0) + 1); }
    await Promise.all([...sib].filter(([z, n]) => n >= 3 || this.roots.has(z)).map(([z]) => this.wild.get(z)));
    const set = this.db.prepare('UPDATE hosts SET dns=?, ip=?, ips=?, cname=? WHERE host=?');
    let wc = 0;
    this.db.transaction(() => {
      for (const r of rows) {
        const a = ans.get(r.host), ips = a?.a ?? [], cname = a?.cname[0] ?? '';
        if (!ips.length) { set.run(2, null, null, cname, r.host); continue; }  // sem A (com CNAME = pendente: candidato a takeover)
        const zone = parentOf(r.host);
        let state = 1;
        if (isWildcardAnswer(ips, this.wild.resolved.get(zone) ?? new Set())) {
          const kept = this.wildKept.get(zone) ?? 0;                          // guarda 3 amostras por zona
          if (kept < 3) this.wildKept.set(zone, kept + 1); else { state = 3; wc++; }
        }
        set.run(state, ips[0], ips.join(','), cname, r.host);
      }
    })();
    if (wc) this.log(`${wc} nomes ignorados por wildcard DNS neste lote`);
  }
  private async dnsPuredns(rows: HostRow[]) {
    const fin = path.join(this.tmp(), `pd_${Date.now()}.in`), fout = fin + '.out';
    fs.writeFileSync(fin, rows.map((r) => r.host).join('\n'));
    const tail: string[] = [], grab = (l: string) => { tail.push(l.replace(ANSI_RE, '').trim()); if (tail.length > 4) tail.shift(); };
    // -r: resolvers.txt do projeto (o mesmo do dnsx). Os resolvedores "de confiança" do puredns ficam no padrão dele (8.8.8.8 e 8.8.4.4)
    const code = await runTool('puredns', ['resolve', fin, '-r', this.resolversFile, '--write', fout, '--rate-limit', String(this.prof.dnsRl), '-q'], { signal: this.ac.signal, onLine: grab, onErr: grab });
    const ok = new Set(fs.existsSync(fout) ? fs.readFileSync(fout, 'utf8').split('\n').map((s) => s.trim().toLowerCase()) : []);
    fs.rmSync(fin, { force: true }); fs.rmSync(fout, { force: true });
    if (this.ac.signal.aborted) return;
    if (code !== 0 && ok.size === 0) { this.log(`puredns falhou (código ${code})${tail.length ? ': ' + tail.join(' | ') : ''}`, 'warn'); return this.retryOrDrop('dns', rows, 2); }
    const set = this.db.prepare('UPDATE hosts SET dns=? WHERE host=?');   // puredns já remove wildcards; não devolve IPs
    this.db.transaction(() => rows.forEach((r) => set.run(ok.has(r.host) ? 1 : 2, r.host)))();
  }

  // ── 3. httpx com justiça entre hosts e limites de taxa ──────────
  private bucket(map: Map<string, TokenBucket>, key: string, rate: number) {
    let b = map.get(key); if (!b) { b = new TokenBucket(rate, Math.max(2, rate * 2)); map.set(key, b); } return b;
  }
  private claimHttp(n: number): HttpRow[] {
    const cand = this.db.prepare('SELECT rowid rid, host, root, ip FROM hosts WHERE dns=1 AND http=0 AND rowid>? ORDER BY rowid LIMIT ?').all(this.httpCursor, Math.max(2000, n * 10)) as (HttpRow & { rid: number })[];
    this.httpCursor = cand.length < Math.max(2000, n * 10) ? 0 : cand[cand.length - 1].rid;
    const groups = new Map<string, (HttpRow & { rid: number })[]>();
    for (const c of cand) { const k = c.ip || c.root; (groups.get(k) ?? groups.set(k, []).get(k)!).push(c); }
    const picked: HttpRow[] = [], queues = [...groups.entries()];
    for (let more = true; more && picked.length < n;) {                 // round-robin entre IPs: nenhum servidor recebe rajadas
      more = false;
      for (const [k, q] of queues) {
        if (picked.length >= n) break;
        const c = q.shift(); if (!c) continue;
        more = true;
        if (!this.bucket(this.ipBk, k, this.prof.ipRps).tryTake(1)) { q.length = 0; continue; }          // IP no limite: fica para depois
        if (!this.bucket(this.rootBk, c.root, this.prof.targetRps).tryTake(2)) continue;                    // domínio no limite
        picked.push(c);
      }
    }
    const mark = this.db.prepare('UPDATE hosts SET http=5 WHERE host=?');
    this.db.transaction(() => picked.forEach((p) => mark.run(p.host)))();
    return picked;
  }
  private async httpStage() {
    this.phStart('alive');
    const cnt = this.db.prepare('SELECT count(*) n FROM hosts WHERE dns=1 AND http=0');
    await this.drain<HttpRow>({
      par: this.prof.httpPar, size: this.prof.httpBatch, wait: 400, flushMs: 1500,
      pending: () => n0((cnt.get() as { n: number }).n), claim: (n) => this.claimHttp(n), upstream: () => this.dnsDone,
      run: (b) => this.httpBatch(b),
    });
    this.httpDone = true; this.notify();
    if (!this.ac.signal.aborted) this.phEnd('alive');
  }
  private async httpBatch(rows: HttpRow[]) {
    await this.program.take(rows.length * 2, this.ac.signal);
    const res = new Map<string, Record<string, any>>();
    const rl = Math.max(1, Math.ceil(this.prof.rps / this.prof.httpPar));
    const code = await runTool('httpx', ['-silent', '-nc', '-json', '-t', String(this.prof.httpT), '-rl', String(rl), '-timeout', '10', '-retries', '0',
      '-sc', '-title', '-td', '-server', '-ip', '-cdn', '-cl'], {
      stdin: rows.map((r) => r.host).join('\n'), signal: this.ac.signal,
      onLine: (l) => { try { const j = JSON.parse(l); const k = String(j.input ?? '').toLowerCase(); if (k && !res.has(k)) res.set(k, j); } catch { /* ignora */ } },
    });
    if (this.ac.signal.aborted) return;
    if (code !== 0 && res.size === 0) return this.retryOrDrop('http', rows, 2);
    const up = this.db.prepare(`UPDATE hosts SET http=1, url=@url, status=@status, title=@title, server=@server, tech=@tech, ip=CASE WHEN @ip!='' THEN @ip ELSE ip END, cdn=@cdn, len=@len WHERE host=@host`);
    const dead = this.db.prepare('UPDATE hosts SET http=2 WHERE host=?');
    this.db.transaction(() => {
      for (const r of rows) {
        const j = res.get(r.host);
        if (!j) { dead.run(r.host); continue; }
        up.run({ host: r.host, url: String(j.url ?? ''), status: Number(j.status_code) || 0, title: String(j.title ?? '').trim().slice(0, 200), server: String(j.webserver ?? ''),
          tech: JSON.stringify(Array.isArray(j.tech) ? j.tech : []), ip: String(j.host_ip ?? (Array.isArray(j.a) ? j.a[0] : '') ?? ''), cdn: String(j.cdn_name ?? (j.cdn === true ? 'sim' : '')), len: Number(j.content_length) || 0 });
      }
    })();
  }

  // ── 4. takeover: candidatos por CNAME + verificação (nuclei) ────
  private async takeoverStage() {
    this.phStart('takeover');
    const verify = this.options.takeoverVerify;
    if (verify && !this.tool.nuclei) this.log('nuclei não encontrado: candidatos de takeover não serão verificados', 'warn');
    const where = `tk=0 AND cname!='' AND (dns=2 OR http IN (1,2))`;
    const cnt = this.db.prepare(`SELECT count(*) n FROM hosts WHERE ${where}`);
    const claim = this.db.prepare(`UPDATE hosts SET tk=5 WHERE host IN (SELECT host FROM hosts WHERE ${where} LIMIT ?) RETURNING host, root, cname, dns, http, status`);
    await this.drain<HostRow & { cname: string; dns: number; http: number; status: number | null }>({
      par: 1, size: 50, wait: 1500, flushMs: 2000, pending: () => n0((cnt.get() as { n: number }).n), claim: (n) => claim.all(n) as never,
      upstream: () => this.dnsDone && this.httpDone,
      run: async (rows) => {
        const cands: string[] = [], set = this.db.prepare('UPDATE hosts SET tk=?, provider=? WHERE host=?');
        this.db.transaction(() => rows.forEach((r) => {
          const isCand = r.dns === 2 || r.http === 2 || r.status === 404;          // CNAME pendente, sem resposta ou 404
          if (isCand) cands.push(r.host);
          set.run(isCand ? 2 : 1, providerOf(r.cname), r.host);
        }))();
        if (verify && this.tool.nuclei && cands.length) await this.verifyTakeover(cands);
      },
    });
    if (!this.ac.signal.aborted) this.phEnd('takeover');
  }
  private async verifyTakeover(hosts: string[]) {
    const f = path.join(this.tmp(), 'tk.txt');
    fs.writeFileSync(f, hosts.map((h) => `https://${h}`).join('\n'));
    const ins = this.db.prepare('INSERT OR IGNORE INTO findings(host, template, severity, matched) VALUES(?,?,?,?)');
    const tk = this.db.prepare('UPDATE hosts SET tk=3 WHERE host=?');
    await runTool('nuclei', ['-l', f, '-tags', 'takeover', '-jsonl', '-silent', '-nc', '-duc', '-rl', String(Math.max(1, this.prof.targetRps)), '-c', '10', '-timeout', '10'], {
      signal: this.ac.signal, timeoutMs: 15 * 60e3,
      onLine: (l) => {
        try {
          const j = JSON.parse(l), at = String(j['matched-at'] ?? j.host ?? '');
          let host = at; try { host = new URL(at.includes('://') ? at : `https://${at}`).hostname; } catch { /* mantém */ }
          host = host.toLowerCase();
          if (!hosts.includes(host)) return;
          ins.run(host, String(j['template-id'] ?? '?'), String(j.info?.severity ?? ''), at); tk.run(host);
          this.log(`takeover confirmado: ${host} (${j['template-id']})`, 'ok');
        } catch { /* linha inválida */ }
      },
    });
  }

  // ── 5. wayback (gau) e crawl (hakrawler): desde o início, em paralelo ──
  private async waybackStage() {
    if (!this.options.wayback || !this.tool.gau) { this.ph('wayback').status = 'skipped'; if (this.options.wayback) this.log('gau não encontrado: wayback ignorado', 'warn'); return; }
    this.phStart('wayback');
    const providers = process.env.GAU_PROVIDERS ?? 'wayback,commoncrawl';        // poucos provedores: menos lentidão e rate limit
    await this.runJobs('gau', this.prof.gauPar, async (root) =>
      (await runTool('gau', ['--providers', providers, '--threads', String(this.prof.gauT), '--timeout', '30', '--retries', '1',
        '--blacklist', 'png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,ico,mp4,webp,mp3,map', root], { signal: this.ac.signal, timeoutMs: 30 * 60e3, onLine: (l) => this.ingestUrl(l, 'wayback') })) === 0);
    this.flushAll();
    if (!this.ac.signal.aborted) this.phEnd('wayback');
  }
  private async crawlStage() {
    if (!this.options.crawl || !this.tool.hakrawler) { this.ph('crawl').status = 'skipped'; if (this.options.crawl) this.log('hakrawler não encontrado: crawl ignorado', 'warn'); return; }
    this.phStart('crawl');
    const subs = this.excl.size ? [] : ['-subs'];                                   // com exclusões, nunca entrar em subdomínios
    await this.runJobs('crawl', this.prof.hakPar, async (root) =>
      (await runTool('hakrawler', ['-d', '2', '-u', '-i', '-t', String(this.prof.hakT), '-timeout', '60', ...subs], {
        stdin: `https://${root}\n`, signal: this.ac.signal, timeoutMs: 30 * 60e3, onLine: (l) => this.ingestUrl(l, 'crawl') })) === 0);
    this.flushAll();
    if (!this.ac.signal.aborted) this.phEnd('crawl');
  }

  // ── 6. screenshots (gowitness + Chrome): ligados por padrão, para todos os hosts vivos ──
  private shotFatal = '';
  private async shotsStage() {
    const mode = this.options.screenshots;
    if (mode === 'off') { this.ph('shots').status = 'skipped'; return; }
    if (!this.tool.gowitness) { this.ph('shots').status = 'skipped'; this.log('gowitness não encontrado: screenshots ignorados (rode ./goinstall.sh)', 'warn'); return; }
    while (!this.httpDone && !this.ac.signal.aborted) await Promise.race([sleep(1500, this.ac.signal), this.wakeP]);
    if (this.ac.signal.aborted) return;
    this.phStart('shots');
    this.shotFatal = '';
    const dir = path.join(this.dir, 'screenshots'); fs.mkdirSync(dir, { recursive: true });
    this.db.prepare('UPDATE hosts SET shot=1 WHERE shot=4').run();            // ao retomar, tenta outra vez os que falharam
    if (!n0((this.db.prepare('SELECT count(*) n FROM hosts WHERE shot>0').get() as { n: number }).n)) {
      const max = this.options.maxScreenshots, alive = `http=1 AND coalesce(url,'')!=''`;
      if (mode === 'all') this.db.prepare(`UPDATE hosts SET shot=1 WHERE host IN (SELECT host FROM hosts WHERE ${alive} ORDER BY host LIMIT ?)`).run(max);
      else this.db.prepare(`UPDATE hosts SET shot=1 WHERE host IN (SELECT min(host) FROM hosts WHERE ${alive} AND status NOT IN (404,410,502,503,504)
        GROUP BY status, title, server, len/4096 LIMIT ?)`).run(max);            // 1 por página distinta
    }
    this.hashes = (this.db.prepare(`SELECT phash, host FROM hosts WHERE shot=2 AND phash IS NOT NULL`).all() as { phash: string; host: string }[]).map((r) => [BigInt('0x' + r.phash), r.host]);
    const todo = n0((this.db.prepare('SELECT count(*) n FROM hosts WHERE shot=1').get() as { n: number }).n);

    const chromeBin = await findChrome();
    if (!chromeBin) this.log('Chrome/Chromium não encontrado no PATH: o gowitness vai tentar localizá-lo sozinho (defina CHROME_PATH se falhar)', 'warn');
    const chrome = chromeBin ? this.chromeWrapper(chromeBin) : undefined;
    if (todo) this.log(`screenshots: ${todo} página(s) (${mode === 'all' ? 'todos os hosts vivos' : 'só páginas distintas'}) com ${chromeBin ?? 'Chrome do gowitness'}`);

    const cnt = this.db.prepare('SELECT count(*) n FROM hosts WHERE shot=1'), claim = this.db.prepare('UPDATE hosts SET shot=5 WHERE host IN (SELECT host FROM hosts WHERE shot=1 LIMIT ?) RETURNING host, url');
    for (let pass = 0; pass < 2 && !this.ac.signal.aborted && !this.shotFatal; pass++) {
      await this.drain<{ host: string; url: string }>({
        par: 1, size: 40, wait: 500, flushMs: 0, pending: () => (this.shotFatal ? 0 : n0((cnt.get() as { n: number }).n)), claim: (n) => claim.all(n) as never, upstream: () => true,
        run: (rows) => this.shotBatch(rows, dir, chrome),
      });
      if (pass === 0 && !this.ac.signal.aborted && !this.shotFatal) {         // uma segunda passagem para falhas pontuais (timeout, carga)
        const r = this.db.prepare('UPDATE hosts SET shot=1 WHERE shot=4').run();
        if (!r.changes) break;
        this.log(`screenshots: a repetir ${r.changes} que falharam`);
      }
    }
    if (this.shotFatal) { this.log(this.shotFatal, 'err'); this.phEnd('shots', 'failed'); return; }
    if (this.ac.signal.aborted) return;
    this.cleanShotDir(dir);
    const c = this.db.prepare(`SELECT coalesce(sum(shot=2),0) ok, coalesce(sum(shot=3),0) dup, coalesce(sum(shot=4),0) bad FROM hosts`).get() as Record<string, number>;
    this.log(`screenshots concluídos: ${c.ok} guardados${c.dup ? `, ${c.dup} repetidos descartados` : ''}${c.bad ? `, ${c.bad} sem captura` : ''}`, c.ok || !todo ? 'ok' : 'warn');
    this.phEnd('shots');
  }
  /** Chrome com --disable-dev-shm-usage (evita falhas em VPS com /dev/shm pequeno). O gowitness já passa --no-sandbox. */
  private chromeWrapper(chrome: string) {
    try {
      const f = path.join(this.tmp(), 'chrome.sh');
      fs.writeFileSync(f, `#!/bin/sh\nexec "${chrome.replace(/(["\\$`])/g, '\\$1')}" --disable-dev-shm-usage "$@"\n`, { mode: 0o755 });
      return f;
    } catch { return chrome; }
  }
  /** Remove da pasta imagens sem registo (restos de versões antigas ou de capturas repetidas). */
  private cleanShotDir(dir: string) {
    const keep = new Set((this.db.prepare(`SELECT shot_file f FROM hosts WHERE shot=2 AND shot_file IS NOT NULL`).all() as { f: string }[]).map((r) => r.f));
    let n = 0;
    for (const f of fs.readdirSync(dir)) if (/\.(png|jpe?g|webp)$/i.test(f) && !keep.has(f)) { fs.rmSync(path.join(dir, f), { force: true }); n++; }
    if (n) this.log(`${n} imagem(ns) sem registo removida(s) de screenshots/`);
  }
  private async shotBatch(rows: { host: string; url: string }[], dir: string, chrome?: string) {
    const sig = this.ac.signal;
    await this.program.take(rows.length * 2, sig);
    if (sig.aborted) return;
    const listF = path.join(this.tmp(), 'shots.txt'), jsonl = path.join(this.tmp(), 'shots.jsonl'), gw = path.join(this.tmp(), 'gowitness');
    fs.mkdirSync(gw, { recursive: true });
    fs.writeFileSync(listF, rows.map((r) => r.url).join('\n') + '\n'); fs.rmSync(jsonl, { force: true });
    const out: string[] = [], grab = (l: string) => { const t = l.replace(ANSI_RE, '').trim(); if (t) out.push(t); };
    // `--port 0`: sem isto o gowitness acrescenta as portas 80 e 443 a TODA URL sem porta (https://x vira https://x:80 e https://x:443),
    // gera pedidos inúteis e nomes de ficheiro diferentes dos esperados. `--write-jsonl` dá o mapa exato URL → ficheiro.
    const args = ['scan', 'file', '-f', listF, '--screenshot-path', dir, '--threads', String(this.prof.shotT), '--timeout', '30',
      '--write-jsonl', '--write-jsonl-file', jsonl, '--log-scan-errors', ...(chrome ? ['--chrome-path', chrome] : [])];
    const exec = (extra: string[]) => runTool('gowitness', [...args, ...extra], { signal: sig, timeoutMs: 20 * 60e3, cwd: gw, onLine: grab, onErr: grab });
    let code = await exec(['--port', '0']);
    if (code !== 0 && !sig.aborted && out.some((l) => /unknown flag: --port/i.test(l))) { out.length = 0; code = await exec([]); }   // gowitness 3 mais antigo
    if (sig.aborted) return;

    // o gowitness quebra as mensagens em várias linhas: juntar antes de procurar. "failed to initialize chrome context" só sai no arranque do Chrome (falha total)
    const text = out.join(' '), why = /failed to initialize chrome context:?\s*(.{0,200})/i.exec(text)?.[1]?.trim();
    const fatal = /unknown command .*scan/i.test(text) ? 'gowitness v3 é necessário (o instalado não tem "scan file"): rode ./goinstall.sh'
      : /no valid chrome installation found|failed to initialize chrome context/i.test(text)
        ? `Chrome/Chromium não arranca${why ? ` (${why})` : ''}: instale um (ex.: apt install chromium, ou o .deb do Google Chrome) ou defina CHROME_PATH, e clique em Retomar`
        : '';
    if (fatal) {
      this.shotFatal = fatal;
      const back = this.db.prepare('UPDATE hosts SET shot=1 WHERE host=?');
      this.db.transaction(() => rows.forEach((r) => back.run(r.host)))();
      return;
    }

    const got = new Map<string, string>();                                            // chave da URL -> ficheiro
    try {
      for (const l of fs.readFileSync(jsonl, 'utf8').split('\n')) {
        if (!l.trim()) continue;
        try { const j = JSON.parse(l); if (j.file_name && !j.failed) got.set(shotKey(String(j.url ?? '')), String(j.file_name)); } catch { /* linha inválida */ }
      }
    } catch { /* sem JSONL: cai no casamento por nome de ficheiro */ }
    fs.rmSync(jsonl, { force: true });
    if (!got.size) {
      const norm = (x: string) => x.toLowerCase().replace(/[^a-z0-9]/g, '');
      const files = new Map(fs.readdirSync(dir).filter((n) => /\.(png|jpe?g|webp)$/i.test(n)).map((n) => [norm(n.replace(/\.[a-z]+$/i, '')), n]));
      for (const r of rows) { const k = norm(r.url), f = files.get(k) ?? files.get(k + (r.url.startsWith('https') ? '443' : '80')); if (f) got.set(shotKey(r.url), f); }
    }

    const smart = this.options.screenshots === 'smart';
    const set = this.db.prepare('UPDATE hosts SET shot=?, shot_file=?, phash=? WHERE host=?');
    let ok = 0, dup = 0, bad = 0;
    for (const r of rows) {
      const file = got.get(shotKey(r.url));
      if (!file || !fs.existsSync(path.join(dir, file))) { set.run(4, null, null, r.host); bad++; continue; }
      const h = await dhash(path.join(dir, file));
      if (smart && h != null) {                                                      // modo inteligente: página igual a outra, guarda só uma
        if (this.hashes.some(([x]) => hamming(x, h) <= 4)) { fs.rmSync(path.join(dir, file), { force: true }); set.run(3, null, h.toString(16), r.host); dup++; continue; }
        this.hashes.push([h, r.host]);
      }
      set.run(2, file, h?.toString(16) ?? null, r.host); ok++;
    }
    this.log(`screenshots: ${ok}/${rows.length} capturados${dup ? `, ${dup} repetidos` : ''}${bad ? `, ${bad} falharam` : ''}`, bad && !ok ? 'warn' : 'info');
    if (bad) {                                                                        // diz porquê (antes os erros do gowitness eram descartados)
      const why = new Map<string, number>();
      for (const l of out) { const m = /failed to witness target.*?err="([^"]*)"/.exec(l); if (m) why.set(m[1], (why.get(m[1]) ?? 0) + 1); }
      const top = [...why].sort((x, y) => y[1] - x[1]).slice(0, 3).map(([e, n]) => `${n}× ${e}`).join('; ');
      if (top) this.log(`  motivos: ${top}`, 'warn');
      else if (bad === rows.length) this.log(`  gowitness (código ${code}): ${out.filter((l) => !/no writers/i.test(l)).slice(-3).join(' | ') || 'sem saída'}`, 'warn');
    }
  }

  // ── exportação para ficheiros de texto (compatibilidade) ────────
  exportFiles() {
    const w = (name: string, sql: string, fmt: (r: any) => string) => {
      const file = path.join(this.dir, name); fs.mkdirSync(path.dirname(file), { recursive: true });
      const fd = fs.openSync(file, 'w');
      let buf: string[] = [];
      for (const r of this.db.prepare(sql).iterate()) { buf.push(fmt(r)); if (buf.length >= 5000) { fs.writeSync(fd, buf.join('\n') + '\n'); buf = []; } }
      if (buf.length) fs.writeSync(fd, buf.join('\n') + '\n');
      fs.closeSync(fd);
    };
    w('final_subdomains.txt', 'SELECT host FROM hosts ORDER BY host', (r) => r.host);
    w('subdomains_alive.txt', 'SELECT url, status, title, server FROM hosts WHERE http=1 ORDER BY host', (r) => `${r.url} [${r.status}] [${r.title}] [${r.server}]`);
    w('takeover_candidates.txt', 'SELECT host, cname, provider, tk FROM hosts WHERE tk>=2 ORDER BY tk DESC, host', (r) => `${r.host} -> ${r.cname}${r.provider ? ` (${r.provider})` : ''}${r.tk === 3 ? ' [CONFIRMADO]' : ''}`);
    w('urls.txt', `SELECT url FROM urls ORDER BY url`, (r) => r.url);
    w('urls_sensitive.txt', `SELECT cat, url FROM urls WHERE cat!='outros' ORDER BY cat, url`, (r) => `[${r.cat}] ${r.url}`);
  }
}
