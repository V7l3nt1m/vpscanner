import { spawn, execFile } from 'node:child_process';
import fs from 'node:fs';

export const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((res) => {
    if (signal?.aborted) return res();
    const t = setTimeout(res, ms);
    signal?.addEventListener('abort', () => { clearTimeout(t); res(); }, { once: true });
  });

export const DOMAIN_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
export const HOST_RE = /^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$/;
export const normDomain = (l: string) =>
  l.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/^\*\./, '').replace(/:\d+$/, '').replace(/\.$/, '');

export const suffixes = (host: string) => { const p = host.split('.'); return p.map((_, i) => p.slice(i).join('.')); };
/** Devolve o sufixo mais específico de `host` que está em `set` ('' se nenhum). */
export const rootOf = (host: string, set: Set<string>) => suffixes(host).find((s) => set.has(s)) ?? '';
export const parentOf = (host: string) => host.split('.').slice(1).join('.');

// ── Limitador de taxa (token bucket). rate <= 0 = sem limite ─────────
export class TokenBucket {
  private tokens: number;
  private last = Date.now();
  constructor(private rate: number, private burst = Math.max(1, rate)) { this.tokens = this.burst; }
  private refill() {
    const now = Date.now();
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.last) / 1000) * this.rate);
    this.last = now;
  }
  tryTake(n = 1) {
    if (!(this.rate > 0)) return true;
    this.refill();
    if (this.tokens >= n) { this.tokens -= n; return true; }
    return false;
  }
  /** Reserva n tokens; espera o que for preciso (pode ficar em "dívida"). */
  async take(n: number, signal?: AbortSignal) {
    if (!(this.rate > 0)) return;
    this.refill();
    this.tokens -= n;
    if (this.tokens < 0) await sleep(Math.ceil((-this.tokens / this.rate) * 1000), signal);
  }
}

// ── Subprocessos (grupo próprio: abort mata a ferramenta e os filhos) ──
export interface RunOpts {
  stdin?: string; onLine?: (l: string) => void; onErr?: (l: string) => void;
  signal?: AbortSignal; timeoutMs?: number; cwd?: string;
}
export function runTool(cmd: string, args: string[], o: RunOpts = {}): Promise<number> {
  return new Promise((resolve) => {
    const p = spawn(cmd, args, { cwd: o.cwd, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let finished = false;
    const kill = (sig: NodeJS.Signals = 'SIGTERM') => {
      try { process.kill(-(p.pid as number), sig); } catch { try { p.kill(sig); } catch { /* já saiu */ } }
    };
    const onAbort = () => { kill(); setTimeout(() => kill('SIGKILL'), 3000).unref(); };
    if (o.signal?.aborted) onAbort(); else o.signal?.addEventListener('abort', onAbort, { once: true });
    const timer = o.timeoutMs ? setTimeout(onAbort, o.timeoutMs) : null;
    const pump = (s: NodeJS.ReadableStream, cb?: (l: string) => void) => {
      let buf = '';
      s.setEncoding('utf8');
      s.on('data', (d: string) => {
        buf += d;
        let i: number;
        while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1); if (l) cb?.(l); }
      });
      s.on('end', () => { if (buf.trim()) cb?.(buf.trim()); });
    };
    pump(p.stdout, o.onLine); pump(p.stderr, o.onErr);
    p.stdin.on('error', () => { /* ferramenta fechou o stdin */ });
    p.stdin.end(o.stdin ?? '');
    const fin = (code: number) => {
      if (finished) return; finished = true;
      if (timer) clearTimeout(timer);
      o.signal?.removeEventListener('abort', onAbort);
      resolve(code);
    };
    p.on('error', () => fin(127));
    p.on('close', (c) => fin(c ?? 1));
  });
}

export const hasTool = (name: string) =>
  new Promise<boolean>((r) => execFile('which', [name], (e) => r(!e)));
const whichPath = (name: string) =>
  new Promise<string>((r) => execFile('which', [name], (e, out) => r(e ? '' : String(out).trim().split('\n')[0])));

// ── Chrome/Chromium (necessário para os screenshots do gowitness) ───
const CHROME_NAMES = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome'];
const CHROME_PATHS = ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/opt/google/chrome/chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/usr/local/bin/chromium', '/snap/bin/chromium', '/usr/lib/chromium/chromium', '/usr/lib/chromium-browser/chromium-browser'];
/** Caminho de um Chrome/Chromium instalado. `CHROME_PATH` no ambiente tem prioridade. */
export async function findChrome(): Promise<string | undefined> {
  const env = process.env.CHROME_PATH?.trim();
  if (env && fs.existsSync(env)) return env;
  for (const n of CHROME_NAMES) { const p = await whichPath(n); if (p) return p; }
  return CHROME_PATHS.find((p) => fs.existsSync(p));
}

// ── Resolvedores DNS: um IP por linha (IPv4 ou IPv6), com # para comentários ──
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(:\d{1,5})?$/;
const IPV6_RE = /^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$/i;
/** Extrai os resolvedores válidos de um texto (ficheiro ou formulário): ignora comentários, linhas vazias, lixo e repetidos. */
export function parseResolvers(text: string): string[] {
  const out = new Set<string>();
  const clean = text.split(/\r?\n/).map((l) => l.replace(/#.*/, '')).join('\n');
  for (const tok of clean.split(/[\s,;]+/)) {
    if (!tok) continue;
    const m = IPV4_RE.exec(tok);
    if (m) { if (m.slice(1, 5).every((o) => Number(o) <= 255)) out.add(tok); }
    else if (IPV6_RE.test(tok)) out.add(tok.toLowerCase());
  }
  return [...out];
}

/** Chave estável de uma URL para casar o pedido com o resultado do gowitness (ignora barra final e porta padrão). */
export function shotKey(u: string): string {
  return u.trim().toLowerCase().replace(/^(https?:\/\/[^/?#]*?):(80|443)(?=[/?#]|$)/, (m, base: string, port: string) =>
    (base.startsWith('http://') && port === '80') || (base.startsWith('https://') && port === '443') ? base : m).replace(/\/+$/, '');
}

// ── URLs: chave de deduplicação (substitui o uro) e classificação ───
const STATIC_RE = /\.(png|jpe?g|gif|svg|css|woff2?|ttf|eot|ico|mp4|mp3|webm|webp|map)$/i;
export function urlKey(raw: string): { url: string; host: string; key: string } | null {
  let u: URL;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (STATIC_RE.test(u.pathname)) return null;
  const path = u.pathname.split('/').map((s) =>
    /^\d+$/.test(s) ? '{n}' : /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(s) || /^[0-9a-f]{24,}$/i.test(s) ? '{id}' : s).join('/');
  const params = [...new Set(u.searchParams.keys())].sort().join('&');
  const host = u.hostname.toLowerCase();
  return { url: raw, host, key: `${host}${path}?${params}` };
}

export function classifyUrl(u: string): string {
  if (/(\.(pem|key|p12|pfx|crt)|id_rsa|passwd|secret|token|apikey|\.env|\.git|\.svn)(\?|$|\/)/i.test(u)) return 'segredos';
  if (/(\.(bak|sql|zip|tar|gz|tgz|db|sqlite|mdb|accdb)|backup|dump)(\?|$|[/._-])/i.test(u)) return 'backup';
  if (/(\.(conf|ini|yml|xml)|config|setup|install)(\?|$|[/._-])/i.test(u)) return 'config';
  if (/(\.log|\/logs?\/|error)(\?|$|[/._-])/i.test(u)) return 'logs';
  if (/(admin|debug|phpinfo|console|shell|upload)/i.test(u)) return 'admin/debug';
  return 'outros';
}

const TAKEOVER: [string, string][] = [['s3.amazonaws.com', 'AWS S3'], ['amazonaws.com', 'AWS'], ['github.io', 'GitHub Pages'], ['herokuapp.com', 'Heroku'],
  ['herokudns.com', 'Heroku'], ['azurewebsites.net', 'Azure App Service'], ['cloudapp.net', 'Azure'], ['trafficmanager.net', 'Azure Traffic Manager'],
  ['blob.core.windows.net', 'Azure Blob'], ['cloudfront.net', 'CloudFront'], ['netlify.app', 'Netlify'], ['netlify.com', 'Netlify'], ['fastly.net', 'Fastly'],
  ['zendesk.com', 'Zendesk'], ['myshopify.com', 'Shopify'], ['ghost.io', 'Ghost'], ['surge.sh', 'Surge'], ['bitbucket.io', 'Bitbucket'], ['readme.io', 'Readme'],
  ['wordpress.com', 'WordPress.com'], ['tumblr.com', 'Tumblr'], ['unbouncepages.com', 'Unbounce'], ['helpscoutdocs.com', 'Help Scout'], ['pantheonsite.io', 'Pantheon'],
  ['statuspage.io', 'Statuspage'], ['uservoice.com', 'UserVoice'], ['webflow.io', 'Webflow'], ['vercel.app', 'Vercel'], ['elasticbeanstalk.com', 'Elastic Beanstalk'],
  ['wpengine.com', 'WP Engine'], ['freshdesk.com', 'Freshdesk'], ['strikingly.com', 'Strikingly'], ['cargocollective.com', 'Cargo']];
export const providerOf = (cname: string) =>
  TAKEOVER.find(([s]) => cname === s || cname.endsWith('.' + s))?.[1] ?? '';

// ── Wildcard DNS ──────────────────────────────────────────────────────
export const randLabel = () => Math.random().toString(36).slice(2, 12).padEnd(10, 'x');
export const isWildcardAnswer = (ips: string[], wild: Set<string>) => ips.length > 0 && wild.size > 0 && ips.every((ip) => wild.has(ip));

/** Descobre (uma vez por zona) os IPs devolvidos para nomes aleatórios. */
export class Wildcards {
  private cache = new Map<string, Promise<Set<string>>>();
  readonly resolved = new Map<string, Set<string>>();
  constructor(private probe: (names: string[]) => Promise<string[][]>) {}
  get(zone: string) {
    let p = this.cache.get(zone);
    if (!p) {
      p = this.probe([0, 1, 2].map(() => `${randLabel()}.${zone}`)).then((res) => {
        const ips = new Set(res.flat());
        this.resolved.set(zone, ips);
        return ips;
      });
      this.cache.set(zone, p);
    }
    return p;
  }
}

// ── Hash perceptual (dHash 64 bits) para deduplicar screenshots ─────
export async function dhash(file: string): Promise<bigint | null> {
  try {
    const sharp = (await import('sharp')).default;
    const px = await sharp(file).greyscale().resize(9, 8, { fit: 'fill' }).raw().toBuffer();
    let h = 0n;
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) h = (h << 1n) | (px[y * 9 + x] > px[y * 9 + x + 1] ? 1n : 0n);
    return h;
  } catch { return null; }
}
export function hamming(a: bigint, b: bigint) {
  let x = a ^ b, n = 0;
  while (x) { n += Number(x & 1n); x >>= 1n; }
  return n;
}
