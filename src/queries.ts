import type { DB } from './db.js';
import { getMeta } from './db.js';

const n0 = (v: unknown) => Number(v ?? 0);
const like = (t: string) => `%${t.replace(/[\\%_]/g, '\\$&')}%`;
const page = (q: Record<string, unknown>, max: number, def: number) => {
  const limit = Math.min(max, Math.max(1, parseInt(String(q.limit), 10) || def));
  const p = Math.max(1, parseInt(String(q.page), 10) || 1);
  return { page: p, limit, offset: (p - 1) * limit };
};
const terms = (v: unknown) => String(v ?? '').toLowerCase().split(/\s+/).filter(Boolean);

export function summary(db: DB, domains: string[]) {
  const c = db.prepare(`SELECT count(*) subdomains, coalesce(sum(dns=1),0) resolved, coalesce(sum(http=1 AND status=404),0) status404, coalesce(sum(tk>=2),0) cnames,
    coalesce(sum(http=1),0) alive, coalesce(sum(shot=2),0) screenshots, count(DISTINCT CASE WHEN http=1 THEN ip END) uniqueIps,
    coalesce(sum(dns=3),0) wildcard, coalesce(sum(shot=3),0) shotsDup FROM hosts`).get() as Record<string, number>;
  const u = db.prepare(`SELECT coalesce(sum(src='wayback'),0) wayback, coalesce(sum(src='wayback' AND cat!='outros'),0) sensitive_wayback,
    coalesce(sum(src='crawl'),0) crawl, coalesce(sum(src='crawl' AND cat!='outros'),0) sensitive_crawl FROM urls`).get() as Record<string, number>;
  const counts = { ...c, ...u, wayback_raw: n0(getMeta(db, 'raw_wayback')), domains: domains.length };

  const status = db.prepare('SELECT status code, count(*) n FROM hosts WHERE http=1 GROUP BY status ORDER BY n DESC LIMIT 12').all();
  const groups: Record<string, number> = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, outros: 0 };
  for (const r of db.prepare('SELECT status, count(*) n FROM hosts WHERE http=1 GROUP BY status').all() as { status: number; n: number }[]) {
    const g = r.status >= 200 && r.status < 300 ? '2xx' : r.status >= 300 && r.status < 400 ? '3xx' : r.status >= 400 && r.status < 500 ? '4xx' : r.status >= 500 && r.status < 600 ? '5xx' : 'outros';
    groups[g] += r.n;
  }
  const tech = db.prepare(`SELECT j.value label, count(*) n FROM hosts, json_each(hosts.tech) j WHERE http=1 GROUP BY j.value ORDER BY n DESC LIMIT 30`).all();
  const srv = new Map<string, number>();
  for (const r of db.prepare(`SELECT server, count(*) n FROM hosts WHERE http=1 AND server!='' GROUP BY server`).all() as { server: string; n: number }[]) {
    const k = r.server.split('/')[0]; srv.set(k, (srv.get(k) ?? 0) + r.n);
  }
  const servers = [...srv].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([label, n]) => ({ label, n }));
  const cdn = db.prepare(`SELECT cdn label, count(*) n FROM hosts WHERE http=1 AND cdn!='' GROUP BY cdn ORDER BY n DESC LIMIT 8`).all();
  const rootsAll = db.prepare('SELECT root, count(*) found, coalesce(sum(http=1),0) alive FROM hosts GROUP BY root ORDER BY found DESC').all() as { root: string; found: number; alive: number }[];
  const s = db.prepare(`SELECT coalesce(sum(sources LIKE '%subfinder%'),0) sf, coalesce(sum(sources LIKE '%sublist3r%'),0) sl,
    coalesce(sum(sources LIKE '%subfinder%' AND sources LIKE '%sublist3r%'),0) both FROM hosts`).get() as Record<string, number>;
  return {
    counts, groups, status, tech, servers, cdn, roots: rootsAll.slice(0, 15), rootsList: rootsAll.map((r) => r.root).sort(),
    sources: { subfinder: s.sf, sublist3r: s.sl, both: s.both, onlySubfinder: s.sf - s.both, onlySublist3r: s.sl - s.both },
  };
}

export function hostsPage(db: DB, q: Record<string, unknown>) {
  const where = ['http=1'], args: unknown[] = [];
  const status = String(q.status ?? '');
  if (/^\dxx$/.test(status)) { where.push('status BETWEEN ? AND ?'); args.push(Number(status[0]) * 100, Number(status[0]) * 100 + 99); }
  else if (status) { where.push('status=?'); args.push(Number(status)); }
  if (q.tech) { where.push('EXISTS(SELECT 1 FROM json_each(hosts.tech) WHERE value=?)'); args.push(String(q.tech)); }
  if (q.root) { where.push('root=?'); args.push(String(q.root)); }
  for (const t of terms(q.q)) { where.push(`(url || ' ' || title || ' ' || server || ' ' || coalesce(ip,'') || ' ' || cdn || ' ' || tech) LIKE ? ESCAPE '\\'`); args.push(like(t)); }
  const col = ['url', 'status', 'title', 'server', 'ip', 'len'].includes(String(q.sort)) ? String(q.sort) : 'status';
  const order = `ORDER BY ${col} ${q.dir === 'desc' ? 'DESC' : 'ASC'}, url`;
  const w = where.join(' AND ');
  const map = (r: any) => ({ ...r, tech: JSON.parse(r.tech || '[]') });
  if (q.format === 'txt') return { txt: (db.prepare(`SELECT url FROM hosts WHERE ${w} ${order}`).all(...args) as { url: string }[]).map((r) => r.url).join('\n') + '\n' };
  const p = page(q, 200, 50);
  const total = n0((db.prepare(`SELECT count(*) n FROM hosts WHERE ${w}`).get(...args) as { n: number }).n);
  const rows = db.prepare(`SELECT url, host, status, title, server, tech, coalesce(ip,'') ip, cdn, len, root FROM hosts WHERE ${w} ${order} LIMIT ? OFFSET ?`).all(...args, p.limit, p.offset).map(map);
  return { total, page: p.page, limit: p.limit, rows };
}

const TK_CAT = `CASE WHEN tk=3 THEN 'verificado (nuclei)' WHEN provider!='' THEN 'serviço conhecido' ELSE 'outros' END`;
export function linesPage(db: DB, kind: string, q: Record<string, unknown>) {
  const p = page(q, 200, 50), ts = terms(q.q), cat = String(q.cat ?? '');
  let from: string, base: string[], catExpr: string, cols: string, text: string;
  if (kind === 'cnames') { from = 'hosts'; base = ['tk>=2']; catExpr = TK_CAT; cols = `host, cname, provider, tk, ${TK_CAT} cat`; text = `host || ' ' || cname || ' ' || provider`; }
  else if (kind === 'subdomains') { from = 'hosts'; base = ['1=1']; catExpr = `''`; cols = `host, '' cat`; text = 'host'; }
  else { from = 'urls'; base = [`src=?`, `cat!='outros'`]; catExpr = 'cat'; cols = 'url, host, cat'; text = 'url'; }
  const bargs: unknown[] = kind === 'sensitive_wayback' ? ['wayback'] : kind === 'sensitive_crawl' ? ['crawl'] : [];
  if (from === 'urls' && !bargs.length) base.shift();
  const tw = ts.map(() => `${text} LIKE ? ESCAPE '\\'`), targs = ts.map(like);
  const wBase = [...base, ...tw].join(' AND '), aBase = [...bargs, ...targs];
  const cats: Record<string, number> = {};
  for (const r of db.prepare(`SELECT ${catExpr} c, count(*) n FROM ${from} WHERE ${wBase} GROUP BY c`).all(...aBase) as { c: string; n: number }[]) cats[r.c] = r.n;
  const wFull = cat ? `${wBase} AND ${catExpr}=?` : wBase, aFull = cat ? [...aBase, cat] : aBase;
  const total = n0((db.prepare(`SELECT count(*) n FROM ${from} WHERE ${wFull}`).get(...aFull) as { n: number }).n);
  const order = kind === 'cnames' ? 'ORDER BY tk DESC, (provider!=\'\') DESC, host' : kind === 'subdomains' ? 'ORDER BY host' : 'ORDER BY cat, url';
  const items = (db.prepare(`SELECT ${cols} FROM ${from} WHERE ${wFull} ${order} LIMIT ? OFFSET ?`).all(...aFull, p.limit, p.offset) as any[]).map((r) =>
    kind === 'cnames' ? { host: r.host, cname: r.cname, provider: r.tk === 3 ? `${r.provider || 'takeover'} ✔ confirmado` : r.provider, cat: r.cat } : r);
  return { total, page: p.page, limit: p.limit, items, cats };
}

export function shotsPage(db: DB, q: Record<string, unknown>) {
  const p = page(q, 100, 24), ts = terms(q.q);
  const w = ['shot=2', ...ts.map(() => `url LIKE ? ESCAPE '\\'`)].join(' AND '), a = ts.map(like);
  const total = n0((db.prepare(`SELECT count(*) n FROM hosts WHERE ${w}`).get(...a) as { n: number }).n);
  const items = (db.prepare(`SELECT url, shot_file FROM hosts WHERE ${w} ORDER BY host LIMIT ? OFFSET ?`).all(...a, p.limit, p.offset) as { url: string; shot_file: string }[])
    .map((r) => ({ path: `screenshots/${r.shot_file}`, label: r.url }));
  return { total, page: p.page, limit: p.limit, items };
}
