import Database from 'better-sqlite3';
export type DB = Database.Database;

// Estados (colunas inteiras): 0 = pendente, 5 = em curso (volta a 0 ao retomar)
//   dns : 1 resolve, 2 não resolve/NXDOMAIN, 3 wildcard
//   http: 1 vivo, 2 sem resposta
//   tk  : 1 verificado sem suspeita, 2 candidato a takeover, 3 confirmado (nuclei)
//   shot: 1 selecionado, 2 capturado, 3 duplicado (hash perceptual), 4 falhou
const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, root TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
  UNIQUE(kind, root));
CREATE TABLE IF NOT EXISTS hosts(
  host TEXT PRIMARY KEY, root TEXT NOT NULL, sources TEXT NOT NULL DEFAULT '', found_at INTEGER,
  dns INTEGER NOT NULL DEFAULT 0, ip TEXT, ips TEXT, cname TEXT NOT NULL DEFAULT '',
  http INTEGER NOT NULL DEFAULT 0, url TEXT, status INTEGER, title TEXT NOT NULL DEFAULT '',
  server TEXT NOT NULL DEFAULT '', tech TEXT NOT NULL DEFAULT '[]', cdn TEXT NOT NULL DEFAULT '', len INTEGER NOT NULL DEFAULT 0,
  tk INTEGER NOT NULL DEFAULT 0, provider TEXT NOT NULL DEFAULT '',
  shot INTEGER NOT NULL DEFAULT 0, shot_file TEXT, phash TEXT);
CREATE INDEX IF NOT EXISTS i_hosts_dns ON hosts(dns, http);
CREATE INDEX IF NOT EXISTS i_hosts_tk ON hosts(tk);
CREATE INDEX IF NOT EXISTS i_hosts_shot ON hosts(shot);
CREATE INDEX IF NOT EXISTS i_hosts_root ON hosts(root);
CREATE TABLE IF NOT EXISTS urls(
  k TEXT PRIMARY KEY, url TEXT NOT NULL, host TEXT, src TEXT NOT NULL, cat TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS i_urls_src ON urls(src, cat);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, host TEXT NOT NULL, template TEXT NOT NULL, severity TEXT, matched TEXT,
  UNIQUE(host, template));
`;

export function openDb(file: string): DB {
  const db = new Database(file);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');
  db.exec(SCHEMA);
  return db;
}
export const getMeta = (db: DB, k: string): string | undefined =>
  (db.prepare('SELECT v FROM meta WHERE k=?').get(k) as { v: string } | undefined)?.v;
export const setMeta = (db: DB, k: string, v: unknown) =>
  void db.prepare('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, typeof v === 'string' ? v : JSON.stringify(v));
