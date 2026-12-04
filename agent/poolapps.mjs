// Pool app detection (agent 1.10+, on unless turned off): recognise the pool app, gateway or proxy that the miners
// point at, when it runs on the home network. Read-only and fixed:
//   - Only hosts a miner actually points at (primary or fallback pool in its own settings), and only private
//     (home-network) addresses. Public pools are never probed. When the host is this machine, its loopback address is
//     tried too (apps that publish their status page on 127.0.0.1 only).
//   - Only HTTP GET of the paths in PROBES, no redirects, no logins, no cookies, 3 s timeout, at most 64 KB read.
//     No stratum: nothing is ever sent to a stratum port.
//   - A reply is only matched against the checks below and then dropped. What goes to Monitor is, per pool address on
//     the home network: the app (type), its version when it states one, and its role, with the host and port the
//     miners already report; for Splash Proxy also the pool it forwards to (host and port, from its status page). Never logins, payout addresses, shares, worker names or other miners' data (Public Pool's
//     /api/info lists other miners: it is read only to recognise the app).
//   - Each host at most every DETECT_EVERY_MS.
// No dependencies.
import os from 'node:os';
import dns from 'node:dns/promises';
import net from 'node:net';

export const DETECT_EVERY_MS = 30 * 60 * 1000;
export const DETECT_TIMEOUT_MS = 3000;
export const MAX_DETECT_HOSTS = 8;
export const MAX_DETECT_BYTES = 64 * 1024;
export const MAX_APPS = 20;

/**
 * The fixed probe list: [port, path]. Each app's check runs on the replies of its own probes only.
 *   3334 /api/site/poolstats  Splash Pool (mainnet API), tells Splash apart from stock Public Pool
 *   3338 /api/site/poolstats  Splash Pool testnet API
 *   3334 /api/info            Public Pool (stock: stratum 3333, API 3334)
 *   2019 /api/info            Public Pool, Umbrel app (stratum 2018; the app's /api is open without Umbrel's login)
 *   7152 /stats.json          DATUM gateway (its dashboard)
 *   3000 /api/about           AxeDGB (its UI, identified by its Server header)
 *   34256 /status             Splash Proxy 0.2+ (its own status page: app, version, role, upstream pool)
 */
export const PROBES = Object.freeze([
  Object.freeze({ id: 'splash', port: 3334, path: '/api/site/poolstats' }),
  Object.freeze({ id: 'splash-testnet', port: 3338, path: '/api/site/poolstats' }),
  Object.freeze({ id: 'public-pool', port: 3334, path: '/api/info' }),
  Object.freeze({ id: 'public-pool-umbrel', port: 2019, path: '/api/info' }),
  Object.freeze({ id: 'datum', port: 7152, path: '/stats.json' }),
  Object.freeze({ id: 'axedgb', port: 3000, path: '/api/about' }),
  Object.freeze({ id: 'splash-proxy', port: 34256, path: '/status' }),
]);

/** App types the agent can report, their role (Monitor's node types) and the stratum ports each one serves. */
export const APPS = Object.freeze({
  splash: { role: 'pool', ports: [3333, 3336] },
  'splash-testnet': { role: 'pool', ports: [3335, 3337] },
  'public-pool': { role: 'solo_pool', ports: [3333] },
  'public-pool-umbrel': { role: 'solo_pool', ports: [2018], type: 'public-pool' },
  datum: { role: 'gateway', ports: [23334] },
  axedgb: { role: 'solo_pool', ports: [5678, 5679] },
  'splash-proxy': { role: 'proxy', ports: [34255] },
});

const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,23}$/;
const cleanVersion = (v) => {
  const s = typeof v === 'string' ? v.trim().split(/\s+/)[0] : '';
  return VERSION_RE.test(s) ? s : null;
};
const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
/** Splash Proxy's upstream pool, {host, port}, or null when it isn't a plain host name or address and port. */
function cleanUpstream(u) {
  if (!isObj(u)) return null;
  const host = typeof u.host === 'string' ? u.host.trim().toLowerCase() : '';
  if (!/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host) || !Number.isInteger(u.port) || u.port < 1 || u.port > 65535) return null;
  return { host, port: u.port };
}

/**
 * Match one probe's reply. Pure. reply: {status, server, json} (json null when the body isn't JSON).
 * @returns {{app: string, version: string|null, upstream?: {host: string, port: number}|null}|null}
 */
export function matchProbe(id, reply) {
  if (!reply || reply.status !== 200) return null;
  const j = reply.json;
  if (id === 'splash' || id === 'splash-testnet') {
    if (!isObj(j) || j.pool !== 'Splash Pool' || j.website !== 'https://splashpool.us') return null;
    const main = j.chain === 'main';
    if ((id === 'splash') !== main) return null; // the mainnet API answers on 3334, testnet on 3338
    return { app: id, version: null };
  }
  if (id === 'public-pool' || id === 'public-pool-umbrel') {
    if (!isObj(j) || !['blockData', 'userAgents', 'highScores', 'uptime'].every((k) => k in j)) return null;
    return { app: id, version: null };
  }
  if (id === 'datum') {
    if (!isObj(j) || typeof j.version !== 'string' || !('stratum' in j) || !('pool_host' in j)) return null;
    return { app: 'datum', version: cleanVersion(j.version) };
  }
  if (id === 'splash-proxy') {
    if (!isObj(j) || j.app !== 'Splash Proxy' || j.role !== 'proxy') return null;
    return { app: 'splash-proxy', version: cleanVersion(j.version), upstream: cleanUpstream(j.upstream) };
  }
  if (id === 'axedgb') {
    const m = /^willitmod-dev-dgb\/(\S+)/i.exec(String(reply.server ?? ''));
    return m ? { app: 'axedgb', version: cleanVersion(m[1]) } : null;
  }
  return null;
}

/** IPv4 literal on a private, loopback or link-local range. */
export function isPrivateIPv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip ?? ''));
  if (!m || m.slice(1).some((x) => Number(x) > 255)) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;
const cleanHost = (h) => String(h ?? '').trim().toLowerCase().replace(/^[a-z0-9+.-]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');

/** The pool hosts the miners point at (primary and fallback, from their own settings), deduplicated, as written. */
export function minerPoolHosts(readings) {
  const out = new Set();
  for (const r of Array.isArray(readings) ? readings : []) {
    if (!r || r.ok === false) continue;
    const hs = [r.stratumHost, ...(Array.isArray(r.pools) ? r.pools.map((p) => p?.host) : [])];
    for (const h of hs) { const c = cleanHost(h); if (c && HOST_RE.test(c)) out.add(c); }
  }
  return [...out];
}

/** This machine's own IPv4 addresses. */
export function ownAddresses(ifaces = os.networkInterfaces()) {
  const out = new Set(['127.0.0.1']);
  for (const list of Object.values(ifaces ?? {})) for (const a of list ?? []) if (a && (a.family === 'IPv4' || a.family === 4)) out.add(a.address);
  return out;
}

/** One GET, read-only. {status, server, json} or null (no answer). Never follows redirects; sends no credentials. */
export async function probeGet(host, port, path, { fetchImpl = fetch, timeoutMs = DETECT_TIMEOUT_MS } = {}) {
  let res;
  try {
    res = await fetchImpl(`http://${host}:${port}${path}`, {
      method: 'GET', redirect: 'manual', credentials: 'omit', headers: { accept: 'application/json' }, signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return null;
  }
  let text = '';
  try {
    const reader = res.body?.getReader?.();
    if (reader) {
      const dec = new TextDecoder();
      let n = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.byteLength;
        if (n > MAX_DETECT_BYTES) { await reader.cancel().catch(() => {}); text = ''; break; }
        text += dec.decode(value, { stream: true });
      }
    } else {
      text = (await res.text()).slice(0, MAX_DETECT_BYTES);
    }
  } catch { text = ''; }
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: res.status, server: res.headers?.get?.('server') ?? null, json };
}

/**
 * Probe one host: every probe once (on the host, and on loopback too when the host is this machine).
 * @returns {Promise<{app: string, version: string|null}[]>} the apps found on it (one per app type)
 */
export async function detectHost(host, { get = probeGet, own = ownAddresses(), fetchImpl } = {}) {
  const addrs = own.has(host) && host !== '127.0.0.1' ? [host, '127.0.0.1'] : [host];
  const found = new Map();
  for (const p of PROBES) {
    if (found.has(p.id)) continue;
    // Public Pool's /api/info also answers on Splash (a Public Pool fork): only count it when Splash didn't answer.
    if (p.id === 'public-pool' && found.has('splash')) continue;
    for (const a of addrs) {
      const m = matchProbe(p.id, await get(a, p.port, p.path, { fetchImpl }));
      if (m) { found.set(p.id, m); break; }
    }
  }
  return [...found.values()];
}

/**
 * What the agent sends: {hosts, apps}. hosts: the home-network pool hosts it probed (so Monitor can drop what is no
 * longer there); apps: [{host, port, type, version, role}], one per stratum port each found app serves.
 */
export function toReport(results) {
  const hosts = [];
  const apps = [];
  for (const { host, found } of results) {
    hosts.push(host);
    for (const f of found) {
      const a = APPS[f.app];
      if (!a) continue;
      for (const port of a.ports) apps.push({ host, port, type: a.type ?? f.app, version: f.version, role: a.role, ...(f.upstream ? { upstream: f.upstream } : {}) });
    }
  }
  return { hosts, apps: apps.slice(0, MAX_APPS) };
}

/**
 * The detector the agent runs each cycle. detect(readings): null when nothing is due (send nothing), else the report.
 * @param {{now?: () => number, get?: typeof probeGet, lookup?: (h: string) => Promise<string|null>, own?: () => Set<string>, fetchImpl?: typeof fetch}} [o]
 */
export function createPoolAppDetector(o = {}) {
  const now = o.now ?? Date.now;
  const lookup = o.lookup ?? (async (h) => { try { return (await dns.lookup(h, { family: 4 })).address; } catch { return null; } });
  const own = o.own ?? (() => ownAddresses());
  /** host → {at, found} */
  const cache = new Map();
  async function resolvePrivate(h) {
    if (net.isIP(h) === 4) return isPrivateIPv4(h) ? h : null;
    if (net.isIP(h)) return null; // IPv6: not probed
    const ip = await lookup(h);
    return ip && isPrivateIPv4(ip) ? ip : null;
  }
  return {
    async detect(readings) {
      const t = now();
      const hosts = [];
      for (const h of minerPoolHosts(readings)) {
        if (hosts.length >= MAX_DETECT_HOSTS) break;
        if (await resolvePrivate(h)) hosts.push(h);
      }
      const due = hosts.filter((h) => !cache.has(h) || t - cache.get(h).at >= DETECT_EVERY_MS);
      if (!due.length) return null;
      const ownSet = own();
      for (const h of due) {
        const ip = await resolvePrivate(h);
        const found = ip ? await detectHost(ip, { get: o.get ?? probeGet, own: ownSet, fetchImpl: o.fetchImpl }) : [];
        cache.set(h, { at: t, found });
      }
      for (const h of [...cache.keys()]) if (!hosts.includes(h)) cache.delete(h);
      return toReport(hosts.map((h) => ({ host: h, found: cache.get(h)?.found ?? [] })));
    },
    reset() { cache.clear(); },
  };
}
