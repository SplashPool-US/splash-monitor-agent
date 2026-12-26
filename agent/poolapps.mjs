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
//   - Splash Proxy health (1.13+): a proxy found above has its status page read again every cycle; what goes to Monitor
//     is its state (pool connection up or down, since when, last drop, uptime) and, for each miner connected through
//     it (at most MAX_PROXY_MINERS), the worker name, local IP, hashrate and accepted/rejected shares: what Monitor
//     already reads from the miners themselves. Never payout addresses (the proxy removes them; readProxyLive keeps
//     only the fields above).
//   - Node state (1.15+): a DATUM gateway (Rabid's build), AxeDGB or the ckpool-type BCH app found above has its own
//     status page read again every cycle (NODE_PAGES: one or two GETs, no login, nothing sent to the node itself).
//     What goes to Monitor is whether the app's node answers, is syncing or behind, how many peers it has, whether
//     a block template is ready, and for the blocks the app says it found: hash, height, time, worker name and what
//     happened to the block (accepted or not, with the app's short reason). Nothing else of the page is kept.
//   - Umbrel's inner network (1.15+): AxeDGB and the BCH app publish their status page only on Umbrel's own Docker
//     network. When a miner points at one of their stratum ports on THIS machine (or the agent itself runs on that
//     network), the agent looks for the page there: GET /api/about on port 3000 of the addresses of INNER_NET, matched
//     by the Server header only. An agent on another box never looks there.
// No dependencies.
import os from 'node:os';
import dns from 'node:dns/promises';
import net from 'node:net';

export const DETECT_EVERY_MS = 30 * 60 * 1000;
export const DETECT_TIMEOUT_MS = 3000;
export const MAX_DETECT_HOSTS = 8;
/** Past this, the hosts still to probe wait for the next cycle, so slow ones can't hold up the miners' readings. */
export const DETECT_BUDGET_MS = 30 * 1000;
export const MAX_DETECT_BYTES = 64 * 1024;
export const MAX_APPS = 20;
export const MAX_PROXIES = 4;
export const MAX_PROXY_MINERS = 32;
/** Node state (1.15+): the apps whose status page shows their node, at most this many per report. */
export const MAX_NODES = 6;
/** A status page read for node state may be larger than a detection probe (DATUM's lists every client). */
export const MAX_NODE_PAGE_BYTES = 512 * 1024;
/** Found blocks sent per app. */
export const MAX_NODE_BLOCKS = 25;
/** Umbrel's Docker network: where AxeDGB's and the BCH app's status pages live (port 3000). */
export const INNER_NET = '10.21.0';
export const INNER_PORT = 3000;
/**
 * AxeDGB and the BCH app show when they last reached their node ("lastSeen"); a reading older than this, by the
 * page's own clock, means the node isn't answering. (They serve a reading a few seconds old as "cached": normal.)
 */
export const NODE_READING_MAX_AGE_S = 120;

/**
 * The fixed probe list: [port, path]. Each app's check runs on the replies of its own probes only.
 *   3334 /api/site/poolstats  Splash Pool (mainnet API), tells Splash apart from stock Public Pool
 *   3338 /api/site/poolstats  Splash Pool testnet API
 *   3334 /api/info            Public Pool (stock: stratum 3333, API 3334)
 *   2019 /api/info            Public Pool, Umbrel app (stratum 2018; the app's /api is open without Umbrel's login)
 *   7152 /stats.json          DATUM gateway (its dashboard)
 *   3000 /api/about           AxeDGB (its UI, identified by its Server header)
 *        (the same reply)     the ckpool-type BCH app (1.15+; same maker, same page, identified by its Server header)
 *        (the same reply)     FracAttack, Fractal Bitcoin (same maker, same page, its own Server header)
 *   34256 /status             Splash Proxy 0.2+ (its own status page: app, version, role, upstream pool)
 *   34346 /status             Splash LAN relay 1.1+, SV2 instance (listen port 3346 + 31000)
 *   34347 /status             Splash LAN relay 1.1+, SV1 instance (listen port 3347 + 31000)
 */
export const PROBES = Object.freeze([
  Object.freeze({ id: 'splash', port: 3334, path: '/api/site/poolstats' }),
  Object.freeze({ id: 'splash-testnet', port: 3338, path: '/api/site/poolstats' }),
  Object.freeze({ id: 'public-pool', port: 3334, path: '/api/info' }),
  Object.freeze({ id: 'public-pool-umbrel', port: 2019, path: '/api/info' }),
  Object.freeze({ id: 'datum', port: 7152, path: '/stats.json' }),
  Object.freeze({ id: 'axedgb', port: 3000, path: '/api/about' }),
  Object.freeze({ id: 'splash-proxy', port: 34256, path: '/status' }),
  Object.freeze({ id: 'splash-relay-sv2', port: 34346, path: '/status' }),
  Object.freeze({ id: 'splash-relay-sv1', port: 34347, path: '/status' }),
]);

/** App types the agent can report, their role (Monitor's node types) and the stratum ports each one serves. */
export const APPS = Object.freeze({
  splash: { role: 'pool', ports: [3333, 3336] },
  'splash-testnet': { role: 'pool', ports: [3335, 3337] },
  'public-pool': { role: 'solo_pool', ports: [3333] },
  'public-pool-umbrel': { role: 'solo_pool', ports: [2018], type: 'public-pool' },
  datum: { role: 'gateway', ports: [23334] },
  axedgb: { role: 'solo_pool', ports: [5678, 5679] },
  'ckpool-bch': { role: 'solo_pool', ports: [4567] }, // the Umbrel app's published stratum port
  fracattack: { role: 'solo_pool', ports: [7891] }, // Fractal Bitcoin, the same maker
  'splash-proxy': { role: 'proxy', ports: [34255] },
  'splash-relay': { role: 'proxy', ports: [] }, // the port it listens on, from its status page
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
  if (id === 'splash-relay-sv2' || id === 'splash-relay-sv1') {
    if (!isObj(j) || j.app !== 'Splash LAN relay' || j.role !== 'relay' || !isObj(j.listen)) return null;
    const port = j.listen.port;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { app: 'splash-relay', version: cleanVersion(j.version), upstream: cleanUpstream(j.upstream), ports: [port] };
  }
  if (id === 'axedgb') {
    const m = /^willitmod-dev-dgb\/(\S+)/i.exec(String(reply.server ?? ''));
    return m ? { app: 'axedgb', version: cleanVersion(m[1]) } : null;
  }
  if (id === 'ckpool-bch') {
    const m = /^willitmod-dev-bch\/(\S+)/i.exec(String(reply.server ?? ''));
    return m ? { app: 'ckpool-bch', version: cleanVersion(m[1]) } : null;
  }
  if (id === 'fracattack') {
    const m = /^fracattack-app\/(\S+)/i.exec(String(reply.server ?? ''));
    return m ? { app: 'fracattack', version: cleanVersion(m[1]) } : null;
  }
  return null;
}

/** The apps whose status page shows their node, and the pages read each cycle (GET only). */
export const NODE_PAGES = Object.freeze({
  datum: Object.freeze({ port: 7152, node: '/stats.json', blocks: [] }), // its found blocks are on the same page
  axedgb: Object.freeze({ port: INNER_PORT, node: '/api/node', blocks: ['/api/blocks?algo=sha256', '/api/blocks?algo=scrypt'] }),
  'ckpool-bch': Object.freeze({ port: INNER_PORT, node: '/api/node', blocks: ['/api/blocks'] }),
  fracattack: Object.freeze({ port: INNER_PORT, node: '/api/node', blocks: ['/api/blocks'] }),
});
/** Apps looked for on Umbrel's inner network, by the stratum ports a miner would point at. */
export const INNER_APPS = Object.freeze({ axedgb: [5678, 5679], 'ckpool-bch': [4567], fracattack: [7891] });

const bool = (x) => (typeof x === 'boolean' ? x : null);
const HASH_RE = /^[0-9a-f]{64}$/i;
const cleanReason = (r) => (typeof r === 'string' && r.trim() ? r.trim().replace(/[^\x20-\x7e]/g, '').slice(0, 80) : null);
const cleanWorker = (w) => (typeof w === 'string' && w.trim() ? w.trim().slice(0, 64) : null);

/**
 * What a status page says about its node (pure). null: not a page of that app. Otherwise the plain facts; Monitor's
 * server decides what they mean (src/core/nodeStatus.mjs).
 *   answering: the app reached its node just now. DATUM says so itself ("reachable"). The other two show when they
 *   last reached it ("lastSeen"): answering while that is at most NODE_READING_MAX_AGE_S old by the page's own clock
 *   (pageTime: the reply's Date header, epoch seconds), and the page carries no error and has a block height.
 * @returns {{answering: boolean, syncing: boolean|null, blocks: number|null, headers: number|null, peers: number|null, templateReady: boolean|null}|null}
 */
export function readNodeFacts(app, j, pageTime = null) {
  if (!isObj(j)) return null;
  if (app === 'datum') {
    const n = j.node;
    if (!isObj(n)) return null;
    const reachable = bool(n.reachable);
    return {
      answering: reachable ?? (count(n.blocks) != null), // a gateway without the field: answering when it shows a height
      syncing: bool(n.syncing) ?? bool(n.initial_block_download) ?? (bool(n.synced) === false ? true : bool(n.synced) === true ? false : null),
      blocks: count(n.blocks), headers: count(n.headers),
      peers: count(isObj(j.network) ? j.network.peers : null), templateReady: null,
    };
  }
  if (app === 'axedgb' || app === 'ckpool-bch' || app === 'fracattack') {
    const seen = epoch(j.lastSeen);
    const old = seen != null && pageTime != null && pageTime - seen > NODE_READING_MAX_AGE_S;
    // FracAttack also puts passing notes in `error` ("RPC refresh min-interval", one slow answer): the time its node last
    // answered decides there, and `error` only when the page doesn't tell that time.
    const said = typeof j.error === 'string' || typeof j.nodeError === 'string';
    const failed = (app === 'fracattack' && seen != null ? false : said) || count(j.blocks) == null || old;
    return {
      answering: !failed,
      syncing: bool(j.initialblockdownload),
      blocks: count(j.blocks), headers: count(j.headers),
      peers: count(j.connections), templateReady: app === 'ckpool-bch' ? bool(j.template_ready) : null,
    };
  }
  return null;
}

/**
 * The blocks an app says it found, with what happened to each (pure). At most MAX_NODE_BLOCKS, newest first.
 *   DATUM: accepted true / false / null (not known yet), reason: the gateway's own short text, viaPool (the pool
 *   confirmed it and sent it out), confirmations (below 0: replaced in the chain).
 *   AxeDGB, the BCH app: status, the app's own number (1: on the chain).
 * @returns {{hash: string, height: number|null, at: number|null, worker?: string|null, algo?: string|null, accepted?: boolean|null, reason?: string|null, status?: number|null}[]}
 */
export function readNodeBlocks(app, j) {
  if (!isObj(j)) return [];
  const out = [];
  if (app === 'datum') {
    for (const b of Array.isArray(j.miner_info?.blocks) ? j.miner_info.blocks : []) {
      if (!isObj(b) || !HASH_RE.test(String(b.hash ?? ''))) continue;
      out.push({ hash: b.hash.toLowerCase(), height: count(b.height), at: epoch(b.at), worker: cleanWorker(b.worker), accepted: bool(b.accepted), reason: cleanReason(b.reason),
        viaPool: bool(b.via_pool), confirmations: Number.isInteger(b.confirmations) ? b.confirmations : null });
    }
  } else {
    for (const e of Array.isArray(j.events) ? j.events : []) {
      if (!isObj(e) || !HASH_RE.test(String(e.hash ?? ''))) continue;
      out.push({ hash: e.hash.toLowerCase(), height: count(e.height), at: epoch(e.t), algo: typeof e.algo === 'string' && /^[a-z0-9]{1,10}$/.test(e.algo) ? e.algo : null, status: count(e.status) });
    }
  }
  return out.sort((a, b) => (b.at ?? 0) - (a.at ?? 0)).slice(0, MAX_NODE_BLOCKS);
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

/** Every pool of a reading but the one in use: its fallback, and the pools of its other pool groups (LuxOS). */
const otherPools = (r) => [...(Array.isArray(r.pools) ? r.pools : []), ...(Array.isArray(r.poolList) ? r.poolList : [])];

/** The pool hosts the miners point at (primary, fallback and other pool groups, from their own settings), deduplicated, as written. */
export function minerPoolHosts(readings) {
  const out = new Set();
  for (const r of Array.isArray(readings) ? readings : []) {
    if (!r || r.ok === false) continue;
    const hs = [r.stratumHost, ...otherPools(r).map((p) => p?.host)];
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
export async function probeGet(host, port, path, { fetchImpl = fetch, timeoutMs = DETECT_TIMEOUT_MS, maxBytes = MAX_DETECT_BYTES } = {}) {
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
        if (n > maxBytes) { await reader.cancel().catch(() => {}); text = ''; break; }
        text += dec.decode(value, { stream: true });
      }
    } else {
      text = (await res.text()).slice(0, maxBytes);
    }
  } catch { text = ''; }
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  const date = Date.parse(res.headers?.get?.('date') ?? '');
  return { status: res.status, server: res.headers?.get?.('server') ?? null, json, date: Number.isFinite(date) ? Math.round(date / 1000) : null };
}

/**
 * Probe one host: every probe once (on the host, and on loopback too when the host is this machine).
 * @returns {Promise<{app: string, version: string|null}[]>} the apps found on it (one per app type)
 */
/** Apps recognised from another probe's reply (same port and path). */
const SAME_PAGE = Object.freeze({ axedgb: ['ckpool-bch', 'fracattack'] });

export async function detectHost(host, { get = probeGet, own = ownAddresses(), fetchImpl } = {}) {
  const addrs = own.has(host) && host !== '127.0.0.1' ? [host, '127.0.0.1'] : [host];
  const found = new Map();
  for (const p of PROBES) {
    if (found.has(p.id)) continue;
    // Public Pool's /api/info also answers on Splash (a Public Pool fork): only count it when Splash didn't answer.
    if (p.id === 'public-pool' && found.has('splash')) continue;
    for (const a of addrs) {
      const reply = await get(a, p.port, p.path, { fetchImpl });
      const m = matchProbe(p.id, reply);
      if (m) { found.set(p.id, { ...m, at: a }); break; } // at: where its status page answered (kept here, never sent)
      // The same page, another app: no second request.
      for (const id of SAME_PAGE[p.id] ?? []) { const x = found.has(id) ? null : matchProbe(id, reply); if (x) found.set(id, { ...x, at: a }); }
    }
  }
  return [...found.values()];
}

/**
 * Umbrel's inner network: AxeDGB's and the BCH app's status pages (port 3000) by their Server header. One GET of
 * /api/about per address of INNER_NET, 32 at a time, 1.5 s each.
 * @param {string[]} wanted app ids still to find ('axedgb', 'ckpool-bch')
 * @returns {Promise<{app: string, version: string|null, at: string}[]>}
 */
export async function searchInner(wanted, { get = probeGet, fetchImpl } = {}) {
  const left = new Set(wanted);
  const out = [];
  const ips = Array.from({ length: 253 }, (_, i) => `${INNER_NET}.${i + 2}`);
  for (let i = 0; i < ips.length && left.size; i += 32) {
    const replies = await Promise.all(ips.slice(i, i + 32).map(async (ip) => [ip, await get(ip, INNER_PORT, '/api/about', { fetchImpl, timeoutMs: 1500 })]));
    for (const [ip, reply] of replies) {
      for (const id of [...left]) {
        const m = matchProbe(id, reply);
        if (m) { out.push({ ...m, at: ip }); left.delete(id); }
      }
    }
  }
  return out;
}
/** Does this machine sit on Umbrel's inner network (the Umbrel app's own container, or the Umbrel itself)? */
export const onInnerNet = (own) => [...own].some((a) => a.startsWith(`${INNER_NET.split('.').slice(0, 2).join('.')}.`));
/** The inner apps a miner points at on this host: by stratum port, from the miners' own settings. */
export function innerAppsWanted(readings, hostNames) {
  const ports = new Set();
  for (const r of Array.isArray(readings) ? readings : []) {
    if (!r || r.ok === false) continue;
    for (const p of [{ host: r.stratumHost, port: r.stratumPort }, ...otherPools(r)]) {
      if (p && hostNames.has(cleanHost(p.host)) && Number.isInteger(Number(p.port))) ports.add(Number(p.port));
    }
  }
  return Object.entries(INNER_APPS).filter(([, list]) => list.some((x) => ports.has(x))).map(([id]) => id);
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
      for (const port of f.ports ?? a.ports) apps.push({ host, port, type: a.type ?? f.app, version: f.version, role: a.role, ...(f.upstream ? { upstream: f.upstream } : {}) });
      // (f.at, where the status page answered, stays in the agent.)
    }
  }
  return { hosts, apps: apps.slice(0, MAX_APPS) };
}

const finite = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);
const count = (x) => (Number.isInteger(x) && x >= 0 ? x : null);
const epoch = (x) => (Number.isInteger(x) && x > 1_500_000_000 && x < 10_000_000_000 ? x : null);
const IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * The part of a Splash Proxy 0.3+ status page Monitor gets (pure): null when the page has no live part (0.2).
 * Kept: the pool connection's state and times, the proxy's uptime and hashrate, and per miner (at most
 * MAX_PROXY_MINERS) the worker name, local IP, hashrate and accepted/rejected shares. Everything else is dropped.
 */
export function readProxyLive(j) {
  const l = isObj(j) ? j.live : null;
  if (!isObj(l) || typeof l.up !== 'boolean') return null;
  const out = { up: l.up, at: epoch(l.at), lastDrop: epoch(l.last_drop), downSince: l.up ? null : epoch(l.down_since) };
  if (!l.up) return out;
  const g = isObj(l.global) ? l.global : {};
  out.uptimeSecs = count(g.uptime_secs);
  out.hashrate = finite(g.sv1_clients?.total_hashrate);
  out.totalMiners = count(g.sv1_clients?.total_clients);
  const shares = new Map();
  for (const c of Array.isArray(l.channels?.extended_channels) ? l.channels.extended_channels : []) {
    if (isObj(c) && Number.isInteger(c.channel_id)) shares.set(c.channel_id, { accepted: count(c.shares_acknowledged), rejected: count(c.shares_rejected) });
  }
  out.miners = [];
  for (const c of Array.isArray(l.clients?.items) ? l.clients.items : []) {
    if (out.miners.length >= MAX_PROXY_MINERS) break;
    if (!isObj(c)) continue;
    const worker = typeof c.sv1_worker_name === 'string' ? c.sv1_worker_name.trim().slice(0, 64) : '';
    const ip = typeof c.connection_ip === 'string' && IP_RE.test(c.connection_ip) && isPrivateIPv4(c.connection_ip) ? c.connection_ip : null;
    const sh = shares.get(c.channel_id) ?? { accepted: null, rejected: null };
    out.miners.push({ worker: worker || null, ip, hashrate: finite(c.hashrate), ...sh });
  }
  return out;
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
      const started = performance.now();
      for (const h of due) {
        if (performance.now() - started > (o.budgetMs ?? DETECT_BUDGET_MS)) return null; // the rest next cycle, then the report
        const ip = await resolvePrivate(h);
        const found = ip ? await detectHost(ip, { get: o.get ?? probeGet, own: ownSet, fetchImpl: o.fetchImpl }) : [];
        // AxeDGB and the BCH app on an Umbrel: their page is on Umbrel's inner network only. Looked for there when a
        // miner points at one of their stratum ports on this machine, or this agent runs on that network itself.
        if (ip && (ownSet.has(ip) || onInnerNet(ownSet))) {
          const wanted = innerAppsWanted(readings, new Set([h, ip])).filter((id) => !found.some((f) => f.app === id));
          if (wanted.length) found.push(...await searchInner(wanted, { get: o.get ?? probeGet, fetchImpl: o.fetchImpl }));
        }
        cache.set(h, { at: t, found });
      }
      for (const h of [...cache.keys()]) if (!hosts.includes(h)) cache.delete(h);
      return toReport(hosts.map((h) => ({ host: h, found: cache.get(h)?.found ?? [] })));
    },
    /**
     * Splash Proxy health, every cycle (1.13+): each proxy found by detect() has its status page read again.
     * [{host, port, reachable, version, live}] (live: readProxyLive, null for a 0.2 proxy), or [] when none.
     */
    async proxies() {
      const out = [];
      for (const [h, e] of cache) {
        const p = (e.found ?? []).find((f) => f.app === 'splash-proxy');
        if (!p || out.length >= MAX_PROXIES) continue;
        const ip = await resolvePrivate(h);
        const reply = ip ? await (o.get ?? probeGet)(ip, 34256, '/status', { fetchImpl: o.fetchImpl }) : null;
        const ok = matchProbe('splash-proxy', reply);
        out.push({ host: h, port: APPS['splash-proxy'].ports[0], reachable: !!ok, version: ok?.version ?? p.version ?? null, live: ok ? readProxyLive(reply.json) : null });
      }
      return out;
    },
    /**
     * Node state, every cycle (1.15+): each DATUM gateway, AxeDGB or BCH app found by detect() has its status page
     * read again. [{host, port, type, reachable, node, blocks}]: reachable: the page answered; node: readNodeFacts
     * (null when the page didn't answer or isn't that app's); blocks: readNodeBlocks. [] when there is none.
     */
    async nodes() {
      const out = [];
      const get = o.get ?? probeGet;
      for (const [h, e] of cache) {
        for (const f of e.found ?? []) {
          const pages = NODE_PAGES[f.app];
          if (!pages || !f.at || out.length >= MAX_NODES) continue;
          const opt = { fetchImpl: o.fetchImpl, maxBytes: MAX_NODE_PAGE_BYTES };
          const reply = await get(f.at, pages.port, pages.node, opt);
          const node = reply?.status === 200 ? readNodeFacts(f.app, reply.json, reply.date ?? Math.round(now() / 1000)) : null;
          let blocks = node && f.app === 'datum' ? readNodeBlocks('datum', reply.json) : [];
          if (node) for (const path of pages.blocks) {
            const r = await get(f.at, pages.port, path, opt);
            if (r?.status === 200) blocks.push(...readNodeBlocks(f.app, r.json));
          }
          blocks = blocks.sort((a, b) => (b.at ?? 0) - (a.at ?? 0)).slice(0, MAX_NODE_BLOCKS);
          out.push({ host: h, port: (f.ports ?? APPS[f.app].ports)[0], type: f.app, reachable: !!node, node, blocks });
        }
      }
      return out;
    },
    reset() { cache.clear(); },
  };
}
