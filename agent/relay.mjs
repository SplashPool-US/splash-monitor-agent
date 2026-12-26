// LAN relay (agent 1.9+, operator only, optional): the Monitor server's poller reads the operator's own pool
// apps (Splash, Splash testnet, the DATUM gateway, AxeDGB's UI and Miningcore). When the server runs off the
// LAN, the agent reads them instead and sends the results with its post.
//
// Read-only and fixed: GET only, no redirects, only the sources configured on the agent (LAN/loopback URLs),
// only the paths in RELAY_PATHS. The server says which of those paths it wants (relayWant in the ingest reply,
// e.g. which addresses to ask the pool about); a path outside the allowlist is never fetched, whatever the
// server asks. Responses are cut down to the fields the server reads (PROJECT), so nothing else leaves the LAN.
// The same allowlist and projections are checked again by the server on the way in.
import { isLanUrl } from './netsource.mjs';

export const RELAY_SOURCES = Object.freeze(['splash', 'testnet', 'datum', 'axedgb-ui', 'axedgb-mc']);
const ADDR = '[A-Za-z0-9]{14,90}';
const ALGO = '(?:sha256|scrypt)';
const POOL_PATHS = [new RegExp(`^/api/client/${ADDR}$`), /^\/api\/site\/blocks$/];
export const RELAY_PATHS = Object.freeze({
  splash: POOL_PATHS,
  testnet: POOL_PATHS,
  datum: [/^\/stats\.json$/],
  'axedgb-ui': [/^\/api\/about$/, new RegExp(`^/api/pool/miners\\?algo=${ALGO}$`), new RegExp(`^/api/blocks\\?algo=${ALGO}$`)],
  'axedgb-mc': [/^\/api\/pools$/, new RegExp(`^/api/pools/dgb-${ALGO}-1/miners/${ADDR}$`)],
});
export const MAX_RELAY_WANTS = 40;
/** Per projected body, and for all of one post's relay entries together. */
export const MAX_RELAY_BODY_BYTES = 32 * 1024;
export const MAX_RELAY_TOTAL_BYTES = 96 * 1024;
const MAX_RAW_BYTES = 2 * 1024 * 1024;
const TIMEOUT_MS = 8000;
const ERRORS = ['refused', 'timeout', 'dns', 'error', 'not-json', 'too-large', 'not-found'];

export const relayPathOk = (src, path) => RELAY_SOURCES.includes(src) && typeof path === 'string' && path.length <= 200 && RELAY_PATHS[src].some((re) => re.test(path));

const str = (v, max = 200) => (typeof v === 'string' && v.length <= max ? v : undefined);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const bool = (v) => (typeof v === 'boolean' ? v : undefined);
const arr = (v, max) => (Array.isArray(v) ? v.slice(0, max) : []);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
/** Drop undefined fields (JSON would anyway; keeps the objects small and comparable in tests). */
const pick = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const numOrStr = (v) => num(v) ?? str(v, 40);

/**
 * Keep only what the server's parsers read (src/core/pool.mjs, sources.mjs, xbt.mjs, netsource parseDatumNetwork).
 * Returns undefined for a body of the wrong shape.
 */
export const PROJECT = {
  '/api/client/': (j) => ({ workers: arr(obj(j).workers, 500).filter((w) => w && typeof w === 'object')
    .map((w) => pick({ name: str(w.name, 128), hashRate: numOrStr(w.hashRate), lastSeen: str(w.lastSeen, 40) })) }),
  '/api/site/blocks': (j) => (Array.isArray(j) ? arr(j, 200).filter((b) => b && typeof b === 'object')
    .map((b) => pick({ height: numOrStr(b.height), hash: str(b.hash, 64), foundAt: str(b.foundAt, 40), finder: str(b.finder, 100), worker: str(b.worker, 128), status: str(b.status, 20) })) : undefined),
  '/stats.json': (j) => {
    const d = obj(j); const node = obj(d.node); const rabid = obj(d.rabid);
    return pick({
      status: str(d.status, 100), version: str(d.version, 64),
      node: pick({ synced: bool(node.synced), blocks: num(node.blocks), headers: num(node.headers), difficulty: num(node.difficulty),
        reachable: bool(node.reachable), syncing: bool(node.syncing) }), // 1.15+: reachable and syncing are kept
      job: pick({ difficulty: num(obj(d.job).difficulty), height: num(obj(d.job).height) }),
      network: pick({ difficulty: num(obj(d.network).difficulty), height: num(obj(d.network).height), peers: num(obj(d.network).peers) }),
      rabid: pick({ payee: str(rabid.payee, 100), mode_selected: str(rabid.mode_selected, 20) }),
      clients: arr(d.clients, 200).filter((c) => c && typeof c === 'object').map((c) => pick({ username: str(c.username, 64), hashrate_ths: num(c.hashrate_ths),
        last_accepted_seconds: num(c.last_accepted_seconds), accepted_count: num(c.accepted_count), rejected_count: num(c.rejected_count), remote: str(c.remote, 64) })),
      miner_info: { blocks: arr(obj(d.miner_info).blocks, 200).filter((b) => b && typeof b === 'object')
        .map((b) => pick({ hash: str(b.hash, 64), height: num(b.height), at: num(b.at), worker: str(b.worker, 64),
          accepted: bool(b.accepted), reason: str(b.reason, 80), via_pool: bool(b.via_pool), confirmations: num(b.confirmations) })) }, // 1.15+: what happened to the block
    });
  },
  '/api/about': () => ({}),
  '/api/pool/miners': (j) => ({ miners: arr(obj(j).miners, 500).filter((m) => m && typeof m === 'object')
    .map((m) => pick({ miner: str(m.miner, 100), worker: str(m.worker, 128), hashrate_hs_live_10m: numOrStr(m.hashrate_hs_live_10m), hashrate_hs: numOrStr(m.hashrate_hs), lastShare: numOrStr(m.lastShare) })) }),
  '/api/blocks': (j) => ({ events: arr(obj(j).events, 200).filter((e) => e && typeof e === 'object')
    .map((e) => pick({ hash: str(e.hash, 64), height: numOrStr(e.height), t: numOrStr(e.t), algo: str(e.algo, 10), explorer_block: str(e.explorer_block, 300), status: num(e.status) })) }), // 1.15+: the app's block status
  '/api/pools': (j) => ({ pools: arr(obj(j).pools, 50).filter((p) => p && typeof p === 'object').map((p) => pick({ id: str(p.id, 64) })) }),
  'miners/': (j) => {
    const w = obj(obj(obj(j).performance).workers);
    return { performance: { workers: Object.fromEntries(Object.entries(w).slice(0, 200).filter(([k]) => k.length <= 128).map(([k, v]) => [k, pick({ hashrate: num(obj(v).hashrate) })])) } };
  },
};
/** The projection for a path (allowlisted paths only). */
export function projectionFor(path) {
  const p = String(path).split('?')[0];
  if (p.startsWith('/api/client/')) return PROJECT['/api/client/'];
  if (p.startsWith('/api/pools/')) return PROJECT['miners/'];
  return PROJECT[p] ?? null;
}
/** AxeDGB's UI identifies itself by this Server header (the only header relayed, for /api/about). */
export const AXEDGB_SERVER_RE = /^willitmod-dev-dgb\/[\w.+\-/ ()]{0,80}$/i; // e.g. "willitmod-dev-dgb/0.9.182 Python/3.11.17"

/** One GET, cut down to the allowlisted fields. {src, path, status, body?, server?} | {src, path, status: 0, error}. */
export async function relayGet(base, src, path, { fetchImpl = fetch, timeoutMs = TIMEOUT_MS } = {}) {
  if (!relayPathOk(src, path) || !isLanUrl(base)) return { src, path, status: 0, error: 'error' };
  let res;
  try {
    res = await fetchImpl(`${base.replace(/\/$/, '')}${path}`, { method: 'GET', signal: AbortSignal.timeout(timeoutMs), headers: { accept: 'application/json' }, redirect: 'error' });
  } catch (e) {
    const c = e?.cause?.code ?? e?.code;
    return { src, path, status: 0, error: c === 'ECONNREFUSED' ? 'refused' : c === 'ENOTFOUND' || c === 'EAI_AGAIN' ? 'dns' : e?.name === 'TimeoutError' ? 'timeout' : 'error' };
  }
  const out = { src, path, status: res.status };
  if (path === '/api/about') { const s = res.headers?.get?.('server') || ''; if (AXEDGB_SERVER_RE.test(s)) out.server = s; }
  if (!res.ok) { try { await res.body?.cancel?.(); } catch { /* ignore */ } return out; }
  let text;
  try { text = await res.text(); } catch { return { src, path, status: 0, error: 'error' }; }
  if (text.length > MAX_RAW_BYTES) return { src, path, status: 0, error: 'too-large' };
  let json;
  try { json = JSON.parse(text); } catch { return { src, path, status: 0, error: 'not-json' }; }
  const body = projectionFor(path)?.(json);
  if (body === undefined) return { src, path, status: 0, error: 'not-json' };
  if (JSON.stringify(body).length > MAX_RELAY_BODY_BYTES) return { src, path, status: 0, error: 'too-large' };
  out.body = body;
  return out;
}

/** The wants from an ingest reply that this agent can serve: allowlisted and for a configured source. */
export function acceptWants(list, configured) {
  const out = [];
  const seen = new Set();
  for (const w of Array.isArray(list) ? list.slice(0, MAX_RELAY_WANTS) : []) {
    if (!w || !configured.has(w.src) || !relayPathOk(w.src, w.path)) continue;
    const k = `${w.src}${w.path}`;
    if (!seen.has(k)) { seen.add(k); out.push({ src: w.src, path: w.path }); }
  }
  return out;
}

/** Is `base` AxeDGB's Miningcore (GET /api/pools lists dgb-sha256-1 / dgb-scrypt-1)? */
export async function isAxeDgbMiningcore(base, fetchImpl = fetch) {
  const r = await relayGet(base, 'axedgb-mc', '/api/pools', { fetchImpl, timeoutMs: 1500 });
  return !!r.body?.pools?.some((p) => p.id === 'dgb-sha256-1' || p.id === 'dgb-scrypt-1');
}
/** Miningcore (port 4000) on the AxeDGB UI's /24 (Docker gives each container its own address). */
export async function findAxeDgbMiningcore(uiBase, { fetchImpl = fetch, port = 4000 } = {}) {
  if (!isLanUrl(uiBase)) return null;
  const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(new URL(uiBase).hostname);
  if (!m) return null;
  const ips = Array.from({ length: 254 }, (_, i) => `${m[1]}.${i + 1}`);
  for (let i = 0; i < ips.length; i += 32) {
    const hits = await Promise.all(ips.slice(i, i + 32).map(async (ip) => ((await isAxeDgbMiningcore(`http://${ip}:${port}`, fetchImpl)) ? ip : null)));
    const ip = hits.find(Boolean);
    if (ip) return `http://${ip}:${port}`;
  }
  return null;
}

/**
 * The agent's relay: the bases it may read (splash, testnet, datum: fixed URLs; AxeDGB: found by identity via
 * resolveAxeUi, Miningcore found next to it). setWants() with the server's list, run() each cycle.
 * @param {{splash?: string|null, testnet?: string|null, datum?: string|null, axedgb?: boolean}} cfg
 */
export function createRelay(cfg, { fetchImpl = fetch, resolveAxeUi = async () => null, now = () => Date.now(), log = () => {}, searchEveryMs = 30 * 60 * 1000 } = {}) {
  const fixed = { splash: cfg.splash, testnet: cfg.testnet, datum: cfg.datum };
  const configured = new Set(Object.entries(fixed).filter(([, u]) => u && isLanUrl(u)).map(([k]) => k));
  if (cfg.axedgb) { configured.add('axedgb-ui'); configured.add('axedgb-mc'); }
  let wants = [];
  let mc = null; let mcCheckedAt = -Infinity; let mcSearchAt = -Infinity;
  async function resolveMc(ui) {
    const t = now();
    if (mc && t - mcCheckedAt < searchEveryMs) return mc;
    if (mc && await isAxeDgbMiningcore(mc, fetchImpl)) { mcCheckedAt = t; return mc; }
    if (!ui || t - mcSearchAt < searchEveryMs) { mc = null; return null; }
    mcSearchAt = t;
    const found = await findAxeDgbMiningcore(ui, { fetchImpl });
    if (found && found !== mc) log(`relay: AxeDGB Miningcore at ${found}`);
    mc = found; mcCheckedAt = t;
    return mc;
  }
  return {
    configured,
    setWants(list) { wants = acceptWants(list, configured); },
    wants: () => wants,
    /** Fetch every wanted path once; entries within MAX_RELAY_TOTAL_BYTES. */
    async run() {
      if (!wants.length) return [];
      const needAxe = wants.some((w) => w.src.startsWith('axedgb-'));
      const ui = needAxe ? await resolveAxeUi() : null;
      const mcBase = wants.some((w) => w.src === 'axedgb-mc') ? await resolveMc(ui) : null;
      const base = { ...fixed, 'axedgb-ui': ui, 'axedgb-mc': mcBase };
      const out = [];
      let total = 0;
      for (const w of wants) {
        const e = base[w.src] ? await relayGet(base[w.src], w.src, w.path, { fetchImpl }) : { src: w.src, path: w.path, status: 0, error: 'not-found' };
        const size = JSON.stringify(e).length;
        if (total + size > MAX_RELAY_TOTAL_BYTES) { out.push({ src: w.src, path: w.path, status: 0, error: 'too-large' }); continue; }
        total += size;
        out.push(e);
      }
      return out;
    },
  };
}

export { ERRORS as RELAY_ERRORS };
