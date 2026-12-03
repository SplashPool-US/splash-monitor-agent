// Network difficulty from the operator's own nodes, read-only: Bitcoin nodes over JSON-RPC (BTC mainnet,
// testnet4; only RPC_METHODS, loopback only, credentials read from the node's bitcoin.conf on each call and
// never stored, logged or sent), AxeDGB's UI (per-algo DGB) and the DATUM gateway (XBT), LAN/loopback only.
// Used by the server's poller when it runs next to the nodes, and by the agent to push the values to a
// server that doesn't (agent 1.7+, optional, NETDIFF_* env).
import fs from 'node:fs';

/** The only RPC methods ever sent. Both are plain reads. */
export const RPC_METHODS = Object.freeze(['getmininginfo', 'getblockchaininfo']);
const TIMEOUT_MS = 5000;

const num = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null);
const int = (v) => (Number.isSafeInteger(v) && v > 0 ? v : null);

/** rpcuser / rpcpassword from a bitcoin.conf (any section). Null if either is missing. */
export function readRpcConf(text) {
  let user = null; let password = null;
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const m = /^\s*(rpcuser|rpcpassword)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m || !m[2]) continue;
    if (m[1] === 'rpcuser' && user == null) user = m[2];
    if (m[1] === 'rpcpassword' && password == null) password = m[2];
  }
  return user && password ? { user, password } : null;
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/**
 * One read-only JSON-RPC call to a local node. Only RPC_METHODS, only loopback URLs. Credentials are
 * read from the node's own bitcoin.conf on each call and never stored, logged or put in an error.
 * @returns {Promise<{ok: true, result: any} | {ok: false, error: string}>}
 */
export async function rpcCall({ url, conf }, method, { fetchImpl = fetch, readFile = (f) => fs.readFileSync(f, 'utf8'), timeoutMs = TIMEOUT_MS } = {}) {
  if (!RPC_METHODS.includes(method)) return { ok: false, error: 'method not allowed' };
  let u;
  try { u = new URL(url); } catch { return { ok: false, error: 'bad RPC URL' }; }
  if (u.protocol !== 'http:' || !LOOPBACK.has(u.hostname) || u.username || u.password) return { ok: false, error: 'RPC URL must be http on loopback, without credentials' };
  let cred;
  try { cred = readRpcConf(readFile(conf)); } catch { return { ok: false, error: 'cannot read the node config' }; }
  if (!cred) return { ok: false, error: 'no rpcuser/rpcpassword in the node config' };
  try {
    const res = await fetchImpl(u.origin + '/', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Basic ${Buffer.from(`${cred.user}:${cred.password}`).toString('base64')}` },
      body: JSON.stringify({ jsonrpc: '1.0', id: 'splash-monitor', method, params: [] }),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    });
    if (res.status === 401 || res.status === 403) return { ok: false, error: `RPC refused (HTTP ${res.status})` };
    const j = await res.json().catch(() => null);
    if (!j || typeof j !== 'object') return { ok: false, error: `HTTP ${res.status}, not JSON` };
    if (j.error) return { ok: false, error: `RPC error ${String(j.error.code ?? '')}`.trim() };
    return { ok: true, result: j.result };
  } catch (e) {
    return { ok: false, error: `${e?.name || 'error'}` };
  }
}

/** getmininginfo → the block being mined: Core 29+ `next`, else the tip's difficulty and height + 1. */
export function parseMiningInfo(r) {
  if (!r || typeof r !== 'object') return null;
  const difficulty = num(r.next?.difficulty) ?? num(r.difficulty);
  const height = int(r.next?.height) ?? (int(r.blocks) ? r.blocks + 1 : null);
  return difficulty ? { difficulty, height } : null;
}

async function getJson(fetchImpl, url) {
  try {
    const res = await fetchImpl(url, { method: 'GET', signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: 'application/json' }, redirect: 'error' });
    if (!res.ok) return null;
    const j = await res.json();
    return j && typeof j === 'object' && !Array.isArray(j) ? j : null;
  } catch { return null; }
}

/** DGB per algo from AxeDGB's UI: /api/pool?algo= (the pool's current job), else /api/node (last block). */
export async function fetchAxeDgbNetwork(ui, algo, { fetchImpl = fetch } = {}) {
  const base = ui.replace(/\/$/, '');
  const p = await getJson(fetchImpl, `${base}/api/pool?algo=${algo}`);
  if (p && num(p.network_difficulty)) return { difficulty: p.network_difficulty, height: int(p.network_height), source: 'axedgb-pool' };
  const n = await getJson(fetchImpl, `${base}/api/node`);
  const d = num(n?.difficulties?.[algo === 'sha256' ? 'sha256d' : algo]);
  if (d) return { difficulty: d, height: int(n.blocks) ? n.blocks + 1 : null, source: 'axedgb-node' };
  return null;
}

/** XBT from a DATUM /stats.json body: the current job (the block being mined), else the network's tip. */
export function parseDatumNetwork(d) {
  const diff = num(d?.job?.difficulty) ?? num(d?.network?.difficulty) ?? num(d?.node?.difficulty);
  if (!diff) return null;
  const height = int(d?.job?.height) ?? (int(d?.network?.height) ? d.network.height + 1 : null);
  return { difficulty: diff, height };
}

/** True for http(s) URLs on loopback or a private IPv4 address: the only places these sources are read from. */
export function isLanUrl(url) {
  let u;
  try { u = new URL(url); } catch { return false; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password) return false;
  const h = u.hostname;
  if (LOOPBACK.has(h)) return true;
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (!m || m.slice(1).some((x) => Number(x) > 255)) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/**
 * Read every configured source; returns {key: {difficulty, height, source, at}} for the ones that answered.
 * datumUrl: read DATUM's /stats.json here (the agent); datumNetwork: already read (the poller).
 * @param {{btcRpc?: {url, conf}|null, tbtcRpc?: {url, conf}|null, axedgbUi?: string|null, datumNetwork?: {difficulty, height}|null, datumUrl?: string|null}} src
 */
export async function collectNetDiff(src, { fetchImpl = fetch, readFile, now = Date.now(), log = () => {} } = {}) {
  const out = {};
  for (const [key, rpc] of [['btc', src.btcRpc], ['tbtc', src.tbtcRpc]]) {
    if (!rpc) continue;
    const r = await rpcCall(rpc, 'getmininginfo', { fetchImpl, readFile });
    const v = r.ok ? parseMiningInfo(r.result) : null;
    if (v) out[key] = { ...v, source: 'node-rpc', at: now };
    else log(`netdiff ${key}: ${r.ok ? 'unexpected getmininginfo reply' : r.error}`);
  }
  if (src.axedgbUi && isLanUrl(src.axedgbUi)) {
    for (const algo of ['sha256', 'scrypt']) {
      const v = await fetchAxeDgbNetwork(src.axedgbUi, algo, { fetchImpl });
      if (v) out[`dgb-${algo}`] = { ...v, at: now };
      else log(`netdiff dgb-${algo}: AxeDGB at ${src.axedgbUi} did not answer`);
    }
  }
  let datum = src.datumNetwork ?? null;
  if (!datum && src.datumUrl && isLanUrl(src.datumUrl)) {
    datum = parseDatumNetwork(await getJson(fetchImpl, `${src.datumUrl.replace(/\/$/, '')}/stats.json`));
    if (!datum) log(`netdiff xbt: DATUM at ${src.datumUrl} did not answer`);
  }
  if (datum) out.xbt = { ...datum, source: 'datum', at: now };
  return out;
}


/** AxeDGB's UI answers GET /api/about with this Server header. */
const AXEDGB_SERVER = /^willitmod-dev-dgb\//i;
/** Umbrel's Docker network, scanned when NETDIFF_AXEDGB_URL is "auto". */
export const AXEDGB_AUTO_BASE = 'http://10.21.0.1:3000';
/** Is `base` AxeDGB's UI (not just anything answering there)? */
export async function isAxeDgbUi(base, fetchImpl = fetch) {
  try {
    const res = await fetchImpl(`${base}/api/about`, { method: 'GET', signal: AbortSignal.timeout(1500), headers: { accept: 'application/json' }, redirect: 'error' });
    return res.ok && AXEDGB_SERVER.test(res.headers?.get?.('server') || '');
  } catch { return false; }
}

/**
 * AxeDGB's UI after its container got a new address: the same port on the other hosts of the same private /24
 * (Docker reassigns addresses on restart). Returns the new base URL or null. Read-only GETs of /api/about.
 */
export async function findAxeDgbUi(base, { fetchImpl = fetch, includeBase = false } = {}) {
  if (!isLanUrl(base)) return null;
  const u = new URL(base);
  const m = /^(\d+\.\d+\.\d+)\.(\d+)$/.exec(u.hostname);
  if (!m) return null;
  const port = u.port || '80';
  const ips = Array.from({ length: 254 }, (_, i) => `${m[1]}.${i + 1}`).filter((ip) => includeBase || ip !== u.hostname);
  for (let i = 0; i < ips.length; i += 32) {
    const part = ips.slice(i, i + 32);
    const hits = await Promise.all(part.map(async (ip) => ((await isAxeDgbUi(`http://${ip}:${port}`, fetchImpl)) ? ip : null)));
    const ip = hits.find(Boolean);
    if (ip) return `http://${ip}:${port}`;
  }
  return null;
}
