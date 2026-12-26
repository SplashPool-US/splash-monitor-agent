// The agent's HTTP access to miners: GET http://<ip><path> for fixed paths only:
// /api/system/info (AxeOS); /v2/device/info, /v2/device/status, /v2/miner/status
// (Hammer BC04); /mcb/status (Goldshell model + firmware, no login); and GET / to
// recognise a vendor's web UI (the page itself is never returned). Read-only by
// construction: the method is a constant, any other path is refused before a
// request, redirects are never followed, and only private IPv4 addresses are
// contacted. The CGMiner API (TCP 4028) is in cgminer.mjs.
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import { looksLikeHammer } from './hammer.mjs';
import { vendorFromWeb, pageTitle } from './fingerprint.mjs';

export const INFO_PATH = '/api/system/info';
export const HAMMER_PATHS = ['/v2/device/info', '/v2/device/status', '/v2/miner/status'];
export const GOLDSHELL_STATUS_PATH = '/mcb/status';
/** Goldshell settings (GET, no login): only `algoname`, the algo it mines now (multi-algo firmware, e.g. KD5 2.2.6), is kept. */
export const GOLDSHELL_SETTING_PATH = '/mcb/setting';
export const READ_PATHS = [INFO_PATH, ...HAMMER_PATHS, GOLDSHELL_STATUS_PATH, GOLDSHELL_SETTING_PATH];
export const FINGERPRINT_PATH = '/';
const FINGERPRINT_BYTES = 64 * 1024;
export const MAX_BODY_BYTES = 256 * 1024;
export const MAX_SCAN_HOSTS = 1024;
const IFACE_SKIP = /^(lo|docker|br-|veth|virbr|tailscale|tun|tap|wg|zt|dind|umbrel|vmnet|vboxnet|cni|flannel|kube)/i;

export function ipToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n;
}
export const intToIp = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');

/** RFC 1918 only: 10/8, 172.16/12, 192.168/16. */
export function isPrivateIPv4(ip) {
  const n = ipToInt(ip);
  if (n == null) return false;
  return (n >>> 24) === 10 || (n >>> 20) === ((172 << 4) | 1) || (n >>> 16) === ((192 << 8) | 168);
}

/** Hosts of a CIDR (no network/broadcast for /30 and wider). Refuses public or too-large ranges. */
export function hostsOf(cidr) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(String(cidr).trim());
  if (!m) throw new Error(`bad subnet ${cidr}`);
  const bits = Number(m[2]);
  if (bits < 22 || bits > 32) throw new Error(`subnet ${cidr}: only /22 to /32 (at most ${MAX_SCAN_HOSTS} addresses)`);
  const base = ipToInt(m[1]);
  if (base == null) throw new Error(`bad subnet ${cidr}`);
  const size = 2 ** (32 - bits);
  const net = Math.floor(base / size) * size;
  const first = size > 2 ? net + 1 : net;
  const last = size > 2 ? net + size - 2 : net + size - 1;
  const out = [];
  for (let n = first; n <= last; n++) {
    const ip = intToIp(n);
    if (!isPrivateIPv4(ip)) throw new Error(`subnet ${cidr} is not private (RFC 1918)`);
    out.push(ip);
  }
  return out;
}

/** At most this many SCAN_SUBNETS (Monitor takes up to 8 networks in a scan report). */
export const MAX_SCAN_SUBNETS = 8;

/**
 * SCAN_SUBNETS: the networks to scan, given by hand (comma-separated CIDRs, e.g. "192.168.1.0/24"), for an agent that
 * can't see the home network itself, such as on StartOS behind a NAT bridge (it sees 10.0.3.x). When set, exactly
 * these are scanned and interface detection is skipped; scanning is unicast TCP/HTTP to each address, so it works
 * through NAT. Checked at startup: private IPv4 (RFC 1918) only; nothing larger than /16 is accepted, and each network
 * must also fit the scan limit of MAX_SCAN_HOSTS addresses (/22 to /32); at most MAX_SCAN_SUBNETS. A host address is
 * turned into its network (192.168.1.5/24 → 192.168.1.0/24); duplicates are dropped.
 * @returns {{subnets: string[]} | {error: string}} subnets: [] when unset or empty.
 */
export function parseScanSubnets(text) {
  const parts = String(text ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length > MAX_SCAN_SUBNETS) return { error: `at most ${MAX_SCAN_SUBNETS} networks (got ${parts.length})` };
  const subnets = [];
  for (const p of parts) {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(p);
    const base = m ? ipToInt(m[1]) : null;
    const bits = m ? Number(m[2]) : NaN;
    if (!m || base == null || bits > 32) return { error: `"${p}" is not a network like 192.168.1.0/24` };
    if (bits < 16) return { error: `"${p}" is larger than /16` };
    if (bits < 22) return { error: `"${p}" has ${2 ** (32 - bits)} addresses; the most one network can have is ${MAX_SCAN_HOSTS} (/22). Split it, e.g. 192.168.0.0/22,192.168.4.0/22` };
    const size = 2 ** (32 - bits);
    const net = Math.floor(base / size) * size;
    if (!isPrivateIPv4(intToIp(net)) || !isPrivateIPv4(intToIp(net + size - 1))) return { error: `"${p}" is not a private network (10.x, 172.16-31.x or 192.168.x)` };
    const cidr = `${intToIp(net)}/${bits}`;
    if (!subnets.includes(cidr)) subnets.push(cidr);
  }
  return { subnets };
}

/**
 * Which networks this agent scans, from its env, for startup: SCAN_SUBNETS when set (checked: an error stops the
 * agent), else the earlier AGENT_SUBNETS (unchanged: checked at each scan), else interface detection.
 * @returns {{configured: string, source: 'SCAN_SUBNETS'|'AGENT_SUBNETS'|null, error?: string, line: string}}
 *   configured: what the scan uses (createAgent's `subnets`); line: the startup log line.
 */
export function scanSetting(env, pick = pickSubnets) {
  if (String(env.SCAN_SUBNETS ?? '').trim()) {
    const r = parseScanSubnets(env.SCAN_SUBNETS);
    if ('error' in r) return { configured: '', source: 'SCAN_SUBNETS', error: r.error, line: `SCAN_SUBNETS: ${r.error}. Fix it and restart the agent; nothing is scanned until then.` };
    return { configured: r.subnets.join(','), source: 'SCAN_SUBNETS',
      line: `scan subnets: ${r.subnets.join(', ')} (SCAN_SUBNETS; interface detection off; unicast TCP/HTTP to each address)` };
  }
  const configured = String(env.AGENT_SUBNETS ?? '');
  try {
    const p = pick({ configured });
    if (configured.trim()) return { configured, source: 'AGENT_SUBNETS', line: `scan subnets: ${p.subnets.join(', ')} (AGENT_SUBNETS)` };
    return { configured, source: null, line: p.containerOnly
      ? 'scan subnets: none (only the container\'s own network is visible; use host networking or set SCAN_SUBNETS)'
      : `scan subnets: ${p.subnets.join(', ') || 'none found'} (detected from the network interfaces; detected again at each scan)` };
  } catch (e) {
    return { configured, source: configured.trim() ? 'AGENT_SUBNETS' : null, line: `scan subnets: ${e?.message || e}` };
  }
}

/**
 * The MAC address that answers at an IPv4 address on this machine's own network, from Linux's neighbour table
 * (/proc/net/arp), else null: another system, a container on Docker's bridge, an address behind a router, or no answer
 * yet. Read right after a request, so the entry is the device that answered. Never sent or logged.
 */
export function neighborMac(ip, arpText = safeRead('/proc/net/arp')) {
  for (const line of String(arpText ?? '').split('\n').slice(1)) {
    const [addr, , flags, mac] = line.trim().split(/\s+/);
    if (addr !== ip) continue;
    if ((Number(flags) & 2) && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(mac ?? '') && !/^(00:){5}00$/.test(mac)) return mac.toLowerCase();
  }
  return null;
}

/** The default-route interface on Linux (/proc/net/route), else null. */
export function defaultRouteIface(routeText = safeRead('/proc/net/route')) {
  if (!routeText) return null;
  for (const line of routeText.split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length > 2 && f[1] === '00000000') return f[0];
  }
  return null;
}
function safeRead(p) {
  try { return fs.readFileSync(p, 'utf8'); } catch { return null; }
}

// Container networks the agent can't find miners on: Docker bridges (172.17-31.x, on eth*) and Podman (10.88-89.x).
const CONTAINER_NET = /^(172\.(1[7-9]|2\d|3[01])\.|10\.(88|89)\.)/;

/**
 * Subnets to scan: AGENT_SUBNETS if given, else the default-route interface's
 * private IPv4 subnet (at least /24, at most /22), else every private,
 * non-virtual interface. Returns {subnets, self: [own IPs], containerOnly}.
 * containerOnly: running in our container image (SPLASH_AGENT_CONTAINER=1) without host networking and
 * without AGENT_SUBNETS: the only network in sight is the container's own, so nothing is scanned.
 */
export function pickSubnets({ configured = '', ifaces = os.networkInterfaces(), defIface = defaultRouteIface(),
  inContainer = process.env.SPLASH_AGENT_CONTAINER === '1' } = {}) {
  const self = [];
  for (const list of Object.values(ifaces)) for (const a of list || []) if (a.family === 'IPv4' || a.family === 4) self.push(a.address);
  if (configured.trim()) {
    const subnets = configured.split(',').map((s) => s.trim()).filter(Boolean);
    subnets.forEach(hostsOf); // validate now
    return { subnets, self, containerOnly: false };
  }
  if (inContainer) {
    const ext = Object.entries(ifaces).flatMap(([name, list]) => (list || [])
      .filter((a) => (a.family === 'IPv4' || a.family === 4) && !a.internal).map((a) => ({ name, address: a.address })));
    if (ext.length && ext.every((a) => /^eth\d+$/.test(a.name) && CONTAINER_NET.test(a.address))) return { subnets: [], self, containerOnly: true };
  }
  const names = defIface && ifaces[defIface] ? [defIface] : Object.keys(ifaces).filter((n) => !IFACE_SKIP.test(n));
  const subnets = [];
  for (const name of names) {
    for (const a of ifaces[name] || []) {
      if (!(a.family === 'IPv4' || a.family === 4) || a.internal || !isPrivateIPv4(a.address)) continue;
      const bits = Math.min(32, Math.max(22, Number(String(a.cidr || '').split('/')[1]) || 24));
      const size = 2 ** (32 - bits);
      const net = intToIp(Math.floor(ipToInt(a.address) / size) * size);
      const cidr = `${net}/${bits}`;
      if (!subnets.includes(cidr)) subnets.push(cidr);
    }
  }
  return { subnets, self, containerOnly: false };
}

/**
 * GET one of READ_PATHS from one private IPv4 address.
 * Resolves {status, data} (data: the parsed JSON object on a 200, else null), or
 * null when there was no HTTP answer or the path is not allowed. Never throws.
 * `_port` and `_allowLoopback` exist only for tests.
 */
export function httpGetJson(ip, reqPath, opts = {}) {
  if (!READ_PATHS.includes(reqPath)) return Promise.resolve(null);
  return httpGet(ip, reqPath, opts).then((r) => {
    if (!r) return null;
    if (r.status !== 200 || r.truncated) return { status: r.status, data: null, ...(r.status === 401 ? { headers: { 'www-authenticate': r.headers['www-authenticate'] } } : {}) };
    try {
      const d = JSON.parse(r.body);
      return { status: 200, data: d && typeof d === 'object' && !Array.isArray(d) ? d : null };
    } catch { return { status: 200, data: null }; }
  });
}

/**
 * GET / and recognise the vendor's web UI. Resolves {status, vendor} or null (no answer).
 * The page is matched in memory (first 64 KB) and dropped.
 */
export async function webFingerprint(ip, opts = {}) {
  const r = await httpGet(ip, FINGERPRINT_PATH, { ...opts, maxBytes: FINGERPRINT_BYTES, keepPartial: true });
  if (!r) return null;
  return { status: r.status, vendor: vendorFromWeb({ status: r.status, headers: r.headers, body: r.body }), title: pageTitle(r.body) };
}

/** /mcb/setting is slow on some Goldshell firmware (KD5 2.2.x): a longer wait, and one retry. */
export const GOLDSHELL_SETTING_TIMEOUT_MS = 3000;

/**
 * Goldshell: GET /mcb/status → {model, firmware, ...} plus `algoname` from GET /mcb/setting (when it has one), or null.
 * When the setting page doesn't answer (after one retry), `settingFailed: true` says so: the caller must not guess the
 * algorithm from the model then, since a multi-algo miner (KD5) can be on either.
 */
export async function getGoldshellStatus(ip, opts = {}) {
  const r = await httpGetJson(ip, GOLDSHELL_STATUS_PATH, opts);
  if (r?.status !== 200 || !r.data || typeof r.data !== 'object') return null;
  const so = { ...opts, timeoutMs: Math.max(opts.timeoutMs ?? 0, GOLDSHELL_SETTING_TIMEOUT_MS) };
  let s = await httpGetJson(ip, GOLDSHELL_SETTING_PATH, so);
  if (s?.status !== 200 || !s.data) s = await httpGetJson(ip, GOLDSHELL_SETTING_PATH, so);
  if (s?.status !== 200 || !s.data || typeof s.data !== 'object') {
    return { ...r.data, settingFailed: s ? `HTTP ${s.status}${s.status === 200 ? ', not JSON' : ''}` : 'no answer' };
  }
  const algoname = typeof s.data.algoname === 'string' ? s.data.algoname.slice(0, 32) : null; // nothing else from settings (it holds the MAC)
  return algoname ? { ...r.data, algoname } : r.data;
}

/** The longest any one request to a miner may take in all: timeoutMs only limits the silence between two bytes. */
export const TOTAL_MS = 6000;
/** p, or fallback when it takes longer than ms. */
export function within(ms, p, fallback = null) {
  let t;
  return Promise.race([p, new Promise((r) => { t = setTimeout(() => r(fallback), ms); })]).finally(() => clearTimeout(t));
}

/** The one HTTP request function: GET only, allowlisted paths only, private IPv4 only. */
function httpGet(ip, reqPath, { timeoutMs = 1500, totalMs = TOTAL_MS, _port = 80, _allowLoopback = false, maxBytes = MAX_BODY_BYTES, keepPartial = false } = {}) {
  if (!READ_PATHS.includes(reqPath) && reqPath !== FINGERPRINT_PATH) return Promise.resolve(null);
  const loopbackOk = _allowLoopback && ip === '127.0.0.1';
  if (!isPrivateIPv4(ip) && !loopbackOk) return Promise.resolve(null);
  return new Promise((resolve) => {
    let done = false;
    let total = null;
    const finish = (v) => { if (!done) { done = true; clearTimeout(total); resolve(v); } };
    const req = http.request({
      host: ip,
      port: _port,
      path: reqPath,
      method: 'GET',
      headers: {
        accept: reqPath === FINGERPRINT_PATH ? 'text/html' : 'application/json', 'user-agent': 'splash-monitor-agent',
      },
      timeout: timeoutMs,
      agent: false,
    }, (res) => {
      const headers = { 'www-authenticate': String(res.headers['www-authenticate'] ?? ''), location: String(res.headers.location ?? '') };
      if (res.statusCode !== 200) { res.resume(); req.destroy(); return finish({ status: res.statusCode, headers, body: '' }); } // 3xx: never followed
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) {
          req.destroy();
          finish({ status: 200, headers, body: keepPartial ? Buffer.concat(chunks).toString('utf8') : '', truncated: true });
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => finish({ status: 200, headers, body: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', () => finish(null));
    });
    total = setTimeout(() => { req.destroy(); finish(null); }, totalMs);
    req.on('timeout', () => { req.destroy(); finish(null); });
    req.on('error', () => finish(null));
    req.end();
  });
}

/** AxeOS: GET /api/system/info → {status, data, headers?} | null (no HTTP answer). */
export const probeInfo = (ip, opts) => httpGetJson(ip, INFO_PATH, opts);

/** AxeOS: the parsed /api/system/info object, or null. */
export async function getSystemInfo(ip, opts) {
  const r = await httpGetJson(ip, INFO_PATH, opts);
  return r?.status === 200 ? r.data : null;
}

/**
 * Hammer BC04: GET /v2/device/info, and only if that is a Hammer, /v2/device/status and
 * /v2/miner/status. Resolves {info, status, miner} or null.
 */
export async function getHammer(ip, opts) {
  const [infoPath, statusPath, minerPath] = HAMMER_PATHS;
  const info = await httpGetJson(ip, infoPath, opts);
  if (info?.status !== 200 || !looksLikeHammer(info.data)) return null;
  const status = await httpGetJson(ip, statusPath, opts);
  const miner = await httpGetJson(ip, minerPath, opts);
  if (miner?.status !== 200 || !miner.data) return null;
  return { info: info.data, status: status?.status === 200 ? status.data : null, miner: miner.data };
}

/** Run fn over items with at most `limit` at once. */
export async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) {
      const k = i++;
      out[k] = await fn(items[k], k);
    }
  });
  await Promise.all(workers);
  return out;
}
