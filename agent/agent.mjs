// Splash Monitor local agent: finds miners on the LAN, reads them once a minute, and posts
// the readings to the Monitor. Read-only toward miners: fixed HTTP GETs (net.mjs) and nine
// read commands on the CGMiner API, TCP 4028 (cgminer.mjs). No logins, no stored passwords.
// Also reports, per post: miners it found but cannot read (unknown / API off / login only),
// one anonymous check-in per miner read (sanity.mjs), and, only when the user asks for it on
// the dashboard, a scrubbed raw sample of one unknown device (scrub.mjs). No dependencies.
import crypto from 'node:crypto';
import { normalize, looksLikeAxeOS } from './axeos.mjs';
import { normalizeHammer } from './hammer.mjs';
import { probeInfo, getHammer as netGetHammer, webFingerprint as netWebFingerprint, getGoldshellStatus as netGoldshell, hostsOf, mapLimit, pickSubnets } from './net.mjs';
import { cgminerCommand, replyStatus, ALLOWED_COMMANDS } from './cgminer.mjs';
import { identifyVendor, normalizeCgminer, guessIdentity, macOf, VENDORS } from './vendors.mjs';
import { checkinFor } from './sanity.mjs';
import { scrubSample } from './scrub.mjs';

export const AGENT_VERSION = '1.4.1';
export const SCAN_CONCURRENCY = 32;
export const RESCAN_MIN_MS = 5 * 60 * 1000;
export const MAX_SAMPLE_BYTES = 100 * 1024; // matches the server's limit
const KIND = Symbol('kind'); // device type, kept on the reading object but never serialized
const VENDOR = Symbol('vendor');
const FAILED = Symbol('parse-failed');
/** A 4028 error reply that means "the API is switched off" (wording varies; not verified on real devices). */
export const API_OFF_RE = /\b(api|command)\b.*\b(disabled|not enabled|turned off|is off)\b|permission denied|access denied|not allowed|privilege/i;

/** Device key: HMAC of the MAC (or the IP when none is readable) with the agent's own secret; the server never sees either. */
export function deviceKeyFor(secret, info, ip) {
  const id = typeof info.macAddr === 'string' && info.macAddr ? `mac:${info.macAddr.toLowerCase()}` : `ip:${ip}`;
  return crypto.createHmac('sha256', secret).update(id).digest('hex');
}

/**
 * @param {{secret: Buffer|string, url: string, token: string, subnets?: string, scanEveryMs?: number,
 *   probe?: typeof probeInfo, getInfo?: (ip: string) => Promise<object|null>, getHammer?: typeof netGetHammer,
 *   cgminer?: typeof cgminerCommand|null, webFingerprint?: typeof netWebFingerprint|null, getGoldshellStatus?: typeof netGoldshell|null,
 *   fetchImpl?: typeof fetch, subnetPicker?: typeof pickSubnets, log?: Function, now?: () => number}} o
 *   Test hooks: getInfo (older: returns the AxeOS JSON) / probe. When a test injects probe or getInfo,
 *   the 4028 and web checks are off unless injected too, so tests never touch the real network.
 */
export function createAgent(o) {
  const injected = !!(o.probe || o.getInfo);
  const probe = o.probe ?? (o.getInfo ? async (ip) => { const d = await o.getInfo(ip); return d ? { status: 200, data: d } : null; } : probeInfo);
  const getHammer = o.getHammer ?? (o.getInfo && !o.probe ? async () => null : netGetHammer);
  const cg = o.cgminer !== undefined ? o.cgminer : injected ? null : (ip, c) => cgminerCommand(ip, c);
  const web = o.webFingerprint !== undefined ? o.webFingerprint : injected ? null : netWebFingerprint;
  const goldshell = o.getGoldshellStatus !== undefined ? o.getGoldshellStatus : injected ? async () => null : netGoldshell;
  const fetchImpl = o.fetchImpl ?? fetch;
  const picker = o.subnetPicker ?? pickSubnets;
  const log = o.log ?? (() => {});
  const now = o.now ?? Date.now;
  const scanEveryMs = o.scanEveryMs ?? 30 * 60 * 1000;
  /** deviceKey → {ip, fails, kind: 'axeos'|'hammer'|'cgminer', vendor?} */
  const devices = new Map();
  /** deviceKey → {deviceKey, ip, vendor, state: 'unknown'|'api_off'|'login_only', reason}; rebuilt on each scan */
  let found = new Map();
  let lastScanAt = 0;
  let pendingScan = null; // scan summary to send with the next post
  let lastScan = null; // {at, subnets, miners, notReadable}: for the settings page (state())
  let netReport = null; // {containerOnly: true} while the last scan saw only Docker's own network; sent with every post
  let rescanWanted = false;
  let scanCheckins = [];   // check-ins for parse failures seen during the last scan
  let sampleKeys = [];     // devices the user asked a sample for (from the last post's reply)
  const ipKey = (ip) => deviceKeyFor(o.secret, {}, ip);

  async function readHammer(ip) {
    const h = await getHammer(ip);
    if (!h) return null;
    const r = normalizeHammer(h, { ip, deviceKey: deviceKeyFor(o.secret, { macAddr: h.info?.data?.mac_address }, ip) });
    return Object.assign(r, { [KIND]: 'hammer' });
  }

  /** Read a CGMiner-API miner of a known vendor; a reading, or a parse failure. */
  async function readCgminer(ip, vendor, versionReply) {
    const replies = {};
    if (versionReply) replies.version = versionReply;
    for (const c of VENDORS[vendor].commands) {
      if (c === 'version' && versionReply) continue;
      const r = await cg(ip, c);
      replies[c] = r.ok ? r.data : null;
    }
    if (vendor === 'goldshell') replies.mcbStatus = await goldshell(ip);
    const mac = macOf(vendor, replies);
    const deviceKey = deviceKeyFor(o.secret, mac ? { macAddr: mac } : {}, ip);
    try {
      return Object.assign(normalizeCgminer(vendor, replies, { ip, deviceKey }), { [KIND]: 'cgminer', [VENDOR]: vendor });
    } catch {
      return { [FAILED]: true, deviceKey, ip, vendor, protocol: `cgminer:${vendor}`, ...guessIdentity(vendor, replies) };
    }
  }

  /** Read a known device (polls). */
  async function read(ip, d) {
    if (d.kind === 'hammer') return readHammer(ip);
    if (d.kind === 'cgminer') return cg ? readCgminer(ip, d.vendor) : null;
    const r = await probe(ip);
    if (r?.status === 200 && looksLikeAxeOS(r.data)) {
      return Object.assign(normalize(r.data, { ip, deviceKey: deviceKeyFor(o.secret, r.data, ip) }), { [KIND]: 'axeos' });
    }
    return null;
  }

  /**
   * Scan one address: AxeOS → Hammer (if HTTP answered) → 4028 `version` → web fingerprint.
   * @returns {Promise<{reading?: object, found?: object, failure?: object}|null>}
   */
  async function scanHost(ip) {
    const r = await probe(ip);
    if (r?.status === 200 && looksLikeAxeOS(r.data)) {
      return { reading: Object.assign(normalize(r.data, { ip, deviceKey: deviceKeyFor(o.secret, r.data, ip) }), { [KIND]: 'axeos' }) };
    }
    if (r) { const h = await readHammer(ip); if (h) return { reading: h }; }
    if (!cg) return null;
    const v = await cg(ip, 'version');
    if (v.ok) {
      const vendor = identifyVendor(v.data);
      if (vendor) {
        const x = await readCgminer(ip, vendor, v.data);
        if (!x[FAILED]) return { reading: x };
        return { failure: x, found: { deviceKey: x.deviceKey, ip, vendor, state: 'unknown', reason: 'parse' } };
      }
      const st = replyStatus(v.data);
      if (!st.ok && API_OFF_RE.test(st.msg ?? '')) {
        const fp = web ? await web(ip) : null;
        return { found: { deviceKey: ipKey(ip), ip, vendor: fp?.vendor ?? null, state: 'api_off', reason: 'api-error' } };
      }
      return { found: { deviceKey: ipKey(ip), ip, vendor: null, state: 'unknown', reason: 'unknown-vendor' } };
    }
    // No 4028 answer: recognise the web UI of a known miner whose API is off or needs a login.
    if (r && web) {
      const fp = await web(ip);
      if (fp?.vendor) {
        return { found: { deviceKey: ipKey(ip), ip, vendor: fp.vendor, state: fp.vendor === 'whatsminer' ? 'api_off' : 'login_only', reason: `4028-${v.error}` } };
      }
    }
    return null;
  }

  async function scan() {
    const { subnets, self, containerOnly = false } = picker({ configured: o.subnets ?? '' });
    // Sent only when true, so normal posts stay exactly as before (older servers reject unknown fields).
    netReport = containerOnly ? { containerOnly: true } : null;
    if (containerOnly) {
      log('scan skipped: this container only sees its own Docker network, not your home network. Run it with host networking '
        + '(docker-compose: network_mode: host; docker run: --network host), or set AGENT_SUBNETS to your LAN, e.g. AGENT_SUBNETS=192.168.1.0/24.');
    }
    const hosts = subnets.flatMap(hostsOf).filter((ip) => !self.includes(ip));
    const results = (await mapLimit(hosts, SCAN_CONCURRENCY, (ip) => scanHost(ip))).filter(Boolean);
    const nextFound = new Map();
    scanCheckins = [];
    let miners = 0;
    for (const x of results) {
      if (x.reading) {
        miners++;
        devices.set(x.reading.deviceKey, { ip: x.reading.ip, fails: 0, kind: x.reading[KIND], vendor: x.reading[VENDOR] });
      }
      if (x.found) nextFound.set(x.found.deviceKey, x.found);
      if (x.failure) scanCheckins.push(checkinFor({ parseFailed: true, ...x.failure }));
    }
    found = nextFound;
    lastScanAt = now();
    rescanWanted = false;
    pendingScan = { at: lastScanAt, subnets, found: miners };
    lastScan = { at: lastScanAt, subnets, miners, notReadable: found.size };
    log(`scan ${subnets.join(',')}: ${hosts.length} addresses, ${miners} miners, ${found.size} found but not readable`);
    return results;
  }

  async function poll() {
    const checkins = [];
    const out = await mapLimit([...devices.entries()], 8, async ([key, d]) => {
      const r = await read(d.ip, d);
      if (r && r[FAILED]) {
        checkins.push(checkinFor({ parseFailed: true, ...r }));
        d.fails++;
        if (d.fails >= 2) rescanWanted = true;
        return { deviceKey: key, ip: d.ip, ok: false };
      }
      if (r && r.deviceKey === key) { d.fails = 0; checkins.push(checkinFor(r)); return r; }
      if (r) { devices.set(r.deviceKey, { ip: r.ip, fails: 0, kind: r[KIND], vendor: r[VENDOR] }); } // a different miner took this IP
      d.fails++;
      if (d.fails >= 2) rescanWanted = true; // maybe it got a new IP
      return { deviceKey: key, ip: d.ip, ok: false };
    });
    return { readings: out, checkins };
  }

  /** Raw replies of one device for a sample, scrubbed (asked for by the user on the dashboard). */
  async function collectSample(ip) {
    const cgminer = {};
    for (const c of ALLOWED_COMMANDS) {
      const r = cg ? await cg(ip, c) : { ok: false, error: 'off' };
      cgminer[c] = r.ok ? scrubSample(r.data) : r.raw ? scrubSample(r.raw) : { error: r.error };
    }
    const fp = web ? await web(ip) : null;
    let payload = JSON.stringify({ agent: AGENT_VERSION, cgminer, web: fp ? { status: fp.status, vendor: fp.vendor } : null });
    if (payload.length > MAX_SAMPLE_BYTES) payload = payload.slice(0, MAX_SAMPLE_BYTES);
    return payload;
  }

  async function post(readings, checkins, samples) {
    const body = { v: 1, agent: { version: AGENT_VERSION }, readings, found: [...found.values()], checkins };
    if (netReport) body.net = netReport;
    if (samples.length) body.samples = samples;
    if (pendingScan) body.scan = pendingScan;
    let res;
    try {
      res = await fetchImpl(`${o.url.replace(/\/$/, '')}/api/agent/ingest`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${o.token}` },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(15000),
        redirect: 'error',
      });
    } catch (e) {
      log(`post failed: ${e?.message || e}`);
      return { ok: false, error: String(e?.message || e).slice(0, 200) };
    }
    let j = {};
    try { j = await res.json(); } catch { /* ignore */ }
    if (!res.ok) { log(`post: HTTP ${res.status} ${j.error || ''}`.trim()); return { ok: false, status: res.status, error: typeof j.error === 'string' ? j.error.slice(0, 200) : null }; }
    pendingScan = null;
    scanCheckins = [];
    sampleKeys = Array.isArray(j.sampleRequests) ? j.sampleRequests.filter((k) => typeof k === 'string' && /^[0-9a-f]{64}$/.test(k)).slice(0, 1) : []; // one per post; the server asks again for the rest
    return { ok: true, scanRequested: !!j.scanRequested };
  }

  /** One cycle: scan when due (or asked for), read all known miners, collect asked-for samples, post. */
  async function cycle({ forceScan = false } = {}) {
    const t = now();
    const due = lastScanAt === 0 || t - lastScanAt >= scanEveryMs || forceScan || (rescanWanted && t - lastScanAt >= RESCAN_MIN_MS);
    if (due) await scan();
    const { readings, checkins } = await poll();
    const samples = [];
    for (const key of sampleKeys) {
      const ip = found.get(key)?.ip ?? devices.get(key)?.ip;
      if (ip) samples.push({ deviceKey: key, payload: await collectSample(ip) });
    }
    sampleKeys = [];
    const res = await post(readings, [...scanCheckins, ...checkins], samples);
    return { ...res, scanned: due, readings: readings.length };
  }

  /** A summary for the settings page; no token, no addresses of miners. */
  const state = () => ({ lastScan, containerOnly: !!netReport, miners: devices.size });

  return { scan, poll, post, cycle, state, devices, found: () => found };
}
