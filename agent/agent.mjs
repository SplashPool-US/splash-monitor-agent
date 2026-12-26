// Splash Monitor local agent: finds miners on the LAN, reads them once a minute, and posts
// the readings to the Monitor. Read-only toward miners: fixed HTTP GETs (net.mjs) and ten
// read commands on the CGMiner API, TCP 4028 (cgminer.mjs). No logins: an AxeOS miner whose page asks for a password is
// reported as "password needed" rather than lost (agent/minerauth.mjs).
// One opt-in change (1.16, off unless "Miner control" is turned on on this machine): the hashrate split of a LuxOS
// miner's own pool groups, when its owner asks for it on the dashboard (agent/luxsplit.mjs). Nothing else is ever changed.
// Also reports, per post: miners it found but cannot read (unknown / API off / login only),
// one anonymous check-in per miner read (sanity.mjs), and, only when the user asks for it on
// the dashboard, a scrubbed raw sample of one unknown device (scrub.mjs). No dependencies.
import crypto from 'node:crypto';
import { normalize, looksLikeAxeOS } from './axeos.mjs';
import { normalizeHammer } from './hammer.mjs';
import { probeInfo, getHammer as netGetHammer, webFingerprint as netWebFingerprint, getGoldshellStatus as netGoldshell, hostsOf, mapLimit, pickSubnets, neighborMac, within } from './net.mjs';
import { cgminerCommand, replyStatus, SAMPLE_COMMANDS } from './cgminer.mjs';
import { luxosGroupQuota } from './luxwrite.mjs';
import { setSplit, cleanSplitRequests } from './luxsplit.mjs';
import { identifyVendor, normalizeCgminer, guessIdentity, macOf, VENDORS } from './vendors.mjs';
import { checkinFor } from './sanity.mjs';
import { scrubSample } from './scrub.mjs';
import { createAppReporter } from './appreport.mjs';
import { collectNetDiff, findAxeDgbUi, isAxeDgbUi, AXEDGB_AUTO_BASE } from './netsource.mjs';
import { createPoolChecker } from './poolcheck.mjs';
import { createRelay } from './relay.mjs';
import { createPoolAppDetector } from './poolapps.mjs';
import { createHomeApps } from './homeapps.mjs';
import { isPasswordChallenge } from './minerauth.mjs';

export const AGENT_VERSION = '1.16.0';
/** How often the agent may look for AxeDGB at a new address while it doesn't answer. */
const AXEDGB_SEARCH_MS = 30 * 60 * 1000;
export const SCAN_CONCURRENCY = 32;
export const RESCAN_MIN_MS = 5 * 60 * 1000;
/** The longest one device may take: a poll of a known miner, and a scan of one address. */
export const READ_MS = 25 * 1000;
export const SCAN_HOST_MS = 40 * 1000;
/** Limits on what is kept, so that no device can fill the list: in all (Monitor takes 1024), and miners an address had before. */
export const MAX_DEVICES = 1000;
export const MAX_DISPLACED = 3;
/** Monitor refuses a post with more check-ins than this. */
export const MAX_CHECKINS = 128;
/**
 * A second scan this long after the agent's first one (Dec 17 2026, Pi 5 power-cut test: the scan right after a boot
 * found 4 of 8 miners, and the agent reads only the miners its scans found, so the other 4 went unread until the next
 * scan, 30 minutes later). Right after a power cut, miners and the network may still be starting.
 */
export const STARTUP_RECHECK_MS = 2 * 60 * 1000;
export const MAX_SAMPLE_BYTES = 100 * 1024; // matches the server's limit
const KIND = Symbol('kind'); // device type, kept on the reading object but never serialized
const VENDOR = Symbol('vendor');
const FAILED = Symbol('parse-failed');
const AUTH = Symbol('auth'); // a read the miner refused for want of a password: 'needed'
/** A 4028 error reply that means "the API is switched off" (wording varies; not verified on real devices). */
export const API_OFF_RE = /\b(api|command)\b.*\b(disabled|not enabled|turned off|is off)\b|permission denied|access denied|not allowed|privilege/i;

/**
 * Keep a post under the server's 256 KB: with very many miners, the pool lists of those that aren't split go first, then
 * all, then the largest readings (Monitor would refuse the whole post).
 */
export const MAX_POST_BYTES = 240 * 1024;
export function fitBody(body) {
  const size = (s) => Buffer.byteLength(s);
  let s = JSON.stringify(body);
  const without = (keep) => JSON.stringify({ ...body, readings: body.readings.map((r) => {
    if (!r.poolList || keep(r)) return r;
    const { poolList: _l, poolGroups: _g, ...rest } = r;
    return rest;
  }) });
  if (size(s) > MAX_POST_BYTES) s = without((r) => (r.poolGroups?.length ?? 0) > 1);
  if (size(s) > MAX_POST_BYTES) s = without(() => false);
  if (size(s) > MAX_POST_BYTES) {
    const b = JSON.parse(s);
    let over = size(s) - MAX_POST_BYTES;
    const drop = new Set();
    for (const [i, n] of b.readings.map((r, i) => [i, size(JSON.stringify(r)) + 1]).sort((x, y) => y[1] - x[1])) {
      if (over <= 0) break;
      drop.add(i); over -= n;
    }
    s = JSON.stringify({ ...b, readings: b.readings.filter((_, i) => !drop.has(i)) });
  }
  return s;
}

/** Device key: HMAC of the MAC (or the IP when none is readable) with the agent's own secret; the server never sees either. */
export function deviceKeyFor(secret, info, ip) {
  const id = typeof info.macAddr === 'string' && info.macAddr ? `mac:${info.macAddr.toLowerCase()}` : `ip:${ip}`;
  return crypto.createHmac('sha256', secret).update(id).digest('hex');
}

/**
 * @param {{secret: Buffer|string, url: string, token: string, subnets?: string, scanEveryMs?: number,
 *   probe?: typeof probeInfo, getInfo?: (ip: string) => Promise<object|null>, getHammer?: typeof netGetHammer,
 *   cgminer?: typeof cgminerCommand|null, webFingerprint?: typeof netWebFingerprint|null, getGoldshellStatus?: typeof netGoldshell|null,
 *   fetchImpl?: typeof fetch, subnetPicker?: typeof pickSubnets, log?: Function, now?: () => number,
 *   netdiff?: {btcRpc?: {url, conf}|null, tbtcRpc?: {url, conf}|null, axedgbUi?: string|null, datumUrl?: string|null}|null,
 *   readFile?: (f: string) => string, poolCheck?: ((readings: object[]) => Promise<object[]>)|null,
 *   relay?: {splash?: string|null, testnet?: string|null, datum?: string|null, axedgb?: boolean}|null,
 *   detectPools?: () => boolean, poolApps?: ReturnType<typeof createPoolAppDetector>|null,
 *   control?: () => boolean, splitWrite?: typeof luxosGroupQuota|null}} o
 *   control / splitWrite (1.16+): "Miner control", off unless control() says on (agent/luxsplit.mjs). Off in tests
 *   unless splitWrite is injected.
 *   detectPools / poolApps (1.10+): pool app detection (agent/poolapps.mjs), on unless detectPools() says off. Read-only
 *   GETs of fixed status pages on home-network pool hosts the miners point at; only type, version and role are sent.
 *   Off in tests unless poolApps is injected.
 *   relay (1.9+, optional, operator only): read the operator's pool apps for a server that runs off the LAN
 *   (agent/relay.mjs: GET of allowlisted paths, cut down to the fields the server reads). AxeDGB via the same
 *   identity check as netdiff (NETDIFF_AXEDGB_URL hint, else "auto").
 *   poolCheck (1.8+): plain TCP connect to each miner's fallback pool (nothing sent); off in tests unless injected.
 *   netdiff (1.7+, optional): the operator's own nodes; their network difficulty is read each cycle (read-only RPC
 *   getmininginfo on loopback; AxeDGB / DATUM over LAN HTTP GET) and sent with the post. The server keeps it only
 *   from the operator's account.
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
  const poolCheck = o.poolCheck !== undefined ? o.poolCheck : injected ? null : createPoolChecker({ now: () => (o.now ? o.now() : Date.now()) });
  const fetchImpl = o.fetchImpl ?? fetch;
  const poolApps = o.poolApps !== undefined ? o.poolApps : injected ? null : createPoolAppDetector({ now: () => (o.now ? o.now() : Date.now()) });
  // Nodes & Pools (agent/homeapps.mjs): what runs on this machine itself; follows detectPools. Off in tests unless injected.
  const homeApps = o.homeApps !== undefined ? o.homeApps : injected ? null : createHomeApps({ now: () => (o.now ? o.now() : Date.now()), log: o.log });
  // Unrecognized pool apps (agent/appreport.mjs): follows detectPools. Off in tests unless injected.
  const appReporter = o.appReporter !== undefined ? o.appReporter : injected ? null : createAppReporter({ now: () => (o.now ? o.now() : Date.now()), log: o.log, agentVersion: AGENT_VERSION });
  let appReportAsks = [];  // unknown pool ports the user asked a report for (from the last post's reply)
  const detectPools = o.detectPools ?? (() => true);
  const splitWrite = o.splitWrite !== undefined ? o.splitWrite : injected ? null : (ip, g, q) => luxosGroupQuota(ip, g, q);
  const controlOn = () => !!(o.control && o.control() && cg && splitWrite);
  let splitAsks = [];    // split changes Monitor's last reply asked for
  let splitResults = []; // their results, sent with the next post
  let detectWasOn = null; // last state seen, to tell Monitor once when detection is turned off
  const picker = o.subnetPicker ?? pickSubnets;
  const log = (m) => o.log?.(String(m).replace(/[\u0000-\u001f\u007f]+/g, ' ')); // one line each, whatever a device calls itself
  const now = o.now ?? Date.now;
  const scanEveryMs = o.scanEveryMs ?? 30 * 60 * 1000;
  /**
   * deviceKey → {ip, fails, kind: 'axeos'|'hammer'|'cgminer', vendor?, net, gone?}. net: the network key it was first
   * read through (its own once seen). gone: another miner answers at its address now; not read until it is found again.
   */
  const devices = new Map();
  /** deviceKey → {deviceKey, ip, vendor, state: 'unknown'|'api_off'|'login_only', reason}; rebuilt on each scan */
  let found = new Map();
  let lastScanAt = 0;
  let pendingScan = null; // scan summary to send with the next post
  let lastScan = null; // {at, subnets, miners, notReadable}: for the settings page (state())
  let scanning = null; // while a scan runs: {startedAt, subnets, total, checked, found}, for the settings page's progress
  let netReport = null; // {containerOnly: true} while the last scan saw only Docker's own network; sent with every post
  let rescanWanted = false;
  let scans = 0; // scans since this agent started: the first one is checked again after STARTUP_RECHECK_MS
  let scanCheckins = [];   // check-ins for parse failures seen during the last scan
  let sampleKeys = [];     // devices the user asked a sample for (from the last post's reply)
  const ipKey = (ip) => deviceKeyFor(o.secret, {}, ip);
  /** The device key of whoever answers at ip, from the MAC on the network; null where that can't be seen. Off in tests unless injected. */
  const macAt = o.neighborMac !== undefined ? o.neighborMac : injected ? null : neighborMac;
  const netKey = (ip) => { const macAddr = macAt?.(ip); return macAddr ? deviceKeyFor(o.secret, { macAddr }, ip) : null; };
  const once = new Set();
  const logFirst = (k, m) => { if (!once.has(k) && once.size < 2000) { once.add(k); log(m); } };
  /** A reply this agent can't handle is that device's problem only: the others are read as usual. */
  const oddReply = (ip, e) => { logFirst(`odd|${ip}`, `device ${ip}: its reply could not be handled (${String(e?.message ?? e).slice(0, 100)}); skipped`); return null; };

  /** Remember what a miner is read through: the first network key seen, or its own as soon as that shows. */
  function pinNet(key, d) {
    const n = netKey(d.ip);
    if (n && (n === key || !d.net)) d.net = n;
  }
  /** Keep a miner that was read at r.ip. Whoever was there before is no longer read there: one miner per address. */
  function place(r) {
    const key = r.deviceKey;
    const old = devices.get(key);
    if (!old && devices.size >= MAX_DEVICES) { logFirst('full', `more than ${MAX_DEVICES} miners: the newest are not read`); return; }
    const d = { ip: r.ip, fails: 0, kind: r[KIND], vendor: r[VENDOR], net: old?.net ?? null };
    pinNet(key, d);
    devices.set(key, d);
    const before = [...devices].filter(([k, x]) => k !== key && x.ip === r.ip);
    for (const [, x] of before) { x.gone = true; x.fails = Math.max(1, x.fails); }
    // Those known longest stay (reported as not answering); a device that keeps changing its identity adds no more.
    for (const [k] of before.slice(MAX_DISPLACED)) devices.delete(k);
  }
  /**
   * Which of the devices a scan read as the same miner is it? The one whose own hardware address shows on the network;
   * else the one at the address it is already read at; else, while that address still asks for its password, none; else
   * the first.
   */
  function pickClaim(key, list, challenged) {
    const cur = devices.get(key);
    const proven = list.find((r) => netKey(r.ip) === key);
    const known = cur && !cur.gone ? list.find((r) => r.ip === cur.ip) : null;
    let pick = proven ?? known;
    if (!pick && cur && !cur.gone && challenged.has(cur.ip)) {
      const n = netKey(cur.ip);
      if (!n || n === key || n === cur.net) pick = null; else pick = list[0];
    } else if (!pick) pick = list[0];
    for (const r of list) if (r !== pick) logFirst(`claim|${r.ip}`, `device ${r.ip}: says it is the miner at ${pick?.ip ?? cur.ip}; ignored`);
    return pick;
  }
  const axeosReading = (ip, data) => Object.assign(normalize(data, { ip, deviceKey: deviceKeyFor(o.secret, data, ip) }), { [KIND]: 'axeos' });

  async function readHammer(ip) {
    const h = await getHammer(ip);
    if (!h) return null;
    const r = normalizeHammer(h, { ip, deviceKey: deviceKeyFor(o.secret, { macAddr: h.info?.data?.mac_address }, ip) });
    return Object.assign(r, { [KIND]: 'hammer' });
  }

  // Goldshell settings (the algorithm it mines) sometimes don't answer: use the last algoname read from that miner,
  // and log once when reads start failing and once when they work again.
  const lastAlgoname = new Map(); // ip → algoname
  const settingFailing = new Map(); // ip → since (ms)
  function goldshellAlgoMemory(ip, mcb) {
    if (!mcb || typeof mcb !== 'object') return mcb;
    if (mcb.settingFailed) {
      if (!settingFailing.has(ip)) {
        settingFailing.set(ip, now());
        const known = lastAlgoname.get(ip);
        log(`goldshell ${ip}: settings page not read (${mcb.settingFailed}, after a retry); ${known ? `using the last known algorithm (${known})` : 'algorithm reported as unknown'} until it answers`);
      }
      const known = lastAlgoname.get(ip);
      return known ? { ...mcb, algoname: known, settingFailed: undefined } : mcb;
    }
    if (settingFailing.has(ip)) {
      log(`goldshell ${ip}: settings page answering again after ${Math.round((now() - settingFailing.get(ip)) / 1000)} s`);
      settingFailing.delete(ip);
    }
    if (typeof mcb.algoname === 'string') lastAlgoname.set(ip, mcb.algoname);
    return mcb;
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
    if (vendor === 'goldshell') replies.mcbStatus = goldshellAlgoMemory(ip, await goldshell(ip));
    const mac = macOf(vendor, replies);
    const deviceKey = deviceKeyFor(o.secret, mac ? { macAddr: mac } : {}, ip);
    try {
      return Object.assign(normalizeCgminer(vendor, replies, { ip, deviceKey, now: now() }), { [KIND]: 'cgminer', [VENDOR]: vendor });
    } catch {
      return { [FAILED]: true, deviceKey, ip, vendor, protocol: `cgminer:${vendor}`, ...guessIdentity(vendor, replies) };
    }
  }

  /** Read a known device (polls). */
  async function read(ip, d) {
    if (d.kind === 'hammer') return readHammer(ip);
    if (d.kind === 'cgminer') return cg ? readCgminer(ip, d.vendor) : null;
    const r = await probe(ip);
    if (r?.status === 200 && looksLikeAxeOS(r.data)) return axeosReading(ip, r.data);
    if (isPasswordChallenge(r)) return { [AUTH]: 'needed' };
    return null;
  }

  /**
   * Scan: an address that asks for a password.
   * @returns {{found: object}|null} null when it is a miner the agent already polls (the poll reports it)
   */
  function scanLocked(ip) {
    for (const d of devices.values()) if (d.ip === ip && d.kind === 'axeos') return null;
    return { found: { deviceKey: ipKey(ip), ip, vendor: 'axeos', state: 'password', reason: 'password-needed', title: null, ports: [80] } };
  }

  /**
   * Scan one address: AxeOS → Hammer (if HTTP answered) → 4028 `version` → web fingerprint.
   * @returns {Promise<{reading?: object, found?: object, failure?: object}|null>}
   */
  async function scanHost(ip, challenged) {
    const r = await probe(ip);
    if (isPasswordChallenge(r)) challenged.add(ip);
    if (r?.status === 200 && looksLikeAxeOS(r.data)) return { reading: axeosReading(ip, r.data) };
    if (isPasswordChallenge(r)) { const x = scanLocked(ip); if (x) return x; }
    if (r) { const h = await readHammer(ip); if (h) return { reading: h }; }
    if (!cg) return null;
    // Found but not readable: also its web page's title and which of the checked ports answered (for support requests).
    const extra = (fp, cgAnswered) => ({ title: fp?.title ?? null, ports: [...(r || fp ? [80] : []), ...(cgAnswered ? [4028] : [])] });
    const v = await cg(ip, 'version');
    if (v.ok) {
      const vendor = identifyVendor(v.data);
      if (vendor) {
        const x = await readCgminer(ip, vendor, v.data);
        if (!x[FAILED]) return { reading: x };
        const fp = r && web ? await web(ip) : null;
        return { failure: x, found: { deviceKey: x.deviceKey, ip, vendor, state: 'unknown', reason: 'parse', ...extra(fp, true) } };
      }
      const st = replyStatus(v.data);
      const fp = web ? await web(ip) : null;
      if (!st.ok && API_OFF_RE.test(st.msg ?? '')) {
        return { found: { deviceKey: ipKey(ip), ip, vendor: fp?.vendor ?? null, state: 'api_off', reason: 'api-error', ...extra(fp, true) } };
      }
      return { found: { deviceKey: ipKey(ip), ip, vendor: null, state: 'unknown', reason: 'unknown-vendor', ...extra(fp, true) } };
    }
    // No 4028 answer: recognise the web UI of a known miner whose API is off or needs a login.
    if (r && web) {
      const fp = await web(ip);
      if (fp?.vendor) {
        return { found: { deviceKey: ipKey(ip), ip, vendor: fp.vendor, state: fp.vendor === 'whatsminer' ? 'api_off' : 'login_only', reason: `4028-${v.error}`, ...extra(fp, false) } };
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
        + '(docker-compose: network_mode: host; docker run: --network host), or set SCAN_SUBNETS to your LAN, e.g. SCAN_SUBNETS=192.168.1.0/24.');
    }
    const hosts = subnets.flatMap(hostsOf).filter((ip) => !self.includes(ip));
    // Progress for the settings page ("Scanning 192.168.1.0/24 · Found 3 miners so far"), via o.onProgress.
    scanning = { startedAt: now(), subnets, total: hosts.length, checked: 0, found: 0 };
    const progress = () => { try { o.onProgress?.(state()); } catch { /* the page is optional */ } };
    if (hosts.length) progress();
    const challenged = new Set(); // addresses that ask for a password
    let results;
    try {
      results = (await mapLimit(hosts, SCAN_CONCURRENCY, async (ip) => {
        const x = await within(SCAN_HOST_MS, scanHost(ip, challenged)).catch((e) => oddReply(ip, e));
        scanning.checked++;
        if (x?.reading) { scanning.found++; progress(); }
        return x;
      })).filter(Boolean);
    } finally {
      scanning = null;
    }
    const nextFound = new Map();
    scanCheckins = [];
    const claims = new Map(); // deviceKey → the readings that say they are that miner
    for (const x of results) if (x.reading) claims.set(x.reading.deviceKey, [...(claims.get(x.reading.deviceKey) ?? []), x.reading]);
    const miners = claims.size;
    const picked = [...claims].map(([key, list]) => pickClaim(key, list, challenged)).filter(Boolean); // all before any is moved
    for (const r of picked) place(r);
    for (const x of results) {
      if (x.found) nextFound.set(x.found.deviceKey, x.found);
      if (x.failure) scanCheckins.push(checkinFor({ parseFailed: true, ...x.failure }));
    }
    found = nextFound;
    lastScanAt = now();
    rescanWanted = false;
    scans++;
    pendingScan = { at: lastScanAt, subnets, found: miners };
    lastScan = { at: lastScanAt, subnets, miners, notReadable: found.size };
    log(`scan ${subnets.join(',')}: ${hosts.length} addresses, ${miners} miners, ${found.size} found but not readable`);
    return results;
  }

  async function poll() {
    const checkins = [];
    const out = await mapLimit([...devices.entries()], 8, async ([key, d]) => {
      if (d.gone) { d.fails++; if (d.fails >= 2) rescanWanted = true; return { deviceKey: key, ip: d.ip, ok: false }; }
      const r = await within(READ_MS, read(d.ip, d)).catch((e) => oddReply(d.ip, e));
      // It answers, but wants a password: same place, so no rescan; Monitor shows "password needed", not offline.
      if (r && r[AUTH]) { d.fails = 0; return { deviceKey: key, ip: d.ip, ok: false, auth: r[AUTH] }; }
      if (r && r[FAILED]) {
        checkins.push(checkinFor({ parseFailed: true, ...r }));
        d.fails++;
        if (d.fails >= 2) rescanWanted = true;
        return { deviceKey: key, ip: d.ip, ok: false };
      }
      if (r && r.deviceKey === key) { d.fails = 0; pinNet(key, d); checkins.push(checkinFor(r)); return r; }
      if (r) { // a different miner took this IP: kept there, unless that miner is still read somewhere else
        const cur = devices.get(r.deviceKey);
        if (!cur || cur.gone || cur.fails > 0 || netKey(r.ip) === r.deviceKey) place(r);
      }
      d.fails++;
      if (d.fails >= 2) rescanWanted = true; // maybe it got a new IP
      return { deviceKey: key, ip: d.ip, ok: false };
    });
    return { readings: out, checkins };
  }

  /** Raw replies of one device for a sample, scrubbed (asked for by the user on the dashboard). */
  async function collectSample(ip) {
    const cgminer = {};
    for (const c of SAMPLE_COMMANDS) {
      const r = cg ? await cg(ip, c) : { ok: false, error: 'off' };
      cgminer[c] = r.ok ? scrubSample(r.data) : r.raw ? scrubSample(r.raw) : { error: r.error };
    }
    const fp = web ? await web(ip) : null;
    let payload = JSON.stringify({ agent: AGENT_VERSION, cgminer, web: fp ? { status: fp.status, vendor: fp.vendor } : null });
    if (payload.length > MAX_SAMPLE_BYTES) payload = payload.slice(0, MAX_SAMPLE_BYTES);
    return payload;
  }

  const netLogged = new Map();
  // AxeDGB: NETDIFF_AXEDGB_URL is only a hint ("auto": none). Its values are used only from an address that
  // identifies as AxeDGB (/api/about Server header), re-checked every AXEDGB_SEARCH_MS and whenever a read fails;
  // otherwise the agent looks for it on that /24 (Docker moves containers), at most every AXEDGB_SEARCH_MS.
  const axeCfg = o.netdiff?.axedgbUi ?? (o.relay?.axedgb ? 'auto' : null);
  const axeHint = axeCfg === 'auto' ? AXEDGB_AUTO_BASE : axeCfg;
  let axeUi = null;
  let axeVerifiedAt = -Infinity;
  let axeSearchAt = -Infinity;
  async function resolveAxeDgb(logOnce) {
    if (!axeHint) return null;
    const t = now();
    if (axeUi && t - axeVerifiedAt < AXEDGB_SEARCH_MS) return axeUi;
    const candidate = axeUi ?? (axeCfg === 'auto' ? null : axeHint);
    if (candidate && await isAxeDgbUi(candidate, fetchImpl)) { axeUi = candidate; axeVerifiedAt = t; return axeUi; }
    if (t - axeSearchAt < AXEDGB_SEARCH_MS) { axeUi = null; return null; }
    axeSearchAt = t;
    const found = await findAxeDgbUi(candidate ?? axeHint, { fetchImpl, includeBase: !candidate });
    if (found) {
      if (found !== candidate) log(`netdiff: AxeDGB ${candidate ? `moved from ${candidate} to` : 'found at'} ${found}`);
      netLogged.delete('netdiff dgb');
      axeUi = found; axeVerifiedAt = t;
      return axeUi;
    }
    axeUi = null;
    logOnce(`netdiff dgb: AxeDGB not found (tried ${candidate ?? 'nothing'} and the rest of its /24); looking again in ${AXEDGB_SEARCH_MS / 60000} min`);
    return null;
  }
  /** {key: {difficulty, height, source}} from the configured nodes; never credentials. */
  async function readNetDiff() {
    const nd = o.netdiff;
    if (!nd || !(nd.btcRpc || nd.tbtcRpc || nd.axedgbUi || nd.datumUrl)) return null;
    const logOnce = (m) => { const k = m.split(':')[0]; if (netLogged.get(k) !== m) { netLogged.set(k, m); log(m); } };
    let got = {};
    const ui = await resolveAxeDgb(logOnce);
    try { got = await collectNetDiff({ ...nd, axedgbUi: ui }, { fetchImpl, readFile: o.readFile, now: now(), log: logOnce }); } catch (e) { logOnce(`netdiff: ${e?.message || e}`); }
    if (ui && !got['dgb-sha256'] && !got['dgb-scrypt']) axeVerifiedAt = -Infinity; // check who answers there next cycle
    const out = {};
    for (const [k, v] of Object.entries(got)) { netLogged.delete(`netdiff ${k}`); out[k] = { difficulty: v.difficulty, height: v.height ?? null, source: v.source }; }
    return Object.keys(out).length ? out : null;
  }

  const relay = o.relay && Object.values(o.relay).some(Boolean)
    ? createRelay(o.relay, { fetchImpl, now, log, resolveAxeUi: () => resolveAxeDgb((m) => { const k = m.split(':')[0]; if (netLogged.get(k) !== m) { netLogged.set(k, m); log(m); } }) })
    : null;

  async function post(readings, checkins, samples, netdiff = null, poolChecks = [], relayEntries = [], apps = null, proxies = [], nodes = [], home = null, appReports = []) {
    const body = { v: 1, agent: { version: AGENT_VERSION }, readings, found: [...found.values()], checkins };
    if (apps) body.poolApps = apps;
    if (proxies.length) body.proxies = proxies;
    if (nodes.length) body.nodes = nodes; // 1.15+: node state and block results from the pool apps' own status pages
    if (home) body.homeApps = home; // Nodes & Pools: the apps on this machine
    if (netReport) body.net = netReport;
    if (netdiff) body.netdiff = netdiff;
    if (poolChecks.length) body.poolChecks = poolChecks;
    if (relayEntries.length) body.relay = relayEntries;
    if (samples.length) body.samples = samples;
    if (appReports.length) body.appReports = appReports; // asked for by the user on the dashboard
    if (pendingScan) body.scan = pendingScan;
    body.control = { split: controlOn() }; // 1.16+: whether this agent may change a LuxOS miner's split when asked
    const sentResults = splitResults.slice(0, 8);
    if (sentResults.length) body.splitResults = sentResults;
    let res;
    try {
      res = await fetchImpl(`${o.url.replace(/\/$/, '')}/api/agent/ingest`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${o.token}` },
        body: fitBody(body),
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
    const dropped = Array.isArray(j.netdiff?.dropped) ? j.netdiff.dropped.filter((x) => typeof x === 'string').slice(0, 5) : [];
    const note = dropped.length ? `netdiff not accepted: ${dropped.join('; ').slice(0, 300)}` : '';
    if (note !== (netLogged.get('push') ?? '')) { netLogged.set('push', note); if (note) log(note); }
    if (relay) relay.setWants(j.relayWant); // what the server wants relayed next (allowlisted, configured sources only)
    splitResults = splitResults.filter((x) => !sentResults.includes(x));
    splitAsks = cleanSplitRequests(j.splitChanges);
    sampleKeys = Array.isArray(j.sampleRequests) ? j.sampleRequests.filter((k) => typeof k === 'string' && /^[0-9a-f]{64}$/.test(k)).slice(0, 1) : []; // one per post; the server asks again for the rest
    appReportAsks = Array.isArray(j.appReportRequests)
      ? j.appReportRequests.filter((x) => x && typeof x.host === 'string' && x.host.length <= 253 && Number.isInteger(x.port) && x.port >= 1 && x.port <= 65535).slice(0, 1).map((x) => ({ host: x.host, port: x.port }))
      : [];
    return { ok: true, scanRequested: !!j.scanRequested };
  }

  /**
   * Monitor's reply may ask for a new hashrate split on a LuxOS miner (1.16; agent/luxsplit.mjs). Done only while
   * "Miner control" is on here, and only on a LuxOS miner this agent read on its last round. The result goes out with
   * the next post.
   */
  async function runSplits() {
    const asks = splitAsks;
    splitAsks = [];
    const fmt = (l) => (Array.isArray(l) ? l.map((x) => x.quota).join('/') : '?');
    for (const a of asks) {
      const d = devices.get(a.deviceKey);
      let r;
      if (!controlOn()) r = { ok: false, error: 'control-off' };
      else if (!d || d.vendor !== 'luxos' || d.fails > 0) r = { ok: false, error: 'not-read' };
      else { try { r = await setSplit(d.ip, a.quotas, { read: cg, write: splitWrite }); } catch { r = { ok: false, error: 'failed' }; } }
      splitResults.push({ id: a.id, ok: !!r.ok, error: r.ok ? null : String(r.error).slice(0, 24), before: r.before ?? null, after: r.after ?? null });
      log(`miner ${d?.ip ?? '(unknown)'}: split ${r.ok ? `set to ${fmt(r.after)} (was ${fmt(r.before)})` : `not changed: ${r.error}${r.restored === false ? ', and its earlier split could not be confirmed' : ''}`}, asked on Monitor`);
    }
    return asks.length;
  }

  /** One cycle: scan when due (or asked for), read all known miners, collect asked-for samples, post. */
  async function cycle({ forceScan = false } = {}) {
    const t = now();
    const recheck = scans === 1 && t - lastScanAt >= STARTUP_RECHECK_MS;
    const due = lastScanAt === 0 || t - lastScanAt >= scanEveryMs || forceScan || recheck || (rescanWanted && t - lastScanAt >= RESCAN_MIN_MS);
    if (recheck && !forceScan) log('scan again, 2 minutes after the start: miners still starting up then are found now');
    if (due) await scan();
    const { readings, checkins } = await poll();
    const samples = [];
    for (const key of sampleKeys) {
      const ip = found.get(key)?.ip ?? devices.get(key)?.ip;
      if (ip) { try { samples.push({ deviceKey: key, payload: await collectSample(ip) }); } catch (e) { oddReply(ip, e); } }
    }
    sampleKeys = [];
    let poolChecks = [];
    if (poolCheck) { try { poolChecks = await poolCheck(readings); } catch (e) { log(`fallback pool check: ${e?.message || e}`); } }
    let relayEntries = [];
    if (relay) { try { relayEntries = await relay.run(); } catch (e) { log(`relay: ${e?.message || e}`); } }
    let apps = null;
    if (poolApps) {
      const on = !!detectPools();
      if (!on) {
        if (detectWasOn !== false) { apps = { off: true }; poolApps.reset(); homeApps?.reset(); appReporter?.reset(); log('pool app detection: off'); }
      } else {
        if (detectWasOn === false) log('pool app detection: on');
        try { apps = await poolApps.detect(readings); } catch (e) { log(`pool app detection: ${e?.message || e}`); }
        // The whole list, also when it is empty; left out while it isn't known (Monitor then keeps what it has).
        if (apps && appReporter) { try { const u = await appReporter.unknowns(readings, apps); if (u) apps.unknown = u; } catch (e) { log(`unrecognized apps: ${e?.message || e}`); } }
      }
      detectWasOn = on;
    }
    let proxies = [];
    if (poolApps && detectWasOn && typeof poolApps.proxies === 'function') { try { proxies = await poolApps.proxies(); } catch (e) { log(`proxy status: ${e?.message || e}`); } }
    let nodes = [];
    if (poolApps && detectWasOn && typeof poolApps.nodes === 'function') { try { nodes = await poolApps.nodes(); } catch (e) { log(`node state: ${e?.message || e}`); } }
    // Runs beside the cycle (a syncing node answers slowly): this post carries the newest finished round.
    let home = null;
    if (homeApps && poolApps) { if (detectWasOn) { void homeApps.tick(); home = homeApps.latest(); } else if (apps?.off) home = { off: true }; }
    // A report on an unrecognized pool app, only when the user asked for it on the dashboard and detection is on.
    const appReports = [];
    const asks = appReportAsks;
    appReportAsks = [];
    if (appReporter && poolApps && detectWasOn) {
      for (const a of asks) { try { const r = await appReporter.collect(a.host, a.port); if (r) appReports.push(r); } catch (e) { log(`app report: ${e?.message || e}`); } }
    }
    const res = await post(readings, [...scanCheckins, ...checkins].slice(0, MAX_CHECKINS), samples, await readNetDiff(), poolChecks, relayEntries, apps, proxies, nodes, home, appReports);
    if (!res.ok && apps && !apps.off) poolApps.reset(); // not delivered: detect again next cycle
    if (!res.ok && apps?.off) detectWasOn = null; // tell Monitor again next time
    const again = res.ok && splitAsks.length ? (await runSplits()) > 0 : false; // true: post again soon, with the results
    return { ...res, scanned: due, readings: readings.length, again };
  }

  /** A summary for the settings page; no token, no addresses of miners. */
  const state = () => ({ lastScan, scanning: scanning ? { ...scanning } : null, containerOnly: !!netReport, miners: devices.size, detectPools: poolApps ? !!detectPools() : false, minerControl: controlOn() });

  return { scan, poll, post, cycle, state, devices, found: () => found };
}
