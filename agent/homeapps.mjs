// Nodes & Pools (next agent release; on with pool app detection, off with it): the pool apps and nodes that run on THIS
// machine, whether or not a miner points at them yet, so a node that was just installed shows up while it syncs.
// Read-only and fixed, like agent/poolapps.mjs:
//   - Only this machine: its own address, and, on an Umbrel, Umbrel's inner Docker network (INNER_NET). No other box.
//   - A plain TCP connect to see whether something listens (nothing sent), then HTTP GET of the fixed pages below. No
//     login, no password, no RPC, no stratum, no Docker access.
//   - A reply is matched and dropped. What goes to Monitor: this machine's home-network address and, per app, its type,
//     its version, and for its node: answering, syncing, block and header height, peers, how much is verified, pruned or
//     full, and the size on disk. Never payout addresses, worker names or settings.
//   - It runs beside the miner readings, never in their way: a node that is syncing can take 10 s to answer.
// No dependencies.
import net from 'node:net';
import os from 'node:os';
import { detectHost, probeGet, matchProbe, readNodeFacts, onInnerNet, ownAddresses, isPrivateIPv4, NODE_PAGES, PROBES, INNER_NET, INNER_PORT, MAX_NODE_PAGE_BYTES } from './poolapps.mjs';

/** Look for new apps this often; a known app is read again on every check. */
export const DISCOVER_EVERY_MS = 5 * 60 * 1000;
/** A syncing node's page is slow (FracAttack: 8 s measured, Dec 23 2026). */
export const PAGE_TIMEOUT_MS = 15_000;
export const CONNECT_TIMEOUT_MS = 800;
/** A result older than this is not sent. */
export const REPORT_MAX_AGE_MS = 3 * 60 * 1000;
/** Where the "DATUM for xBTC" Umbrel app shows its page on the inner network. */
export const XBTC_PORT = 80;
const PARALLEL = 128;
/** Forwarders, not nodes or pools. */
const LEFT_OUT = new Set(['splash-proxy', 'splash-relay']);
const TYPE = { 'public-pool-umbrel': 'public-pool' };
const VIRTUAL_IFACE = /^(lo|docker|br-|veth|virbr|tailscale|wg|tun|tap|dind|umbrel-vm|podman|lxc|cni|flannel)/i;

/** This machine's address on the home network: the first private IPv4 on a real network card (null: none). */
export function lanAddress(ifaces = os.networkInterfaces()) {
  for (const [name, list] of Object.entries(ifaces ?? {})) {
    if (VIRTUAL_IFACE.test(name)) continue;
    for (const a of list ?? []) {
      if ((a.family === 'IPv4' || a.family === 4) && !a.internal && isPrivateIPv4(a.address) && !a.address.startsWith('169.254.') && !a.address.startsWith(`${INNER_NET}.`)) return a.address;
    }
  }
  return null;
}

/** Does something listen there? A TCP connect, closed at once; nothing is sent. */
export function tcpOpen(host, port, timeoutMs = CONNECT_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    const end = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(timeoutMs, () => end(false));
    s.once('connect', () => end(true));
    s.once('error', () => end(false));
  });
}

/** The title of a web page (at most 16 KB read), or null. */
export async function pageTitle(host, port, { fetchImpl = fetch, timeoutMs = 5000 } = {}) {
  try {
    const res = await fetchImpl(`http://${host}:${port}/`, { method: 'GET', redirect: 'manual', credentials: 'omit', signal: AbortSignal.timeout(timeoutMs) });
    if (res.status !== 200 || !res.body) return null;
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let text = '';
    while (text.length < 16_384 && !/<\/title>/i.test(text)) {
      const { done, value } = await reader.read();
      if (done) break;
      text += dec.decode(value, { stream: true });
    }
    await reader.cancel().catch(() => {});
    return /<title>([^<]{1,200})<\/title>/i.exec(text)?.[1].trim() ?? null;
  } catch { return null; }
}
export const isXbtcDatum = (title) => typeof title === 'string' && /xbtc/i.test(title) && /datum/i.test(title);

const num = (x, max) => (typeof x === 'number' && Number.isFinite(x) && x >= 0 && x <= max ? x : null);
/** What an app's page says about its node: readNodeFacts, and how far it is, pruned or full, and its size (pure). */
export function readHomeFacts(app, j, pageTime = null) {
  const f = readNodeFacts(app, j, pageTime);
  if (!f) return null;
  const n = app === 'datum' ? j.node : j;
  return { answering: f.answering, syncing: f.syncing, blocks: f.blocks, headers: f.headers, peers: f.peers,
    progress: num(n.verificationprogress ?? n.verification_progress, 1),
    pruned: typeof n.pruned === 'boolean' ? n.pruned : null,
    size: Number.isInteger(n.size_on_disk) ? num(n.size_on_disk, 1e15) : null };
}

async function pool(items, n, fn) {
  const it = items[Symbol.iterator]();
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { for (let x = it.next(); !x.done; x = it.next()) await fn(x.value); }));
}

/**
 * @param {{now?: () => number, get?: typeof probeGet, open?: typeof tcpOpen, title?: typeof pageTitle, ifaces?: () => object, log?: Function}} [o]
 */
export function createHomeApps(o = {}) {
  const now = o.now ?? Date.now;
  const get = o.get ?? probeGet;
  const open = o.open ?? tcpOpen;
  const title = o.title ?? pageTitle;
  const ifaces = o.ifaces ?? (() => os.networkInterfaces());
  const log = o.log ?? (() => {});
  /** type → {app, version, at, port}: port is the page's. */
  let known = new Map();
  let lastLook = null;
  let latest = null; // {at, report}
  let running = null;
  let gen = 0; // reset() while a check runs: its result is dropped

  async function look(ip, own) {
    const found = new Map();
    const add = (app, version, at, port) => { const t = TYPE[app] ?? app; if (!LEFT_OUT.has(app) && !found.has(t)) found.set(t, { app, version: version ?? null, at, port }); };
    for (const f of await detectHost(ip, { get, own })) add(f.app, f.version, f.at, PROBES.find((p) => p.id === f.app)?.port ?? INNER_PORT);
    if (onInnerNet(own)) {
      const spots = [];
      for (let i = 2; i < 255; i++) for (const port of [INNER_PORT, XBTC_PORT]) spots.push([`${INNER_NET}.${i}`, port]);
      const up = [];
      await pool(spots, PARALLEL, async (s) => { if (await open(...s)) up.push(s); });
      await Promise.all(up.map(async ([at, port]) => {
        if (port === XBTC_PORT) { if (isXbtcDatum(await title(at, port))) add('xbtc-datum', null, at, port); return; }
        const reply = await get(at, port, '/api/about', { timeoutMs: PAGE_TIMEOUT_MS });
        for (const id of ['axedgb', 'ckpool-bch', 'fracattack']) { const m = matchProbe(id, reply); if (m) add(id, m.version, at, port); }
      }));
    }
    return found;
  }

  /** One round: look for new apps when due, read the known ones. {ip, apps} or null (no home-network address). */
  async function check() {
    const g = gen;
    const ip = lanAddress(ifaces());
    if (!ip) return null;
    const t = now();
    if (lastLook == null || t - lastLook >= DISCOVER_EVERY_MS) {
      const found = await look(ip, ownAddresses(ifaces()));
      if (g !== gen) return null;
      for (const [type, a] of found) { if (!known.has(type)) log(`nodes & pools: found ${type}`); known.set(type, a); }
      lastLook = t;
    }
    const apps = [];
    await Promise.all([...known].map(async ([type, a]) => {
      const page = NODE_PAGES[a.app];
      let node = null;
      if (page) {
        const r = await get(a.at, a.port, page.node, { timeoutMs: PAGE_TIMEOUT_MS, maxBytes: MAX_NODE_PAGE_BYTES });
        if (r?.status === 200) node = readHomeFacts(a.app, r.json, r.date ?? Math.round(now() / 1000));
      }
      // No page, or it didn't answer in time: running as long as something still listens there.
      if (!node && !(await open(a.at, a.port))) {
        if (g !== gen) return;
        known.delete(type); // stopped, or restarted at another inner address: look again on the next round
        lastLook = null;
        return;
      }
      apps.push({ type, version: a.version, node });
    }));
    if (g !== gen) return null;
    return { ip, apps: apps.sort((x, y) => (x.type < y.type ? -1 : 1)) };
  }

  return {
    check,
    /** Start a round unless one is still running. Callers don't wait for it; it never throws. */
    tick() {
      if (running) return running;
      const g = gen;
      running = check().then((report) => { if (report && g === gen) latest = { at: now(), report }; })
        .catch((e) => log(`nodes & pools: ${e?.message || e}`)).finally(() => { running = null; });
      return running;
    },
    /** The newest finished round, or null (none yet, or too old). */
    latest: () => (latest && now() - latest.at <= REPORT_MAX_AGE_MS ? latest.report : null),
    reset() { gen++; known = new Map(); lastLook = null; latest = null; },
  };
}
