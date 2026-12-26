// Unrecognized pool apps (next agent release; on with pool app detection, off with it). When a miner mines to a
// home-network address where none of the apps in agent/poolapps.mjs answers, the agent:
//   1. by itself, tells Monitor only "an app I don't know serves this pool port", with a signature: a hash of which
//      of the fixed pages below answered, their server software's name and the field names in them. No values, no
//      titles, no addresses. Monitor uses it to tell a brand-new app from one somebody already reported.
//   2. only when the user asks on the dashboard (and then approves what they see there), builds a report of those
//      pages for Monitor's makers to add support from. Scrubbed here, before it leaves the home network.
// Read-only and fixed, like poolapps.mjs:
//   - Only a pool port a miner of this agent mines to, private addresses only, and only one this agent itself told
//     Monitor about: Monitor can ask for a report on such a port and on nothing else.
//   - A TCP connect to see whether a port in DISCOVER_PORTS listens (nothing sent), then HTTP GET of DISCOVER_PATHS on
//     the open ones: no login, no cookies, no redirects, 3 s and 64 KB each, at most MAX_GETS. Never the stratum port
//     itself, never RPC. On an Umbrel, when the pool is on this machine and shows no page there: Umbrel's inner Docker
//     network (INNER_PORTS, INNER_PATHS, at most MAX_INNER_SPOTS places).
//   - A page is kept only when it looks like a pool app's (HINT). A port where an app the agent already knows answers
//     is left out whole.
//   - Beside the cycle: a look never holds up the miners' readings for more than WAIT_MS.
//   - In the report: status, server header, content type, page title, and for JSON the field names, numbers, true and
//     false. A text is kept only under a field that says what kind of thing the app is (version, coin, algo, status,
//     …) and only when it is short and plain; every other text becomes <text>. A field whose name says password,
//     token, key, login and the like becomes <scrubbed>, whatever it holds. Names an app uses as field names (a list
//     keyed by worker or address) become <key>, and so does any name or text holding a word of a miner's pool
//     username or host name. Lists are cut to LIST_KEEP entries.
// No dependencies.
import crypto from 'node:crypto';
import net from 'node:net';
import dns from 'node:dns/promises';
import { APPS, PROBES, INNER_NET, matchProbe, isPrivateIPv4, onInnerNet, ownAddresses } from './poolapps.mjs';
import { tcpOpen, isXbtcDatum } from './homeapps.mjs';
import { scrubSample } from './scrub.mjs';

/** Where a pool app's own pages usually are. The miner's pool port + 1 is added (Public Pool's habit). */
export const DISCOVER_PORTS = Object.freeze([80, 3000, 3334, 4000, 8080, 2019, 7152, 5000, 8000, 8081]);
export const DISCOVER_PATHS = Object.freeze(['/', '/api/info', '/api/about', '/api/pools', '/api/status', '/api/stats', '/status', '/stats.json']);
/** Umbrel's inner network: the ports apps publish their page on there. */
export const INNER_PORTS = Object.freeze([3000, 80, 8080]);
export const INNER_PATHS = Object.freeze(['/api/about', '/']);
/** GETs on the pool's own host, per look. */
export const MAX_GETS = 40;
/** Places (address and port) looked at on Umbrel's inner network, lowest address first. */
export const MAX_INNER_SPOTS = 32;
export const GET_PARALLEL = 4;
export const GET_TIMEOUT_MS = 3000;
export const MAX_PAGE_BYTES = 64 * 1024;
/** A post waits this long for a look that is under way; what isn't ready goes with a later post. */
export const WAIT_MS = 6000;
/** A finished report waits this long for the post that carries it. */
export const REPORT_KEEP_MS = 10 * 60_000;
/** Unknown pool ports told to Monitor per post. */
export const MAX_UNKNOWN = 4;
/** An unknown port is looked at again this often. */
export const LOOK_EVERY_MS = 24 * 3600_000;
/** Monitor takes a report of at most 100 KB, in a post of at most 256 KB. */
export const MAX_REPORT_BYTES = 96 * 1024;
export const LIST_KEEP = 3;
export const TEXT_KEEP = 200;
const MAX_DEPTH = 6;
const MAX_KEYS = 60;
const PARALLEL = 128;

/** Words that make a page a pool app's (in its title, server header or field names). A node, a wallet or a block explorer is not one. */
export const HINT = /(?<!mem)(?<!thread)(?<!connection)(?<!connection_)pool|stratum|hash_?rate|miner|mining|worker|shares?\b|best_?(share|diff)|datum|solo\b/i;

const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
const cleanHost = (h) => String(h ?? '').trim().toLowerCase().replace(/^[a-z0-9+.-]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/;
const validPort = (p) => Number.isInteger(p) && p >= 1 && p <= 65535;

/** Every pool a reading names: [{host, port}] (in use, fallback, other pool groups), cleaned. */
export function minerPools(readings) {
  const out = new Map();
  for (const r of Array.isArray(readings) ? readings : []) {
    if (!r || r.ok === false) continue;
    const all = [{ host: r.stratumHost, port: r.stratumPort }, ...(Array.isArray(r.pools) ? r.pools : []), ...(Array.isArray(r.poolList) ? r.poolList : [])];
    for (const p of all) {
      const host = cleanHost(p?.host);
      const port = Number(p?.port);
      if (host && HOST_RE.test(host) && validPort(port)) out.set(`${host}:${port}`, { host, port });
    }
  }
  return [...out.values()];
}

/** The pool ports no known app serves: [{host, port}]. report: what poolapps.mjs found ({hosts, apps}). */
export function unknownPools(readings, report) {
  if (!report || !Array.isArray(report.hosts)) return [];
  const served = new Set((report.apps ?? []).map((a) => `${a.host}:${a.port}`));
  return minerPools(readings).filter((p) => report.hosts.includes(p.host) && !served.has(`${p.host}:${p.port}`)).slice(0, MAX_UNKNOWN);
}

/**
 * Words that are the user's own: the parts of every pool username and miner host name in the readings (a wallet
 * address, a worker name), lower case. A field name or a text holding one never leaves.
 */
export function privateWords(readings) {
  const out = new Set();
  const add = (s) => { for (const w of String(s ?? '').toLowerCase().split(/[^a-z0-9]+/)) if (w.length >= 3 && !/^\d+$/.test(w) && out.size < 400) out.add(w); };
  for (const r of Array.isArray(readings) ? readings : []) {
    if (!r) continue;
    add(r.stratumUser); add(r.hostname);
    for (const p of [...(Array.isArray(r.pools) ? r.pools : []), ...(Array.isArray(r.poolList) ? r.poolList : [])]) add(p?.user);
  }
  return out;
}
const NO_WORDS = new Set();
const tokens = (s) => String(s).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** Does this text hold one of the user's own words (a whole word, or a long one anywhere)? */
const hasWord = (s, words) => words.size > 0 && (tokens(s).some((t) => words.has(t)) || [...words].some((w) => w.length >= 8 && String(s).toLowerCase().includes(w)));

/** One GET, read-only: {status, server, type, title, generator, json} or null (no answer). */
export async function pageGet(host, port, path, { fetchImpl = fetch, timeoutMs = GET_TIMEOUT_MS, maxBytes = MAX_PAGE_BYTES } = {}) {
  let res;
  try {
    res = await fetchImpl(`http://${host}:${port}${path}`, { method: 'GET', redirect: 'manual', credentials: 'omit', headers: { accept: 'application/json, text/html;q=0.8' }, signal: AbortSignal.timeout(timeoutMs) });
  } catch { return null; }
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
        text += dec.decode(value, { stream: true });
        if (n >= maxBytes) { await reader.cancel().catch(() => {}); break; }
      }
    } else {
      text = (await res.text()).slice(0, maxBytes);
    }
  } catch { text = ''; }
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  if (json !== null && typeof json !== 'object') json = null;
  const html = json == null && /<html|<title|<!doctype/i.test(text);
  return {
    status: res.status,
    server: res.headers?.get?.('server') ?? null,
    type: (res.headers?.get?.('content-type') ?? '').split(';')[0].trim().toLowerCase().slice(0, 60) || null,
    title: html ? (/<title[^>]*>([^<]{1,200})<\/title>/i.exec(text)?.[1].trim() ?? null) : null,
    generator: html ? (/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,100})["']/i.exec(text)?.[1].trim() ?? null) : null,
    json,
  };
}

/** The field names of a JSON reply, two levels deep (for the signature and the hint): the names the report would hold. */
export function fieldNames(j, depth = 2, words = NO_WORDS) {
  const out = new Set();
  const walk = (x, pre, d) => {
    if (Array.isArray(x)) { for (const v of x) walk(v, `${pre}[]`, d); return; }
    if (!isObj(x) || d <= 0) return;
    for (const k of Object.keys(x)) {
      if (k === '<more fields>') continue;
      const name = k.replace(/ #\d+$/, ''); // the entries of a list keyed by name count as one
      out.add(pre ? `${pre}.${name}` : name);
      walk(x[k], pre ? `${pre}.${name}` : name, d - 1);
    }
  };
  walk(shape(j, depth + 2, words), '', depth);
  return [...out].sort().slice(0, 80);
}

const SECRETS = [
  [/\b(?:bitcoincash:|bchtest:)?[qp][02-9ac-hj-np-z]{41}\b/g, '<address>'],
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '<email>'],
  [/\b[0-9a-f]{32,}\b/gi, '<hex>'],
  [/\b[A-Za-z0-9+/_-]{40,}={0,2}/g, '<long>'],
];
/** A text with everything identifying replaced, cut to TEXT_KEEP. For a page's title and server header. */
export function cleanText(s, words = NO_WORDS) {
  let t = String(scrubSample(String(s ?? '')));
  for (const [re, rep] of SECRETS) t = t.replace(re, rep);
  t = t.replace(/[^\x20-\x7e\u00a0-\uffff]/g, ' ');
  if (words.size) t = t.replace(/[A-Za-z0-9]+/g, (w) => (words.has(w.toLowerCase()) || [...words].some((x) => x.length >= 8 && w.toLowerCase().includes(x)) ? '<name>' : w));
  return t.length > TEXT_KEEP ? `${t.slice(0, TEXT_KEEP)}…` : t;
}

/** A field with one of these in its name is never sent, whatever it holds. */
const SECRET_KEY = /pass|pwd|secret|token|credential|cookie|auth|priv|seed|mnemonic|signature|key$|^key|^pin$|^otp$|^code$/i;
/** A text is kept only in a field named like this: what kind of thing the app is, never who runs it. */
const SAFE_TEXT_KEY = /(version|coin|symbol|ticker|algo|algorithm|chain|status|state|mode|type|kind|unit|currency|software|protocol)s?$/i;
const SAFE_TEXT = /^[A-Za-z0-9 ._+\-/()]{0,40}$/;
const VERSION_WORD = /^v?\d+(\.\d+)*[A-Za-z0-9.+-]*$/;
/** A field name as a programmer writes one. Anything else (a dot, a dash, a space, a digit first) is somebody's name for something. */
const NAME_OK = /^[A-Za-z_][A-Za-z0-9_]{0,39}$/;
/** A field that holds one entry per person or machine: its own field names are those people's names. */
const MAP_PARENT = /(workers|miners|users|clients|accounts|addresses|wallets|payouts|peers|sessions|devices|rigs|connections)$/i;
/** The words a count of such things is made of ("active", "bestShare", "hashrate_1h"). */
const STAT_WORD = /^(count|total|all|active|inactive|online|offline|idle|connected|disconnected|alive|dead|max|min|avg|average|sum|current|peak|num|number|size|length|limit|accepted|rejected|stale|invalid|valid|best|last|first|hash|rate|hashrate|difficulty|diff|shares?|workers?|miners?|users?|per|second|minute|hour|day|\d+[smhd]?)$/;
const statName = (k) => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split('_').filter(Boolean).every((w) => STAT_WORD.test(w));

/** A text value for the report: itself when its field and its look are harmless, else <text>. */
function safeText(s, key, words) {
  const t = s.trim();
  if (!SAFE_TEXT_KEY.test(key) || !SAFE_TEXT.test(t) || cleanText(t) !== t || hasWord(t, words)) return '<text>';
  if (t.split(/[ /()]+/).some((w) => w.includes('.') && !VERSION_WORD.test(w))) return '<text>'; // a host name
  return t;
}
/** A field name for the report: itself, or what it was replaced with (an address, a name). */
function fieldName(k, words) {
  const c = cleanText(k);
  const m = /<[a-z0-9]+>/.exec(c);
  if (m) return m[0];
  return NAME_OK.test(k) && !hasWord(k, words) ? k : '<key>';
}
/** Are an object's field names the names of things (workers, addresses), not of fields? */
function keyedByName(x, key) {
  const vals = Object.values(x);
  if (!vals.length) return false;
  if (vals.every(isObj)) {
    if (MAP_PARENT.test(key)) return true;
    // Two or more entries of the same make-up: a list keyed by name.
    const first = Object.keys(vals[0]);
    return vals.length >= 2 && first.length > 0 && vals.every((v) => { const ks = Object.keys(v); return ks.filter((k) => first.includes(k)).length >= 0.6 * Math.max(ks.length, first.length); });
  }
  return false;
}

/**
 * A JSON reply for the report: field names, numbers, true and false; a text only where safeText allows it; lists cut
 * to LIST_KEEP. words: privateWords().
 */
export function shape(j, depth = MAX_DEPTH, words = NO_WORDS) {
  const walk = (x, key, d) => {
    if (x === null || typeof x === 'boolean') return x;
    if (SECRET_KEY.test(key)) return '<scrubbed>';
    if (typeof x === 'number') return Number.isFinite(x) ? x : null;
    if (typeof x === 'string') return safeText(x, key, words);
    if (d <= 0) return Array.isArray(x) ? '<list>' : '<object>';
    if (Array.isArray(x)) {
      const out = x.slice(0, LIST_KEEP).map((v) => walk(v, key, d - 1));
      if (x.length > LIST_KEEP) out.push(`<${x.length - LIST_KEEP} more>`);
      return out;
    }
    if (isObj(x)) {
      const out = {};
      const keys = Object.keys(x);
      const named = keyedByName(x, key);
      // One number or text per person ("workers": {"garage": 5}): only the words of a count are field names there.
      const vals = Object.values(x);
      const counts = !named && MAP_PARENT.test(key) && vals.every((v) => v !== null && typeof v !== 'object' && typeof v === typeof vals[0]);
      const seen = new Map();
      for (const k of keys.slice(0, MAX_KEYS)) {
        let name = fieldName(k, words);
        if (name === k && (named || (counts && !statName(k)))) name = '<key>';
        // The first LIST_KEEP entries of a list keyed by name stand for the rest.
        const n = (seen.get(name) ?? 0) + 1;
        seen.set(name, n);
        if (n > LIST_KEEP) continue;
        out[n > 1 ? `${name} #${n}` : name] = walk(x[k], name.startsWith('<') ? '' : name, d - 1);
      }
      if (keys.length > MAX_KEYS) out['<more fields>'] = keys.length - MAX_KEYS;
      return out;
    }
    return null;
  };
  return walk(j, '', depth);
}

const serverName = (s) => String(s ?? '').trim().split(/[\s/(]/)[0].toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 40);
/** Is this reply a mining app's page? */
export function hinted(page) {
  if (!page) return false;
  if (page.json != null) return HINT.test(`${page.server ?? ''} ${fieldNames(page.json).join(' ')}`);
  return HINT.test(`${page.server ?? ''} ${page.title ?? ''} ${page.generator ?? ''}`);
}
const KNOWN_IDS = Object.freeze([...new Set([...PROBES.map((p) => p.id), 'axedgb', 'ckpool-bch', 'fracattack'])]);
/** The front pages of apps the agent knows, by title. Used only on a host where pool app detection found one. */
const KNOWN_TITLE = /\b(public[- ]?pool|splash (pool|proxy|lan relay)|datum gateway|axedgb|fracattack)\b/i;
/** Is this reply from an app the agent already knows? Whatever its port and path. */
export function knownPage(page, knownHere = false) {
  const reply = { status: page.status, server: page.server, json: page.json };
  return KNOWN_IDS.some((id) => matchProbe(id, reply)) || isXbtcDatum(page.title) || (knownHere && KNOWN_TITLE.test(page.title ?? ''));
}

/** The signature of a pool port where no page was found: of the port alone. Monitor knows it says nothing about the app. */
export const bareSignature = (port) => crypto.createHash('sha256').update(`stratum:${port}`).digest('hex');

/**
 * The signature of an unknown app: 64 hex. From the miner's pool port and, per kept page, where it is (never an
 * address), the server software's name and its field names as the report would hold them. No values and no titles, so
 * it says nothing about the user and is the same for everyone who runs that app. Without a page: bareSignature().
 */
export function signature(port, pages, words = NO_WORDS) {
  if (!pages.length) return bareSignature(port);
  const lines = pages.map((p) => `${p.where}:${p.port}${p.path}|${serverName(p.server)}|${p.json != null ? fieldNames(p.json, 2, words).join(',') : 'html'}`).sort();
  return crypto.createHash('sha256').update([`stratum:${port}`, ...lines].join('\n')).digest('hex');
}

/** What kind of system the agent runs on (for the report): 'umbrel', 'startos', 'docker' or the OS name. */
export function systemName({ own = ownAddresses(), env = process.env, platform = process.platform, exists = () => false } = {}) {
  if (onInnerNet(own)) return 'umbrel';
  if ([...own].some((a) => a.startsWith('10.0.3.')) || env.STARTOS === '1') return 'startos';
  if (exists('/.dockerenv')) return 'docker';
  return String(platform).slice(0, 20);
}

const COUNTED = ['address', 'id', 'ip', 'ip6', 'host', 'mac', 'scrubbed', 'hex', 'long', 'email', 'text', 'key', 'name'];
/** How many of each kind of thing were removed, counted in the finished text. */
export function removedCounts(text) {
  const out = {};
  for (const k of COUNTED) { const n = text.split(`<${k}>`).length - 1; if (n) out[k] = n; }
  return out;
}

/** The report as text (JSON), at most MAX_REPORT_BYTES: pages are dropped from the end until it fits. words: privateWords(). */
export function buildReport({ system, agentVersion, port, sig, pages, words = NO_WORDS }) {
  const shaped = pages.map((p) => ({
    where: p.where, port: p.port, path: p.path, status: p.status,
    server: p.server ? cleanText(p.server, words) : null, type: p.type,
    title: p.title ? cleanText(p.title, words) : null, generator: p.generator ? cleanText(p.generator, words) : null,
    fields: p.json != null ? shape(p.json, MAX_DEPTH, words) : null,
  }));
  for (let n = shaped.length; n >= 0; n--) {
    const body = { v: 1, system, agent: agentVersion, poolPort: port, signature: sig, pages: shaped.slice(0, n) };
    if (n < shaped.length) body.pagesLeftOut = shaped.length - n;
    const text = JSON.stringify({ ...body, removed: removedCounts(JSON.stringify(body)) }, null, 1);
    if (Buffer.byteLength(text) <= MAX_REPORT_BYTES) return text;
  }
  return null;
}

async function pool(items, n, fn) {
  const it = items[Symbol.iterator]();
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { for (let x = it.next(); !x.done; x = it.next()) await fn(x.value); }));
}

/**
 * @param {{now?: () => number, get?: typeof pageGet, open?: typeof tcpOpen, own?: () => Set<string>, waitMs?: number,
 *   lookup?: (h: string) => Promise<string|null>, system?: () => string, agentVersion?: string, log?: Function}} [o]
 */
export function createAppReporter(o = {}) {
  const now = o.now ?? Date.now;
  const get = o.get ?? pageGet;
  const open = o.open ?? tcpOpen;
  const own = o.own ?? (() => ownAddresses());
  const lookup = o.lookup ?? (async (h) => { try { return (await dns.lookup(h, { family: 4 })).address; } catch { return null; } });
  const log = o.log ?? (() => {});
  const waitMs = o.waitMs ?? WAIT_MS;
  /** 'host:port' → {at, sig, pages, skip}: the unknown pool ports this agent found. skip: not told to Monitor. */
  const seen = new Map();
  /** 'host:port' → {at, report}: a finished report, until a post takes it. */
  const reports = new Map();
  /** What the last detection found: the unknown ports, the hosts with a known app, the user's own words. */
  let wanted = new Set();
  let knownHosts = new Set();
  let words = NO_WORDS;
  /** Looks under way, one after the other, beside the cycle. */
  const busy = new Map();
  let chain = Promise.resolve();
  function start(k, fn) {
    if (busy.has(k)) return;
    const p = chain.then(fn).catch((e) => log(`unrecognized apps: ${e?.message || e}`)).finally(() => busy.delete(k));
    busy.set(k, p);
    chain = p;
  }
  /** Wait for the looks under way, at most waitMs. */
  async function settle() {
    if (!busy.size) return;
    let timer;
    await Promise.race([Promise.allSettled([...busy.values()]), new Promise((r) => { timer = setTimeout(r, waitMs); timer.unref?.(); })]);
    clearTimeout(timer);
  }

  async function resolvePrivate(h) {
    if (net.isIP(h) === 4) return isPrivateIPv4(h) ? h : null;
    if (net.isIP(h)) return null;
    const ip = await lookup(h);
    return ip && isPrivateIPv4(ip) ? ip : null;
  }

  /** GET each [host, port, path]; keep the pool app pages. A host and port where a known app answers is left out whole. */
  async function readPages(where, jobs, knownHere) {
    const got = new Array(jobs.length).fill(null);
    await pool(jobs.map((j, i) => [j, i]), GET_PARALLEL, async ([[h, p, path], i]) => { got[i] = await get(h, p, path); });
    const known = new Set();
    jobs.forEach(([h, p], i) => { if (got[i] && got[i].status === 200 && knownPage(got[i], knownHere)) known.add(`${h}:${p}`); });
    const pages = [];
    jobs.forEach(([h, p, path], i) => {
      const page = got[i];
      if (page && page.status === 200 && !known.has(`${h}:${p}`) && hinted(page)) pages.push({ where, port: p, path, ...page });
    });
    return { pages, known: known.size };
  }

  /**
   * The pool app pages of an unknown app: {pages, known}. On the pool's host; and only when it shows none there, the
   * pool is on this machine and this machine is an Umbrel: on Umbrel's inner network. known: places where an app the
   * agent knows answered. The same pages come out of every look at the same setup, whatever answers first.
   */
  async function look(ip, port, knownHere) {
    const ownSet = own();
    const ports = [...new Set([...DISCOVER_PORTS, port + 1])].filter((p) => p !== port && validPort(p));
    const up = [];
    await pool(ports, 16, async (p) => { if (await open(ip, p)) up.push(p); });
    up.sort((a, b) => ports.indexOf(a) - ports.indexOf(b));
    const jobs = [];
    for (const p of up) for (const path of new Set([...DISCOVER_PATHS, ...PROBES.filter((x) => x.port === p).map((x) => x.path)])) jobs.push([ip, p, path]);
    const host = await readPages('host', jobs.slice(0, MAX_GETS), knownHere);
    if (host.pages.length || !ownSet.has(ip) || !onInnerNet(ownSet)) return host;
    const spots = [];
    for (let i = 2; i < 255; i++) for (const p of INNER_PORTS) spots.push([`${INNER_NET}.${i}`, p]);
    const open2 = [];
    await pool(spots, PARALLEL, async (s) => { if (!ownSet.has(s[0]) && await open(...s)) open2.push(s); });
    const at = (s) => Number(s[0].split('.')[3]) * 100_000 + s[1];
    open2.sort((a, b) => at(a) - at(b));
    const inner = [];
    for (const [h, p] of open2.slice(0, MAX_INNER_SPOTS)) for (const path of INNER_PATHS) inner.push([h, p, path]);
    const r = await readPages('inner', inner, knownHere);
    return { pages: r.pages, known: host.known + r.known };
  }

  return {
    /**
     * The unknown pool ports to tell Monitor about: [{host, port, sig}], or null when it isn't known yet (a look is
     * still under way, or failed): Monitor then keeps what it has. Each port is looked at once a day, beside the cycle;
     * in between its last signature is sent again, so Monitor knows it is still there. A port that shows no page of
     * its own on a host where a known app runs is left out: most likely that app, on another port.
     */
    async unknowns(readings, report) {
      const list = unknownPools(readings, report);
      const key = (u) => `${u.host}:${u.port}`;
      wanted = new Set(list.map(key));
      knownHosts = new Set((report?.apps ?? []).map((a) => a.host));
      words = privateWords(readings);
      for (const k of [...seen.keys()]) if (!wanted.has(k)) seen.delete(k);
      for (const k of [...reports.keys()]) if (!wanted.has(k)) reports.delete(k);
      for (const u of list) {
        const k = key(u);
        const e = seen.get(k);
        if (e && now() - e.at < LOOK_EVERY_MS) continue;
        start(k, async () => {
          const ip = await resolvePrivate(u.host);
          if (!ip || !wanted.has(k)) return; // not found now: the last signature stands, and the next detection tries again
          const r = await look(ip, u.port, knownHosts.has(u.host));
          if (!wanted.has(k)) return;
          const skip = !r.pages.length && (knownHosts.has(u.host) || r.known > 0);
          if (!seen.has(k)) log(`unrecognized pool app on port ${u.port}: ${r.pages.length} page${r.pages.length === 1 ? '' : 's'} found${skip ? ' (a known app is on this host: not reported)' : ''}`);
          seen.set(k, { at: now(), sig: signature(u.port, r.pages, words), pages: r.pages.length, skip });
        });
      }
      await settle();
      const out = [];
      for (const u of list) {
        const e = seen.get(key(u));
        if (!e) return null;
        if (!e.skip) out.push({ host: u.host, port: u.port, sig: e.sig });
      }
      return out;
    },
    /**
     * The report for one unknown pool port, asked for by the user on the dashboard: {host, port, sig, payload}, or null
     * (not ready yet: Monitor asks again with its next reply). Only for a port unknowns() told Monitor about.
     */
    async collect(host, port) {
      const h = cleanHost(host);
      const k = `${h}:${port}`;
      if (!HOST_RE.test(h) || !validPort(port) || !wanted.has(k) || !seen.has(k) || seen.get(k).skip) return null;
      const take = () => { const r = reports.get(k); reports.delete(k); return r && now() - r.at < REPORT_KEEP_MS ? r.report : null; };
      const ready = take();
      if (ready) return ready;
      start(`report:${k}`, async () => {
        const ip = await resolvePrivate(h);
        if (!ip || !wanted.has(k)) return;
        const r = await look(ip, port, knownHosts.has(h));
        if (!wanted.has(k)) return;
        const sig = signature(port, r.pages, words);
        const payload = buildReport({ system: (o.system ?? (() => systemName({ own: own() })))(), agentVersion: o.agentVersion ?? null, port, sig, pages: r.pages, words });
        if (!payload) return;
        // The list and the report say the same signature from here on.
        seen.set(k, { ...seen.get(k), at: now(), sig, pages: r.pages.length, skip: false });
        reports.set(k, { at: now(), report: { host: h, port, sig, payload } });
      });
      await settle();
      return take();
    },
    reset() { seen.clear(); reports.clear(); wanted = new Set(); },
  };
}

export { APPS };
