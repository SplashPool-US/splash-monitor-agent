// Scrub a raw device sample before anyone sees or sends it: MACs, serials/DNA, Wi-Fi names and passwords, hostnames, IP
// addresses (v4 and v6), pool hosts, usernames, passwords, API keys, email and wallet addresses. By the name of a field
// (JSON, or "User=..", "SN[..]", "Host: .." in text) and by what a value looks like. When in doubt it removes too much:
// a sample is for telling a device's format, not its settings. Pure.

/** No more than a sample holds (agent.mjs MAX_SAMPLE_BYTES). */
const MAX_TEXT = 100 * 1024;
const GONE = '<scrubbed>';

const WORD = new Set(['ip', 'ipv', 'mac', 'sn', 'psn', 'dna', 'key', 'dns', 'auth', 'gw']);
const PART = /pass|pwd|psk|ssid|wifi|token|secret|credential|cookie|serial|host|user|worker|wallet|payout|addr|email|login|account|gateway|netmask|proxy|uuid|minerid|chipdata|stratumurl|(?:device|miner|rig|nick)name|(?:mac|sn|dna|key)\d*$|^mac(?!hine)|(?:lan|wan|eth|net|local|static|device|pool)ip\d*$/;
/** Does a field with this name hold something about the owner? stratumPassword, wifi_pass, pass1, apiKey, PCB SN, ... */
export function isPrivateKey(k) {
  const words = String(k).slice(0, 200).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => WORD.has(w.replace(/\d+$/, ''))) || PART.test(words.join(''));
}

const PATTERNS = [
  [/\b[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}\b/gi, '<mac>'],
  [/\b(?=\d*[a-f])[0-9a-f]{12}\b/gi, '<mac>'], // without separators
  [/[^\s@"'<>=,|]{1,64}@[^\s@"'<>,|]{1,255}/g, '<email>'],
  [/\b(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, '<ip>'],
  [/\b(?:[0-9a-f]{1,4}:){5,7}[0-9a-f]{1,4}\b/gi, '<ip6>'],
  [/(?:\b[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?\b/gi, '<ip6>'],
  // Wallet addresses, with the worker name after them.
  [/\b(bc1|tb1|ltc1|dgb1|tltc1|fb1)[0-9a-z]{20,90}\b(?:[._][\w.-]{1,64})?/gi, '<address>'],
  [/\b(?:bitcoincash:)?[qp][0-9a-z]{41}\b(?:[._][\w.-]{1,64})?/gi, '<address>'],
  [/\b[13LMDSA][1-9A-HJ-NP-Za-km-z]{25,40}\b(?:[._][\w.-]{1,64})?/g, '<address>'],
  [/\b0x[0-9a-f]{40}\b(?:[._][\w.-]{1,64})?/gi, '<address>'],
  [/\b(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{25,}\b/g, '<id>'], // keys, tokens, hashes
  [/\b(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}(:\d{1,5})?\b/gi, (m, port) => `<host>${port ?? ''}`], // pool.example.com:3333
];

/** The value after each private name keyRe finds (its last character ends the name) is replaced, up to where valueRe ends. */
function cut(t, keyRe, valueRe, as = GONE) {
  let out = ''; let at = 0; let m;
  keyRe.lastIndex = 0;
  while ((m = keyRe.exec(t))) {
    if (!isPrivateKey(m[1])) continue;
    const from = keyRe.lastIndex;
    valueRe.lastIndex = from;
    const v = valueRe.exec(t);
    if (!v || !v[0]) continue;
    out += t.slice(at, from) + as;
    at = from + v[0].length;
    keyRe.lastIndex = at;
  }
  return out + t.slice(at);
}

function scrubText(s) {
  let t = String(s).slice(0, MAX_TEXT);
  // "name": value, in JSON that didn't parse (cut off, or malformed), escaped quotes included
  t = cut(t, /"([^"]{1,64})"\s{0,8}:/g, /\s{0,8}(?:\\*"(?:[^"\\]|\\.)*"?|\[[^\]]*\]?|\{[^}]*\}?|[^,}\]\s|]+)/y, `"${GONE}"`);
  t = cut(t, /([A-Za-z][\w .%-]{0,40}?)[ \t]{0,4}=/g, /(?:(?!,[A-Za-z][\w .%-]{0,40}=)[^|\r\n])+/y); // User=..,Pass=..|
  t = cut(t, /([A-Za-z][\w ]{0,40}?)\[/g, /[^\]]+/y); // Avalon "MM ID0": DNA[..] SN[..]
  t = cut(t, /(?:^|[\n|;,])[ \t]{0,20}([A-Za-z][\w .-]{0,40}?):/g, /[^\r\n|]+/y); // Host: ..
  // URLs: keep the scheme and port, drop the host and anything after the port.
  t = t.replace(/\b([a-z][a-z0-9+.-]{0,30}):\/\/([^/:\s"']+)(:\d{1,5})?[^\s"']*/gi, (m, scheme, host, port) => `${scheme}://<host>${port ?? ''}`);
  for (const [re, as] of PATTERNS) t = t.replace(re, as);
  return t;
}

/** Everything under a private name: each text, number and field name (users: {bob: ..}) goes, the shape stays. */
function blank(x) {
  if (typeof x === 'string' || typeof x === 'number') return GONE;
  if (Array.isArray(x)) return x.map(blank);
  if (x && typeof x === 'object') return Object.fromEntries(Object.entries(x).map(([, v], i) => ['#' + (i + 1), blank(v)]));
  return x;
}

/**
 * @param {unknown} x parsed JSON (object/array) or raw text
 * @returns {unknown} the same shape with identifying values replaced
 */
export function scrubSample(x) {
  if (typeof x === 'string') return scrubText(x);
  if (Array.isArray(x)) return x.map(scrubSample);
  if (x && typeof x === 'object') {
    return Object.fromEntries(Object.entries(x).map(([k, v]) => {
      if (isPrivateKey(k)) return [scrubText(k), blank(v)];
      // A pool URL without a scheme: "umbrel:3333"
      if (typeof v === 'string' && /url\s*\d*$/i.test(k) && !v.includes('://')) return [k, v.replace(/^[^:/\s]+(:\d{1,5})?[\s\S]*$/, (m, port) => `<host>${port ?? ''}`)];
      return [scrubText(k), scrubSample(v)];
    }));
  }
  return x;
}
