// Scrub a raw device sample before anyone sees or sends it: MACs, serials/DNA, Wi-Fi names,
// hostnames, IP addresses (v4 and v6), pool hosts, pool usernames, passwords and wallet
// addresses (BTC, LTC, DGB, ETH-style). Works on parsed JSON (by key and by value) and on
// raw text (by pattern). Pure.

const SECRET_KEYS = /^(mac|macaddr|mac_address|dna|sn|serial|serial_?number|serialno|pcb ?sn|chip ?data|ssid|wifi_?ssid|hostname|host|user|username|worker|wallet|address|pass|password|pwd|token|key|secret|ip|ipaddr|ip_address|gateway|dns|netmask|stratum url|proxy|miner_id|board_sn)$/i;

const PATTERNS = [
  [/\b[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}\b/gi, '<mac>'],
  [/\b(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, '<ip>'],
  [/\b(?:[0-9a-f]{1,4}:){5,7}[0-9a-f]{1,4}\b/gi, '<ip6>'],
  [/(?:\b[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?\b/gi, '<ip6>'],
  [/\b(DNA|MAC|SN|Serial|PCBSN)\[[^\]]*\]/gi, '$1[<scrubbed>]'], // Avalon "MM ID0" text
  [/\b(bc1|tb1|ltc1|dgb1|tltc1)[0-9a-z]{20,90}\b/gi, '<address>'],
  [/\b[13LMD][1-9A-HJ-NP-Za-km-z]{25,40}\b/g, '<address>'],
  [/\b0x[0-9a-f]{40}\b/gi, '<address>'],
];

function scrubText(s) {
  let t = String(s);
  // URLs: keep the scheme and port, drop the host and anything after the port.
  t = t.replace(/\b([a-z][a-z0-9+.-]*):\/\/([^/:\s"']+)(:\d{1,5})?[^\s"']*/gi, (m, scheme, host, port) => `${scheme}://<host>${port ?? ''}`);
  for (const [re, rep] of PATTERNS) t = t.replace(re, rep);
  return t;
}

/**
 * @param {unknown} x parsed JSON (object/array) or raw text
 * @returns {unknown} the same shape with identifying values replaced
 */
export function scrubSample(x) {
  if (typeof x === 'string') return scrubText(x);
  if (Array.isArray(x)) return x.map(scrubSample);
  if (x && typeof x === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(x)) {
      if (SECRET_KEYS.test(k.trim()) && (typeof v === 'string' || typeof v === 'number')) out[k] = '<scrubbed>';
      else out[k] = scrubSample(v);
    }
    return out;
  }
  return x;
}
