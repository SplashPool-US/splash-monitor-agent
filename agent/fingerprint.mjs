// Recognise a miner's web UI from GET / (status, two headers, the first 64 KB of the page),
// for miners whose read API is off or needs a login. The page is only matched against the
// fixed patterns below and never kept or sent; only its <title> (cut to 80 characters, see pageTitle) is reported for
// devices that can't be read, to help identify them in a support request. Patterns follow pyasic's web detection
// (Apache-2.0, used as a reference). AxeOS and Hammer are read through their own APIs and
// are deliberately not listed. Pure.

/** [vendor, test(status, headers, body)] in order; first match wins. */
const RULES = [
  ['antminer', (st, h) => st === 401 && /realm="antMiner/i.test(h['www-authenticate'] ?? '')],
  ['whatsminer', (st, h, b) => (st === 307 || st === 302 || st === 301) && /^https:\/\//i.test(h.location ?? '') && /cgi-bin\/luci/i.test(`${h.location ?? ''} ${b}`)],
  ['whatsminer', (st, h, b) => /WhatsMiner/i.test(b)],
  ['braiins', (st, h, b) => /Braiins OS/i.test(b)],
  ['luxos', (st, h, b) => /Luxor Firmware/i.test(b)],
  ['goldshell', (st, h, b) => /cloud-box/i.test(b)],
  ['vnish', (st, h, b) => /AnthillOS|vnish/i.test(b)],
  ['avalon', (st, h, b) => /Avalon/i.test(b)],
];

/**
 * @param {{status: number, headers?: Record<string, string>, body?: string}|null} page
 * @returns {string|null} vendor id
 */
export function vendorFromWeb(page) {
  if (!page || typeof page.status !== 'number') return null;
  const h = Object.fromEntries(Object.entries(page.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const body = String(page.body ?? '').slice(0, 64 * 1024);
  for (const [vendor, test] of RULES) if (test(page.status, h, body)) return vendor;
  return null;
}

export const TITLE_MAX = 80;

/**
 * The page's <title>, whitespace collapsed, control characters dropped, cut to TITLE_MAX; null when there is none.
 * @param {string|null|undefined} body
 */
export function pageTitle(body) {
  const m = /<title[^>]{0,200}>([\s\S]{0,2000}?)<\/title>/i.exec(String(body ?? '').slice(0, 64 * 1024));
  if (!m) return null;
  const ent = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
  const t = m[1].replace(/&(amp|lt|gt|quot|apos|nbsp|#39);/g, (_, k) => ent[k]).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return t ? t.slice(0, TITLE_MAX) : null;
}
