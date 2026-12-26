// CGMiner-API (port 4028) miners: vendor detection from the `version` reply and per-vendor
// field maps into the same reading the AxeOS and Hammer readers produce. Detection order and
// field names follow the open-source pyasic project (Apache-2.0) as a reference; no code is
// copied. Pure; no dependencies.
import { parseDiff } from './axeos.mjs';

/**
 * Which allowlisted commands each vendor is read with (and Goldshell's one login-free HTTP
 * path, GET /mcb/status, for the model and firmware). `verified`: field map checked against a
 * real device; the others come from reference data only.
 */
export const VENDORS = Object.freeze({
  goldshell: { name: 'Goldshell', commands: ['summary', 'devs', 'stats', 'pools'], verified: true },
  antminer: { name: 'Antminer (stock)', commands: ['version', 'summary', 'stats', 'pools'], verified: false },
  braiins: { name: 'Braiins OS', commands: ['version', 'summary', 'devs', 'pools', 'devdetails', 'temps', 'fans'], verified: false },
  avalon: { name: 'Avalon', commands: ['version', 'summary', 'estats', 'devs', 'pools'], verified: false },
  whatsminer: { name: 'Whatsminer', commands: ['version', 'summary', 'devs', 'pools', 'devdetails'], verified: false },
  luxos: { name: 'LuxOS', commands: ['version', 'summary', 'stats', 'pools', 'groups', 'temps', 'fans'], verified: true }, // a real S19 XP (2026-12)
  vnish: { name: 'Vnish', commands: ['version', 'summary', 'stats', 'pools'], verified: false },
});

/** Vendor from the `version` reply (any JSON object), or null if not recognised. */
export function identifyVendor(versionReply) {
  if (!versionReply || typeof versionReply !== 'object') return null;
  const u = JSON.stringify(versionReply).toUpperCase();
  if (u.includes('BOSMINER') || u.includes('BOSER')) return 'braiins';
  if (u.includes('BTMINER') || u.includes('BITMICRO')) return 'whatsminer';
  if (u.includes('LUXMINER')) return 'luxos';
  if (u.includes('VNISH')) return 'vnish';
  if (u.includes('ANTMINER') || u.includes('"BMMINER"')) return 'antminer';
  if (u.includes('INTMINER') || u.includes('BFGMINER') || u.includes('INTCHAINS_QOMO') || u.includes('KDAMINER')) return 'goldshell';
  if (u.includes('AVALON')) return 'avalon';
  return null;
}

// ---- helpers ----
const num = (v) => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && v.length <= 64 && /^\s*-?\d+(\.\d+)?(e[+-]?\d+)?\s*%?\s*$/i.test(v)) return Number(v.replace('%', ''));
  return null;
};
const pos = (v) => (num(v) != null && num(v) >= 0 ? num(v) : null);
const str = (v, max = 64) => (typeof v === 'string' && v.trim() !== '' ? v.trim().slice(0, max) : null);
const temp = (v) => (num(v) != null && num(v) > 0 && num(v) < 250 ? num(v) : null); // 0 / -273 mean "no sensor"
const arr = (reply, key) => (reply && Array.isArray(reply[key]) ? reply[key].filter((x) => x && typeof x === 'object') : []);
const maxOf = (xs) => { const v = xs.filter((x) => x != null); return v.length ? Math.max(...v) : null; };
const dashList = (v) => String(v ?? '').split('-').map(temp);
const cleanModel = (m) => (m ? m.split(' (')[0].trim() : null);

/** Avalon "MM ID0" text: "Key[value] Key2[v1 v2]" → {Key: 'value', ...}. */
export function parseAvalonMM(s) {
  const out = {};
  if (typeof s !== 'string') return out;
  for (const m of s.slice(0, 16 * 1024).matchAll(/(\w{1,64})\[([^\]]*)\]/g)) // a real one is about 2 KB
    out[m[1]] = m[2].trim();
  return out;
}
const lastNum = (s) => { const p = String(s ?? '').trim().split(/\s+/).map(num).filter((x) => x != null); return p.length ? p[p.length - 1] : null; };

/** A pool slot whose own last share is this recent is where the shares go now (activeByShares). */
export const ACTIVE_SHARE_MS = 5 * 60 * 1000;

/**
 * Pools from a POOLS reply, by priority: [{slot, host, port, proto, user, key, alive, active, lastShareAt}] plus which
 * one is active. Active: the pool the miner's own per-pool counters show shares going to now (a fresh "Last Share
 * Time"), over its "Stratum Active" flag: Goldshell cgminer can keep flagging pool 1 while every share goes to the
 * fallback (2026-12-11). Without fresh per-pool shares: the flagged pool, then the first alive one.
 *
 * LuxOS (task 119; checked on a real S19 XP, task 117) can split its work over pool groups, each with its own quota and
 * one pool in use at the same time. A fallback is another pool of the SAME group, so the two slots are one group's: the
 * first group with a pool in use. A pool of another group is a second destination, never "the fallback". Its "Stratum
 * Active" flag is per group and is trusted as it stands; its last share is text, the time since the share.
 * list: every pool (at most MAX_POOLS); groups: the pool groups, or null when the miner has none to tell.
 */
export function poolsOf(reply, now = Date.now(), { luxos = false, groups: groupsReply = null } = {}) {
  const list = arr(reply, 'POOLS').map((p) => ({ ...p, prio: num(p.Priority) ?? num(p.POOL) ?? 0 })).sort((a, b) => a.prio - b.prio);
  const parsed = list.map((p) => {
    const url = String(p.URL ?? '');
    const m = /^([a-z0-9+.-]+):\/\/([^/:?#\s]+)(?::(\d{1,5}))?(\/[^\s?#]*)?/i.exec(url);
    const scheme = m ? m[1].toLowerCase() : '';
    const host = m ? m[2] : str(url, 128);
    const keyPart = m?.[4] ? m[4].slice(1) : '';
    return {
      host: host ? host.slice(0, 128) : null,
      port: m?.[3] ? Number(m[3]) : null,
      proto: scheme.startsWith('stratum2') ? 'sv2' : 'sv1',
      user: str(p.User, 200),
      key: /^[1-9A-HJ-NP-Za-km-z]{40,64}$/.test(keyPart) ? keyPart : null,
      active: p['Stratum Active'] === true || p['Stratum Active'] === 'true' || p['Stratum Active'] === 'True',
      alive: p.Status === 'Alive',
      best: parseDiff(p['Best Share']),
      lastShareAt: luxos ? sinceShareMs(p['Last Share Time'], now, pos(p.Accepted)) : lastShareMs(num(p['Last Share Time']), now),
      id: pos(p.PoolId) ?? pos(p.POOL),
      group: luxos ? pos(p.GROUP) ?? 0 : null,
      quota: luxos ? pos(p.Quota) : null,
      status: str(p.Status, 16),
      acc: pos(p.Accepted), rej: pos(p.Rejected), accDiff: pos(p['Difficulty Accepted']),
    };
  }).filter((p) => p.host);
  if (luxos) return luxosPools(parsed, groupsReply);
  const fresh = parsed.map((p, i) => ({ i, at: p.lastShareAt })).filter((x) => x.at != null && now - x.at <= ACTIVE_SHARE_MS).sort((a, b) => b.at - a.at);
  const flagged = parsed.findIndex((p) => p.active);
  const flaggedFresh = flagged >= 0 && fresh.some((x) => x.i === flagged);
  const activeIdx = fresh.length && !flaggedFresh ? fresh[0].i : Math.max(0, flagged >= 0 ? flagged : parsed.findIndex((p) => p.alive));
  const slots = parsed.slice(0, 2).map((p, i) => ({ slot: i === 0 ? 'primary' : 'fallback', host: p.host, port: p.port, proto: p.proto, user: p.user, key: p.key,
    alive: p.alive, active: i === activeIdx, lastShareAt: p.lastShareAt }));
  const a = parsed[activeIdx] ?? null;
  const [p0, p1] = parsed;
  return {
    pools: slots,
    active: a,
    best: parsed.reduce((b, p) => (p.best != null && (b == null || p.best > b) ? p.best : b), null),
    fallback: activeIdx > 0,
    fallbackSame: samePools(p0, p1),
    list: parsed.slice(0, MAX_POOLS).map((p, i) => listed(p, i === activeIdx)),
    groups: null,
  };
}

/** The most pools (and groups) of one miner that are sent. */
export const MAX_POOLS = 12;
const samePools = (a, b) => !!(a && b && a.host === b.host && a.port === b.port && a.user === b.user);
/** One pool as sent in poolList. The counters are the miner's own and can drop (a changed pool list, a restart). */
const listed = (p, inUse) => ({ id: p.id, group: p.group, host: p.host, port: p.port, proto: p.proto, user: p.user, status: p.status, inUse,
  acc: p.acc, rej: p.rej, accDiff: p.accDiff, best: p.best, lastShareAt: p.lastShareAt });

/** poolsOf for LuxOS: pools by group (parsed is in priority order). */
function luxosPools(parsed, groupsReply) {
  const by = new Map();
  for (const p of parsed) { if (!by.has(p.group)) by.set(p.group, []); by.get(p.group).push(p); }
  const inUse = new Map([...by].map(([g, ps]) => [g, ps.find((p) => p.active) ?? null]));
  // The group shown as the miner's pool: the first one mining, else (nothing connected) the first one.
  const shown = [...by.keys()].find((g) => inUse.get(g)) ?? [...by.keys()][0];
  const mine = by.get(shown) ?? [];
  const cur = inUse.get(shown) ?? null;
  const at = cur ? mine.indexOf(cur) : 0;
  const p0 = mine[0]; const p1 = at > 0 ? mine[at] : mine[1];
  const slot = (p, name) => ({ slot: name, host: p.host, port: p.port, proto: p.proto, user: p.user, key: p.key,
    // "Dead" on a fallback that isn't in use can just mean "not connected": its health is unknown, so nothing is said.
    ...(name === 'fallback' && p !== cur && !p.alive ? {} : { alive: p.alive }), active: p === (cur ?? p0), lastShareAt: p.lastShareAt });
  const names = new Map(arr(groupsReply, 'GROUPS').map((g) => [pos(g.GROUP), { name: str(g.Name, 64), quota: pos(g.Quota) }]));
  return {
    pools: [p0 && slot(p0, 'primary'), p1 && slot(p1, 'fallback')].filter(Boolean),
    active: cur ?? p0 ?? null,
    best: maxOf(parsed.map((p) => p.best)),
    fallback: at > 0,
    fallbackSame: samePools(p0, p1),
    list: parsed.slice(0, MAX_POOLS).map((p) => listed(p, inUse.get(p.group) === p)),
    groups: [...by].slice(0, MAX_POOLS).map(([id, ps]) => ({ id, name: names.get(id)?.name ?? null, quota: names.get(id)?.quota ?? ps[0].quota })),
  };
}

/** The MAC a vendor exposes over the API (only used to derive the HMAC device key). */
export function macOf(vendor, replies) {
  const v = arr(replies.version, 'VERSION')[0] ?? {};
  const s = arr(replies.summary, 'SUMMARY')[0] ?? {};
  const mac = vendor === 'avalon' ? v.MAC : vendor === 'whatsminer' ? s.MAC : null;
  return typeof mac === 'string' && /^[0-9a-f]{2}(:?[0-9a-f]{2}){5}$/i.test(mac.trim()) ? mac.trim().toLowerCase().replace(/[^0-9a-f]/g, '') : null;
}

/** Max age of a "Last Share Time" we trust: older (or a relative counter, as some Avalon builds send) → null. */
export const LAST_SHARE_MAX_AGE_MS = 30 * 24 * 3600 * 1000;

/** POOLS "Last Share Time" (epoch seconds) → ms, only if it's a plausible recent time; 0 means "no share yet". */
export function lastShareMs(sec, now) {
  if (sec == null || sec <= 0) return null;
  const ms = sec * 1000;
  return ms >= now - LAST_SHARE_MAX_AGE_MS && ms <= now + 5 * 60 * 1000 ? ms : null;
}

/**
 * LuxOS sends POOLS "Last Share Time" as text: the time since the share, "00:00:07" (hours can pass 24; a day count in
 * front is read too). → ms epoch, or null: no accepted share yet, another format, or too long ago.
 */
export function sinceShareMs(v, now, accepted = null) {
  const m = typeof v === 'string' ? /^\s*(?:(\d{1,4})\s*d(?:ays?)?[ ,]*)?(\d{1,5}):([0-5]\d):([0-5]\d)\s*$/i.exec(v) : null;
  if (!m || accepted === 0) return null;
  const ago = ((Number(m[1] ?? 0) * 24 + Number(m[2])) * 3600 + Number(m[3]) * 60 + Number(m[4])) * 1000;
  return ago <= LAST_SHARE_MAX_AGE_MS ? now - ago : null;
}

/**
 * Goldshell's algo from what it mines now, not from the model: multi-algo firmware reports `algoname` in
 * /mcb/setting ("blake2b(SC)", "blake2s(KDA)"; the KD5 can run either since firmware 2.2.x). Without it,
 * single-algo models: SC (Sia) → blake2b, KD (Kadena) → blake2s. Anything else stays 'other', and so does any model
 * whose settings didn't answer (the agent then uses the last algoname it read from that miner, if any).
 */
export function goldshellAlgo(algoname, model, { settingFailed = false } = {}) {
  const a = String(algoname ?? '').toLowerCase();
  if (a.startsWith('blake2b')) return 'blake2b';
  if (a.startsWith('blake2s')) return 'blake2s';
  if (a) return 'other';
  if (settingFailed) return 'other'; // settings unread: don't guess from the model (a KD5 can mine either)
  const m = String(model ?? '').replace(/^goldshell\s*/i, '');
  if (/^sc/i.test(m)) return 'blake2b';
  if (/^kd/i.test(m)) return 'blake2s';
  return 'other';
}

/** Antminer series (the letters before the number) that don't mine SHA-256. 'other': an algorithm Monitor doesn't know. */
const ANTMINER_SERIES = Object.freeze({
  L: 'scrypt', A: 'blake2b', KA: 'blake2s',
  KS: 'other', K: 'other', Z: 'other', E: 'other', D: 'other', DR: 'other', HS: 'other', X: 'other', B: 'other', AL: 'other',
});
const SHA256_SERIES = Object.freeze(['S', 'T', 'R', 'V']);

/**
 * An Antminer's algo from its model ("Antminer L11 Pro" -> scrypt). A series we don't know is 'other', never Bitcoin,
 * when the name says Antminer; without a readable model, or on another maker's miner running LuxOS, it stays sha256.
 */
export function antminerAlgo(model) {
  const m = /^(?:bitmain\s+)?(antminer\s+)?([a-z]+)\d/i.exec(String(model ?? '').trim());
  if (!m) return 'sha256';
  const series = m[2].toUpperCase();
  if (SHA256_SERIES.includes(series)) return 'sha256';
  return ANTMINER_SERIES[series] ?? (m[1] ? 'other' : 'sha256');
}

/**
 * Map the replies of one miner into a reading. Throws if the essentials (a hashrate) are
 * missing, so the caller can report a parse failure.
 * @param {string} vendor one of VENDORS
 * @param {{version?: object|null, summary?: object|null, stats?: object|null, estats?: object|null, pools?: object|null, devs?: object|null, devdetails?: object|null, temps?: object|null, fans?: object|null, groups?: object|null, mcbStatus?: object|null}} replies
 * @param {{ip: string, deviceKey: string, now?: number}} where now: for the last-share sanity check
 */
export function normalizeCgminer(vendor, replies, { ip, deviceKey, now = Date.now() }) {
  if (!VENDORS[vendor]) throw new Error(`unknown vendor ${vendor}`);
  const version = arr(replies.version, 'VERSION')[0] ?? {};
  const summary = arr(replies.summary, 'SUMMARY')[0] ?? null;
  const stats = arr(replies.stats, 'STATS');
  const devs = arr(replies.devs, 'DEVS');
  const pl = poolsOf(replies.pools, now, { luxos: vendor === 'luxos', groups: replies.groups });
  const details = arr(replies.devdetails, 'DEVDETAILS');
  const temps = arr(replies.temps, 'TEMPS');
  const fanList = arr(replies.fans, 'FANS').map((f) => pos(f.RPM)).filter((f) => f != null && f > 0);
  let hashrate = null; let expected = null; let chipTemp = null; let fans = []; let power = null;
  let model = null; let firmware = null; let errPct = summary ? pos(summary['Device Hardware%']) : null;
  let uptimeS = summary ? pos(summary.Elapsed) : null;
  let algo = 'sha256'; let overheat = false;
  const mhs = (o, keys) => { for (const k of keys) if (o && pos(o[k]) != null) return pos(o[k]) * 1e6; return null; };
  const ghs = (o, keys) => { for (const k of keys) if (o && pos(o[k]) != null) return pos(o[k]) * 1e9; return null; };

  switch (vendor) {
    case 'goldshell': {
      const mcb = replies.mcbStatus && typeof replies.mcbStatus === 'object' ? replies.mcbStatus : {};
      hashrate = mhs(summary, ['MHS 20s', 'MHS 5s', 'MHS av']) ?? (devs.length ? devs.reduce((s, d) => s + (mhs(d, ['MHS 20s', 'MHS av']) ?? 0), 0) || null : null);
      chipTemp = maxOf(devs.flatMap((d) => Object.keys(d).filter((k) => /^tstemp-\d+$/.test(k)).map((k) => temp(d[k]))));
      const fanSrc = stats.find((s) => num(s.fan_num) != null) ?? devs[0] ?? {};
      fans = Object.keys(fanSrc).filter((k) => /^fan\d+$/.test(k)).sort().map((k) => pos(fanSrc[k])).filter((f) => f != null && f > 0);
      overheat = devs.some((d) => String(d.overheat) === '1');
      model = str(mcb.model) ? str(mcb.model).replace(/-/g, ' ') : 'Goldshell';
      firmware = str(mcb.firmware) ?? str(version.Miner);
      algo = goldshellAlgo(mcb.algoname, model, { settingFailed: !!mcb.settingFailed });
      break;
    }
    case 'antminer': case 'vnish': case 'luxos': {
      const s1 = stats.find((s) => 'GHS 5s' in s || 'total_rateideal' in s || 'chain_rate1' in s) ?? {};
      hashrate = ghs(summary, ['GHS 5s', 'GHS av']) ?? ghs(s1, ['GHS 5s', 'GHS av']);
      const unit = { GH: 1e9, TH: 1e12, MH: 1e6 }[String(s1.rate_unit ?? 'GH').toUpperCase()] ?? 1e9;
      expected = pos(s1.total_rateideal) != null ? pos(s1.total_rateideal) * unit : null;
      const chipKeys = Object.keys(s1).filter((k) => /^temp_chip\d+$/.test(k));
      chipTemp = chipKeys.length ? maxOf(chipKeys.flatMap((k) => dashList(s1[k])))
        : maxOf(Object.keys(s1).filter((k) => /^temp2_\d+$/.test(k)).map((k) => temp(s1[k])));
      fans = Object.keys(s1).filter((k) => /^fan\d+$/.test(k)).sort((a, b) => Number(a.slice(3)) - Number(b.slice(3))).map((k) => pos(s1[k])).filter((f) => f != null && f > 0);
      const typeSrc = str(version.Type, 128) ?? str(stats[0]?.Type, 128);
      model = cleanModel(typeSrc);
      if (vendor === 'luxos') firmware = str(version.LUXminer);
      else if (vendor === 'vnish') {
        const m = /vnish[ _-]?v?(\d[\d.]*)/i.exec(JSON.stringify(replies.version ?? {}));
        firmware = m ? `Vnish ${m[1].replace(/\.$/, '')}` : 'Vnish';
      }
      else firmware = str(version.CompileTime) ?? str(version.BMMiner);
      if (uptimeS == null) uptimeS = pos(s1.Elapsed);
      if (chipTemp == null) chipTemp = maxOf(temps.map((t) => temp(t.Chip)));
      if (!fans.length) fans = fanList;
      algo = antminerAlgo(model);
      break;
    }
    case 'braiins': {
      hashrate = mhs(summary, ['MHS 1m', 'MHS 5s', 'MHS av']) ?? (devs.length ? devs.reduce((s, d) => s + (mhs(d, ['MHS 1m', 'MHS 5s', 'MHS av']) ?? 0), 0) || null : null);
      chipTemp = maxOf(temps.map((t) => temp(t.Chip))) ?? maxOf(devs.map((d) => temp(d.Temperature)));
      fans = fanList;
      model = cleanModel(str(details[0]?.Model, 128)?.replace(/^Bitmain\s+/i, '')) ?? 'Braiins OS miner';
      firmware = str(version['BOSminer+']) ?? str(version.BOSminer) ?? str(version.BOSer);
      break;
    }
    case 'whatsminer': {
      hashrate = mhs(summary, ['MHS 1m', 'MHS 5s', 'MHS av']);
      expected = summary && pos(summary['Factory GHS']) != null ? pos(summary['Factory GHS']) * 1e9 : null;
      chipTemp = temp(summary?.['Chip Temp Max']) ?? maxOf(devs.map((d) => temp(d['Chip Temp Max']) ?? temp(d.Temperature)));
      fans = [pos(summary?.['Fan Speed In']), pos(summary?.['Fan Speed Out'])].filter((f) => f != null && f > 0);
      power = pos(summary?.Power);
      const fam = str(details[0]?.Model, 64)?.split('_')[0];
      model = fam && /^M\d/i.test(fam) ? `Whatsminer ${fam.toUpperCase()}` : 'Whatsminer';
      firmware = str(String(summary?.['Firmware Version'] ?? '').replace(/'/g, ''));
      break;
    }
    case 'avalon': {
      const mmRaw = [...arr(replies.estats, 'STATS'), ...stats].map((s) => Object.entries(s).find(([k]) => /^MM ID0/.test(k))?.[1]).find((v) => typeof v === 'string');
      const mm = parseAvalonMM(mmRaw);
      hashrate = mhs(summary, ['MHS 1m', 'MHS 30s', 'MHS 5s', 'MHS av']) ?? (num(mm.GHSspd) != null ? num(mm.GHSspd) * 1e9 : null)
        ?? (devs.length ? devs.reduce((s, d) => s + (mhs(d, ['MHS 1m', 'MHS 30s', 'MHS av']) ?? 0), 0) || null : null);
      expected = num(mm.GHSmm) != null ? num(mm.GHSmm) * 1e9 : null;
      chipTemp = temp(mm.TMax) ?? temp(mm.MTmax?.split(/\s+/).map(Number).reduce((a, b) => Math.max(a, b), 0));
      fans = Object.keys(mm).filter((k) => /^Fan\d+$/.test(k)).sort().map((k) => pos(mm[k])).filter((f) => f != null && f > 0);
      power = pos(mm.WALLPOWER) ?? (mm.PS ? lastNum(mm.PS) : null);
      if (errPct == null && mm.DH) errPct = pos(mm.DH);
      if (uptimeS == null) uptimeS = pos(mm.Elapsed) ?? pos(devs[0]?.['Device Elapsed']);
      model = str(version.PROD) ?? (str(version.MODEL) ? `Avalon ${str(version.MODEL)}` : 'Avalon');
      firmware = str(version.VERSION) ?? str(mm.Ver);
      break;
    }
    default: break;
  }
  if (hashrate == null) throw new Error(`${vendor}: no hashrate in the replies`);
  // Shares: SUMMARY, else the per-board totals (Avalon may answer without a summary).
  const sumOrPools = (k) => (summary && pos(summary[k]) != null ? pos(summary[k])
    : devs.some((d) => pos(d[k]) != null) ? devs.reduce((s, d) => s + (pos(d[k]) ?? 0), 0) : null);
  const a = pl.active;
  return {
    deviceKey,
    ip,
    ok: true,
    hostname: model,
    model,
    asic: null,
    algo,
    firmware: firmware ? firmware.slice(0, 64) : null,
    hashrate,
    hashrate10m: null,
    expected,
    chipTemp,
    vrTemp: null,
    fans: fans.slice(0, 4),
    errPct: errPct != null && errPct <= 100 ? errPct : null,
    uptimeS,
    sharesAcc: sumOrPools('Accepted'),
    sharesRej: sumOrPools('Rejected'),
    fallback: pl.fallback,
    fallbackSame: pl.fallbackSame,
    power,
    overheat,
    paused: false,
    stratumHost: a?.host ?? null,
    stratumPort: a?.port ?? null,
    stratumUser: a?.user ?? null,
    resetReason: null,
    blockFound: summary ? pos(summary['Found Blocks']) : null,
    pools: pl.pools,
    poolList: pl.list,
    ...(pl.groups?.length ? { poolGroups: pl.groups } : {}),
    protocol: `cgminer:${vendor}`,
    bestDiff: null, // CGMiner's Best Share is since its start, not all-time
    bestSessionDiff: (summary ? parseDiff(summary['Best Share']) : null) ?? pl.best,
    // The newest on any pool in use (a LuxOS miner can have one per group); else the pool in use.
    lastShareAt: maxOf(pl.list.filter((p) => p.inUse).map((p) => p.lastShareAt)) ?? (a ? a.lastShareAt : null),
    networkDiff: null,
    blockHeight: null,
  };
}

/** Best-effort model and firmware from whatever replies came back (for a failed parse's check-in). */
export function guessIdentity(vendor, replies) {
  const v = arr(replies.version, 'VERSION')[0] ?? {};
  const model = cleanModel(str(v.Type, 128) ?? str(arr(replies.stats, 'STATS')[0]?.Type, 128)) ?? str(v.PROD) ?? VENDORS[vendor]?.name ?? null;
  const firmware = str(v.CompileTime) ?? str(v.LUXminer) ?? str(v['BOSminer+']) ?? str(v.BOSminer) ?? str(v.VERSION) ?? str(v.Miner) ?? null;
  return { model, firmware };
}
