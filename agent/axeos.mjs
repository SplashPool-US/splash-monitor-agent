// Turn one AxeOS-style GET /api/system/info response into a reading.
// Only the fields below are kept (an allowlist): the raw response also has the
// Wi-Fi name, MAC, certificates, keys and coinbase details, and none of that
// may leave the agent. Shared by the agent and the server; no dependencies.

export const READING_FIELDS = [
  'deviceKey', 'ip', 'ok', 'hostname', 'model', 'asic', 'algo', 'firmware',
  'hashrate', 'hashrate10m', 'expected', 'chipTemp', 'vrTemp', 'fans', 'errPct',
  'uptimeS', 'sharesAcc', 'sharesRej', 'fallback', 'fallbackSame', 'power',
  'overheat', 'paused', 'stratumHost', 'stratumPort', 'stratumUser', 'resetReason', 'blockFound',
  'pools', // both pool slots' public settings (host, port, protocol, user, SV2 authority key) for the config check
  'protocol', // how it was read: axeos-http | hammer-http | cgminer:<vendor>
  // Agent 1.5+: pool-side numbers the miner reports about itself (null when it doesn't).
  'bestDiff', // best share difficulty ever (AxeOS, Hammer keep it across reboots)
  'bestSessionDiff', // best share difficulty since the miner (or CGMiner) started
  'lastShareAt', // ms epoch of the last accepted share, CGMiner API only (AxeOS and Hammer don't report it)
  'networkDiff', // the coin's network difficulty, as the miner sees it (AxeOS)
  'blockHeight', // current block height, as the miner sees it (AxeOS)
  // Task 119 (CGMiner API): every pool with its own counters, and the pool groups a LuxOS miner splits its work over.
  'poolList', 'poolGroups',
];
/** Fields a reading may lack (older agents). */
export const OPTIONAL_FIELDS = ['pools', 'protocol', 'bestDiff', 'bestSessionDiff', 'lastShareAt', 'networkDiff', 'blockHeight', 'poolList', 'poolGroups'];
/** Upper bound for any difficulty value (share or network); far above anything real. */
export const MAX_DIFF = 1e30;

const SUFFIX = { k: 1e3, m: 1e6, g: 1e9, t: 1e12, p: 1e15, e: 1e18 };
/**
 * A difficulty as a number: 45141859876, "45141859876", or a short form like "1.53G" / "988.6 M"
 * (Lucky Miner and some AxeOS builds). Null if it isn't one.
 */
export function parseDiff(v) {
  let n = null;
  if (typeof v === 'number') n = v;
  else if (typeof v === 'string' && v.length <= 64) { // longer is no number, and slow to match
    const m = /^\s*(\d+(?:\.\d+)?(?:e[+-]?\d+)?)\s*([kmgtpe])?\s*$/i.exec(v);
    if (m) n = Number(m[1]) * (m[2] ? SUFFIX[m[2].toLowerCase()] : 1);
  }
  return n != null && Number.isFinite(n) && n >= 0 && n < MAX_DIFF ? n : null;
}
export const PROTOCOL_RE = /^(axeos-http|hammer-http|cgminer:[a-z]{2,16})$/;
export const AUTHORITY_KEY_RE = /^[1-9A-HJ-NP-Za-km-z]{40,64}$/;

/** True if the JSON looks like an AxeOS-family miner (Bitaxe, NerdQAxe, LuckyMiner, ...). */
export function looksLikeAxeOS(d) {
  return d != null && typeof d === 'object' && !Array.isArray(d)
    && (typeof d.ASICModel === 'string' || (('hashRate' in d) && typeof d.stratumURL === 'string'));
}

/** Scrypt ASICs report hashRate in MH/s; SHA256 AxeOS reports GH/s. */
export function algoOf(d) {
  const asic = typeof d.ASICModel === 'string' ? d.ASICModel : '';
  const model = typeof d.minerModel === 'string' ? d.minerModel : '';
  return /^LTC/i.test(asic) || /^LG/i.test(model) ? 'scrypt' : 'sha256';
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)) ? Number(v) : null));
const str = (v, max = 128) => (typeof v === 'string' && v !== '' ? v.slice(0, max) : null);
const pct = (v) => { const n = num(v); return n != null && n >= 0 && n <= 100 ? n : null; };
const bool = (v) => (v === true || v === 1 || v === '1' ? true : v === false || v === 0 || v === '0' ? false : null);

/**
 * @param {object} d raw response
 * @param {{ip: string, deviceKey: string}} where
 */
export function normalize(d, { ip, deviceKey }) {
  const algo = algoOf(d);
  const unit = algo === 'scrypt' ? 1e6 : 1e9;
  const hs = (v) => (num(v) == null ? null : num(v) * unit);
  const fallback = bool(d.isUsingFallbackStratum) ?? false;
  const primary = { host: str(d.stratumURL), port: num(d.stratumPort), user: str(d.stratumUser, 200) };
  const backup = { host: str(d.fallbackStratumURL), port: num(d.fallbackStratumPort), user: str(d.fallbackStratumUser, 200) };
  const active = fallback && backup.host ? backup : primary;
  const fallbackSame = backup.host != null && backup.host === primary.host && backup.port === primary.port && backup.user === primary.user;
  const fans = ['fanrpm', 'fan2rpm'].filter((k) => num(d[k]) != null).map((k) => num(d[k]));
  const temp = num(d.temp);
  const proto = (v) => (/^s?v?2$/i.test(typeof v === 'string' || typeof v === 'number' ? String(v).trim() : '') ? 'sv2' : 'sv1');
  const key = (v) => (typeof v === 'string' && AUTHORITY_KEY_RE.test(v.trim()) ? v.trim() : null);
  const pools = [
    { slot: 'primary', ...primary, proto: proto(d.stratumProtocol), key: key(d.stratumV2AuthorityPubkey) },
    { slot: 'fallback', ...backup, proto: proto(d.fallbackStratumProtocol), key: key(d.fallbackStratumV2AuthorityPubkey) },
  ].filter((p) => p.host).map(({ slot, host, port, proto: pr, user, key: k }) => ({ slot, host, port, proto: pr, user, key: k }));
  return {
    deviceKey,
    ip,
    ok: true,
    hostname: str(d.hostname, 64),
    model: str(d.minerModel, 64) ?? str(d.deviceModel, 64) ?? (str(d.boardVersion, 32) ? `board ${str(d.boardVersion, 32)}` : null),
    asic: str(d.ASICModel, 32),
    algo,
    firmware: str(d.version, 64),
    hashrate: hs(d.hashRate) ?? 0,
    hashrate10m: hs(d.hashRate_10m),
    expected: hs(d.expectedHashrate),
    chipTemp: num(d.chipTemp) ?? (temp != null && temp > 0 ? temp : null),
    vrTemp: num(d.vrTemp) != null && num(d.vrTemp) > 0 ? num(d.vrTemp) : null,
    fans,
    // A percentage: outside 0–100 it isn't one (an 801 with dead ASICs reported 104.95 after a reboot) → unknown.
    errPct: pct(d.errorPercentage),
    uptimeS: num(d.uptimeSeconds),
    sharesAcc: num(d.sharesAccepted),
    sharesRej: num(d.sharesRejected),
    fallback,
    fallbackSame,
    power: num(d.power),
    overheat: bool(d.overheat_mode) ?? false,
    paused: bool(d.miningPaused) ?? false,
    stratumHost: active.host,
    stratumPort: active.port,
    stratumUser: active.user,
    resetReason: str(d.resetReason, 64),
    blockFound: num(d.blockFound),
    pools,
    protocol: 'axeos-http',
    bestDiff: parseDiff(d.bestDiff),
    bestSessionDiff: parseDiff(d.bestSessionDiff),
    lastShareAt: null,
    networkDiff: parseDiff(d.networkDifficulty),
    blockHeight: Number.isInteger(num(d.blockHeight)) && num(d.blockHeight) > 0 ? num(d.blockHeight) : null,
  };
}
