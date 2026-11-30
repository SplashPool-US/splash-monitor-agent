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
];
/** Fields a reading may lack (older agents). */
export const OPTIONAL_FIELDS = ['pools', 'protocol'];
export const PROTOCOL_RE = /^(axeos-http|hammer-http|cgminer:[a-z]{2,16})$/;
export const AUTHORITY_KEY_RE = /^[1-9A-HJ-NP-Za-km-z]{40,64}$/;

/** True if the JSON looks like an AxeOS-family miner (Bitaxe, NerdQAxe, LuckyMiner, ...). */
export function looksLikeAxeOS(d) {
  return d != null && typeof d === 'object' && !Array.isArray(d)
    && (typeof d.ASICModel === 'string' || (('hashRate' in d) && typeof d.stratumURL === 'string'));
}

/** Scrypt ASICs report hashRate in MH/s; SHA256 AxeOS reports GH/s. */
export function algoOf(d) {
  const asic = String(d.ASICModel || '');
  const model = String(d.minerModel || '');
  return /^LTC/i.test(asic) || /^LG/i.test(model) ? 'scrypt' : 'sha256';
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)) ? Number(v) : null));
const str = (v, max = 128) => (typeof v === 'string' && v !== '' ? v.slice(0, max) : null);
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
  const proto = (v) => (/^s?v?2$/i.test(String(v ?? '').trim()) ? 'sv2' : 'sv1');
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
    errPct: num(d.errorPercentage),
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
  };
}
