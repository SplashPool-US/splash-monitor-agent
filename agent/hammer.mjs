// Turn a Hammer Miner (BC04 firmware) into the same reading as an AxeOS miner.
// Source: GET /v2/device/info, /v2/device/status and /v2/miner/status (see net.mjs).
// Only the reading fields leave the agent: the raw answers also hold the MAC, serial
// number and Wi-Fi name, none of which is copied. No dependencies.
import { parseDiff } from './axeos.mjs';

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const pos = (v) => (num(v) != null && v >= 0 ? v : null);
const str = (v, max = 128) => (typeof v === 'string' && v !== '' ? v.slice(0, max) : null);
const temp = (v) => (num(v) != null && v > -50 && v < 250 ? v : null);
const dataOf = (x) => (x && typeof x === 'object' && x.ok === true && x.data && typeof x.data === 'object' && !Array.isArray(x.data) ? x.data : null);

/** True for GET /v2/device/info of a Hammer BC04. */
export function looksLikeHammer(info) {
  const d = dataOf(info);
  return d != null && typeof d.device_model === 'string' && /^BC0\d$/.test(d.device_model);
}

/**
 * @param {{info: object, status: object, miner: object}} raw the three answers
 * @param {{ip: string, deviceKey: string}} where
 */
export function normalizeHammer({ info, status, miner }, { ip, deviceKey }) {
  const i = dataOf(info) ?? {};
  const s = dataOf(status) ?? {};
  const m = dataOf(miner) ?? {};
  const model = `Hammer ${str(i.device_model, 16) ?? ''}`.trim();
  const port = (v) => (Number.isInteger(v) && v > 0 && v <= 65535 ? v : null);
  const primary = { host: str(m.pool_url), port: port(m.pool_port), user: str(m.pool_worker, 200) };
  const backup = { host: str(m.fallback_pool_url), port: port(m.fallback_pool_port), user: str(m.fallback_pool_worker, 200) };
  const fallback = m.isUsingFallbackStratum === true;
  const active = fallback && backup.host ? backup : primary;
  const chipTemps = Array.isArray(m.chips) ? m.chips.map((c) => temp(c?.temperature)).filter((t) => t != null) : [];
  const hw = num(m.hwRate);
  const fan = pos(m.fan_speed_rpm);
  const pools = [['primary', primary], ['fallback', backup]].filter(([, p]) => p.host)
    .map(([slot, p]) => ({ slot, host: p.host, port: p.port, proto: 'sv1', user: p.user, key: null }));
  return {
    deviceKey,
    ip,
    ok: true,
    hostname: model,
    model,
    asic: str(i.chip_type, 32),
    algo: 'sha256',
    firmware: str(i.firmware_version, 64),
    hashrate: pos(m.current_hashrate) ?? 0, // H/s
    hashrate10m: null,
    expected: null,
    chipTemp: chipTemps.length ? Math.max(...chipTemps) : temp(m.temp_board),
    vrTemp: temp(m.temp_vcore),
    fans: fan != null && fan < 100000 ? [fan] : [],
    errPct: hw != null && hw >= 0 && hw <= 100 ? hw : null, // hwRate is a percentage already
    uptimeS: pos(s.uptime_seconds),
    sharesAcc: pos(m.shares_accepted),
    sharesRej: pos(m.shares_rejected),
    fallback,
    fallbackSame: backup.host != null && backup.host === primary.host && backup.port === primary.port && backup.user === primary.user,
    power: pos(m.power_consumption),
    overheat: m.overheat_mode === 1 || m.overheat_mode === true,
    paused: false,
    stratumHost: active.host,
    stratumPort: active.port,
    stratumUser: active.user,
    resetReason: null,
    blockFound: null,
    pools,
    protocol: 'hammer-http',
    bestDiff: parseDiff(m.bestDiff),
    bestSessionDiff: parseDiff(m.bestSessionDiff),
    lastShareAt: null,
    networkDiff: null,
    blockHeight: null,
  };
}
