// Plausibility of a reading, and the anonymous check-in the agent sends for each miner it
// reads: model, firmware, protocol, parse/sanity flags and a count. Nothing else: no IP,
// MAC, serial, Wi-Fi name, device key or wallet address. Shared by agent and server. Pure.

export const CHECKIN_FIELDS = Object.freeze(['model', 'firmware', 'protocol', 'parseOk', 'valuesSane', 'readings']);

/** Upper hashrate bound (H/s) by how the miner was read and its algorithm. */
function maxHashrate(r) {
  if (r.protocol === 'axeos-http' || r.protocol === 'hammer-http') return r.algo === 'scrypt' ? 50e9 : 100e12; // home miners
  if (r.algo === 'scrypt') return 100e9;
  if (r.algo === 'other') return 10e15;
  return 2e15; // the largest SHA256 units are well under 2 PH/s
}

const finite = (v) => typeof v === 'number' && Number.isFinite(v);

/** hashrate > 0 and plausible (and within 10%–300% of its rated hashrate if known), temps 0–120 °C, fans 0–20,000 rpm. */
export function valuesSane(r) {
  if (!r || r.ok === false) return false;
  if (!finite(r.hashrate) || r.hashrate <= 0 || r.hashrate > maxHashrate(r)) return false;
  if (finite(r.expected) && r.expected > 0 && (r.hashrate < 0.1 * r.expected || r.hashrate > 3 * r.expected)) return false;
  for (const t of [r.chipTemp, r.vrTemp]) if (t != null && (!finite(t) || t < 0 || t > 120)) return false;
  if (!Array.isArray(r.fans) || r.fans.some((f) => !finite(f) || f < 0 || f > 20000)) return false;
  return true;
}

const s64 = (v) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : null);

/** Check-in for one read: a reading, or {parseFailed: true, model, firmware, protocol}. */
export function checkinFor(x) {
  if (x?.parseFailed) return { model: s64(x.model), firmware: s64(x.firmware), protocol: x.protocol, parseOk: false, valuesSane: false, readings: 1 };
  return { model: s64(x.model), firmware: s64(x.firmware), protocol: x.protocol, parseOk: true, valuesSane: valuesSane(x), readings: 1 };
}
