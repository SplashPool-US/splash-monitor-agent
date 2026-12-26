// Pool reachability: a plain TCP connect to each miner's fallback pool, and (next release) to its primary pool while
// the miner is on its fallback (host:port from the miner's own settings), closed as soon as it opens. Nothing is
// sent: no stratum, no login, no shares. LAN and public hosts alike. Each distinct host:port at most every
// POOL_CHECK_EVERY_MS. The primary check tells Monitor the main pool is back up, for the "stuck on the backup pool"
// alert (Goldshells don't return to pool 1 on their own).
import net from 'node:net';

export const POOL_CHECK_EVERY_MS = 10 * 60 * 1000;
export const POOL_CHECK_TIMEOUT_MS = 3000;
export const MAX_POOL_CHECKS = 20;
const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;

const cleanHost = (h) => String(h ?? '').trim().toLowerCase().replace(/^stratum\+(tcp|ssl|tls):\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');

/**
 * One entry per pool group (task 119): the reading itself, whose two slots are its first group's, and for a miner that
 * splits its work, one per other group: that group's first pool and its fallback (the pool in use, else the second).
 */
export function perGroup(readings) {
  const out = [];
  for (const r of Array.isArray(readings) ? readings : []) {
    out.push(r);
    const list = Array.isArray(r?.poolList) ? r.poolList : [];
    const shown = list.find((p) => p.inUse && p.host === r.stratumHost && p.port === r.stratumPort)?.group ?? list[0]?.group;
    for (const g of new Set(list.map((p) => p.group))) {
      if (g == null || g === shown) continue;
      const ps = list.filter((p) => p.group === g);
      const at = Math.max(0, ps.findIndex((p) => p.inUse));
      const [a, b] = [ps[0], at > 0 ? ps[at] : ps[1]];
      out.push({ fallback: at > 0, pools: [{ slot: 'primary', host: a.host, port: a.port }, ...(b ? [{ slot: 'fallback', host: b.host, port: b.port }] : [])] });
    }
  }
  return out;
}

/** The pools worth checking: each fallback (distinct host:port, not the miner's primary), then the primary of each miner on its fallback now. */
export function fallbackTargets(all) {
  const readings = perGroup(all);
  const out = new Map();
  for (const r of readings) {
    const pools = Array.isArray(r?.pools) ? r.pools : [];
    const p = pools.find((x) => x?.slot === 'primary');
    const f = pools.find((x) => x?.slot === 'fallback');
    if (!f) continue;
    const host = cleanHost(f.host); const port = Number(f.port);
    if (!HOST_RE.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    if (p && cleanHost(p.host) === host && Number(p.port) === port) continue;
    out.set(`${host}:${port}`, { host, port });
  }
  // On its fallback now: is the primary back? (After the fallbacks, so a full list still checks every fallback.)
  for (const r of readings) {
    if (r?.fallback !== true || r?.fallbackSame === true) continue;
    const p = (Array.isArray(r.pools) ? r.pools : []).find((x) => x?.slot === 'primary');
    if (!p) continue;
    const host = cleanHost(p.host); const port = Number(p.port);
    if (!HOST_RE.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    out.set(`${host}:${port}`, { host, port });
  }
  return [...out.values()].slice(0, MAX_POOL_CHECKS);
}

/** Connect, then close at once. {ok: true} | {ok: false, error: 'refused'|'timeout'|'dns'|'error'}. */
export function tcpCheck(host, port, { timeoutMs = POOL_CHECK_TIMEOUT_MS, connect = net.connect } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const sock = connect({ host, port });
    const finish = (res) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); resolve(res); };
    const timer = setTimeout(() => finish({ ok: false, error: 'timeout' }), timeoutMs);
    sock.once('connect', () => finish({ ok: true }));
    sock.once('error', (e) => finish({ ok: false, error: e?.code === 'ECONNREFUSED' ? 'refused' : e?.code === 'ENOTFOUND' || e?.code === 'EAI_AGAIN' ? 'dns' : e?.code === 'ETIMEDOUT' ? 'timeout' : 'error' }));
  });
}

/** Checks due this cycle (each target at most every POOL_CHECK_EVERY_MS), as {host, port, ok, error?}. */
export function createPoolChecker({ check = tcpCheck, now = () => Date.now() } = {}) {
  const last = new Map();
  return async function run(readings) {
    const due = fallbackTargets(readings).filter((t) => now() - (last.get(`${t.host}:${t.port}`) ?? -Infinity) >= POOL_CHECK_EVERY_MS);
    const out = await Promise.all(due.map(async (t) => {
      last.set(`${t.host}:${t.port}`, now());
      const r = await check(t.host, t.port);
      return r.ok ? { host: t.host, port: t.port, ok: true } : { host: t.host, port: t.port, ok: false, error: r.error };
    }));
    for (const k of last.keys()) if (now() - last.get(k) > 6 * POOL_CHECK_EVERY_MS) last.delete(k);
    return out;
  };
}
