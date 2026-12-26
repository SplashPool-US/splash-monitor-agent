// Pool settings writes for AxeOS miners (task 074), for the auto-switch's phase 2 (task 042) and later switching.
// NOT used by the agent yet: nothing imports this file, and the agent stays read-only (net.mjs sends GETs only). Pure
// functions; the caller brings the HTTP PATCH and the read-back, so this file has no network code.
//
// What the firmware does (ESP-Miner v2.16.0rc0, main/http_server/http_server.c, check_settings_and_update and
// update_pool_nvs; bitaxeorg/ESP-Miner#2187 for the legacy fields):
//   - Since 2.16, pools are set only through the `pools` array: {id: 0 primary | 1 fallback, stratumURL, stratumPort,
//     stratumUser, ...}. The old top-level fields (stratumURL, fallbackStratumURL, ...) are still REPORTED by
//     /api/system/info but IGNORED on PATCH, which still answers 200 with an empty body. So a write is only known to
//     have worked after reading the settings back.
//   - Each pool object must carry id, stratumURL, stratumPort and stratumUser (non-empty); every other field left out
//     is RESET to its default (TLS 0, suggested difficulty 0, SV2 authority key empty, protocol SV1, ...). So the whole
//     object as read is sent back, with only the changed fields replaced.
//   - stratumPassword: "*****" (what the read shows) KEEPS the saved one; leaving the field out SAVES "x"; any other
//     value saves that value. So "*****" is sent unless the password is being changed on purpose.
//   - It applies at once, no reboot; the share counters start again from 0 (not a restart: uptime keeps counting).
//   - Writes need the miner's password whenever one is set (reads only when "Require auth for read" is on).
// Firmware without `pools` (2.15 and older): the top-level fields, with stratumPassword only if it is being changed.
//
// Coming in a later ESP-Miner build (task 081; the maintainer's answer on bitaxeorg/ESP-Miner#2187, Dec 17 2026; a
// breaking API change with no API version, so it can only be told apart by trying or by firmware version):
//   - A PATCH with the old top-level stratum fields answers 400 instead of a silent 200. Sending them at all means the
//     settings read had no `pools` array (poolsApi below), so a 400 then means the read was stale or the firmware
//     changed under us (an update between the read and the write). That is reported by name (LEGACY_REFUSED), and
//     after one fresh read that does show `pools`, the write is tried once more in the pools format and read back.
//   - The `pools` PATCH becomes merge-capable: fields left out keep their saved values. The whole object is still
//     sent, which gives the same result on rc0 (left-out fields reset) and on the merge build, so nothing changes here.
//   - Feature detection (is `pools` in /api/system/info) stays the only check: it covers both builds, and the
//     firmware's version string has no rule a tool could rely on (release candidates, forks, "Unified" builds).

export const MASKED = '*****';
/** The named failure when the miner refuses the old top-level fields (the coming ESP-Miner build answers 400). */
export const LEGACY_REFUSED = 'legacy-refused';
const LEGACY_REFUSED_WHY = "this miner's firmware wants the new pools format (it refused the old pool fields)";
const SLOTS = { primary: 0, fallback: 1 };
const LEGACY = {
  primary: { url: 'stratumURL', port: 'stratumPort', user: 'stratumUser', password: 'stratumPassword' },
  fallback: { url: 'fallbackStratumURL', port: 'fallbackStratumPort', user: 'fallbackStratumUser', password: 'fallbackStratumPassword' },
};

/** 'pools' (2.16+: write the pools array) or 'legacy' (older: top-level fields). */
export const poolsApi = (info) => (Array.isArray(info?.pools) && info.pools.some((p) => p && typeof p === 'object' && Number.isInteger(p.id)) ? 'pools' : 'legacy');

/** The pool in a slot as the miner reports it: {url, port, user}. */
export function poolInSlot(info, slot) {
  if (poolsApi(info) === 'pools') {
    const p = info.pools.find((x) => x?.id === SLOTS[slot]);
    return p ? { url: p.stratumURL ?? null, port: p.stratumPort ?? null, user: p.stratumUser ?? null } : null;
  }
  const f = LEGACY[slot];
  return { url: info?.[f.url] ?? null, port: info?.[f.port] ?? null, user: info?.[f.user] ?? null };
}

/**
 * The PATCH /api/system body that sets one slot. change: {slot: 'primary'|'fallback', url, port, user, password?}.
 * password only when it is meant to change (else the saved one is kept).
 * @returns {{api: 'pools'|'legacy', body: object, want: {slot, url, port, user}}}
 */
export function planPoolChange(info, change) {
  const { slot, url, port, user } = change;
  if (!(slot in SLOTS)) throw new Error('slot must be primary or fallback');
  if (typeof url !== 'string' || !url || url.length > 255) throw new Error('bad url');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('bad port');
  if (typeof user !== 'string' || !user || user.length > 255) throw new Error('bad user');
  if (change.password !== undefined && (typeof change.password !== 'string' || change.password.length > 255 || change.password === MASKED)) throw new Error('bad password');
  const want = { slot, url, port, user };
  if (poolsApi(info) === 'pools') {
    const cur = info.pools.find((x) => x?.id === SLOTS[slot]);
    if (!cur) throw new Error(`the miner reports no ${slot} pool to change`);
    const next = { ...cur, id: SLOTS[slot], stratumURL: url, stratumPort: port, stratumUser: user, stratumPassword: change.password ?? MASKED };
    return { api: 'pools', body: { pools: [next] }, want };
  }
  const f = LEGACY[slot];
  const body = { [f.url]: url, [f.port]: port, [f.user]: user };
  if (change.password !== undefined) body[f.password] = change.password;
  return { api: 'legacy', body, want };
}

/** Did the change take? Compares the slot in a fresh read with what was asked. */
export function verifyPoolChange(plan, infoAfter) {
  const got = poolInSlot(infoAfter, plan.want.slot);
  const diffs = got ? ['url', 'port', 'user'].filter((k) => got[k] !== plan.want[k]) : ['url', 'port', 'user'];
  return diffs.length ? { ok: false, diffs, got } : { ok: true };
}

/**
 * Plan, send, read back, confirm. patch(body) → {status}; read() → the miner's /api/system/info (after the change).
 * Never reports success on the PATCH's answer alone: 2.16 answers 200 to fields it ignores.
 * A 400 to a legacy-format write: one fresh read; if it shows `pools`, one retry in the pools format (retried: true);
 * otherwise the named failure (code LEGACY_REFUSED). Never more than two PATCHes.
 * @returns {Promise<{ok: true, api, retried?: true} | {ok: false, api?, code?: string, why: string, retried?: true}>}
 */
export async function applyPoolChange(info, change, { patch, read }) {
  let plan;
  try { plan = planPoolChange(info, change); } catch (e) { return { ok: false, why: e.message }; }
  const res = await patch(plan.body);
  if (plan.api === 'legacy' && res?.status === 400) {
    const fresh = await read();
    if (!fresh || poolsApi(fresh) !== 'pools') {
      return { ok: false, api: 'legacy', code: LEGACY_REFUSED, why: `${LEGACY_REFUSED_WHY}, but its settings read shows no pools list, so nothing was retried` };
    }
    const r = await sendAndConfirm(fresh, change, { patch, read });
    if (r.ok) return { ...r, retried: true };
    return { ...r, code: LEGACY_REFUSED, why: `${LEGACY_REFUSED_WHY}; the one retry in the pools format failed too: ${r.why}`, retried: true };
  }
  return confirm(plan, res, read);
}

async function sendAndConfirm(info, change, { patch, read }) {
  let plan;
  try { plan = planPoolChange(info, change); } catch (e) { return { ok: false, why: e.message }; }
  return confirm(plan, await patch(plan.body), read);
}

async function confirm(plan, res, read) {
  if (!res || res.status === 401) return { ok: false, api: plan.api, why: res ? 'the miner asks for its password' : 'no answer' };
  if (res.status === 400) return { ok: false, api: plan.api, why: 'the miner refused the pool settings (HTTP 400)' };
  if (res.status !== 200) return { ok: false, api: plan.api, why: `HTTP ${res.status}` };
  const after = await read();
  if (!after) return { ok: false, api: plan.api, why: 'no answer when read back' };
  const v = verifyPoolChange(plan, after);
  if (!v.ok) return { ok: false, api: plan.api, why: `the miner answered OK but its ${plan.want.slot} pool did not change (${v.diffs.join(', ')})` };
  return { ok: true, api: plan.api };
}
