// The one change this agent can make to a miner (1.16, off unless "Miner control" is turned on on the agent's settings
// page): how a LuxOS miner shares its hashrate between the pool groups it already has (LuxOS `groupquota`, checked on a
// real S19 XP on Dec 23 2026: no login needed, takes effect at once, no restart). It cannot add, remove or change a
// pool, a worker name or an address, and it never touches a miner that isn't running LuxOS at that moment.
// Every change is read back from the miner; when the miner doesn't end up on what was asked, the earlier quotas are
// put back. No dependencies.
import { replyStatus } from './cgminer.mjs';
import { identifyVendor } from './vendors.mjs';

export const QUOTA_MIN = 1;
export const QUOTA_MAX = 99;
export const MAX_GROUPS = 8;
export const MAX_ASKS = 4;

/** [{group, quota}]: 2 to 8 groups, each once, whole quotas from 1 to 99 that add up to 100. */
export function validQuotas(q) {
  return Array.isArray(q) && q.length >= 2 && q.length <= MAX_GROUPS
    && q.every((x) => x && typeof x === 'object' && Object.keys(x).length === 2 && Number.isInteger(x.group) && x.group >= 0 && x.group < 64
      && Number.isInteger(x.quota) && x.quota >= QUOTA_MIN && x.quota <= QUOTA_MAX)
    && new Set(q.map((x) => x.group)).size === q.length
    && q.reduce((s, x) => s + x.quota, 0) === 100;
}

/** What Monitor's reply asks for, cleaned: [{id, deviceKey, quotas}], one per miner, at most MAX_ASKS. */
export function cleanSplitRequests(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const x of list) {
    if (!x || typeof x !== 'object' || !Number.isSafeInteger(x.id) || x.id <= 0) continue;
    if (typeof x.deviceKey !== 'string' || !/^[0-9a-f]{64}$/.test(x.deviceKey) || !validQuotas(x.quotas)) continue;
    if (out.some((o) => o.deviceKey === x.deviceKey)) continue;
    out.push({ id: x.id, deviceKey: x.deviceKey, quotas: x.quotas.map((q) => ({ group: q.group, quota: q.quota })) });
    if (out.length >= MAX_ASKS) break;
  }
  return out;
}

/** A `groups` reply as [{group, quota}] in the miner's order, or null. */
export function groupsOf(reply) {
  const g = reply?.GROUPS;
  if (!Array.isArray(g) || !g.length || g.length > 64) return null;
  const out = g.map((x) => ({ group: x?.GROUP, quota: x?.Quota }));
  if (!out.every((x) => Number.isInteger(x.group) && x.group >= 0 && typeof x.quota === 'number' && Number.isFinite(x.quota) && x.quota >= 0)) return null;
  return new Set(out.map((x) => x.group)).size === out.length ? out : null;
}
const same = (a, b) => !!a && !!b && a.length === b.length && a.every((x) => b.some((y) => y.group === x.group && y.quota === x.quota));

/**
 * Set a LuxOS miner's group quotas.
 * @param {string} ip
 * @param {{group: number, quota: number}[]} quotas every group the miner has, adding up to 100
 * @param {{read: (ip: string, command: string) => Promise<{ok: boolean, data?: object}>,
 *   write: (ip: string, group: number, quota: number) => Promise<{ok: boolean, data?: object}>}} io
 * @returns {Promise<{ok: true, before: object[], after: object[], unchanged?: true}
 *   | {ok: false, error: 'bad-request'|'not-luxos'|'no-groups'|'groups-changed'|'odd-quotas'|'refused'|'not-applied', before?: object[], after?: object[]|null, restored?: boolean}>}
 */
export async function setSplit(ip, quotas, { read, write }) {
  if (!validQuotas(quotas)) return { ok: false, error: 'bad-request' };
  const v = await read(ip, 'version');
  if (!v?.ok || identifyVendor(v.data) !== 'luxos') return { ok: false, error: 'not-luxos' };
  const groups = async () => { const r = await read(ip, 'groups'); return r?.ok ? groupsOf(r.data) : null; };
  const before = await groups();
  if (!before) return { ok: false, error: 'no-groups' };
  // Exactly the groups the miner has now: a list that changed since the dashboard showed it is never guessed at.
  if (before.length !== quotas.length || !quotas.every((q) => before.some((b) => b.group === q.group))) return { ok: false, error: 'groups-changed', before };
  // The earlier quotas must be ones this code could put back.
  if (!before.every((b) => Number.isInteger(b.quota) && b.quota <= 100)) return { ok: false, error: 'odd-quotas', before };
  const want = before.map((b) => ({ group: b.group, quota: quotas.find((q) => q.group === b.group).quota }));
  if (same(before, want)) return { ok: true, before, after: before, unchanged: true };
  const put = async (list, from) => {
    for (const q of list) {
      if (from?.find((b) => b.group === q.group)?.quota === q.quota) continue;
      const r = await write(ip, q.group, q.quota);
      if (!r?.ok || !replyStatus(r.data).ok) return false;
    }
    return true;
  };
  const sent = await put(want, before);
  let after = await groups();
  if (sent && same(after, want)) return { ok: true, before, after };
  await put(before, after); // put back whatever moved (all of them when the miner can't be read)
  after = await groups();
  return { ok: false, error: sent ? 'not-applied' : 'refused', before, after, restored: same(after, before) };
}
