// Miner passwords (agent 1.14, task 074): AxeOS 2.16 can ask for a password before it answers at all ("Require auth
// for read"). The agent then reports "password needed" for that miner instead of losing it. If the owner gives Monitor
// the miner's password (opt-in, per miner), it reaches this agent once, in Monitor's reply to a post, and is kept only
// here: a file next to the agent's identity, mode 600. Never logged, never in the status file, never sent back.
//
// How AxeOS checks it (ESP-Miner v2.16.0rc0, main/http_server/http_auth.c): HTTP Basic; the decoded credentials are cut
// at the first colon and everything after it is the password (no colon: all of it). The username is ignored. So the
// agent sends base64(":" + password), which works whatever the password contains. A missing or wrong password gets the
// same answer, 401 with WWW-Authenticate: Basic realm="Requires password"; "wrong" is known only because one was sent.
// The firmware's header buffer is 256 bytes, so a password longer than about 185 characters can never be accepted.
//
// The password goes only to the address that miner was last read at, over the home network, as AxeOS itself needs it
// (plain HTTP: the firmware has no HTTPS). It is sent only with GET /api/system/info.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const PASSWORD_MAX = 128;
const KEY_RE = /^[0-9a-f]{64}$/;
const FILE_VERSION = 1;

/** A password Monitor may hand over: a string of 1–128 printable characters (AxeOS keeps any bytes; keep it simple). */
export const validPassword = (p) => typeof p === 'string' && p.length >= 1 && p.length <= PASSWORD_MAX && !/[\u0000-\u001f\u007f]/.test(p);

/** The Authorization header for AxeOS: Basic with an empty username. */
export const basicAuth = (password) => `Basic ${Buffer.from(`:${password}`, 'utf8').toString('base64')}`;

/** A reply that asks for a password (AxeOS 2.16: 401 with a Basic challenge). */
export const isPasswordChallenge = (r) => r?.status === 401 && /^\s*basic\b/i.test(String(r.headers?.['www-authenticate'] ?? ''));

/**
 * Passwords by device key, with the address each was last used at. file: where they are kept (null: memory only).
 * @returns {{get(key): string|null, set(key, password, ip): void, remove(key): void, noteIp(key, ip): void,
 *   candidatesFor(ip, ipKey): {key: string, password: string}[], count(): number}}
 */
export function createPasswordStore({ file = null, log = () => {} } = {}) {
  /** @type {Map<string, {p: string, ip: string|null}>} */
  const m = new Map();
  if (file) {
    try {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (j?.v === FILE_VERSION && j.miners && typeof j.miners === 'object') {
        for (const [k, e] of Object.entries(j.miners)) if (KEY_RE.test(k) && validPassword(e?.p)) m.set(k, { p: e.p, ip: typeof e.ip === 'string' ? e.ip : null });
      }
    } catch (e) {
      if (e?.code !== 'ENOENT') log('miner passwords file unreadable: ignored (enter them again on the dashboard if needed)');
    }
  }
  const save = () => {
    if (!file) return;
    const miners = Object.fromEntries([...m].map(([k, e]) => [k, { p: e.p, ip: e.ip }]));
    const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
      const fd = fs.openSync(tmp, 'wx', 0o600);
      try { fs.writeSync(fd, JSON.stringify({ v: FILE_VERSION, miners }) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      fs.renameSync(tmp, file);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch { /* nothing to remove */ }
      log('miner passwords could not be saved: they work until the agent restarts');
    }
  };
  return {
    get: (key) => m.get(key)?.p ?? null,
    set(key, password, ip = null) {
      if (!KEY_RE.test(key) || !validPassword(password)) return;
      const cur = m.get(key);
      if (cur && cur.p === password && cur.ip === ip) return;
      m.set(key, { p: password, ip: ip ?? cur?.ip ?? null });
      save();
    },
    remove(key) { if (m.delete(key)) save(); },
    noteIp(key, ip) { const e = m.get(key); if (e && e.ip !== ip) { e.ip = ip; save(); } },
    /** Passwords to try at an address a scan found asking for one: those last used there, then one given for the address itself. */
    candidatesFor(ip, ipKey) {
      const out = [];
      for (const [k, e] of m) if (e.ip === ip) out.push({ key: k, password: e.p });
      const byIp = m.get(ipKey);
      if (byIp && !out.some((c) => c.key === ipKey)) out.push({ key: ipKey, password: byIp.p });
      return out.slice(0, 3);
    },
    count: () => m.size,
  };
}
