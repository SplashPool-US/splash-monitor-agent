// CGMiner-style API client (TCP 4028): {"command":"<cmd>"} in, one JSON reply out.
// Read-only by construction: only the ten read commands in ALLOWED_COMMANDS can be sent,
// with no parameter field; anything else is refused before a socket is opened.
// One connection per command, short timeouts, private IPv4 addresses only.
// No dependencies beyond Node.
import net from 'node:net';
import { isPrivateIPv4, TOTAL_MS } from './net.mjs';

export const CGMINER_PORT = 4028;
export const ALLOWED_COMMANDS = Object.freeze(['version', 'summary', 'stats', 'estats', 'pools', 'devs', 'devdetails', 'temps', 'fans', 'groups']);
/** The commands a sample of an unknown device is made from: 'groups' is LuxOS's own and is only sent to LuxOS. */
export const SAMPLE_COMMANDS = Object.freeze(ALLOWED_COMMANDS.filter((c) => c !== 'groups'));
export const MAX_REPLY_BYTES = 512 * 1024;

/**
 * Repair the JSON quirks real miners send (see tests): trailing NUL, "}{" between
 * objects (BMMiner, Goldshell), ",}" (btminer), stray newlines, "inf"/"nan" (Avalon),
 * a leading comma, and a reply cut off at the buffer limit.
 * @param {string} s
 * @returns {object|null}
 */
export function parseReply(s) {
  if (typeof s !== 'string') return null;
  let t = s.replace(/\0/g, '').trim();
  if (!t) return null;
  try { return asObject(JSON.parse(t)); } catch { /* repair below */ }
  t = t.replace(/[\r\n]/g, '').replace(/\}\s*\{/g, '},{').replace(/,\s*\}/g, '}').replace(/\[\s*,\s*\{/g, '[{')
    .replace(/""temp0/g, '","temp0').replace(/"(inf|-inf|nan)"/gi, '0').replace(/:\s*(-?inf|nan)\b/gi, ':0');
  if (t.startsWith(',')) t = `{${t.slice(1)}`;
  try { return asObject(JSON.parse(t)); } catch { return null; }
}
const asObject = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);

/** STATUS[0] of a reply, normalized: {ok, code, msg} (btminer v2 puts STATUS at the top level). */
export function replyStatus(d) {
  if (!d) return { ok: false, code: null, msg: null };
  const s = Array.isArray(d.STATUS) ? d.STATUS[0] : (typeof d.STATUS === 'string' ? d : null);
  if (!s || typeof s !== 'object') return { ok: true, code: null, msg: null };
  const st = typeof s.STATUS === 'string' ? s.STATUS : '';
  return { ok: st === 'S' || st === 'I', code: typeof s.Code === 'number' ? s.Code : null, msg: typeof s.Msg === 'string' ? s.Msg.slice(0, 200) : null };
}

/**
 * Send one allowlisted command to <ip>:4028.
 * @returns {Promise<{ok: true, data: object, raw: string} | {ok: false, error: 'not-allowed'|'refused'|'timeout'|'closed'|'malformed'|'too-big'|'unreachable', raw?: string}>}
 * `_port` and `_allowLoopback` exist only for tests.
 */
export function cgminerCommand(ip, command, { timeoutMs = 2500, totalMs = TOTAL_MS, _port = CGMINER_PORT, _allowLoopback = false } = {}) {
  if (!ALLOWED_COMMANDS.includes(command)) return Promise.resolve({ ok: false, error: 'not-allowed' });
  if (!isPrivateIPv4(ip) && !(_allowLoopback && ip === '127.0.0.1')) return Promise.resolve({ ok: false, error: 'not-allowed' });
  const request = JSON.stringify({ command }); // never a "parameter": every allowed command is a plain read
  return new Promise((resolve) => {
    let done = false;
    const chunks = [];
    let size = 0;
    const sock = net.connect({ host: ip, port: _port });
    const finish = (v) => { if (!done) { done = true; clearTimeout(total); sock.destroy(); resolve(v); } };
    const late = () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const data = raw ? parseReply(raw) : null;
      finish(data ? { ok: true, data, raw } : { ok: false, error: 'timeout', raw: raw || undefined });
    };
    const total = setTimeout(late, totalMs); // however steadily it keeps sending
    sock.setTimeout(timeoutMs, late);
    sock.on('connect', () => sock.write(request));
    sock.on('data', (c) => {
      size += c.length;
      if (size > MAX_REPLY_BYTES) return finish({ ok: false, error: 'too-big' });
      chunks.push(c);
      if (c.includes(0)) sock.end(); // NUL terminates a CGMiner reply
    });
    sock.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return finish({ ok: false, error: 'closed' });
      const data = parseReply(raw);
      finish(data ? { ok: true, data, raw } : { ok: false, error: 'malformed', raw });
    });
    sock.on('close', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const data = raw ? parseReply(raw) : null;
      finish(data ? { ok: true, data, raw } : { ok: false, error: raw ? 'malformed' : 'closed', raw: raw || undefined });
    });
    sock.on('error', (e) => finish({ ok: false, error: e?.code === 'ECONNREFUSED' ? 'refused' : 'unreachable' }));
  });
}
