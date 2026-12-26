// The agent's one command that changes a miner (1.16): LuxOS `groupquota` "<group>,<quota>" on TCP 4028. Kept apart from
// cgminer.mjs, which can only read. Whole numbers only, so nothing but two numbers can ever be sent; private IPv4
// addresses only. agent/luxsplit.mjs decides when, and only while "Miner control" is on. No dependencies beyond Node.
import net from 'node:net';
import { isPrivateIPv4, TOTAL_MS } from './net.mjs';
import { CGMINER_PORT, parseReply } from './cgminer.mjs';

const MAX_REPLY = 64 * 1024;

/**
 * @returns {Promise<{ok: true, data: object} | {ok: false, error: 'not-allowed'|'refused'|'timeout'|'closed'|'malformed'|'too-big'|'unreachable'}>}
 * `_port` and `_allowLoopback` exist only for tests.
 */
export function luxosGroupQuota(ip, group, quota, { timeoutMs = 4000, totalMs = TOTAL_MS, _port = CGMINER_PORT, _allowLoopback = false } = {}) {
  if (!Number.isInteger(group) || group < 0 || group > 63 || !Number.isInteger(quota) || quota < 0 || quota > 100) return Promise.resolve({ ok: false, error: 'not-allowed' });
  if (!isPrivateIPv4(ip) && !(_allowLoopback && ip === '127.0.0.1')) return Promise.resolve({ ok: false, error: 'not-allowed' });
  return new Promise((resolve) => {
    let done = false;
    let size = 0;
    const chunks = [];
    const sock = net.connect({ host: ip, port: _port });
    const finish = (v) => { if (!done) { done = true; clearTimeout(total); sock.destroy(); resolve(v); } };
    const answer = (none) => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const data = raw ? parseReply(raw) : null;
      finish(data ? { ok: true, data } : { ok: false, error: raw ? 'malformed' : none });
    };
    const total = setTimeout(() => answer('timeout'), totalMs);
    sock.setTimeout(timeoutMs, () => answer('timeout'));
    sock.on('connect', () => sock.write(JSON.stringify({ command: 'groupquota', parameter: `${group},${quota}` })));
    sock.on('data', (c) => {
      size += c.length;
      if (size > MAX_REPLY) return finish({ ok: false, error: 'too-big' });
      chunks.push(c);
      if (c.includes(0)) sock.end();
    });
    sock.on('end', () => answer('closed'));
    sock.on('close', () => answer('closed'));
    sock.on('error', (e) => finish({ ok: false, error: e?.code === 'ECONNREFUSED' ? 'refused' : 'unreachable' }));
  });
}
