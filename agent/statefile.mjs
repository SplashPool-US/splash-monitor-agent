// The agent token and status files shared by the agent and its settings page (agent/ui.mjs),
// for installs where the user pastes the token in a browser (the Umbrel app) instead of an env file.
// Both containers run as the same user and share AGENT_STATE_DIR. No dependencies.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/** Tokens are 'smagent_' + 32 random bytes in base64url (src/core/ingest.mjs); allow some slack. */
export const TOKEN_RE = /^smagent_[A-Za-z0-9_-]{20,200}$/;

/** Accepts what people paste: surrounding spaces/newlines or quotes are removed; anything else must match exactly. */
export function cleanToken(input) {
  if (typeof input !== 'string') return null;
  const t = input.trim().replace(/^(['"])(.*)\1$/, '$2').trim();
  return TOKEN_RE.test(t) ? t : null;
}

/**
 * The token to use: AGENT_TOKEN from the environment wins, then the token file.
 * @returns {{token: string|null, source: 'env'|'file'|null}}
 */
export function loadToken({ envToken = '', file = '' } = {}) {
  const e = (envToken || '').trim();
  if (e) return { token: e, source: 'env' };
  if (!file) return { token: null, source: null };
  try {
    const t = cleanToken(fs.readFileSync(file, 'utf8'));
    return t ? { token: t, source: 'file' } : { token: null, source: null };
  } catch {
    return { token: null, source: null };
  }
}

/** Atomic write (temp file + rename), mode 600. */
function writeAtomic(file, text) {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' });
  try { fs.renameSync(tmp, file); } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
}

export function saveToken(file, token) {
  const t = cleanToken(token);
  if (!t) throw new Error('bad token');
  writeAtomic(file, `${t}\n`);
  return t;
}

export function removeToken(file) {
  fs.rmSync(file, { force: true });
}

/** What the agent last did, for the settings page. Never holds the token. */
export function writeStatus(dir, status) {
  try { writeAtomic(path.join(dir, 'status.json'), JSON.stringify({ ...status, updatedAt: Date.now() })); } catch { /* read-only state dir */ }
}

export function readStatus(dir) {
  try { return JSON.parse(fs.readFileSync(path.join(dir, 'status.json'), 'utf8')); } catch { return null; }
}
