// Miners that ask for a password. AxeOS 2.16 can be set to need one before it answers at all ("Require auth for read").
// The agent reports such a miner as "password needed" and never logs in to it.
//
// Agents 1.14.0 to 1.14.2, and early builds of 1.15.0, could keep a miner's password and send it with their
// reads. It went to the IP address the miner was last read at, so after a change of address it could reach another
// device. Since 1.14.3 the agent takes, keeps and sends no miner passwords, and deletes the ones saved before.
import fs from 'node:fs';
import path from 'node:path';

/** Where agents 1.14.0 to 1.14.2 kept miner passwords, and the temporary files a cut-off save could leave next to it. */
const SAVED_FILE = 'miner-passwords.json';
const SAVED_TMP_RE = /^\.miner-passwords\.json\.\d+\.[0-9a-f]+\.tmp$/;

/** A reply that asks for a password (AxeOS 2.16: 401 with a Basic challenge). */
export const isPasswordChallenge = (r) => r?.status === 401 && /^\s*basic\b/i.test(String(r.headers?.['www-authenticate'] ?? ''));

/** Delete miner passwords saved by an earlier version from these folders. Never throws; returns how many files went. */
export function deleteSavedPasswords(dirs, log = () => {}) {
  let deleted = 0;
  for (const dir of new Set(dirs)) {
    let names;
    try { names = fs.readdirSync(dir); } catch (e) {
      if (e?.code !== 'ENOENT') log(`could not look for miner passwords saved by an earlier version in ${dir} (${e?.code || 'error'})`);
      continue;
    }
    for (const name of names) {
      if (name !== SAVED_FILE && !SAVED_TMP_RE.test(name)) continue;
      const file = path.join(dir, name);
      try { fs.unlinkSync(file); deleted++; } catch (e) {
        log(`could not delete ${file} (${e?.code || 'error'}): it holds miner passwords saved by an earlier version, please delete it`);
      }
    }
  }
  if (deleted) log('deleted the miner passwords an earlier version saved; the agent no longer keeps or sends any');
  return deleted;
}
