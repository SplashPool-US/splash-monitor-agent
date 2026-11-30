// Container healthcheck. Exit 0 = healthy, 1 = not.
// Agent: healthy when it reported to Monitor successfully in the last 10 minutes (it writes
// AGENT_STATE_DIR/heartbeat after each successful post).
// Settings page (UI_PORT set, agent/ui.mjs): healthy when it answers on /healthz.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.env.UI_PORT) {
  const req = http.get({ host: '127.0.0.1', port: Number(process.env.UI_PORT), path: '/healthz', timeout: 4000 }, (res) => {
    res.resume();
    process.exit(res.statusCode === 200 ? 0 : 1);
  });
  req.on('timeout', () => req.destroy());
  req.on('error', () => process.exit(1));
} else {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const dir = process.env.AGENT_STATE_DIR || path.join(root, 'data', 'agent');
  const MAX_AGE_MS = 10 * 60 * 1000;
  try {
    const at = Number(fs.readFileSync(path.join(dir, 'heartbeat'), 'utf8'));
    process.exit(Number.isFinite(at) && Date.now() - at < MAX_AGE_MS ? 0 : 1);
  } catch {
    process.exit(1);
  }
}
