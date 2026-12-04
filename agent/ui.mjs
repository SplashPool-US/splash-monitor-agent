// Settings page for the agent: paste the agent token in a browser instead of editing a file, and see
// whether the agent is reporting. Used by the Umbrel app (behind Umbrel's login), runs next to the agent
// and shares its state folder. Never shows the token, never talks to miners. No dependencies.
// Env: UI_PORT (8080), UI_HOST (0.0.0.0), AGENT_STATE_DIR (/data), AGENT_TOKEN_FILE (<state dir>/token),
// AGENT_URL (the Monitor, for links), AGENT_TOKEN (if set, the token comes from the environment instead),
// AGENT_DETECT_POOLS (if set, pool app detection is fixed by the environment; else the switch on this page decides).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { cleanToken, loadToken, saveToken, removeToken, readStatus, readSettings, saveSettings, envDetectPools } from './statefile.mjs';

const MAX_BODY = 4096;
const STALE_MS = 3 * 60 * 1000; // the agent writes its status at least once a minute

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function ago(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 90) return `${s} s ago`;
  if (s < 90 * 60) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}
const safeUrl = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.origin : null; } catch { return null; } };

const MESSAGES = {
  saved: ['ok', 'Token saved. The agent starts with it within a few seconds.'],
  removed: ['ok', 'Token removed. The agent has stopped reporting.'],
  bad: ['bad', 'That doesn’t look like an agent token. It starts with smagent_ and is shown once when you create it on Monitor’s Setup page.'],
  env: ['bad', 'The token is set in the environment (AGENT_TOKEN), so it can’t be changed here.'],
  detect_on: ['ok', 'Pool app detection is on. The agent checks within a minute.'],
  detect_off: ['ok', 'Pool app detection is off. Monitor deletes what it detected at the agent’s next report.'],
  detect_env: ['bad', 'Pool app detection is set in the environment (AGENT_DETECT_POOLS), so it can’t be changed here.'],
};

const SCRIPT = `// Refresh the status every 15 s unless the user is typing.
setInterval(function () {
  var a = document.activeElement;
  if (a && (a.tagName === 'INPUT' || a.tagName === 'TEXTAREA')) return;
  if (document.querySelector('details[open]')) return;
  location.replace(location.pathname);
}, 15000);
`;

const CSS = `:root{--bg:#f6f8fa;--fg:#1b2733;--muted:#5b6b7b;--card:#fff;--line:#d9e0e7;--ok:#137333;--okbg:#e6f4ea;--bad:#b3261e;--badbg:#fce8e6;--warnbg:#fff4d6;--acc:#0b6bcb}
@media (prefers-color-scheme:dark){:root{--bg:#15202c;--fg:#e6edf3;--muted:#9aa9b8;--card:#1c2a38;--line:#2d3e50;--ok:#81c995;--okbg:#173a26;--bad:#f28b82;--badbg:#45201e;--warnbg:#3d3418;--acc:#6cb6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:640px;margin:0 auto;padding:24px 16px 48px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:12px 0}
.ok{border-color:var(--ok);background:var(--okbg)}.bad{border-color:var(--bad);background:var(--badbg)}.warn{background:var(--warnbg)}
.row{display:flex;justify-content:space-between;gap:12px;padding:4px 0;border-top:1px solid var(--line)}.row:first-child{border-top:0}
.row span:last-child{text-align:right}a{color:var(--acc)}ol{padding-left:20px;margin:6px 0}
input[type=password]{width:100%;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:14px ui-monospace,monospace}
button{margin-top:10px;padding:9px 16px;border:0;border-radius:8px;background:var(--acc);color:#fff;font-family:inherit;font-size:15px;font-weight:600;cursor:pointer}
button.link{background:none;color:var(--bad);padding:0;margin:0;font-weight:500}summary{cursor:pointer;color:var(--acc)}
.mono{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}`;

/**
 * @param {{stateDir: string, tokenFile?: string, monitorUrl?: string, envToken?: string, envDetect?: string, now?: () => number}} o
 * @returns {http.Server}
 */
export function createUiServer(o) {
  const tokenFile = o.tokenFile || path.join(o.stateDir, 'token');
  const monitor = safeUrl(o.monitorUrl || 'https://monitor.splashpool.us') || 'https://monitor.splashpool.us';
  const now = o.now ?? Date.now;
  const csrf = crypto.randomBytes(32).toString('hex'); // per process; a form from before a restart is refused
  const envSet = () => !!(o.envToken || '').trim();
  const envDetect = () => envDetectPools(o.envDetect);

  function view(msgKey) {
    const tok = loadToken({ envToken: o.envToken, file: tokenFile });
    const st = readStatus(o.stateDir);
    const t = now();
    let tokenMtime = 0;
    try { tokenMtime = fs.statSync(tokenFile).mtimeMs; } catch { /* none */ }
    const fresh = st && t - (st.updatedAt || 0) < STALE_MS;
    const pickedUp = st && !st.waitingForToken && (st.updatedAt || 0) >= tokenMtime;

    let state; // [class, title, detail]
    if (!tok.token) state = ['', 'Not connected yet', 'Paste an agent token below to start.'];
    else if (!st || !fresh) state = ['bad', 'The agent isn’t running', st ? `Its last update was ${ago(t - st.updatedAt)}. Restart the app; if this stays, check its logs.` : 'It hasn’t started yet. If this stays for more than a minute, restart the app.'];
    else if (!pickedUp || !st.lastPost) state = ['', 'Starting…', 'The agent is looking for miners on your network. The first report takes up to a minute.'];
    else if (st.lastPost.ok) state = ['ok', 'Connected', `Last report ${ago(t - st.lastPost.at)}.`];
    else if (st.lastPost.status === 401) state = ['bad', 'Monitor didn’t accept this token', 'It may have been rotated or the agent deleted. Create a new token on Monitor’s Setup page (or use “Rotate token” on the dashboard) and paste it below.'];
    else state = ['bad', 'The last report failed', `${st.lastPost.status ? `HTTP ${st.lastPost.status}: ` : ''}${st.lastPost.error || 'no answer from Monitor'}. The agent keeps trying every minute.`];

    const rows = [];
    if (tok.token && st && fresh && pickedUp) {
      if (st.lastScan) {
        rows.push(['Network scanned', st.lastScan.subnets?.length ? st.lastScan.subnets.join(', ') : 'none']);
        rows.push(['Miners read', String(st.miners ?? st.lastScan.miners ?? 0)]);
        if (st.lastScan.notReadable) rows.push(['Found but not readable', `${st.lastScan.notReadable} (see your dashboard)`]);
        rows.push(['Last scan', ago(t - st.lastScan.at)]);
      }
      rows.push(['Agent version', st.version || '?']);
    }
    const containerWarn = tok.token && st && fresh && st.containerOnly
      ? `<div class="card bad"><b>This agent can’t see your home network.</b> It only sees Docker’s own network, so it finds no miners. It needs host networking (the Umbrel app has it; for Docker use <span class="mono">network_mode: host</span>), or set <span class="mono">AGENT_SUBNETS</span> to your network.</div>` : '';
    const msg = MESSAGES[msgKey] ? `<div class="card ${MESSAGES[msgKey][0]}">${esc(MESSAGES[msgKey][1])}</div>` : '';

    const form = (label) => `<form method="post" action="/token" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<label for="token">${label}</label>
<input type="password" id="token" name="token" placeholder="smagent_…" required spellcheck="false" autocapitalize="off" autocomplete="off">
<button type="submit">Save token</button></form>`;
    let tokenSection;
    if (tok.source === 'env') {
      tokenSection = `<p class="muted">The token comes from the environment (<span class="mono">AGENT_TOKEN</span>). Change it there.</p>`;
    } else if (!tok.token) {
      tokenSection = `<div class="card"><ol>
<li>Sign in at <a href="${monitor}/setup" target="_blank" rel="noreferrer">${esc(new URL(monitor).host)}</a> and open <b>Setup</b>.</li>
<li>At the top, type a name (for example “Umbrel”) and press “Add a local agent” (or “Add another agent” further down). The token is shown once.</li>
<li>Copy it and paste it here.</li></ol>${form('Agent token')}</div>`;
    } else {
      tokenSection = `<p class="muted">A token is saved on this device. It isn’t shown again.</p>
<details class="card"><summary>Use a different token</summary>${form('New agent token')}</details>
<form method="post" action="/token/remove" class="muted"><input type="hidden" name="csrf" value="${csrf}">
<button type="submit" class="link">Remove the token and stop reporting</button></form>`;
    }

    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Splash Monitor Agent</title><style>${CSS}</style><script src="/ui.js" defer></script></head><body><main>
<h1>💧 Splash Monitor Agent</h1>
<p class="muted">Finds the miners on your home network, reads them once a minute and reports to <a href="${monitor}/dashboard" target="_blank" rel="noreferrer">your Monitor dashboard</a>. Read-only: it never logs in to a miner or changes anything.</p>
${msg}
<div class="card ${state[0]}"><b>${esc(state[1])}</b>${state[0] === 'ok' ? `. Go back to <a href="${monitor}/setup" target="_blank" rel="noreferrer">${esc(new URL(monitor).host)}</a> to add your miners.` : ''}<br><span>${esc(state[2])}</span></div>
${containerWarn}
${rows.length ? `<div class="card">${rows.map(([k, v]) => `<div class="row"><span class="muted">${esc(k)}</span><span>${esc(v)}</span></div>`).join('')}</div>` : ''}
<h2>Agent token</h2>
${tokenSection}
${detectSection()}
</main></body></html>`;
  }

  /** Pool app detection switch (agent/poolapps.mjs). */
  function detectSection() {
    const fixed = envDetect();
    const on = fixed ?? readSettings(o.stateDir).detectPools;
    const what = `<p class="muted">When your miners point at a pool, gateway or proxy on your home network, the agent reads a few fixed status
pages there (for example Public Pool’s <span class="mono">/api/info</span> or a DATUM gateway’s <span class="mono">/stats.json</span>) to recognise
it, and tells Monitor only what it is, its version and its role, with the local address and port your miners already use (for Splash Proxy, also the pool it forwards to). It never logs in and never sends payout addresses, shares or worker names.</p>`;
    const control = fixed != null
      ? `<p class="muted">Set in the environment (<span class="mono">AGENT_DETECT_POOLS</span>). Change it there.</p>`
      : `<form method="post" action="/settings"><input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="detectPools" value="${on ? 'off' : 'on'}">
<button type="submit"${on ? ' class="link"' : ''}>${on ? 'Turn pool app detection off' : 'Turn pool app detection on'}</button></form>`;
    return `<h2>Pool app detection</h2><div class="card"><div class="row"><span class="muted">Status</span><span>${on ? 'On' : 'Off'}</span></div>${what}${control}</div>`;
  }

  const headers = (type) => ({
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    // same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on the page's own form posts
    'referrer-policy': 'same-origin',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'",
  });
  const send = (res, code, type, body) => { res.writeHead(code, headers(type)); res.end(body); };
  const redirect = (res, key) => { res.writeHead(303, { location: `/?m=${key}`, 'cache-control': 'no-store' }); res.end(); };

  /**
   * Same-origin POSTs only (on top of the form token). Sec-Fetch-Site (when sent) must not be cross-site. Origin (when
   * sent) must match Host, or X-Forwarded-Host from a proxy in front (Umbrel's app gateway keeps Host; older proxies may
   * not). "Origin: null" (opaque origins, or older pages served with no-referrer) passes only with Sec-Fetch-Site:
   * same-origin.
   */
  function sameOrigin(req) {
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') return false;
    const origin = req.headers.origin;
    if (!origin) return true;
    if (origin === 'null') return site === 'same-origin';
    let host;
    try { host = new URL(origin).host; } catch { return false; }
    const fwd = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
    return host === req.headers.host || (!!fwd && host === fwd);
  }

  return http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://x');
    if (req.method === 'GET' || req.method === 'HEAD') {
      if (u.pathname === '/') return send(res, 200, 'text/html; charset=utf-8', view(u.searchParams.get('m')));
      if (u.pathname === '/ui.js') return send(res, 200, 'text/javascript; charset=utf-8', SCRIPT);
      if (u.pathname === '/healthz') return send(res, 200, 'text/plain', 'ok');
      return send(res, 404, 'text/plain', 'not found');
    }
    if (req.method !== 'POST' || !['/token', '/token/remove', '/settings'].includes(u.pathname)) return send(res, 404, 'text/plain', 'not found');
    if (Number(req.headers['content-length'] || 0) > MAX_BODY) { res.setHeader('connection', 'close'); return send(res, 413, 'text/plain', 'too large'); }
    let raw = ''; let tooBig = false;
    req.setEncoding('utf8');
    req.on('data', (c) => { if (!tooBig) raw += c; if (raw.length > MAX_BODY) { tooBig = true; raw = ''; } });
    req.on('error', () => {});
    req.on('end', () => {
      if (tooBig) return send(res, 413, 'text/plain', 'too large');
      const f = new URLSearchParams(raw);
      const given = Buffer.from(String(f.get('csrf') || ''));
      const want = Buffer.from(csrf);
      if (!sameOrigin(req) || given.length !== want.length || !crypto.timingSafeEqual(given, want)) {
        return send(res, 403, 'text/plain', 'This page expired. Go back, reload it and try again.');
      }
      if (u.pathname === '/settings') {
        if (envDetect() != null) return redirect(res, 'detect_env');
        const v = String(f.get('detectPools') || '');
        if (v !== 'on' && v !== 'off') return redirect(res, '');
        try { saveSettings(o.stateDir, { detectPools: v === 'on' }); } catch { return send(res, 500, 'text/plain', 'Could not save the setting: the data folder is not writable.'); }
        return redirect(res, v === 'on' ? 'detect_on' : 'detect_off');
      }
      if (envSet()) return redirect(res, 'env');
      try {
        if (u.pathname === '/token/remove') { removeToken(tokenFile); return redirect(res, 'removed'); }
        const t = cleanToken(f.get('token'));
        if (!t) return redirect(res, 'bad');
        saveToken(tokenFile, t);
        return redirect(res, 'saved');
      } catch {
        return send(res, 500, 'text/plain', 'Could not save the token: the data folder is not writable.');
      }
    });
  });
}

// Run directly: node agent/ui.mjs
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const stateDir = process.env.AGENT_STATE_DIR || '/data';
  const port = Number(process.env.UI_PORT || 8080);
  const host = process.env.UI_HOST || '0.0.0.0';
  const server = createUiServer({ stateDir, tokenFile: process.env.AGENT_TOKEN_FILE || '', monitorUrl: process.env.AGENT_URL, envToken: process.env.AGENT_TOKEN, envDetect: process.env.AGENT_DETECT_POOLS });
  server.listen(port, host, () => console.log(`${new Date().toISOString()} agent settings page on http://${host}:${port}`));
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { server.close(); process.exit(0); });
}
