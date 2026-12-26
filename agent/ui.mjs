// Settings page for the agent: paste the agent token in a browser instead of editing a file, and see
// whether the agent is reporting. Used by the Umbrel app (behind Umbrel's login), runs next to the agent
// and shares its state folder. Never shows the token, never talks to miners. No dependencies.
// The page has no login of its own, so it answers only:
//   - on Umbrel (UI_GATEWAY set): Umbrel's app gateway, which asks for the Umbrel login first. Not the other apps on the
//     same Docker network (gatewayCheck). An app on the host's own network looks the same as the gateway (Dec 26, 2026:
//     tested on umbrelOS 2.1.1), so the page also asks for the app password that Umbrel shows its owner (UI_PASSWORD);
//   - elsewhere: under a home-network name or address (hostAllowed), so a website can't reach it through the browser of
//     someone at home (DNS rebinding). Outside our container it listens on this machine only unless UI_HOST says else.
// Env: UI_PORT (8080), UI_HOST (0.0.0.0 in our container, else 127.0.0.1), UI_GATEWAY (Umbrel: the name of the app's
// gateway container), UI_PASSWORD (Umbrel: the app password; needed with UI_GATEWAY), UI_ALLOWED_HOSTS (more names the page may be opened under, comma-separated), AGENT_STATE_DIR (/data), AGENT_TOKEN_FILE (<state dir>/token),
// AGENT_URL (the Monitor, for links), AGENT_TOKEN (if set, the token comes from the environment instead),
// AGENT_DETECT_POOLS (if set, pool app detection is fixed by the environment; else the switch on this page decides).
import http from 'node:http';
import dns from 'node:dns/promises';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { cleanToken, loadToken, saveToken, removeToken, readStatus, readSettings, saveSettings, envDetectPools, tokenId } from './statefile.mjs';

const MAX_BODY = 4096;
const STALE_MS = 3 * 60 * 1000; // the agent writes its status at least once a minute
const WAIT_LIMIT_MS = 2 * 60 * 1000; // waiting longer than this: say what to check instead of counting on
const CELEBRATE_WITHIN_MS = 10 * 60 * 1000; // a connection newer than this is "fresh" (celebrated once per token)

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
  control_on: ['ok', 'Miner control is on. You can now change a LuxOS miner’s hashrate split from your Monitor dashboard.'],
  control_off: ['ok', 'Miner control is off. The agent only reads your miners.'],
  control_env: ['bad', 'Miner control is set in the environment (AGENT_MINER_CONTROL), so it can’t be changed here.'],
  detect_env: ['bad', 'Pool app detection is set in the environment (AGENT_DETECT_POOLS), so it can’t be changed here.'],
};

const SCRIPT = `// The settings page, live: a moving counter while the agent looks for miners, scan progress, and the page changes
// by itself (no refresh) when the agent's state changes. A short Splash celebration on the first connection.
(function () {
  var phase = document.body.getAttribute('data-phase');
  var wait = document.getElementById('wait');
  var show = function (id, on) { var e = document.getElementById(id); if (e) e.hidden = !on; };
  // The counter only counts. Whether nothing has reported, or the agent is connected, comes from the agent's status
  // (/state.json, what Monitor accepted), never from this timer.
  if (wait) {
    var since = Number(wait.getAttribute('data-since'));
    var offset = Number(wait.getAttribute('data-now')) - Date.now(); // the agent's clock, not this device's
    var timer = document.getElementById('timer');
    var tick = function () {
      var sec = Math.max(0, Math.floor((Date.now() + offset - since) / 1000));
      timer.textContent = Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0');
    };
    tick();
    setInterval(tick, 1000);
  }
  var reload = function () {
    var a = document.activeElement;
    if (a && (a.tagName === 'INPUT' || a.tagName === 'TEXTAREA') && a.value) return false; // never lose what is typed
    location.replace(location.pathname);
    return true;
  };
  // Poll the state; when the phase changes, reload. If polling fails (a proxy, an old browser), reload every 15 s
  // instead, so the page still follows the agent.
  var lastOk = Date.now();
  setInterval(function () {
    fetch('/state.json', { cache: 'no-store', credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(function (j) {
      lastOk = Date.now();
      if (j.phase !== phase) { reload(); return; }
      if (phase !== 'waiting') return;
      show('counting', !j.stuck); show('progress', !j.stuck); show('stuck', !!j.stuck);
      var p = document.getElementById('progress');
      if (p && j.scanning) {
        var n = j.scanning.found;
        p.textContent = 'Scanning ' + (j.scanning.subnets.join(', ') || 'your network') + ' · Found ' + n + ' miner' + (n === 1 ? '' : 's') + ' so far';
      }
    }).catch(function () {
      if (Date.now() - lastOk >= 15000 && reload()) lastOk = Date.now();
    });
  }, phase === 'waiting' ? 2000 : 5000);

  // First connection: a light Splash celebration (~2 s): a few drops that ripple where they land. No sound; nothing at
  // all when the device asks for reduced motion.
  var box = document.getElementById('connected');
  if (!box || box.getAttribute('data-celebrate') !== '1') return;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var c = document.createElement('canvas');
  c.setAttribute('aria-hidden', 'true');
  c.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:10';
  document.body.appendChild(c);
  var w = window.innerWidth, h = window.innerHeight, dpr = Math.min(window.devicePixelRatio || 1, w < 640 ? 1.5 : 2);
  c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
  var ctx = c.getContext('2d');
  if (!ctx) { c.remove(); return; }
  ctx.scale(dpr, dpr);
  var WATER = ['#0A6FA3', '#1E90C8', '#3BB2E8', '#8FD8F5', '#CDEFFB'];
  var rand = function (a, b) { return a + Math.random() * (b - a); };
  var TOTAL = 2000, N = w < 640 ? 10 : 16;
  var release = []; for (var i = 0; i < N; i++) release.push(TOTAL * Math.random() * 0.55);
  release.sort(function (x, y) { return x - y; });
  var drops = [], ripples = [], next = 0, t0 = 0, last = 0;
  function frame(now) {
    if (!t0) { t0 = now; last = now; }
    var t = now - t0, dt = Math.min(48, now - last); last = now;
    ctx.clearRect(0, 0, w, h);
    while (next < release.length && release[next] <= t) {
      drops.push({ x: rand(0.06 * w, 0.94 * w), y: rand(-40, -10), vy: rand(0.2, 0.5), target: rand(0.45 * h, 0.95 * h), r: rand(3, 5.5), color: WATER[(Math.random() * WATER.length) | 0], hit: false });
      next++;
    }
    drops.forEach(function (d) {
      if (d.hit) return;
      d.vy += 0.0022 * dt; d.y += d.vy * dt;
      if (d.y >= d.target) { d.hit = true; ripples.push({ x: d.x, y: d.target, t0: t, max: rand(28, 56), color: d.color }); return; }
      ctx.fillStyle = d.color; ctx.beginPath();
      ctx.moveTo(d.x, d.y - d.r * 2.4);
      ctx.quadraticCurveTo(d.x + d.r, d.y - d.r * 0.4, d.x, d.y + d.r);
      ctx.quadraticCurveTo(d.x - d.r, d.y - d.r * 0.4, d.x, d.y - d.r * 2.4);
      ctx.fill();
    });
    ctx.lineWidth = 2;
    ripples.forEach(function (rp) {
      var q = (t - rp.t0) / 900; if (q >= 1) return;
      ctx.globalAlpha = (1 - q) * 0.9; ctx.strokeStyle = rp.color;
      [1, 0.6].forEach(function (k) { var rr = rp.max * q * k; if (rr <= 0) return; ctx.beginPath(); ctx.ellipse(rp.x, rp.y, rr, rr * 0.32, 0, 0, Math.PI * 2); ctx.stroke(); });
    });
    ctx.globalAlpha = 1;
    if (t < TOTAL + 900) requestAnimationFrame(frame); else c.remove();
  }
  requestAnimationFrame(frame);
})();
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
.mono{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}
.small{font-size:13px}h2.big{font-size:19px;margin:0 0 6px}.waitbox{border-width:2px;border-color:var(--acc)}
.spin{display:inline-block;width:14px;height:14px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:spin 1s linear infinite;vertical-align:-1px}
@keyframes spin{to{transform:rotate(360deg)}}@media (prefers-reduced-motion:reduce){.spin{animation:none}}
.connected{border:2px solid var(--ok);background:var(--okbg);text-align:center;padding:22px 16px}
.hero{font-size:30px;color:var(--ok);margin:0 0 4px}.found{font-size:18px;margin:0 0 16px}
.bigbutton{display:inline-block;padding:13px 28px;border-radius:10px;background:var(--acc);color:#fff;font-size:18px;font-weight:700;text-decoration:none}
.bigbutton:hover,.bigbutton:focus-visible{filter:brightness(1.1)}`;

const plainIp = (a) => String(a ?? '').replace(/^::ffff:/i, '');
const LOOPBACK = ['127.0.0.1', '::1']; // this container or machine itself (the healthcheck)

/** The default gateway in /proc/net/route's text, or null. */
export function defaultGateway(text) {
  for (const l of String(text ?? '').split('\n').slice(1)) {
    const f = l.trim().split(/\s+/);
    if (f[1] === '00000000' && /^[0-9A-F]{8}$/i.test(f[2] ?? '') && f[2] !== '00000000' && (parseInt(f[3], 16) & 3) === 3) return f[2].match(/../g).reverse().map((h) => parseInt(h, 16)).join('.');
  }
  return null;
}

/**
 * Is this address Umbrel's app gateway? Newer umbrelOS: the gateway is umbrelOS itself, which reaches the container from
 * the app network's own gateway address. Older: a container next to this one, by its name. Looked up again after 10 s.
 */
export function gatewayCheck(name, { lookup = async (h) => (await dns.lookup(h, { all: true })).map((x) => x.address),
  readRoute = () => fs.readFileSync('/proc/net/route', 'utf8'), now = Date.now } = {}) {
  let known = []; let at = -Infinity;
  return async (addr) => {
    if (now() - at >= 10_000) {
      const list = [];
      try { const g = defaultGateway(readRoute()); if (g) list.push(g); } catch { /* not Linux */ }
      try { list.push(...await lookup(name)); } catch { /* no such container: newer umbrelOS */ }
      known = list.map(plainIp); at = now();
    }
    return known.includes(plainIp(addr));
  };
}

/** A name only a home network (or its owner's own VPN or Tor address) uses, or an IP address. extra: more names. */
export function hostAllowed(header, extra = []) {
  const h = String(header ?? '').trim().toLowerCase().replace(/:\d{1,5}$/, '').replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
  if (!h) return false;
  return net.isIP(h) !== 0 || /^[a-z0-9_-]+$/.test(h) || /\.(local|localhost|localdomain|lan|home|internal|home\.arpa|onion|ts\.net)$/.test(h) || extra.includes(h);
}

/**
 * @param {{stateDir: string, tokenFile?: string, monitorUrl?: string, envToken?: string, envDetect?: string, now?: () => number,
 *   gateway?: ((addr: string) => Promise<boolean>)|null, password?: string|null, allowedHosts?: string[], log?: (m: string) => void}} o
 *   gateway: gatewayCheck, on Umbrel. password: asked by the browser itself (HTTP Basic, any user name): kept per address
 *   and port, while a cookie would also go to every other app on the same Umbrel. allowedHosts: for hostAllowed, elsewhere.
 * @returns {http.Server}
 */
export function createUiServer(o) {
  const tokenFile = o.tokenFile || path.join(o.stateDir, 'token');
  const monitor = safeUrl(o.monitorUrl || 'https://monitor.splashpool.us') || 'https://monitor.splashpool.us';
  const now = o.now ?? Date.now;
  const csrf = crypto.randomBytes(32).toString('hex'); // per process; a form from before a restart is refused
  const envSet = () => !!(o.envToken || '').trim();
  const envDetect = () => envDetectPools(o.envDetect);
  const envControl = () => envDetectPools(o.envControl);

  /**
   * Where the agent is, for the page and /state.json. phase: 'none' (no token), 'down' (not running), 'waiting' (token
   * saved, no report yet), 'connected', 'rejected' (401), 'failed' (last report failed).
   */
  function current() {
    const tok = loadToken({ envToken: o.envToken, file: tokenFile });
    const st = readStatus(o.stateDir);
    const t = now();
    let tokenMtime = 0;
    try { tokenMtime = fs.statSync(tokenFile).mtimeMs; } catch { /* none */ }
    const fresh = st && t - (st.updatedAt || 0) < STALE_MS;
    // The status is about the saved token: by its fingerprint (agent 1.11.2+), else (older status files) by time.
    const pickedUp = !!st && !st.waitingForToken && (st.tokenId ? st.tokenId === tokenId(tok.token) : (st.updatedAt || 0) >= tokenMtime);
    let phase;
    if (!tok.token) phase = 'none';
    else if (!st || !fresh) phase = 'down';
    else if (!pickedUp || !st.lastPost) phase = 'waiting';
    else if (st.lastPost.ok) phase = 'connected';
    else if (st.lastPost.status === 401) phase = 'rejected';
    else phase = 'failed';
    // The wait counts from the later of the token being saved and the agent starting.
    const waitSince = Math.max(tokenMtime || 0, st?.startedAt || 0) || t;
    // "Nothing has reported yet" only when the agent is running with this token and Monitor hasn't accepted a report
    // after WAIT_LIMIT_MS; decided here from the status file, never by a timer in the browser alone.
    const stuck = phase === 'waiting' && t - waitSince >= WAIT_LIMIT_MS;
    const sc = phase === 'waiting' && st?.scanning ? { subnets: (st.scanning.subnets || []).map(String), found: Number(st.scanning.found) || 0 } : null;
    return { tok, st, t, fresh, pickedUp, phase, stuck, waitSince, scanning: sc };
  }

  /** The fresh first connection with this token: celebrate once (remembered in the state folder by a token fingerprint). */
  function celebrateOnce(c) {
    if (c.phase !== 'connected' || !c.st?.connectedAt || c.t - c.st.connectedAt > CELEBRATE_WITHIN_MS) return false;
    const fp = tokenId(c.tok.token);
    const f = path.join(o.stateDir, 'celebrated');
    let seen = '';
    try { seen = fs.readFileSync(f, 'utf8').trim(); } catch { /* none yet */ }
    if (seen === fp) return false;
    try { fs.writeFileSync(f, fp); } catch { return false; } // read-only folder: never, rather than every visit
    return true;
  }

  function view(msgKey) {
    const c = current();
    const { tok, st, t, fresh, pickedUp } = c;
    let state; // [class, title, detail]
    if (c.phase === 'none') state = ['', 'Not connected yet', 'Paste an agent token below to start.'];
    else if (c.phase === 'down') state = ['bad', 'The agent isn’t running', st ? `Its last update was ${ago(t - st.updatedAt)}. Restart the app; if this stays, check its logs.` : 'It hasn’t started yet. If this stays for more than a minute, restart the app.'];
    else if (c.phase === 'rejected') state = ['bad', 'Monitor didn’t accept this token', 'It may have been rotated or the agent deleted. Create a new token on Monitor’s Setup page (or use “Rotate token” on the dashboard) and paste it below.'];
    else if (c.phase === 'failed') state = ['bad', 'The last report failed', `${st.lastPost.status ? `HTTP ${st.lastPost.status}: ` : ''}${st.lastPost.error || 'no answer from Monitor'}. The agent keeps trying every minute.`];
    else state = null; // waiting and connected have their own, larger blocks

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
      ? `<div class="card bad"><b>This agent can’t see your home network.</b> It only sees Docker’s own network, so it finds no miners. It needs host networking (the Umbrel app has it; for Docker use <span class="mono">network_mode: host</span>), or set <span class="mono">SCAN_SUBNETS</span> to your network.</div>` : '';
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

    const host = esc(new URL(monitor).host);
    function statusBlock(c, state) {
      if (c.phase === 'waiting') {
        const prog = c.scanning
          ? `Scanning ${esc(c.scanning.subnets.join(', ') || 'your network')} · Found ${c.scanning.found} miner${c.scanning.found === 1 ? '' : 's'} so far`
          : '';
        return `<section class="card waitbox" id="wait" data-since="${c.waitSince}" data-now="${c.t}" data-limit="${WAIT_LIMIT_MS}" aria-live="polite">
<div id="counting"${c.stuck ? ' hidden' : ''}><h2 class="big"><span class="spin" aria-hidden="true"></span> Looking for miners on your network… <span id="timer" class="mono">0:00</span></h2>
<p>The first report usually takes under a minute.</p></div>
<p id="progress" class="muted"${c.stuck ? ' hidden' : ''}>${prog}</p>
<div id="stuck"${c.stuck ? '' : ' hidden'}><h2 class="big">Nothing has reported yet</h2><p>Check:</p><ol>
<li><b>The token.</b> It’s the one Monitor showed when you created the agent. If you’re not sure, create a new one on
<a href="${monitor}/setup" target="_blank" rel="noreferrer">${host}</a> and paste it below.</li>
<li><b>The internet connection</b> of this device: the agent has to reach ${host}.</li>
<li><b>The network.</b> Your miners must be on the same home network as this device.</li></ol>
<p class="muted">This page keeps checking and changes by itself as soon as the agent reports.</p></div>
</section>`;
      }
      if (c.phase === 'connected') {
        const n = c.st.miners ?? c.st.lastScan?.miners ?? 0;
        return `<section class="card connected" id="connected"${celebrateOnce(c) ? ' data-celebrate="1"' : ''}>
<h2 class="hero">✓ Connected</h2>
<p class="found">Found ${n} miner${n === 1 ? '' : 's'}</p>
<a class="bigbutton" href="${monitor}/setup" target="_blank" rel="noreferrer">Add your miners</a>
<div class="muted small">Opens ${host}</div>
<p class="muted small">Last report ${ago(c.t - c.st.lastPost.at)}.</p>
</section>`;
      }
      return `<div class="card ${state[0]}"><b>${esc(state[1])}</b><br><span>${esc(state[2])}</span></div>`;
    }

    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Splash Monitor Agent</title><style>${CSS}</style><script src="/ui.js" defer></script></head><body data-phase="${c.phase}"><main>
<h1>💧 Splash Monitor Agent</h1>
<p class="muted">Finds the miners on your home network, reads them once a minute and reports to <a href="${monitor}/dashboard" target="_blank" rel="noreferrer">your Monitor dashboard</a>. Read-only unless you turn on Miner control below: it never logs in to a miner or changes anything on it.</p>
${msg}
${statusBlock(c, state)}
${containerWarn}
${rows.length ? `<div class="card">${rows.map(([k, v]) => `<div class="row"><span class="muted">${esc(k)}</span><span>${esc(v)}</span></div>`).join('')}</div>` : ''}
<h2>Agent token</h2>
${tokenSection}
${detectSection()}
${controlSection()}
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

  /** Miner control switch (1.16, agent/luxsplit.mjs): off unless turned on here. */
  function controlSection() {
    const fixed = envControl();
    const on = fixed ?? readSettings(o.stateDir).minerControl;
    const what = `<p class="muted">Off unless you turn it on. When it is on, you can change how a LuxOS miner shares its hashrate between its
pool groups (for example 80% to one pool and 20% to another) from your Monitor dashboard. That is the only thing the agent can change: it can’t add
or change a pool, a payout address, power or anything else, and it only works on miners running LuxOS. Each change is checked on the miner
afterwards and listed on your dashboard, with an undo.</p>`;
    const control = fixed != null
      ? `<p class="muted">Set in the environment (<span class="mono">AGENT_MINER_CONTROL</span>). Change it there.</p>`
      : `<form method="post" action="/settings"><input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="minerControl" value="${on ? 'off' : 'on'}">
<button type="submit"${on ? ' class="link"' : ''}>${on ? 'Turn miner control off' : 'Turn miner control on'}</button></form>`;
    return `<h2>Miner control</h2><div class="card"><div class="row"><span class="muted">Status</span><span>${on ? 'On' : 'Off'}</span></div>${what}${control}</div>`;
  }

  const headers = (type) => ({
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    // same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on the page's own form posts
    'referrer-policy': 'same-origin',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'",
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

  const refused = new Set();
  /** Why this request isn't answered, or null. */
  async function refusal(req) {
    const from = plainIp(req.socket.remoteAddress);
    if (o.gateway) {
      if (LOOPBACK.includes(from) || await o.gateway(from)) return null;
      if (refused.size < 50 && !refused.has(from)) { refused.add(from); o.log?.(`settings page: refused ${from}, which is not Umbrel's app gateway`); }
      return 'This page opens only from your Umbrel, after its login.';
    }
    if (hostAllowed(req.headers.host, o.allowedHosts)) return null;
    return 'This page opens only at your home network\'s own address. To use another name for it, set UI_ALLOWED_HOSTS.';
  }

  const digest = (s) => crypto.createHash('sha256').update(s).digest();
  /** Did the browser send the page's password? True where none is set. */
  function passwordOk(req) {
    if (!o.password) return true;
    const m = /^Basic ([A-Za-z0-9+/=]{1,1000})$/i.exec(req.headers.authorization || '');
    const given = m ? Buffer.from(m[1], 'base64').toString('utf8') : '';
    return given.includes(':') && crypto.timingSafeEqual(digest(given.slice(given.indexOf(':') + 1)), digest(o.password));
  }
  const ASK = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Splash Monitor Agent</title><style>${CSS}</style></head><body><main>
<h1>This page needs its password</h1><p>It is the password Umbrel shows for this app: when you open it, or under <b>Default credentials</b> in the app&#39;s settings on your Umbrel. Any user name works.</p><p><a href="/">Try again</a></p></main></body></html>`;

  return http.createServer((req, res) => {
    refusal(req).then((why) => {
      if (why) return send(res, 403, 'text/plain; charset=utf-8', why);
      if (req.url === '/healthz') return send(res, 200, 'text/plain', 'ok');
      if (o.gateway && !o.password) return send(res, 503, 'text/plain; charset=utf-8', 'Umbrel gave this page no password, so it stays closed. Restart the app from your Umbrel.');
      if (!passwordOk(req)) { res.setHeader('www-authenticate', 'Basic realm="Splash Monitor Agent", charset="UTF-8"'); return send(res, 401, 'text/html; charset=utf-8', ASK); }
      return answer(req, res);
    })
      .catch(() => { if (!res.headersSent) send(res, 500, 'text/plain', 'error'); else res.destroy(); });
  });

  function answer(req, res) {
    let u;
    try { u = new URL(req.url || '/', 'http://x'); } catch { return send(res, 400, 'text/plain', 'bad request'); }
    if (req.method === 'GET' || req.method === 'HEAD') {
      if (u.pathname === '/') return send(res, 200, 'text/html; charset=utf-8', view(u.searchParams.get('m')));
      if (u.pathname === '/ui.js') return send(res, 200, 'text/javascript; charset=utf-8', SCRIPT);
      if (u.pathname === '/state.json') {
        const c = current();
        return send(res, 200, 'application/json', JSON.stringify({ phase: c.phase, stuck: c.stuck, scanning: c.scanning, miners: c.st?.miners ?? null }));
      }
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
      if (u.pathname === '/settings' && f.has('minerControl')) {
        if (envControl() != null) return redirect(res, 'control_env');
        const v = String(f.get('minerControl') || '');
        if (v !== 'on' && v !== 'off') return redirect(res, '');
        try { saveSettings(o.stateDir, { minerControl: v === 'on' }); } catch { return send(res, 500, 'text/plain', 'Could not save the setting: the data folder is not writable.'); }
        return redirect(res, v === 'on' ? 'control_on' : 'control_off');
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
  }
}

// Run directly: node agent/ui.mjs
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const stateDir = process.env.AGENT_STATE_DIR || '/data';
  const port = Number(process.env.UI_PORT || 8080);
  const host = process.env.UI_HOST || (process.env.SPLASH_AGENT_CONTAINER === '1' ? '0.0.0.0' : '127.0.0.1');
  const gatewayName = (process.env.UI_GATEWAY || '').trim();
  const allowedHosts = (process.env.UI_ALLOWED_HOSTS || '').toLowerCase().split(/[\s,]+/).filter(Boolean);
  const server = createUiServer({ stateDir, tokenFile: process.env.AGENT_TOKEN_FILE || '', monitorUrl: process.env.AGENT_URL, envToken: process.env.AGENT_TOKEN, envDetect: process.env.AGENT_DETECT_POOLS, envControl: process.env.AGENT_MINER_CONTROL,
    gateway: gatewayName ? gatewayCheck(gatewayName) : null, password: process.env.UI_PASSWORD || null, allowedHosts, log: (m) => console.log(`${new Date().toISOString()} ${m}`) });
  server.listen(port, host, () => console.log(`${new Date().toISOString()} agent settings page on http://${host}:${port}${gatewayName ? ', for Umbrel\'s app gateway only' : ''}`));
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { server.close(); process.exit(0); });
}
