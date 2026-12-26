// Entry point: node agent/index.mjs
// Env: AGENT_TOKEN (required unless AGENT_TOKEN_FILE is set), AGENT_URL (default http://localhost:3360),
// SCAN_SUBNETS (optional, 1.12+: the networks to scan, e.g. 192.168.1.0/24; skips interface detection, for an agent
// behind NAT such as StartOS), AGENT_SUBNETS (the earlier name, still read), AGENT_STATE_DIR (default ./data/agent),
// AGENT_POLL_SECONDS (60), AGENT_SCAN_MINUTES (30).
// AGENT_TOKEN_FILE: read the token from this file (written by the settings page, agent/ui.mjs) instead.
// Then the agent waits until the file has a token, and picks up a new one without a restart.
// Optional (1.7+), the operator's own nodes, for network difficulty sent with each post (read-only):
// NETDIFF_BTC_RPC_URL + NETDIFF_BTC_RPC_CONF, NETDIFF_TBTC_RPC_URL + NETDIFF_TBTC_RPC_CONF (loopback node RPC; the
// conf is the node's bitcoin.conf, read for rpcuser/rpcpassword on each call, never sent), NETDIFF_AXEDGB_URL
// (AxeDGB's UI: a hint, or "auto"; the agent finds AxeDGB by identity), NETDIFF_DATUM_URL (DATUM's dashboard). LAN/loopback only.
// Optional (1.9+, operator only), LAN relay for a server off the LAN: RELAY_SPLASH_URL, RELAY_TESTNET_URL, RELAY_DATUM_URL
// (LAN/loopback), RELAY_AXEDGB=on (found by identity like NETDIFF_AXEDGB_URL). Read-only GETs, see agent/relay.mjs.
// AGENT_DETECT_POOLS (1.10+): "off" turns pool app detection off (agent/poolapps.mjs; else the settings page decides,
// default on).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createAgent, AGENT_VERSION } from './agent.mjs';
import { ALLOWED_COMMANDS } from './cgminer.mjs';
import { RPC_METHODS } from './netsource.mjs';
import { loadToken, writeStatus, detectPoolsOn, envDetectPools, minerControlOn, tokenId } from './statefile.mjs';
import { scanSetting } from './net.mjs';
import { deleteSavedPasswords } from './minerauth.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const log = (msg) => console.log(`${new Date().toISOString()} ${msg}`);
const tokenFile = (process.env.AGENT_TOKEN_FILE || '').trim();
const readToken = () => loadToken({ envToken: process.env.AGENT_TOKEN, file: tokenFile });
if (!readToken().token && !tokenFile) {
  log('AGENT_TOKEN is not set. Create one on the dashboard ("Add a local agent") and put it in the env file.');
  process.exit(2);
}
const scan = scanSetting(process.env);
if (scan.error) {
  log(scan.line);
  process.exit(3);
}
const stateDir = process.env.AGENT_STATE_DIR || path.join(root, 'data', 'agent');
fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
const secretFile = path.join(stateDir, 'secret');
if (!fs.existsSync(secretFile)) fs.writeFileSync(secretFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
const secret = fs.readFileSync(secretFile, 'utf8').trim();
// Agents 1.14.0 to 1.14.2 could save miner passwords here, or in AGENT_KEEP_DIR where AGENT_STATE_DIR is in RAM (the Pi
// image). Since 1.14.3 none are kept or sent: delete them (agent/minerauth.mjs).
deleteSavedPasswords([stateDir, (process.env.AGENT_KEEP_DIR || '').trim() || stateDir], log);
const heartbeatFile = path.join(stateDir, 'heartbeat'); // read by agent/healthcheck.mjs (container HEALTHCHECK)
const beat = () => { try { fs.writeFileSync(heartbeatFile, String(Date.now()), { mode: 0o600 }); } catch { /* read-only state dir: no healthcheck */ } };

const MIN_INTERVAL_MS = 10_000; // the server refuses posts closer together than this
const TOKEN_CHECK_MS = 5_000;   // with a token file: how often to look for a new or changed token
const pollMs = Math.max(30, Number(process.env.AGENT_POLL_SECONDS || 60)) * 1000;
const url = process.env.AGENT_URL || 'http://localhost:3360';
const env = process.env;
const rpcFrom = (u, c) => (u && c ? { url: u, conf: c } : null);
const netdiff = {
  btcRpc: rpcFrom(env.NETDIFF_BTC_RPC_URL, env.NETDIFF_BTC_RPC_CONF),
  tbtcRpc: rpcFrom(env.NETDIFF_TBTC_RPC_URL, env.NETDIFF_TBTC_RPC_CONF),
  axedgbUi: env.NETDIFF_AXEDGB_URL || null,
  datumUrl: env.NETDIFF_DATUM_URL || null,
};
const netdiffOn = Object.entries(netdiff).filter(([, v]) => v).map(([k]) => ({ btcRpc: 'BTC node', tbtcRpc: 'testnet node', axedgbUi: 'AxeDGB', datumUrl: 'DATUM' })[k]);
// LAN relay (1.9+, operator only): RELAY_SPLASH_URL, RELAY_TESTNET_URL, RELAY_DATUM_URL (LAN/loopback), RELAY_AXEDGB=on.
const relay = { splash: env.RELAY_SPLASH_URL || null, testnet: env.RELAY_TESTNET_URL || null, datum: env.RELAY_DATUM_URL || null,
  axedgb: String(env.RELAY_AXEDGB || '').toLowerCase() === 'on' };
const relayOn = Object.entries(relay).filter(([, v]) => v).map(([k]) => ({ splash: 'Splash', testnet: 'Splash testnet', datum: 'DATUM', axedgb: 'AxeDGB' })[k]);
const newAgent = (token) => createAgent({
  netdiff: netdiffOn.length ? netdiff : null,
  relay: relayOn.length ? relay : null,
  secret,
  token,
  url,
  subnets: scan.configured,
  scanEveryMs: Math.max(5, Number(process.env.AGENT_SCAN_MINUTES || 30)) * 60 * 1000,
  detectPools: () => detectPoolsOn(stateDir, env.AGENT_DETECT_POOLS),
  control: () => minerControlOn(stateDir, env.AGENT_MINER_CONTROL),
  // Scan progress for the settings page: at most one status write every 2 s (spares SD cards).
  onProgress: (st) => { const t = Date.now(); if (t - lastProgressAt >= PROGRESS_EVERY_MS) { lastProgressAt = t; status(st); } },
  log,
});

log(`agent ${AGENT_VERSION} start: every ${pollMs / 1000}s, read-only (HTTP GET of fixed paths; CGMiner API port 4028: ${ALLOWED_COMMANDS.join(', ')}; fallback pools: TCP connect only, nothing sent)`);
log(scan.line);
log(`pool app detection: ${detectPoolsOn(stateDir, env.AGENT_DETECT_POOLS) ? 'on' : 'off'}${envDetectPools(env.AGENT_DETECT_POOLS) != null ? ' (AGENT_DETECT_POOLS)' : ''} (GET of fixed status pages on home-network pool hosts your miners use; only type, version and role are sent)`);
log(`miner control: ${minerControlOn(stateDir, env.AGENT_MINER_CONTROL) ? 'ON (a LuxOS miner’s hashrate split can be changed from your Monitor dashboard; nothing else)' : 'off (the agent only reads miners)'}${envDetectPools(env.AGENT_MINER_CONTROL) != null ? ' (AGENT_MINER_CONTROL)' : ''}`);
if (relayOn.length) log(`LAN relay for the server: ${relayOn.join(', ')} (GET of fixed paths, only the fields the server reads)`);
if (netdiffOn.length) log(`network difficulty from: ${netdiffOn.join(', ')} (node RPC: ${RPC_METHODS.join(', ')}, loopback only)`);
let agent = null;
let agentToken = null;
let tokenSource = null;
let lastPost = null;
let connectedAt = null; // first accepted report with the current token (the settings page celebrates a fresh one once)
let nextCycleAt = 0;
let lastWaitStatusAt = 0;
let lastProgressAt = 0;
const PROGRESS_EVERY_MS = 2000;
const startedAt = Date.now(); // the settings page's "Looking for miners… 0:14" counts from here or from the token save
let waitingLogged = false;
let stopping = false;
let timer = null;

const status = (extra = {}) => writeStatus(stateDir, {
  version: AGENT_VERSION, url, tokenSource, tokenId: tokenId(agentToken), startedAt, connectedAt, waitingForToken: !agent, lastPost, ...(agent ? agent.state() : {}), ...extra,
});

async function tick() {
  let next = tokenFile ? TOKEN_CHECK_MS : pollMs;
  try {
    const t = readToken();
    if (!t.token) {
      const changed = agent || !waitingLogged;
      if (changed) log(`waiting for a token: paste it on the agent's settings page (${tokenFile})`);
      agent = null; agentToken = null; tokenSource = null; lastPost = null; connectedAt = null; waitingLogged = true;
      if (changed || Date.now() - lastWaitStatusAt >= 60_000) { status(); lastWaitStatusAt = Date.now(); } // spare SD cards
    } else if (t.token !== agentToken || Date.now() >= nextCycleAt) {
      if (t.token !== agentToken) {
        if (agentToken) log('token changed: starting over with the new one');
        agent = newAgent(t.token); agentToken = t.token; tokenSource = t.source; lastPost = null; connectedAt = null; waitingLogged = false;
      }
      nextCycleAt = Date.now() + pollMs;
      const r = await agent.cycle();
      lastPost = { at: Date.now(), ok: !!r.ok, status: r.status ?? null, error: r.error ?? null };
      if (r.ok) { beat(); connectedAt ??= lastPost.at; }
      status();
      if (r.ok && r.again && !stopping) {
        // It changed a miner's split for Monitor: report the result now instead of in a minute.
        await new Promise((res) => setTimeout(res, MIN_INTERVAL_MS + 500));
        if (!stopping) {
          const r3 = await agent.cycle();
          lastPost = { at: Date.now(), ok: !!r3.ok, status: r3.status ?? null, error: r3.error ?? null };
          if (r3.ok) beat();
          status();
        }
      }
      if (r.ok && r.scanRequested && !r.scanned) {
        // The dashboard asked for a scan: do it now and post again (respecting the server's minimum interval).
        await new Promise((res) => setTimeout(res, MIN_INTERVAL_MS + 500));
        if (!stopping) {
          const r2 = await agent.cycle({ forceScan: true });
          lastPost = { at: Date.now(), ok: !!r2.ok, status: r2.status ?? null, error: r2.error ?? null };
          if (r2.ok) beat();
          status();
        }
      }
    }
  } catch (e) {
    log(`cycle error: ${e?.stack || e}`);
  }
  if (!stopping) timer = setTimeout(tick, next);
}
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { stopping = true; clearTimeout(timer); log('agent stop'); process.exit(0); });
tick();
