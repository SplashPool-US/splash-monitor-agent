# Splash Monitor agent

Finds the miners on your home network, reads their status once a minute and sends it to your
Splash Monitor dashboard. It only connects out; you don't open any ports.

**Read-only.** It only sends HTTP GETs to a fixed list of status paths and nine read commands on the
miner API (port 4028: version, summary, stats, estats, pools, devs, devdetails, temps, fans). It never
changes settings and never restarts or updates anything. It logs in to a miner only if you choose to:
an AxeOS miner (2.16+) can be set to need a password before it answers. The agent then reports it as
"password needed"; if you enter that password on the miner's row on the dashboard, Monitor passes it
once to this agent, which keeps it in `miner-passwords.json` in its state folder (mode 600; on the Pi
image `/var/lib/splash-monitor`) and sends it only with its status read of that miner
(`Authorization: Basic`, as AxeOS asks). It is never logged and never sent back to Monitor.

**What it sends.** Your miners' readings (hashrate, temperatures, fans, errors, pool settings) and
their local IP addresses, to your account only. MAC addresses are turned into an anonymous ID with a
secret kept on this computer (`data/agent/secret`). Wi-Fi names and serial numbers are never sent.
For devices it finds but can't read: their local IP address, a brand guess, which of ports 80 and 4028 answered and
the title of their web page (at most 80 characters); nothing else from the page.
For each miner it reads, an anonymous check-in (model, firmware, how it was read, whether the values
made sense) helps build the public list of supported miners.

## Run

Needs Node.js 18 or newer.

```sh
AGENT_TOKEN=smagent_... AGENT_URL=https://monitor.splashpool.us node agent/index.mjs
```

| Variable | Default | |
|---|---|---|
| `AGENT_TOKEN` | (required, or a token file) | From the dashboard: "Add a local agent". |
| `AGENT_TOKEN_FILE` | | Read the token from this file instead (written by the settings page below). Without a token the agent then waits instead of exiting, and picks up a new token within 5 s. `AGENT_TOKEN` wins if both are set. |
| `AGENT_URL` | `http://localhost:3360` | Your Monitor, e.g. `https://monitor.splashpool.us`. |
| `SCAN_SUBNETS` | (detected) | The networks to scan, comma-separated, e.g. `192.168.1.0/24`. When set, exactly these are scanned and the agent doesn't look at its network interfaces: use it when the agent runs behind NAT and sees a different network than your miners, such as on StartOS (it sees `10.0.3.x`). Scanning is plain TCP/HTTP to each address, so it works through NAT. Private ranges only (`10.x`, `172.16-31.x`, `192.168.x`); nothing larger than `/16`, and each network at most 1024 addresses (`/22` to `/32`); up to 8 networks. A wrong value stops the agent with a message saying why. The agent logs the networks it scans when it starts. (1.12+) |
| `AGENT_SUBNETS` | your main network | The earlier name for a hand-set list (still read when `SCAN_SUBNETS` isn't set): comma-separated, e.g. `192.168.1.0/24`. Private ranges only, `/22` to `/32`; checked at each scan. |
| `AGENT_STATE_DIR` | `./data/agent` | Where the device-key secret, `status.json` and `heartbeat` are kept. |
| `AGENT_POLL_SECONDS` | `60` | |
| `AGENT_SCAN_MINUTES` | `30` | How often to look for new miners. |
| `AGENT_DETECT_POOLS` | `on` | `off` turns pool app detection off: the agent then never reads the status pages of pool apps on your network (see below). |

## Network difficulty from your own nodes (optional, 1.7+)

The Monitor reads network difficulty from public sources (mempool.space for BTC and testnet4,
digiexplorer.info for DGB). If you run your own nodes, the agent can send theirs too; they are
preferred while fresh. XBT has no public source, so DATUM is the only one. Set any of:

- `NETDIFF_BTC_RPC_URL` + `NETDIFF_BTC_RPC_CONF`, `NETDIFF_TBTC_RPC_URL` + `NETDIFF_TBTC_RPC_CONF`:
  a Bitcoin node's RPC on loopback (`http://127.0.0.1:8332`) and its `bitcoin.conf`. Only
  `getmininginfo` is called. The password is read from the conf on each call and never sent anywhere.
- `NETDIFF_AXEDGB_URL`: AxeDGB's UI (DGB per algo), as a hint: the agent uses it only if it identifies as
  AxeDGB, and otherwise looks for AxeDGB on the same /24 (Docker can move it). `auto`: look on Umbrel's
  Docker network (10.21.0.x:3000).
- `NETDIFF_DATUM_URL`: the DATUM gateway's dashboard (XBT).

LAN and loopback addresses only. The Monitor keeps these values only from the operator's account.

## Fallback pool check (1.8+)

Every 10 minutes the agent opens a plain TCP connection to each miner's fallback pool (the host and
port set on the miner) and closes it at once. Nothing is sent: no Stratum, no login, no shares. If a
fallback stops answering for 30 minutes, the Monitor tells you, since that miner would stop mining
if its primary pool dropped. The fallback is not checked when it's the same as the primary.

## Pool app detection (1.10+, on unless turned off)

When a miner's pool address (primary or fallback, from the miner's own settings) is on your home network, the agent
recognises the app there with read-only GETs of a fixed list, at most every 30 minutes per address
(`agent/poolapps.mjs`):

| Port | Path | Recognises |
|---|---|---|
| 3334 | `/api/site/poolstats` | Splash Pool (tells it apart from stock Public Pool) |
| 3338 | `/api/site/poolstats` | Splash Pool testnet |
| 3334 | `/api/info` | Public Pool |
| 2019 | `/api/info` | Public Pool (Umbrel app) |
| 7152 | `/stats.json` | DATUM gateway |
| 3000 | `/api/about` | AxeDGB (its `Server` header) |
| 34256 | `/status` | Splash Proxy 0.2+ (its own status page) |

When the pool address is the machine the agent runs on, the same paths are also tried on `127.0.0.1`. No redirects,
no logins, no stratum connection, nothing to public addresses. Replies are only matched and then dropped; Monitor gets
only `{host, port, type, version, role}` per pool address (the host and port are the ones the miners already report),
and for Splash Proxy also `upstream: {host, port}`, the pool it forwards to, as its status page states it.
Turn it off with `AGENT_DETECT_POOLS=off`, or with the switch on the settings page (Umbrel app); Monitor then deletes
what it detected.

## LAN relay for a server off your network (optional, 1.9+, operator only)

When the Monitor server runs off your network, it can't reach the pool apps on your Umbrel.
The agent reads them instead and sends the results with its post. Off unless set:

- `RELAY_SPLASH_URL`, `RELAY_TESTNET_URL`, `RELAY_DATUM_URL` (e.g. `http://127.0.0.1:<port>`): LAN or loopback
  URLs only.
- `RELAY_AXEDGB=on`: AxeDGB's UI and Miningcore, found by identity (same as `NETDIFF_AXEDGB_URL`, else "auto").

Read-only: GET of a fixed list of paths (`agent/relay.mjs`, `RELAY_PATHS`), no redirects. The server says which
of those paths it wants (e.g. which addresses to look up); anything outside the list is never fetched. Each reply
is cut down to the fields the server reads before it is sent (DATUM's stats: ~64 KB → ~1 KB). The server keeps
relayed data only from the operator's account and sends the list of wanted paths only to the operator's agents.

## Docker

A multi-arch image (`ghcr.io/splashpool-us/splash-monitor-agent`) runs this same code as an
unprivileged user. Run it with host networking so it can see your home network; see
[deploy/docker/README.md](../deploy/docker/README.md). Without host networking (and without
`SCAN_SUBNETS`) the agent can only see Docker's own network: it then skips scanning, says so in its
log, and the dashboard shows "can't see your home network". Where host networking isn't possible (StartOS runs each
service behind NAT), set `SCAN_SUBNETS` to your home network.

## Settings page (Umbrel app)

`node agent/ui.mjs` serves a small page (port `UI_PORT`, default 8080) for installs where the user pastes the
token in a browser: it saves it as `AGENT_TOKEN_FILE` (mode 600, never shown again) and shows what the agent is
doing from `AGENT_STATE_DIR/status.json` (last report, network scanned, miners read, refused token, agent stopped).
Run it next to the agent with the same `AGENT_STATE_DIR` and `AGENT_TOKEN_FILE`, behind something that requires a
login (on Umbrel: the app gateway with the Umbrel login). It doesn't talk to miners or to Monitor. Posts need the
page's own form token and a same-origin `Origin`. See [the Umbrel app store repo](https://github.com/SplashPool-US/splashpool-umbrel-store).
