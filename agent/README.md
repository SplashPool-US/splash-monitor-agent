# Splash Monitor agent

Finds the miners on your home network, reads their status once a minute and sends it to your
Splash Monitor dashboard. It only connects out; you don't open any ports.

**Read-only.** It only sends HTTP GETs to a fixed list of status paths and nine read commands on the
miner API (port 4028: version, summary, stats, estats, pools, devs, devdetails, temps, fans). It never
logs in to a miner, never changes settings and never restarts or updates anything. No miner
passwords are asked for or stored.

**What it sends.** Your miners' readings (hashrate, temperatures, fans, errors, pool settings) and
their local IP addresses, to your account only. MAC addresses are turned into an anonymous ID with a
secret kept on this computer (`data/agent/secret`). Wi-Fi names and serial numbers are never sent.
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
| `AGENT_SUBNETS` | your main network | Comma-separated, e.g. `192.168.1.0/24`. Private ranges only. |
| `AGENT_STATE_DIR` | `./data/agent` | Where the device-key secret, `status.json` and `heartbeat` are kept. |
| `AGENT_POLL_SECONDS` | `60` | |
| `AGENT_SCAN_MINUTES` | `30` | How often to look for new miners. |

## Docker

A multi-arch image (`ghcr.io/bryceeshelman-beep/splash-monitor-agent`) runs this same code as an
unprivileged user. Run it with host networking so it can see your home network; see
[deploy/docker/README.md](../deploy/docker/README.md). Without host networking (and without
`AGENT_SUBNETS`) the agent can only see Docker's own network: it then skips scanning, says so in its
log, and the dashboard shows "can't see your home network".

## Settings page (Umbrel app)

`node agent/ui.mjs` serves a small page (port `UI_PORT`, default 8080) for installs where the user pastes the
token in a browser: it saves it as `AGENT_TOKEN_FILE` (mode 600, never shown again) and shows what the agent is
doing from `AGENT_STATE_DIR/status.json` (last report, network scanned, miners read, refused token, agent stopped).
Run it next to the agent with the same `AGENT_STATE_DIR` and `AGENT_TOKEN_FILE`, behind something that requires a
login (on Umbrel: the app gateway with the Umbrel login). It doesn't talk to miners or to Monitor. Posts need the
page's own form token and a same-origin `Origin`. See [the Umbrel app store repo](https://github.com/bryceeshelman-beep/splashpool-umbrel-store).
