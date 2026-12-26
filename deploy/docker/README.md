# Splash Monitor agent in Docker

The agent reads the miners on your home network and reports to
[Splash Monitor](https://monitor.splashpool.us). It is **read-only** unless you turn on
Miner control (`AGENT_MINER_CONTROL=on`, off by default: it lets you change a LuxOS miner's hashrate split from your
dashboard). It never logs in to a miner and never restarts or updates anything. Details: [agent/README.md](../../agent/README.md).

Image: `ghcr.io/splashpool-us/splash-monitor-agent` (linux/amd64, linux/arm64, linux/arm/v7).
Versions up to 1.9.0 were first published as `ghcr.io/bryceeshelman-beep/splash-monitor-agent`. Those tags stay
available and are the same images (same digests), so an existing install keeps working; new versions are published
only under `splashpool-us`.
It runs as the unprivileged `node` user (uid 1000), needs no extra capabilities, and works with a
read-only root filesystem. Its only state is one small volume at `/data`.

## Linux server, from Setup

On a Linux server, Setup gives one command that works once, for 15 minutes.
It makes `~/splash-monitor-agent`, downloads two files into it and starts the agent with `sudo docker compose up -d`:

- `docker-compose.yml`: public, no secrets, the image pinned by digest, host networking
  (`/api/public/agent/docker-compose.yml`).
- `agent.env`: only the token (mode 600), made when the command runs (`/api/public/agent-env/<code>`).

Each download goes to a temp file and is moved into place only if it worked; on any failure the files already there
are left alone and the command prints one line. Update: the update command on the dashboard replaces only
`docker-compose.yml`. New token: "Rotate token" gives a new command. Remove:

```sh
cd ~ && sudo docker compose -f ~/splash-monitor-agent/docker-compose.yml down -v --rmi all && rm -rf ~/splash-monitor-agent
```

then "Remove agent" on the dashboard, which cancels its token. The steps below are the earlier manual setup.

## Docker Compose

1. Create a token on https://monitor.splashpool.us/setup.
2. In an empty folder, save [`docker-compose.yml`](docker-compose.yml) and create `agent.env`:

   ```sh
   printf 'AGENT_TOKEN=%s\n' 'smagent_...your token...' > agent.env
   chmod 600 agent.env
   docker compose up -d
   docker compose logs -f
   ```

   Within a minute the Setup page turns green.

## docker run

```sh
docker volume create splash-monitor-agent
docker run -d --name splash-monitor-agent --restart unless-stopped \
  --network host --env-file agent.env \
  -v splash-monitor-agent:/data --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/splashpool-us/splash-monitor-agent:1.16.0
```

## Why host networking (`network_mode: host` / `--network host`)

The agent finds miners by looking at the network it is on. In Docker's default bridge network the
container only sees Docker's own network (172.17.x.x), not your home network, so it would find nothing.
When that happens the agent says so in its log and the dashboard shows
"Your agent can't see your home network".

If you can't use host networking (for example Docker Desktop on macOS or Windows), tell the agent
which network to scan instead. Containers can still reach your LAN through Docker's NAT:

```sh
AGENT_SUBNETS=192.168.1.0/24   # in agent.env; use your own network
```

## Settings (agent.env)

| Variable | Default | |
|---|---|---|
| `AGENT_TOKEN` | (required) | from the Setup page |
| `AGENT_SUBNETS` | auto | comma-separated private networks, /22 to /32 |
| `AGENT_POLL_SECONDS` | 60 | how often to read the miners (min 30) |
| `AGENT_SCAN_MINUTES` | 30 | how often to look for new miners (min 5) |
| `AGENT_DETECT_POOLS` | on | `off` turns pool app detection off (fixed status pages of pool apps on your network; only type, version and role are sent) |
| `AGENT_URL` | https://monitor.splashpool.us | |

## Updating and removing

```sh
docker compose pull && docker compose up -d     # update
docker compose down -v                          # remove, including the /data volume
```

Removing the volume gives the agent a new secret, so your miners would show up as new devices:
remove the old ones on the dashboard, or keep the volume.

## Health

`docker ps` shows `healthy` once the agent has reported successfully in the last 10 minutes.
