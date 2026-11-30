# Splash Monitor agent

The local agent for [Splash Monitor](https://monitor.splashpool.us): it finds the miners on your home network,
reads them once a minute and reports to your Monitor account. Read-only toward miners: fixed HTTP GETs of status
pages and nine read-only CGMiner API commands on port 4028. It never logs in to a miner, never asks for miner
passwords and never changes a setting. Plain Node.js, no dependencies.

Version 1.4.0. This repository is the agent's source, published from Splash Monitor's main (private)
repository; issues and pull requests are welcome, changes are applied there and synced here.

## Install

- **Umbrel:** the "Splash Monitor Agent" app from the [Splash Pool community app store](https://github.com/bryceeshelman-beep/splashpool-umbrel-store).
- **Docker:** image `ghcr.io/bryceeshelman-beep/splash-monitor-agent` (amd64, arm64, arm/v7), see
  [deploy/docker/README.md](deploy/docker/README.md).
- **Node.js 18+:** see [agent/README.md](agent/README.md), or the script install on Monitor's Setup page.

Create the agent token on Monitor's Setup page ("Add a local agent").

## What it sends

See [agent/README.md](agent/README.md): your miners' readings to your account, plus an anonymous check-in per miner
read (model, firmware, how it was read; no IP or MAC addresses, serial numbers, Wi-Fi names or wallet addresses).

## License

MIT, see [LICENSE](LICENSE).
