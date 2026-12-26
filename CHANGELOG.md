# Changelog

What's new in the Splash Monitor agent. Newest first. Also at https://monitor.splashpool.us/changelog. Versions up to 1.9.0 were shared with Monitor.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [1.16.0] - 2026-12-26

On Umbrel, the settings page now asks for a password, which Umbrel shows when you open the app. Also: checks the node behind your own pool app, follows LuxOS miners that split their work, and lists the nodes and pool apps on its own machine. Miner control, off by default, changes a LuxOS miner's split from your dashboard.

### Added
- **Pool apps Monitor doesn't recognise:** when a miner mines to an app on your home network that the agent doesn't know, it tells Monitor so, with a signature of the app's page layout (no values, nothing of yours). Only when you ask on the dashboard does it build a report of the app's status pages for you to review there: read-only, a fixed list of pages, no login, never the mining port. The report keeps field names and numbers; passwords, keys, logins, wallet addresses, worker names, IP addresses, host names and free text are removed before it leaves your network. A report is built only for a pool port your own miners use, and looking at an app never holds up your miners' readings. Follows the pool app detection switch.
- **Nodes & Pools:** the agent also looks for nodes and pool apps on the machine it runs on, used by a miner or not, and reports whether they run and how far their node has synced. Read-only: it reads their status pages, with no login. Follows the pool app detection switch.
- **LuxOS pool groups:** the agent also asks a LuxOS miner for its pool groups (one more read-only command, `groups`, sent to LuxOS only) and sends each pool with its group, quota, status and share counters, at most 12 pools per miner.
- **Miner control (off unless you turn it on):** a new switch on the agent's settings page. With it on, the agent can change how a LuxOS miner shares its hashrate between the pool groups it already has, when you ask for it on your Monitor dashboard. That is the only change the agent can make to a miner: one LuxOS command (`groupquota`) with two whole numbers, sent only to a LuxOS miner it reads. Each change is read back from the miner and reported.
- **FracAttack:** the Fractal Bitcoin app is recognised by its own status page, like AxeDGB and the BCH app, and its node is checked each minute. Pool apps are also looked for when only a miner's second pool group points at them.
- **Your node, checked every minute:** for a DATUM gateway, AxeDGB or the ckpool-type BCH app on your network, the agent reads the app's own status page each cycle and sends whether the node behind it is answering, its block height and its number of peers. Monitor shows it as a "Your node" line on the pool group and alerts you when the node stops answering or falls behind. Read only: the agent never changes anything on your pool app or node, and the setting that turns pool app reads off turns this off too.
- **What happened to a found block:** the agent sends what your own gateway or pool app says about each block you found (accepted, rejected with the reason, or orphaned), so a lost block is marked with its real cause.
- **Pool app detection:** the ckpool-type BCH solo app is now recognised.

### Security
- Security improvements.

### Fixed
- **LuxOS last share:** LuxOS tells how long ago the last share was; the agent now turns that into a time, so Monitor shows when the miner last found a share.
- **LuxOS fallback:** a pool of another pool group is no longer taken for the miner's fallback, and "Dead" on a fallback that isn't in use is no longer read as a pool that is down.

### Changed
- After it starts (for example after a power cut), the agent scans your network a second time 2 minutes after its first scan. Miners still starting up at the first scan are read from then on, instead of 30 minutes later at the next scan.

## [1.14.3] - 2026-12-25

Security fix: the agent no longer keeps or sends miner passwords. In 1.14.0 and 1.14.2, a saved miner password could reach another device on your network after the miner changed its address. If you entered a miner's password on the dashboard, update the agent, then change that password on the miner.

### Security
- Security improvements.

### Changed
- AxeOS 2.16 miners are no longer read with a saved password. When it starts, the agent deletes the passwords an earlier version saved, and it ignores any that Monitor sends. A miner that needs a password still shows as "Password needed"; to read it again, turn off "Require auth for read" on the miner.

## [1.14.2] - 2026-12-24

Reads an Antminer L11 as a Scrypt miner instead of a Bitcoin miner. Antminers for other coins (KS, KA, Z, E, D and more) are no longer taken for Bitcoin miners either. Nothing else changed since 1.14.0.

### Fixed
- An Antminer L11 is read as a Scrypt miner, and Antminers for other coins (KS, KA, Z, E, D and more) are no longer taken for Bitcoin miners. The L3, L7 and L9 were already read as Scrypt. Not yet tested on a real L11.

## [1.14.0] - 2026-12-17

Reads AxeOS 2.16 miners that are set to need a password. Such a miner now shows as "Password needed" on Monitor instead of going offline, and if you enter its password on the dashboard, the agent keeps it on your computer and reads the miner again. Also reads the pool a Goldshell is really mining on from its share counters.

### Added
- StartOS package: a security policy (SECURITY.md) that says how to report a vulnerability (support@splashpool.us). Start9 accepted it into its Community Registry copy of the package on 2026-12-10.
- AxeOS 2.16 miner passwords. AxeOS 2.16 can be set to need a password before it answers ("Require auth for read"). Such a miner is now reported as "password needed" (or "password wrong") instead of disappearing, so Monitor no longer calls it offline. If you enter its password on the dashboard, the agent receives it once from Monitor, keeps it on its own computer (readable only by the agent) and uses it only to read that miner's status. It is never logged and never sent back. The agent still never changes a miner's settings.

### Changed
- Goldshell and other CGMiner miners: the pool the miner is really mining on is now read from each pool's own share counters, not only from the miner's "active" flag. Some Goldshells keep flagging their first pool while every share goes to the backup; Monitor now sees that they're on the backup. The agent also sends each pool slot's state (alive, getting shares, last share time).
- While a miner is on its backup pool, the agent also checks that its main pool answers (a plain connection, closed at once; nothing is sent), at most every 10 minutes. Monitor uses it to tell you when a miner stays on its backup after the main pool is back.

## [1.13.0] - 2026-12-09

Shows a Splash Proxy's health on Monitor: whether it is connected to the pool and which miners mine through it, so Monitor can alert you when the proxy loses the pool. Also recognises Splash's LAN relays. Needs Splash Proxy 0.3 or later for the health part.

### Added
- Splash Proxy health: for each Splash Proxy found on the home network, the agent reads its status page every cycle (Splash Proxy 0.3 and later). It sends Monitor the proxy's state, whether its pool connection is up, when it last dropped, its uptime and hashrate, and for each miner connected through it (at most 32) the worker name, local IP, hashrate and share counts. Never payout addresses. Off when pool app detection is off.
- Recognises Splash's LAN relays from their status page (ports 34346 and 34347, `GET /status`), with the port they listen on and the pool they forward to.

## [1.12.0] - 2026-12-05

Adds a setting for the networks to scan, for agents that run behind NAT, such as on StartOS. Without it, nothing changes. The agent's log now says which networks it scans.

### Added
- A setting for the networks to scan, for an agent that runs behind NAT and sees a different network than your miners, such as on StartOS. When it's set, the agent scans exactly those networks and skips looking at its own network interfaces. Finding and reading miners is plain TCP/HTTP to each address, so it works through NAT. Private networks only, nothing larger than /16, and at most 1024 addresses each; a wrong value stops the agent with a message saying why. Without it, nothing changes. The README has the details.
- When it starts, the agent's log says which networks it will scan, and how it chose them.

### Changed
- When the agent can only see Docker's own network, its log and settings page now suggest the new setting (the earlier one still works).

## [1.11.2] - 2026-12-04

Fixes the agent app's page staying on "Nothing has reported yet" after the agent had connected.

### Fixed
- The agent app's page now changes to "Connected" by itself as soon as Monitor accepts the agent's first report. In 1.11.1 the browser blocked the page from checking the agent's state, so it kept counting and then showed "Nothing has reported yet", even though the agent had reported. That message now appears only when the agent is running with your token and Monitor hasn't accepted a report for 2 minutes.
- After you replace a token, the page no longer shows the old token's last report (for example "Monitor didn't accept this token") while the agent switches to the new one.

## [1.11.1] - 2026-12-04

The agent app's page now shows that it's working while it looks for your miners, and makes the next step obvious once it's connected.

### Changed
- While the agent looks for your miners, its page shows a moving counter ("Looking for miners on your network… 0:14"), how long that usually takes, and the network being scanned with the miners found so far. If nothing has reported after 2 minutes, it says what to check instead. The page changes by itself, with no need to refresh.
- Once connected, the page shows a large "✓ Connected" with the number of miners found, and an "Add your miners" button that opens Monitor's Setup page. The first time a token connects, a short Splash celebration plays (no sound, and none if your device asks for reduced motion).

## [1.11.0] - 2026-12-04

The agent now recognises Splash Proxy on your home network, so Monitor names its group and shows the pool it forwards to.

### Added
- Pool app detection recognises Splash Proxy 0.2 and later from its own read-only status page. Besides what it is, its version and its role, the agent tells Monitor the pool the proxy forwards to, as the proxy's status page states it. Nothing about the miners behind the proxy is read or sent.

## [1.10.2] - 2026-12-04

The pool app detection text on the agent's page now says everything it sends, matching Monitor's Setup page and privacy policy.

### Changed
- The agent's page now says that pool app detection also sends the local address and port your miners already use, as Monitor's Setup page and privacy policy do.

## [1.10.1] - 2026-12-04

Clearer first setup: once the agent connects, its page tells you what to do next.

### Changed
- After the agent connects, its page says "Connected" with a link back to Monitor, where you add the miners it found. The steps for getting a token now match Monitor's new Setup page.

## [1.10.0] - 2026-12-04

The agent now recognises the pool app your miners point at when it runs on your home network, such as Public Pool or a DATUM gateway, so Monitor can label it for you. It's on by default and you can turn it off.

### Added
- Pool app detection: when a miner's pool address is on your home network, the agent reads a few fixed status pages there (those of Public Pool, a DATUM gateway, AxeDGB and Splash Pool) to recognise the app. It tells Monitor only what it is, its version and its role (pool, gateway or proxy). It never logs in, never connects to a stratum port, and never sends logins, payout addresses, shares or worker names. Public pools on the internet are never checked.
- An on/off switch for pool app detection on the agent's settings page in the Umbrel app. Docker and script installs can turn it off in the agent's settings file; the install guide shows how.

## [1.9.2] - 2026-12-03

One miner reporting a nonsense error rate no longer stops Monitor from hearing about all of your miners.

### Fixed
- A Bitaxe-style (AxeOS) miner that reports an error rate above 100% or below 0%, which can happen when its chips fail after a reboot, is now sent as "error rate unknown". Before, Monitor refused the whole report, so none of your miners updated and you got an "agent silent" alert instead of one about the miner that was actually in trouble.

## [1.9.1] - 2026-12-03

Stops false "wrong port" alerts on the Goldshell KD5, and tells us more about devices the agent finds but can't read yet, so we can add support for them sooner.

### Added
- For devices the agent finds but can't read, it now also reports which ports answered and the title of the device's web page. Both show in "Request support" under what the agent saw.

### Changed
- The Umbrel app store listing's wording now matches Monitor's Terms.

### Fixed
- Goldshell KD5: when the miner's settings page is slow to answer, the agent now waits longer, tries again and keeps the algorithm it last saw, instead of guessing from the model. This stops false "wrong port for this algorithm" alerts.
- The buttons on the agent's settings page now use the same font as the rest of the page.

## [1.9.0] - 2026-12-01

Fallback checks are smarter: Monitor tells you when a miner has no real backup pool, and stops suggesting fallbacks that would go down together with your main pool.

### Added
- A "No real fallback configured" notice when a miner's fallback is the same pool as its main one.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- Fallback suggestions name a public pool, and fallbacks on the same server as the main pool are labelled.

### Fixed
- Monitor no longer suggests a fallback that runs on the same home server as the miner's main pool.

## [1.8.0] - 2026-12-01

Monitor now warns you when a miner's fallback pool stops answering, so you find out before you need it. The agent only opens a quick connection to check, and sends nothing to the pool.

### Added
- An alert when a miner's fallback pool hasn't answered for 30 minutes.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- The agent finds AxeDGB by what it is, not only by the address you gave it.

## [1.7.1] - 2026-12-01

Monitor checks that each miner points at a pool port for the algorithm it mines, and warns you when too many of a miner's shares are rejected.

### Added
- Config check: a warning when a miner's main or fallback pool port is for a different algorithm.
- An alert when a miner's rejected shares run high.

### Fixed
- The agent keeps finding AxeDGB after Docker moves it to a new address.

## [1.7.0] - 2026-12-01

Block detection works on more pools and coins, using public network difficulty for Bitcoin, testnet and DigiByte. Each worker shows whether block detection is on, and why not when it's off.

### Added
- Network difficulty from public sources for Bitcoin, testnet4 and DigiByte, or from your own node if you run one.
- Block detection status on each worker, with the reason when it's off or paused.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- DigiByte difficulty is tracked per algorithm.

## [1.6.0] - 2026-12-01

Monitor emails you when one of your miners finds a block, one email per block. Goldshell miners show the algorithm they are actually mining.

### Added
- Block-found emails, detected from your miner's best share, with a separate setting for testnet blocks.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- Goldshell miners show the algorithm set on the miner (a KD5 can mine either).
- Miners that send incomplete data still appear on the dashboard.

### Fixed
- Signing in takes you straight to your dashboard, and there's a link to it if you're already signed in.

## [1.5.0] - 2026-12-01

Pool groups work with any pool, not just Splash: pick a known pool, a pool on your own node, or group by pool address. Your data is better protected.

### Added
- Pool groups for any pool: from a list of known pools, a pool on your own node, or by pool hostname.

### Security
- Security improvements.

## [1.4.1] - 2026-11-30

Fixes saving your agent token on the Umbrel app's page.

### Fixed
- Umbrel app: saving the agent token no longer fails with "This page expired".

## [1.4.0] - 2026-11-30

The agent is now an Umbrel app, installable from the Splash Pool community app store. Its source code is public under the MIT license, so you can see exactly what it reads.

### Added
- The agent as an Umbrel app.
- The agent's source code, published under the MIT license.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- The Terms say Monitor is in open beta, limited to the first 100 accounts.

## [1.3.0] - 2026-11-30

Monitor works on your phone and installs like an app. Setup is self-serve: sign up, run the agent from the Setup page or Docker, and see your miners. You can delete your account and data at any time.

### Added
- Install Monitor as an app on your phone or computer; the dashboard fits a phone screen.
- The agent as a Docker image.
- A Setup page with the agent download and install steps.
- Temperature alerts with a default limit for each miner model, adjustable per worker.
- Delete your account and all your data from the Account page.
- Terms of use and Privacy policy.
- Rotate your agent token from the dashboard if it leaks.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- A wider dashboard on desktop, so worker tables fit.

### Fixed
- The found-miners list no longer shows a stray separator when a miner doesn't report its chip.

### Security
- Security improvements.

## [1.2.0] - 2026-11-30

The agent reads more kinds of miners, including any with a CGMiner-compatible API. Miners it finds but can't read are listed, with a hint on how to fix it.

### Added
- Reads miners with a CGMiner-compatible API (port 4028), read-only.
- A list of miners the agent found but couldn't read, and a banner when a miner's API is turned off.
- A public list of supported miners, built from anonymous check-ins.
- Optional: share a sample of your miner's data to help add support for it.

## [1.1.0] - 2026-11-30

The agent reads Hammer Miner (BC04) miners, so they show on your dashboard and get alerts like your other miners.

### Added
- Hammer Miner (BC04) support.

## [1.0.0] - 2026-11-29

Monitor uses a small agent on your home network that finds your miners and reads them, without changing anything. The dashboard groups workers by pool, shows blocks found, and checks each miner's pool settings for mistakes.

### Added
- The local agent: finds Bitaxe and other AxeOS miners on your network and reads them, read-only.
- Dashboard: your miners, pool groups and blocks found, yours first.
- Block alerts for Splash Pool.
- Config check: wrong port or network, Stratum V2 authority key, payout address type.

### Changed
- Pools on your home network: each address and port is now its own group, named after the app the agent recognised there (for example "Splash Pool" or "DATUM gateway"), or "Pool at <address>:<port>" until you name it. Before, every pool on the same machine shared one "Local node" group.
- The Setup page no longer needs a "Go to your dashboard" link at the end: the guide and "Add all" take you there.
- The fallback "all clear" email says when a fallback was set to the main pool.

## [0.1.0] - 2026-11-29

The first version: Monitor watches your Splash Pool workers and emails you when one goes offline, its hashrate drops, or it comes back.

### Added
- Offline, low-hashrate and back-online email alerts.
- A dashboard with a button to send yourself a test email.

[1.16.0]: https://monitor.splashpool.us/changelog#agent-v1.16.0
[1.14.3]: https://monitor.splashpool.us/changelog#agent-v1.14.3
[1.14.2]: https://monitor.splashpool.us/changelog#agent-v1.14.2
[1.14.0]: https://monitor.splashpool.us/changelog#agent-v1.14.0
[1.13.0]: https://monitor.splashpool.us/changelog#agent-v1.13.0
[1.12.0]: https://monitor.splashpool.us/changelog#agent-v1.12.0
[1.11.2]: https://monitor.splashpool.us/changelog#agent-v1.11.2
[1.11.1]: https://monitor.splashpool.us/changelog#agent-v1.11.1
[1.11.0]: https://monitor.splashpool.us/changelog#agent-v1.11.0
[1.10.2]: https://monitor.splashpool.us/changelog#agent-v1.10.2
[1.10.1]: https://monitor.splashpool.us/changelog#agent-v1.10.1
[1.10.0]: https://monitor.splashpool.us/changelog#agent-v1.10.0
[1.9.2]: https://monitor.splashpool.us/changelog#agent-v1.9.2
[1.9.1]: https://monitor.splashpool.us/changelog#agent-v1.9.1
[1.9.0]: https://monitor.splashpool.us/changelog#v1.9.0
[1.8.0]: https://monitor.splashpool.us/changelog#v1.8.0
[1.7.1]: https://monitor.splashpool.us/changelog#v1.7.1
[1.7.0]: https://monitor.splashpool.us/changelog#v1.7.0
[1.6.0]: https://monitor.splashpool.us/changelog#v1.6.0
[1.5.0]: https://monitor.splashpool.us/changelog#v1.5.0
[1.4.1]: https://monitor.splashpool.us/changelog#v1.4.1
[1.4.0]: https://monitor.splashpool.us/changelog#v1.4.0
[1.3.0]: https://monitor.splashpool.us/changelog#v1.3.0
[1.2.0]: https://monitor.splashpool.us/changelog#v1.2.0
[1.1.0]: https://monitor.splashpool.us/changelog#v1.1.0
[1.0.0]: https://monitor.splashpool.us/changelog#v1.0.0
[0.1.0]: https://monitor.splashpool.us/changelog#v0.1.0
