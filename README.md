<div align="center">

**English** · [Deutsch](README.de.md)

# 🛡️ Beszel Fail2ban Collector

**Fail2ban metrics as charts in [Beszel](https://beszel.dev): read-only, no extra port, no IP addresses in the metrics file.**

![Version](https://img.shields.io/badge/version-0.5.1-5b8def?style=flat-square)
![Python](https://img.shields.io/badge/python-%E2%89%A53.8-3776ab?style=flat-square&logo=python&logoColor=white)
![systemd](https://img.shields.io/badge/systemd-timer-3fbfa0?style=flat-square)
![Tests](https://img.shields.io/badge/tests-21%20passed-3fbf7f?style=flat-square)
![Beszel](https://img.shields.io/badge/Beszel-Custom%20Metrics%20(PR%20%232562)-e0a33a?style=flat-square)

<img src="docs/mockup.svg" alt="Mockup: Beszel dashboard showing active bans per jail, banned IPs by country and new bans per interval" width="100%">

<sub>Mockup with sample data. The charts require a Beszel build with custom metrics (see <a href="#3-experimental-charts-not-on-the-production-hub">section 3</a>).</sub>

</div>

---

## ✨ Features

| | |
|---|---|
| 📊 **Per-jail metrics** | Active bans, failed attempts and cumulative counters for every jail |
| 🌍 **Origin by country** | Unique banned IPs by country, resolved locally via GeoIP (DB-IP Lite), nothing sent to third parties |
| 🔒 **Read-only and hardened** | Only `fail2ban-client status` queries, systemd sandbox, no IP addresses in the metrics file |
| ⚙️ **Agent config in one command** | `--agent-config` generates the Beszel configuration with readable legend names |
| 🐳 **Docker template** | Dockerfile and Compose file for the custom build; Docker access only through a read-only socket proxy |
| ✅ **Robust** | Atomic writes; on errors it writes `fail2ban_collection_success 0` instead of misleading zeros |

## 🧭 Architecture

```text
┌──────────────────────── Proxmox host ────────────────────────┐
│  Fail2ban ──status──▶ beszel-fail2ban.py (systemd timer)     │
│                           │ writes atomically                │
│                           ▼                                  │
│              /var/lib/beszel-fail2ban/metrics                │
│                           │ reads                            │
│                           ▼                                  │
│                  native Beszel agent ────────────┐           │
└──────────────────────────────────────────────────│───────────┘
                                                   │ WebSocket
┌──────────── Docker VM ────────────┐              ▼
│  Docker agent ─────────────────────────────▶  Beszel hub
└───────────────────────────────────┘
```

- **Proxmox host:** Fail2ban, Python collector (systemd timer), native Beszel agent.
- **Docker VM:** existing Docker agent; the hub stays where it is.
- Both agents are registered as separate systems on the same hub. No VM shares, no additional metrics HTTP port, no Fail2ban socket inside the guest.

## 📌 Status

> [!NOTE]
> As of 2026-12-09: stable Beszel version 0.21.2. The custom metrics PR [henrygd/beszel#2562](https://github.com/henrygd/beszel/pull/2562) is still open. Metrics can already be collected locally; **charts require a compatible agent AND hub.** This package contains no Beszel binaries.

- 21 Python tests with simulated data pass. Tested end-to-end since v0.4 (2026-12-09) on a Debian Docker host running Fail2ban: collector → custom build of PR #2562 (commit 9e25d0f) → charts in a separate test instance of the hub.

<details>
<summary><b>Changes per version</b></summary>

- **v0.5.1:** Hardened Compose template: the agent talks to Docker only through a read-only `docker-socket-proxy` (no more `docker.sock` mount), and the hub lives in its own proxy network `beszel-proxy` instead of one shared with other services. Collector code unchanged.
- **v0.5:** Origin of banned IPs by country (GeoIP, locally with DB-IP Lite), see [section 4a](#4a-origin-by-country-geoip-since-v05).
- **v0.4:** `--agent-config` generates the agent configuration with readable legend names per jail; Dockerfile and Compose template for the custom build in `beszel-custom/`.

</details>

## 🚀 Quick start

As root on the Fail2ban host, inside the repository directory:

```sh
apt install python3-maxminddb   # optional, for GeoIP
python3 -m unittest -v test_collector test_check_metrics
sh ./install.sh
python3 /usr/local/libexec/beszel-fail2ban-check.py
```

Details and prerequisites are in the sections below.

## 📚 Contents

1. [Install the native agent](#1-install-the-native-agent-stable-independent-of-the-collector)
2. [Install/update the collector](#2-install-or-update-the-collector-on-proxmox)
3. [Experimental charts](#3-experimental-charts-not-on-the-production-hub)
   - [3a. Custom build as a Docker test instance](#3a-custom-build-as-a-docker-test-instance-v04-tested)
4. [Metrics and their meaning](#4-metrics-and-their-meaning)
   - [4a. Origin by country (GeoIP)](#4a-origin-by-country-geoip-since-v05)
5. [Uninstall](#5-uninstall)

---

## 1. Install the native agent (stable, independent of the collector)

In the existing Beszel web UI, add a new system (e.g. PVE-EliteDesk) instead of changing the existing VM entry. Use the internal management IP of Proxmox as host. Copy the Linux binary install command from the UI and run it on the Proxmox host; it contains the individual connection details. Review the install script before running it. Skip this step if a native agent is already installed. Choose the version that matches your hub, and don't force experimental updates on production.

Official guide: https://beszel.dev/guide/agent-installation

Check:

```sh
systemctl is-active beszel-agent
systemctl show beszel-agent -p User -p FragmentPath
```

For an outgoing WebSocket connection the agent needs the reachable hub URL and its own token. For the SSH fallback (default port 45876), allow only the hub from the internal network. This package does not change any firewall rules. Once WebSocket works, you can optionally install `agent-websocket.example.conf` as a systemd drop-in (agent variable DISABLE_SSH=true, since 0.18.4). Don't change the global hub setting. Restart afterwards and check the connection; if there are problems, remove the drop-in. Never post tokens.

## 2. Install or update the collector on Proxmox

As root on Proxmox (not inside the VM), unpack and change into this directory. Python >= 3.8, systemd and Fail2ban must be present. Review the code first.

```sh
pveversion
python3 --version
fail2ban-client status
python3 -m unittest -v test_collector test_check_metrics
python3 ./beszel-fail2ban.py
sh ./install.sh
systemctl is-active beszel-fail2ban.timer
python3 /usr/local/libexec/beszel-fail2ban-check.py
```

For GeoIP, first run `apt install python3-maxminddb` (Debian/Proxmox). The installer then also sets up the monthly database download; without the module everything else works unchanged. The installer also upgrades v0.2–v0.4 in place. Fail2ban configuration and Beszel data are not touched. The collector runs as root to query the existing local Fail2ban socket, only issues status queries and is restricted by systemd. The file is replaced atomically, contains no IP addresses and is locally readable (0644). On errors only `fail2ban_collection_success 0` is written, never misleading zeros. The timer schedules the next run 30 seconds after the previous one finished.

If the official agent runs as the default user `beszel`:

```sh
runuser -u beszel -- python3 /usr/local/libexec/beszel-fail2ban-check.py
```

The check verifies age, success status, jail series, totals and the 64 KiB limit of the proposed Beszel interface. It does not run automatically as an extra service. Adjust it if your agent uses a different user. It checks file permissions for that UID, not the full systemd sandbox context.

On errors: `journalctl -u beszel-fail2ban.service -n 30 --no-pager`.

## 3. Experimental charts (NOT on the production hub)

> [!WARNING]
> The open PR is not an official release. Use it only in a separate test instance with its own database and its own tokens.

Test in a separate VM with its own Beszel database and tokens first. Review the source before building. On a build VM with Git, Make, Go in the version required by go.mod, and Bun or Node/npm:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-custom-test
cd beszel-custom-test
git rev-parse HEAD
make build-agent build-hub OS=linux ARCH=amd64 NVML=false
ls -l build/
```

The draft Makefile produces `build/beszel-agent_linux_amd64` and `build/beszel_linux_amd64`. Note the commit ID. The build was not run in this development environment. Sources: https://github.com/juliolins/beszel/blob/custom-metrics/Makefile and https://beszel.dev/guide/compiling. Adjust for other architectures. Start the hub with a separate data directory and an internal test port (check options with `serve --help`), and register a test system in the test hub. Check the experimental agent with synthetic metrics in the test VM first, not on the production hypervisor. Leave the old Docker agent and hub untouched.

The example `config.native.example.yml` is meant for the native agent on the Fail2ban host. For testing, you can point the path to a local test file. Only apply the example configuration once compatible binaries are available. The agent's data directory is usually `/var/lib/beszel-agent`; the PR version reads `config.yml` from there or the path from `CONFIG`. If a configuration already exists, merge the sources instead of overwriting it. Alternatively, use `agent-config.example.conf` as a systemd drop-in and place the YAML file at the path given there, as long as no other CONFIG settings get lost.

Draft documentation: https://github.com/juliolins/beszel-docs/blob/custom-metrics/en/guide/custom-metrics.md. The sources use different include filters for separate charts; the exact rendering has not been tested yet. `max_series: 128` is enough for 3 global series + 4 per jail (up to 31 jails); the PR maximum is 256. The file should be treated as stale after 90 seconds without an update at the latest. No mount inside the VM is needed.

## 3a. Custom build as a Docker test instance (v0.4, tested)

If Fail2ban runs directly on the Docker host, you can run the PR as a separate hub and agent in Docker, isolated from the production hub:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-cm
cp beszel-custom/Dockerfile.cm beszel-cm/ && cd beszel-cm
git rev-parse --short HEAD   # adjust the tag accordingly
docker build -f Dockerfile.cm --target hub   -t beszel-cm:cm-9e25d0f .
docker build -f Dockerfile.cm --target agent -t beszel-cm-agent:cm-9e25d0f .
```

The Dockerfile builds the web UI with Bun, runs the Go tests of the affected packages and produces hub and agent images (scratch). `beszel-custom/compose.example.yml` starts both; the agent reads `/var/lib/beszel-fail2ban` read-only and connects via WebSocket. It gets Docker data via `DOCKER_HOST=tcp://127.0.0.1:23750` from a `tecnativa/docker-socket-proxy` that only allows GET requests on containers, images, info and version; a `docker.sock:ro` mount would grant full Docker API access despite `:ro`. Note: even through the proxy the agent can see the containers' environment variables (`GET /containers/<id>/json`). Create the `beszel-proxy` network beforehand with `docker network create beszel-proxy` and only run the hub and the reverse proxy in it. To register the agent, create a permanent universal token (collection `universal_tokens`); the hub creates the system on first contact. Get the hub's public key with `ssh-keygen -y -f hub-data/id_ed25519`.

Generate the agent configuration with legend names for the current jails (run again when jails are added or removed; the agent reloads it without a restart):

```sh
python3 /usr/local/libexec/beszel-fail2ban.py --agent-config /PATH/agent-data/config.yml
```

The agent detects a new measurement by the file's modification time. The counters `fail2ban_*_total` are shown with `counters: delta` as the increase per interval. Known issue: the PR test `TestCustomMetricsCountersPerInterval` fails on Linux file systems with coarse mtime resolution because it writes the file several times within a few milliseconds; irrelevant for producers writing seconds apart.

## 4. Metrics and their meaning

| Metric | Meaning |
|---|---|
| `fail2ban_collection_success` | 1 on a complete query, 0 on a detected error, missing if the file is stale |
| `fail2ban_jails` | Number of active jails |
| `fail2ban_active_bans` | Sum of active bans, not unique IPs |
| `fail2ban_currently_banned`, `fail2ban_currently_failed` | Values per jail |
| `fail2ban_banned_total`, `fail2ban_failed_total` | Cumulative per-jail counters, may reset |

Raw counter values are not daily statistics; long-term Beszel rollups average values. IP lists and exact daily numbers from logs are not implemented.

The regular agent can already show the systemd service status of Fail2ban. That does not replace the planned numeric charts.

## 4a. Origin by country (GeoIP, since v0.5)

| Metric | Meaning |
|---|---|
| `fail2ban_banned_ips` | Unique, currently banned IPs across all jails (an IP in `sshd` and `recidive` counts once) |
| `fail2ban_banned_ips_by_country{country="CN"}` | The same IPs by country (ISO code): the top 10 countries individually, the rest as `other`, unresolvable/private addresses as `unknown` |
| `fail2ban_geoip_available` | 1 if the country database could be opened. If it is missing, only the country values are missing; `fail2ban_collection_success` is unaffected |

The IPs come from the `Banned IP list` of the jail status that is queried anyway. Lookup happens locally with the "IP to Country Lite" database by DB-IP (`/var/lib/beszel-fail2ban/geoip/dbip-country-lite.mmdb`); no IPs are sent to third parties and no IPs are written to the metrics file. Updates: `beszel-fail2ban-geoip.timer` (monthly on the 3rd, download from download.db-ip.com, verified before the atomic swap). Manually: `systemctl start beszel-fail2ban-geoip.service`.

`--agent-config` uses German country names from the database as legend names (takes about 10–15 s). Only active bans are counted; longer-term views (e.g. "last 7 days by country") come from Beszel's history of these values, not from Fail2ban's history.

IP Geolocation by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## 5. Uninstall

As root on Proxmox:

```sh
systemctl disable --now beszel-fail2ban.timer beszel-fail2ban-geoip.timer
systemctl stop beszel-fail2ban.service beszel-fail2ban-geoip.service
rm /etc/systemd/system/beszel-fail2ban.service /etc/systemd/system/beszel-fail2ban.timer
rm -f /etc/systemd/system/beszel-fail2ban-geoip.service /etc/systemd/system/beszel-fail2ban-geoip.timer
systemctl daemon-reload
rm -f /usr/local/libexec/beszel-fail2ban.py /usr/local/libexec/beszel-fail2ban-check.py
rm -f /usr/local/libexec/beszel-fail2ban-geoip-update.sh
rm -rf /var/lib/beszel-fail2ban
```

> [!TIP]
> Only remove metric sources/drop-ins you added yourself from the agent, if used, and restart it. Keep the native agent for host monitoring. Fail2ban and Docker remain unchanged.

---

<div align="center"><sub>IP Geolocation by <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0) · Not an official Beszel project</sub></div>
