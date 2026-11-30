# NOC

Network monitor for a hospital network: Cisco Catalyst 3850 access switches, a Cisco Nexus core and a Sophos XG 3100 firewall.
This is the start of a NOC server. Read-only monitoring for Catalyst 3850 switches, the Nexus core and the Sophos XG 3100 (all via SNMP; the demo simulates all three).

![dashboard](docs/dashboard.png)

## What works now

- Polls a switch over **SNMP v2c or v3**, once a minute (configurable). Read-only: it only does GET and WALK.
- Stores interface counters in SQLite and computes **bandwidth (in/out) and utilisation** per port. 64-bit counter wrap is handled.
- Dashboard: switch status, IOS version, uptime, ports up, total traffic graph, one graph per port.
- Per-port table showing **what is on each port**, from CDP/LLDP neighbours, the MAC table and ARP (name, IP, MAC, VLAN).
- **Port names**: each port is named after the connected device by default (CDP/LLDP neighbour, then MAC/ARP, else "Not identified"). You can override any name; yours wins and is marked "set by you". Overrides are stored in NOC only; nothing is written to the switch.
- **Formatted report** per switch (24 h averages and peaks, errors, devices per port). Print it to PDF from the browser, or download CSV.
- A **demo mode** with simulated switches, so you can see it without touching your network.

![report](docs/report.png)

## Network exposure

By default NOC listens on **127.0.0.1 only**, in demo and real mode. It has **no login and no TLS**. To reach it from other machines pass `--listen 0.0.0.0` (or set `"listen"` in config) and put an authenticating reverse proxy with HTTPS (for example nginx with basic auth or SSO) or a firewall rule in front. Do not expose it directly: it shows device names, IPs, MACs and software versions, and lets anyone rename ports.

## Language

The console is Arabic by default (right-to-left). The link at the top switches to English and back; the choice is remembered in a cookie. Device names, IPs, MACs, models, port names and protocol names are never translated. CSV downloads keep English column names for use in Excel.

## Run it

Needs Python 3.8+ only. No pip packages.

```
python3 app.py demo          # simulated data, open http://localhost:8765
```

Against a real switch (needs the net-snmp tools: `apt install snmp` on Linux):

```
cp config.example.json config.json   # edit hosts and credentials
python3 app.py run config.json
```

On the Catalyst, give NOC a read-only account:

```
snmp-server group NOC-RO v3 priv read NOC-VIEW
snmp-server user noc-ro NOC-RO v3 auth sha <AUTHPASS> priv aes 128 <PRIVPASS>
snmp-server view NOC-VIEW iso included
snmp-server community <READONLYSTRING> RO      ! only if you use v2c
```

Restrict the SNMP source to the NOC server with an ACL. Do not commit `config.json` (it is git-ignored); `chmod 600 config.json` (NOC warns if others can read it). SNMP secrets are never put on a command line: NOC writes them to a private 0600 `snmp.conf` in a 0700 temp directory and points net-snmp at it with `SNMPCONFPATH`. Avoid line breaks in passphrases.

Tests: `python3 test_counters.py` and `python3 test_snmp_parse.py` (the second runs the real SNMP code against fake net-snmp tools).

Layout and the plan for a future SOC view: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Status and honesty

Collector hardening done: per-device timeouts, one device failing never stops the others (it shows as unreachable with the reason), optional parts (MAC table, ARP, CDP/LLDP, CPU) fail into a warning instead of losing the device, per-VLAN MAC table on Catalyst with fallbacks, Q-BRIDGE on Nexus, tested against canned output.

The SNMP collector has been written against the standard MIBs (IF-MIB, BRIDGE-MIB, CISCO-VTP, CDP, LLDP, IP-MIB) but **has not yet been run against a real 3850**. The first real poll may need small fixes (per-VLAN MAC table, v3 contexts). The sample mode and the graphs, report and storage are tested.

## Device types

Set `"kind"` per device in config: `switch` (default), `nexus`, `firewall`.
- Catalyst / Nexus: IF-MIB counters, CPU (CISCO-PROCESS-MIB), MAC table, ARP, CDP, LLDP.
- Sophos XG: interface counters plus SFOS-FIREWALL-MIB (firmware, uptime, memory %, disk %, live users). Enable SNMP on the firewall and allow the NOC server's IP. The SFOS MIB has **no concurrent-connection counter**, so that metric needs another source (planned, see roadmap).

## Roadmap

1. Run against a real 3850, fix what the real device shows.
2. Add all 3850s and the Nexus core (code exists, untested on real hardware).
3. Sophos XG 3100: **concurrent connections** and per-device activity via the XML API (port 4444, API access enabled, NOC server IP allowed).
4. Servers on the core switch: show them as devices with their own graphs.
5. Alerts (port down, high utilisation, errors).
6. **Write actions, last and guarded:** create a VLAN on the core and push it to the other switches. Every change is shown as the exact commands first and only runs after approval. (Note: VTP could also propagate VLANs by itself, but it is risky on a production network, so NOC would push explicit commands instead.)
