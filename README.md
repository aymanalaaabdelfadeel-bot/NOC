# NOC

Network monitor for a hospital network: Cisco Catalyst 3850 access switches, a Cisco Nexus core and a Sophos XG 3100 firewall.
This is the start of a NOC server. The first prototype covers **one switch, read-only**.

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

Restrict the SNMP source to the NOC server with an ACL. Do not commit `config.json` (it is git-ignored).

Tests: `python3 test_counters.py`

## Status and honesty

The SNMP collector has been written against the standard MIBs (IF-MIB, BRIDGE-MIB, CISCO-VTP, CDP, LLDP, IP-MIB) but **has not yet been run against a real 3850**. The first real poll may need small fixes (per-VLAN MAC table, v3 contexts). The sample mode and the graphs, report and storage are tested.

## Roadmap

1. Run against a real 3850, fix what the real device shows.
2. Add all 3850s, then the Nexus core (NX-OS has its own MIB quirks).
3. Sophos XG 3100: firewall status, interface traffic, **concurrent connections** and per-device activity, via its API.
4. Servers on the core switch: show them as devices with their own graphs.
5. Alerts (port down, high utilisation, errors).
6. **Write actions, last and guarded:** create a VLAN on the core and push it to the other switches. Every change is shown as the exact commands first and only runs after approval. (Note: VTP could also propagate VLANs by itself, but it is risky on a production network, so NOC would push explicit commands instead.)
