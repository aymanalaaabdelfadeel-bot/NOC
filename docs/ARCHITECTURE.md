# NOC architecture

Layers, each usable without the one above it:

1. **sources.py** - collectors. One class per way of reading a device (`SnmpSource`, `SimSource`; `sophos_api.py` for the firewall API). They return plain dicts. No database, no HTML.
2. **poller.py** - schedules collectors, runs devices in parallel, isolates failures per device, never stops on an error.
3. **store.py** - SQLite. `switches` is the shared device inventory (name, kind, host, model, version, status). `samples`/`metrics`/`endpoints` hold NOC data. `events` is a generic stream (ts, device, source, severity, kind, message, data) that exists but is not used yet.
4. **web.py** - presentation. Reads only from the store. `i18n.py` translates it at render time.

## Room for a SOC view

A SOC view would add: a log-ingestion service (syslog UDP/TCP from Sophos and the switches, written to `events`), an alert-rule step that turns events and thresholds (port down, utilisation, auth failures) into an alert queue table, and a second set of pages in the presentation layer. It shares the device inventory, so an alert links to the same device pages. None of it requires changing the polling core. Not built yet, by design.
