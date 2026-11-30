#!/usr/bin/env python3
"""NOC: read-only network monitor. Standard library only.
  python3 app.py demo            -> sample data, no network needed
  python3 app.py run config.json -> poll real devices (SNMP, read-only)"""
import json, sys, threading, time
from http.server import ThreadingHTTPServer
from sources import SnmpSource, SimSource
from store import Store
from poller import Poller
from web import App, make_handler


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'demo'
    port = 8765
    if mode == 'demo':
        cfgs = [dict(name='XG3100-FW', host='10.0.0.1', kind='firewall', mode='sample'),
                dict(name='NEXUS-CORE-01', host='10.0.0.2', kind='nexus', mode='sample'),
                dict(name='SW-3850-ICU-01', host='10.0.0.11', mode='sample'), dict(name='SW-3850-LAB-02', host='10.0.0.12', mode='sample')]
        db, interval = ':memory:', 60
    else:
        cfg = json.load(open(sys.argv[2]))
        cfgs, db, interval, port = cfg['switches'], cfg.get('db', 'noc.db'), cfg.get('interval', 60), cfg.get('port', 8765)
    store = Store(db)
    srcs = {c['name']: (SimSource(c) if c.get('mode') == 'sample' else SnmpSource(c)) for c in cfgs}
    poller = Poller(store, cfgs, srcs, interval)
    if mode == 'demo':  # back-fill 6 hours of 1-minute history
        t = time.time() - 6 * 3600
        while t < time.time():
            poller.poll_all(t); t += 60
    else:
        poller.poll_all()
    threading.Thread(target=poller.run_forever, daemon=True).start()
    print('NOC on http://localhost:%d' % port)
    ThreadingHTTPServer(('0.0.0.0', port), make_handler(App(store, cfgs, mode == 'demo'))).serve_forever()


if __name__ == '__main__':
    main()
