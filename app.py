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


def resolve_listen(argv, cfg=None):
    """Return (host, remaining argv). Loopback unless --listen HOST is given (or "listen" in config).
    The console has no login and no TLS, so exposing it needs an authenticating reverse proxy in front."""
    argv = list(argv)
    host = (cfg or {}).get('listen') or '127.0.0.1'
    if '--listen' in argv:
        i = argv.index('--listen')
        if i + 1 >= len(argv):
            raise SystemExit('--listen needs an address, e.g. --listen 0.0.0.0')
        host = argv[i + 1]
        del argv[i:i + 2]
    return host, argv


def make_server(host, port, application):
    return ThreadingHTTPServer((host, port), make_handler(application))


def main():
    host, args = resolve_listen(sys.argv[1:])
    mode = args[0] if args else 'demo'
    port = 8765
    if mode == 'demo':
        cfgs = [dict(name='XG3100-FW', host='10.0.0.1', kind='firewall', mode='sample'),
                dict(name='NEXUS-CORE-01', host='10.0.0.2', kind='nexus', mode='sample'),
                dict(name='SW-3850-ICU-01', host='10.0.0.11', mode='sample'), dict(name='SW-3850-LAB-02', host='10.0.0.12', mode='sample')]
        db, interval = ':memory:', 60
    else:
        import os, stat
        if os.stat(args[1]).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print('WARNING: %s holds SNMP secrets and is readable by other users; run: chmod 600 %s' % (args[1], args[1]), file=sys.stderr)
        cfg = json.load(open(args[1]))
        host, _ = resolve_listen(sys.argv[1:], cfg)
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
    if host not in ('127.0.0.1', '::1', 'localhost'):
        print('WARNING: listening on %s. NOC has NO login and NO TLS. Put an authenticating reverse proxy (nginx + basic auth/SSO + HTTPS) or a firewall rule in front.' % host)
    print('NOC on http://%s:%d' % (host, port))
    make_server(host, port, App(store, cfgs, mode == 'demo')).serve_forever()


if __name__ == '__main__':
    main()
