import sqlite3, threading, time

SCHEMA = """
CREATE TABLE IF NOT EXISTS metrics(ts INT, sw TEXT, key TEXT, value REAL);
CREATE INDEX IF NOT EXISTS ix_m ON metrics(sw,key,ts);
CREATE TABLE IF NOT EXISTS switches(kind TEXT, name TEXT PRIMARY KEY, host TEXT, model TEXT, ios TEXT, descr TEXT,
  uptime_s INT, last_ok REAL, last_err TEXT, last_poll REAL, warn TEXT);
-- Shared inventory (switches table) + generic event stream: a future SOC view (logs, alerts) reads the same devices.
CREATE TABLE IF NOT EXISTS events(ts INT, device TEXT, source TEXT, severity INT, kind TEXT, message TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ix_e ON events(ts, device);
CREATE TABLE IF NOT EXISTS ports(sw TEXT, name TEXT, ifindex INT, speed_mbps INT, admin INT, oper INT, alias TEXT,
  neighbor TEXT, neighbor_info TEXT, PRIMARY KEY(sw,name));
CREATE TABLE IF NOT EXISTS samples(ts INT, sw TEXT, port TEXT, in_bps REAL, out_bps REAL, util REAL, errs INT,
  oper INT, in_oct TEXT, out_oct TEXT);  -- TEXT: 64-bit counters exceed SQLite's signed INTEGER
CREATE INDEX IF NOT EXISTS ix_s ON samples(sw,port,ts);
CREATE TABLE IF NOT EXISTS endpoints(sw TEXT, port TEXT, mac TEXT, ip TEXT, host TEXT, vlan INT, seen REAL,
  PRIMARY KEY(sw,port,mac));
CREATE TABLE IF NOT EXISTS port_names(sw TEXT, port TEXT, label TEXT, PRIMARY KEY(sw,port));
"""
WRAP = 2 ** 64


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)

    def q(self, sql, *a):
        with self.lock:
            return self.db.execute(sql, a).fetchall()

    def ingest(self, sw, cfg, data, now):
        """Store one poll. Bandwidth = counter delta / elapsed, with 64-bit wrap and reset handling."""
        with self.lock:
            d, s = self.db, data['system']
            d.execute("INSERT OR REPLACE INTO switches VALUES(?,?,?,?,?,?,?,?,NULL,?,?)",
                      (cfg.get('kind', 'switch'), sw, cfg.get('host', ''), s.get('model', ''), s.get('ios', ''), s.get('descr', ''),
                       s.get('uptime_s', 0), now, now, '; '.join(data.get('warnings', [])) or None))
            for ix, p in data['ifs'].items():
                nb = data['nbr'].get(p['name'])
                d.execute("INSERT OR REPLACE INTO ports VALUES(?,?,?,?,?,?,?,?,?)",
                          (sw, p['name'], ix, p['speed_mbps'], p['admin'], p['oper'], p['alias'],
                           nb[0] if nb else None, ('%s via %s' % (nb[1], nb[2])) if nb else None))
                prev = d.execute("SELECT ts,in_oct,out_oct FROM samples WHERE sw=? AND port=? ORDER BY ts DESC LIMIT 1",
                                 (sw, p['name'])).fetchone()
                ib = ob = 0.0
                if prev and now > prev['ts']:
                    dt = now - prev['ts']
                    di, do = p['in_oct'] - int(prev['in_oct']), p['out_oct'] - int(prev['out_oct'])
                    # negative delta: 64-bit wrap if the old value was near the top, otherwise a counter reset
                    if di < 0: di += WRAP if int(prev['in_oct']) > WRAP * 0.9 else 0
                    if do < 0: do += WRAP if int(prev['out_oct']) > WRAP * 0.9 else 0
                    ib, ob = max(di, 0) * 8 / dt, max(do, 0) * 8 / dt
                elif prev:
                    continue
                cap = p['speed_mbps'] * 1e6
                util = (max(ib, ob) / cap * 100) if cap else 0
                d.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (int(now), sw, p['name'], ib, ob, util, p['in_err'] + p['out_err'], p['oper'],
                           str(p['in_oct']), str(p['out_oct'])))
            for k, v in data.get('metrics', {}).items():
                d.execute("INSERT INTO metrics VALUES(?,?,?,?)", (int(now), sw, k, v))
            d.execute("DELETE FROM endpoints WHERE sw=?", (sw,))
            host = data.get('hostnames', {})
            for mac, port, vl in data['macs']:
                d.execute("INSERT OR REPLACE INTO endpoints VALUES(?,?,?,?,?,?,?)",
                          (sw, port, mac, data['arp'].get(mac, ''), host.get(mac, ''), vl, now))
            d.commit()

    def fail(self, sw, cfg, err, now):
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO switches(name,host,kind) VALUES(?,?,?)", (sw, cfg.get('host', ''), cfg.get('kind', 'switch')))
            self.db.execute("UPDATE switches SET last_err=?, last_poll=? WHERE name=?", (str(err)[:300], now, sw))
            self.db.commit()

    def set_label(self, sw, port, label):
        with self.lock:
            if label.strip():
                self.db.execute("INSERT OR REPLACE INTO port_names VALUES(?,?,?)", (sw, port, label.strip()[:80]))
            else:
                self.db.execute("DELETE FROM port_names WHERE sw=? AND port=?", (sw, port))
            self.db.commit()
