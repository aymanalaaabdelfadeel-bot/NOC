#!/usr/bin/env python3
"""NOC prototype: read-only switch monitor. Standard library only.
  python3 app.py demo            -> sample data, no network needed
  python3 app.py run config.json -> poll real switches over SNMP (read-only)"""
import html, json, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from sources import SnmpSource, SimSource
from store import Store
from i18n import localize

E = html.escape


def human(bps):
    for u, d in (('Gbps', 1e9), ('Mbps', 1e6), ('Kbps', 1e3)):
        if bps >= d:
            return '%.1f %s' % (bps / d, u)
    return '%d bps' % bps


def uptime(s):
    d, r = divmod(int(s or 0), 86400)
    return '%dd %dh' % (d, r // 3600)


def chart(rows, w=760, h=190, title='', cap_bps=None):
    """Inline SVG: inbound (blue) and outbound (green) bandwidth over time."""
    if not rows:
        return '<div class=empty>No data yet</div>'
    ml, mr, mt, mb = 62, 12, 10, 24
    t0, t1 = rows[0]['ts'], rows[-1]['ts'] or 1
    mx = max([r['in_bps'] for r in rows] + [r['out_bps'] for r in rows] + [1])
    step = 10 ** len(str(int(mx))) / 10
    for m in (1, 2, 2.5, 5, 10):
        if step * m * 4 >= mx:
            top = step * m * 4; break
    else:
        top = mx
    X = lambda t: ml + (t - t0) / max(t1 - t0, 1) * (w - ml - mr)
    Y = lambda v: mt + (1 - v / top) * (h - mt - mb)
    g = ''
    for i in range(5):
        v = top * i / 4
        g += '<line x1=%d x2=%d y1=%.1f y2=%.1f class=grid /><text x=%d y=%.1f class=ax text-anchor=end>%s</text>' % (ml, w - mr, Y(v), Y(v), ml - 6, Y(v) + 4, human(v))
    for i in range(7):
        t = t0 + (t1 - t0) * i / 6
        g += '<text x=%.1f y=%d class=ax text-anchor=middle>%s</text>' % (X(t), h - 6, time.strftime('%H:%M', time.localtime(t)))
    def path(key, cls):
        pts = ' '.join('%.1f,%.1f' % (X(r['ts']), Y(r[key])) for r in rows)
        area = 'M%.1f,%.1f L%s L%.1f,%.1f Z' % (X(t0), Y(0), pts.replace(' ', ' L'), X(t1), Y(0))
        return '<path d="%s" class="%s a"/><polyline points="%s" class="%s l"/>' % (area, cls, pts, cls)
    return '<svg viewBox="0 0 %d %d" class=chart>%s%s%s</svg>' % (w, h, g, path('in_bps', 'in'), path('out_bps', 'out'))


def spark(rows, w=110, h=26):
    if len(rows) < 2:
        return ''
    mx = max(r['in_bps'] + r['out_bps'] for r in rows) or 1
    t0, t1 = rows[0]['ts'], rows[-1]['ts']
    pts = ' '.join('%.1f,%.1f' % ((r['ts'] - t0) / max(t1 - t0, 1) * w, h - 2 - (r['in_bps'] + r['out_bps']) / mx * (h - 4)) for r in rows)
    return '<svg width=%d height=%d><polyline points="%s" fill=none stroke="#2563eb" stroke-width=1.3 /></svg>' % (w, h, pts)


KINDS = {'switch': 'Catalyst switch', 'nexus': 'Nexus core', 'firewall': 'Sophos firewall'}
CSS = """
*{box-sizing:border-box}body{font:14px/1.45 -apple-system,Segoe UI,Roboto,Arial,sans-serif;margin:0;background:#f4f6f9;color:#1b2430}
header{background:#0f2a43;color:#fff;padding:12px 24px;display:flex;gap:24px;align-items:center}header a{color:#cfe3f7;text-decoration:none}
header b{font-size:17px;color:#fff}main{padding:20px 24px;max-width:1240px;margin:auto}
.card{background:#fff;border:1px solid #dde3ea;border-radius:8px;padding:16px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:0 0 10px}.muted{color:#6b7787;font-size:12.5px}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}.kpi{background:#fff;border:1px solid #dde3ea;border-radius:8px;padding:10px 16px;min-width:150px}
.kpi b{display:block;font-size:20px}.kpi span{font-size:12px;color:#6b7787}
table{border-collapse:collapse;width:100%}th,td{padding:6px 8px;border-bottom:1px solid #e8edf2;text-align:start;vertical-align:middle;font-size:13px}
th{background:#f0f3f7;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:#51606f}
.pill{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;font-weight:600}
.up{background:#d9f5e3;color:#13703a}.down{background:#fde0e0;color:#a31d1d}.dis{background:#e9ecef;color:#555}.warn{background:#fff0cc;color:#8a5a00}
.bar{width:70px;height:8px;background:#e8edf2;border-radius:4px;display:inline-block;overflow:hidden;vertical-align:middle}.bar i{display:block;height:100%}
.chart{width:100%;height:auto;direction:ltr}.lang{margin-inline-start:auto;font-weight:600}body{font-family:Tahoma,'Segoe UI',-apple-system,Arial,sans-serif}svg text{direction:ltr}td,.kpi b{unicode-bidi:plaintext}.grid{stroke:#e3e8ee}.ax{font-size:10.5px;fill:#6b7787}
.in.l{fill:none;stroke:#2563eb;stroke-width:1.6}.out.l{fill:none;stroke:#16a34a;stroke-width:1.6}.in.a{fill:#2563eb22}.out.a{fill:#16a34a22}
.legend span{margin-right:14px;font-size:12px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
input[type=text]{padding:4px 6px;border:1px solid #c7d0da;border-radius:5px;width:150px}button{padding:4px 10px;border:0;background:#2563eb;color:#fff;border-radius:5px;cursor:pointer}
a{color:#1d4ed8}.empty{padding:30px;color:#888}.tag{font-size:11px;background:#eef2f7;border-radius:4px;padding:1px 5px;color:#455}
.banner{background:#fff7e0;border:1px solid #f0d68a;padding:6px 12px;border-radius:6px;font-size:12.5px;margin-bottom:12px}
"""


def page(title, body, demo):
    b = '<div class=banner>DEMO MODE: all numbers are simulated sample data, nothing is read from your network.</div>' if demo else ''
    return '<!doctype html><meta charset=utf-8><title>%s</title><style>%s</style><header><b>NOC</b><a href="/">Devices</a><span class=muted style="color:#9bb">read-only prototype</span><!--LANG--></header><main>%s%s</main>' % (E(title), CSS, b, body)


def pill(oper, admin):
    if admin == 2: return '<span class="pill dis">disabled</span>'
    return '<span class="pill up">up</span>' if oper == 1 else '<span class="pill down">down</span>'


def utilbar(u):
    c = '#16a34a' if u < 50 else '#d97706' if u < 80 else '#dc2626'
    return '<span class=bar><i style="width:%d%%;background:%s"></i></span> %.1f%%' % (min(u, 100), c, u)


class App:
    def __init__(self, store, cfgs, demo, window=6 * 3600):
        self.s, self.cfgs, self.demo, self.window = store, cfgs, demo, window

    def latest(self, sw):
        rows = self.s.q("SELECT port, in_bps,out_bps,util,errs,ts FROM samples WHERE sw=? AND ts=(SELECT max(ts) FROM samples WHERE sw=?)", sw, sw)
        return {r['port']: r for r in rows}

    def hist(self, sw, port, since=None):
        since = since or time.time() - self.window
        return self.s.q("SELECT ts,in_bps,out_bps,util FROM samples WHERE sw=? AND port=? AND ts>=? ORDER BY ts", sw, port, since)

    def totals(self, sw):
        return self.s.q("""SELECT ts, sum(in_bps) in_bps, sum(out_bps) out_bps FROM samples
          WHERE sw=? AND ts>=? AND port IN (SELECT name FROM ports WHERE sw=? AND neighbor_info LIKE '%%' AND 0) OR (sw=? AND ts>=? AND port NOT LIKE 'Te%%' AND port NOT LIKE 'Po%%')
          GROUP BY ts ORDER BY ts""", sw, time.time() - self.window, sw, sw, time.time() - self.window)

    def labels(self, sw):
        return {r['port']: r['label'] for r in self.s.q("SELECT port,label FROM port_names WHERE sw=?", sw)}

    def endpoints(self, sw):
        d = {}
        for r in self.s.q("SELECT * FROM endpoints WHERE sw=? ORDER BY port, mac", sw):
            d.setdefault(r['port'], []).append(r)
        return d

    def eff_name(self, lab, port, nb_name, eps):
        """Port name: his manual name wins, then LLDP/CDP neighbour, then MAC/ARP device, else not identified.
        Returns (name, source) with source in manual / neighbor / device / none."""
        if lab.get(port):
            return lab[port], 'manual'
        if nb_name:
            return nb_name, 'neighbor'
        names = [e['host'] or e['ip'] for e in (eps or []) if (e['host'] or e['ip'])]
        if names:
            return (names[0] if len(eps) == 1 else '%s +%d more' % (names[0], len(eps) - 1)), 'device'
        if eps:
            return ('%s (MAC only)' % eps[0]['mac']) if len(eps) == 1 else '%d devices (MAC only)' % len(eps), 'device'
        return 'Not identified', 'none'

    @staticmethod
    def name_html(name, src):
        tag = {'manual': 'set by you', 'neighbor': 'auto: CDP/LLDP', 'device': 'auto: MAC/ARP', 'none': ''}[src]
        cls = ' class=muted' if src == 'none' else ''
        return '<b%s>%s</b>%s' % (cls, E(name), ('<br><span class=tag>%s</span>' % tag) if tag else '')

    def identity(self, port, nb, eps):
        parts = []
        if nb:
            parts.append('<b>%s</b> <span class=tag>%s</span>' % (E(nb[0]), E(nb[1] or '')))
        for e in (eps or [])[:3]:
            parts.append('%s <span class=muted>%s %s</span>' % (E(e['host'] or e['ip'] or 'unknown'), E(e['ip'] or ''), E(e['mac'])))
        if eps and len(eps) > 3:
            parts.append('<span class=muted>+%d more devices</span>' % (len(eps) - 3))
        return '<br>'.join(parts) or '<span class=muted>nothing learned</span>'

    # ------------------------------------------------------------ pages
    def index(self):
        rows = ''
        order = {'firewall': 0, 'nexus': 1, 'switch': 2}
        for r in sorted(self.s.q("SELECT * FROM switches ORDER BY name"), key=lambda r: order.get(r['kind'], 3)):
            ports = self.s.q("SELECT oper,admin FROM ports WHERE sw=?", r['name'])
            up = sum(1 for p in ports if p['oper'] == 1)
            st = '<span class="pill down">unreachable</span>' if r['last_err'] else '<span class="pill up">reachable</span>'
            rows += '<tr><td><a href="/switch/%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d / %d</td></tr>' % (
                E(r['name']), E(r['name']), KINDS.get(r['kind'], r['kind']), st, E(r['model'] or ''), E(r['ios'] or ''), uptime(r['uptime_s']), up, len(ports))
        return page('Devices', '<h1>Devices</h1><div class=card><table><tr><th>Device<th>Type<th>Status<th>Model<th>IOS<th>Uptime<th>Ports up</tr>%s</table></div>' % rows, self.demo)

    def switch(self, sw):
        r = self.s.q("SELECT * FROM switches WHERE name=?", sw)
        if not r: return None
        r = r[0]
        ports = self.s.q("SELECT * FROM ports WHERE sw=? ORDER BY ifindex", sw)
        lat, lab, eps = self.latest(sw), self.labels(sw), self.endpoints(sw)
        kind = r['kind'] or 'switch'
        user = [p for p in ports if not p['name'].startswith(('Te', 'Po'))] if kind == 'switch' else ports
        cur_in = sum(lat[p['name']]['in_bps'] for p in user if p['name'] in lat)
        cur_out = sum(lat[p['name']]['out_bps'] for p in user if p['name'] in lat)
        up = sum(1 for p in ports if p['oper'] == 1)
        tot = self.s.q("SELECT ts, sum(in_bps) in_bps, sum(out_bps) out_bps FROM samples WHERE sw=? AND ts>=? AND (? <> 'switch' OR (port NOT LIKE 'Te%%' AND port NOT LIKE 'Po%%')) GROUP BY ts ORDER BY ts", sw, time.time() - self.window, kind)
        nm = sum(len(v) for v in eps.values())
        mt = {m['key']: m['value'] for m in self.s.q("SELECT key,value FROM metrics WHERE sw=? AND ts=(SELECT max(ts) FROM metrics WHERE sw=?)", sw, sw)}
        k = '<div class=kpis><div class=kpi><b>%s</b><span>software version</span></div><div class=kpi><b>%s</b><span>uptime</span></div><div class=kpi><b>%d / %d</b><span>ports up</span></div><div class=kpi><b>%s</b><span>traffic in now</span></div><div class=kpi><b>%s</b><span>traffic out now</span></div>%s%s</div>' % (
            E(r['ios'] or '?'), uptime(r['uptime_s']), up, len(ports), human(cur_in), human(cur_out),
            '<div class=kpi><b>%d</b><span>devices seen (MAC table)</span></div>' % nm if kind != 'firewall' else '',

            ''.join('<div class=kpi><b>%s</b><span>%s</span></div>' % (('%d' % v if k == 'live_users' else '%.0f%%' % v if k == 'cpu_pct' else '%.1f%%' % v), {'cpu_pct': 'CPU (1 min)', 'mem_pct': 'memory used', 'disk_pct': 'disk used', 'live_users': 'live users (captive portal)'}.get(k, k)) for k, v in sorted(mt.items())))
        body = '<h1>%s</h1><div class=muted>%s &middot; %s &middot; <a href="/report/%s">formatted report</a> &middot; <a href="/report/%s.csv">CSV</a></div>%s' % (E(sw), E(r['model'] or ''), E(r['host'] or ''), E(sw), E(sw), k)
        body += '<div class=card><h2>Total traffic, last 6 hours</h2><div class=legend><span><i style="background:#2563eb"></i>in (to switch)</span><span><i style="background:#16a34a"></i>out (from switch)</span></div>%s</div>' % chart(tot)
        trs = ''
        for p in ports:
            l = lat.get(p['name'])
            nb = (p['neighbor'], (p['neighbor_info'] or ''), '') if p['neighbor'] else None
            nb = (p['neighbor'], (p['neighbor_info'] or '').split(' via ')[0], '') if nb else None
            lb = lab.get(p['name'], '')
            en, es = self.eff_name(lab, p['name'], p['neighbor'], eps.get(p['name']))
            form = '<form method=post action="/rename" style="display:flex;gap:4px"><input type=hidden name=sw value="%s"><input type=hidden name=port value="%s"><input type=text name=label value="%s" placeholder="%s"><button>Save</button></form>' % (E(sw), E(p['name']), E(lb), E('override name' if es != 'manual' else 'clear to use auto name'))
            sp = '%g G' % (p['speed_mbps'] / 1000) if p['speed_mbps'] >= 1000 else '%d M' % p['speed_mbps']
            trs += '<tr><td><a href="/switch/%s/port/%s"><b>%s</b></a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                E(sw), urllib.parse.quote(p['name'], safe=''), E(p['name']), self.name_html(en, es), pill(p['oper'], p['admin']), sp,
                utilbar(l['util']) if l else '', (human(l['in_bps']) + ' / ' + human(l['out_bps'])) if l else '',
                spark(self.hist(sw, p['name'], time.time() - 3600)), self.identity(p['name'], nb, eps.get(p['name'])), form)
        body += '<div class=card><h2>Ports</h2><table><tr><th>Port<th>Name<th>Status<th>Speed<th>Utilisation<th>In / Out<th>Last hour<th>Connected device<th>Override name</tr>%s</table><p class=muted>Names default to the connected device. Your override is stored in NOC only; nothing is written to the switch.</p></div>' % trs
        return page(sw, body, self.demo)

    def port(self, sw, name):
        p = self.s.q("SELECT * FROM ports WHERE sw=? AND name=?", sw, name)
        if not p: return None
        p = p[0]
        h = self.hist(sw, name)
        eps = self.endpoints(sw).get(name, [])
        pk = max([r['in_bps'] for r in h] + [0]), max([r['out_bps'] for r in h] + [0])
        avg = (sum(r['util'] for r in h) / len(h)) if h else 0
        en, es = self.eff_name(self.labels(sw), name, p['neighbor'], eps)
        body = '<h1>%s %s <span class=muted>on <a href="/switch/%s">%s</a></span></h1><div style="font-size:16px;margin:4px 0">%s</div>' % (
            E(name), pill(p['oper'], p['admin']), E(sw), E(sw), self.name_html(en, es).replace('<br>', ' '))
        body += '<div class=kpis><div class=kpi><b>%s</b><span>peak in</span></div><div class=kpi><b>%s</b><span>peak out</span></div><div class=kpi><b>%.1f%%</b><span>average utilisation</span></div></div>' % (human(pk[0]), human(pk[1]), avg)
        body += '<div class=card><h2>Bandwidth, last 6 hours</h2><div class=legend><span><i style="background:#2563eb"></i>in</span><span><i style="background:#16a34a"></i>out</span></div>%s</div>' % chart(h)
        body += '<div class=card><h2>Utilisation, last 6 hours</h2>%s</div>' % chart([dict(ts=r['ts'], in_bps=r['util'], out_bps=0) for r in h]).replace('bps', '%')
        trs = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>VLAN %s</td></tr>' % (E(e['host'] or ''), E(e['ip'] or ''), E(e['mac']), e['vlan']) for e in eps)
        body += '<div class=card><h2>Devices on this port</h2><table><tr><th>Name<th>IP<th>MAC<th>VLAN</tr>%s</table></div>' % (trs or '<span class=muted>none</span>')
        return page(name, body, self.demo)

    def report_rows(self, sw):
        ports = self.s.q("SELECT * FROM ports WHERE sw=? ORDER BY ifindex", sw)
        since = time.time() - 24 * 3600
        out = []
        eps, lab = self.endpoints(sw), self.labels(sw)
        for p in ports:
            a = self.s.q("SELECT avg(in_bps) ai, avg(out_bps) ao, max(in_bps) mi, max(out_bps) mo, max(util) mu, max(errs)-min(errs) er FROM samples WHERE sw=? AND port=? AND ts>=?", sw, p['name'], since)[0]
            ds = ['%s (%s)' % (e['host'] or e['ip'] or e['mac'], e['ip'] or e['mac']) for e in eps.get(p['name'], [])]
            en, es = self.eff_name(lab, p['name'], p['neighbor'], eps.get(p['name']))
            out.append(dict(port=p['name'], name=en, nsrc=es, status='disabled' if p['admin'] == 2 else 'up' if p['oper'] == 1 else 'down',
                            speed=p['speed_mbps'], neighbor=p['neighbor'] or '', devices='; '.join(ds), avg_in=a['ai'] or 0, avg_out=a['ao'] or 0,
                            peak_in=a['mi'] or 0, peak_out=a['mo'] or 0, peak_util=a['mu'] or 0, errors=a['er'] or 0))
        return out

    def report(self, sw):
        r = self.s.q("SELECT * FROM switches WHERE name=?", sw)
        if not r: return None
        r = r[0]
        rows = self.report_rows(sw)
        up = sum(1 for x in rows if x['status'] == 'up')
        top = sorted(rows, key=lambda x: -x['peak_util'])[:5]
        trs = ''
        for x in rows:
            trs += '<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s / %s</td><td>%s / %s</td><td>%.1f%%</td><td>%s</td></tr>' % (
                E(x['port']), self.name_html(x['name'], x['nsrc']).replace('<br>', ' '), '<span class="pill %s">%s</span>' % ({'up': 'up', 'down': 'down'}.get(x['status'], 'dis'), x['status']),
                ('%gG' % (x['speed'] / 1000)) if x['speed'] >= 1000 else '%dM' % x['speed'], E(x['neighbor']) or '-', E(x['devices']) or '<span class=muted>none</span>',
                human(x['avg_in']), human(x['avg_out']), human(x['peak_in']), human(x['peak_out']), x['peak_util'], x['errors'])
        css = CSS + "@media print{header,.noprint{display:none}body{background:#fff}main{padding:0}.card{border:0;padding:0}}@page{size:A4 landscape;margin:12mm}"
        body = '<h1>Switch report: %s</h1><div class=muted>Generated %s &middot; period: last 24 hours &middot; %s &middot; IOS %s &middot; uptime %s</div>' % (
            E(sw), time.strftime('%Y-%m-%d %H:%M'), E(r['model'] or ''), E(r['ios'] or '?'), uptime(r['uptime_s']))
        body += '<div class=kpis><div class=kpi><b>%d / %d</b><span>ports up</span></div><div class=kpi><b>%d</b><span>devices seen</span></div><div class=kpi><b>%s</b><span>busiest port (peak)</span></div><div class=kpi><b>%d</b><span>ports with errors</span></div></div>' % (
            up, len(rows), sum(len(self.endpoints(sw).get(x['port'], [])) for x in rows), E(top[0]['port']) if top else '-', sum(1 for x in rows if x['errors'] > 0))
        body += '<div class=card><h2>Port inventory</h2><table><tr><th>Port<th>Name<th>Status<th>Speed<th>Neighbor<th>Devices<th>Avg in / out<th>Peak in / out<th>Peak util<th>Errors</tr>%s</table></div>' % trs
        body += '<p class="muted noprint"><a href="/switch/%s">Back to dashboard</a> &middot; use Print / Save as PDF in your browser.</p>' % E(sw)
        return '<!doctype html><meta charset=utf-8><title>Report %s</title><style>%s</style><main>%s</main>' % (E(sw), css, body)

    def csv(self, sw):
        import csv, io
        rows = self.report_rows(sw)
        o = io.StringIO()
        w = csv.writer(o)
        w.writerow(['port', 'name', 'status', 'speed_mbps', 'neighbor', 'devices', 'avg_in_bps', 'avg_out_bps', 'peak_in_bps', 'peak_out_bps', 'peak_util_pct', 'errors'])
        for x in rows:
            w.writerow([x['port'], x['name'] if x['nsrc'] != 'none' else '',  x['status'], x['speed'], x['neighbor'], x['devices'], int(x['avg_in']), int(x['avg_out']), int(x['peak_in']), int(x['peak_out']), round(x['peak_util'], 2), x['errors']])
        return o.getvalue()


def make_handler(app):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def send(self, body, ctype='text/html; charset=utf-8', code=200):
            if ctype.startswith('text/html'):
                body = localize(body, self.lang)
            if ctype.startswith('text/csv'):
                body = '\ufeff' + body  # BOM so Excel reads Arabic names correctly
            b = body.encode()
            self.send_response(code); self.send_header('Content-Type', ctype)
            if self.set_lang: self.send_header('Set-Cookie', 'lang=%s; Path=/; Max-Age=31536000' % self.lang)
            self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

        def pick_lang(self, query=''):
            q = urllib.parse.parse_qs(query).get('lang', [''])[0]
            self.set_lang = q in ('ar', 'en')
            ck = dict(c.strip().split('=', 1) for c in self.headers.get('Cookie', '').split(';') if '=' in c)
            self.lang = q if self.set_lang else (ck.get('lang') if ck.get('lang') in ('ar', 'en') else 'ar')

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            self.pick_lang(u.query)
            parts = [urllib.parse.unquote(x) for x in u.path.strip('/').split('/')]
            try:
                r = None
                if parts == ['']: r = app.index()
                elif parts[0] == 'switch' and len(parts) == 2: r = app.switch(parts[1])
                elif parts[0] == 'switch' and len(parts) == 4 and parts[2] == 'port': r = app.port(parts[1], parts[3])
                elif parts[0] == 'report' and len(parts) == 2:
                    if parts[1].endswith('.csv'):
                        return self.send(app.csv(parts[1][:-4]), 'text/csv; charset=utf-8')
                    r = app.report(parts[1])
                if r is None: return self.send('not found', code=404)
                self.send(r)
            except Exception as e:
                self.send('error: %s' % E(str(e)), code=500)

        def do_POST(self):
            self.pick_lang()
            if self.path != '/rename': return self.send('not found', code=404)
            n = int(self.headers.get('Content-Length', 0))
            f = urllib.parse.parse_qs(self.rfile.read(n).decode())
            app.s.set_label(f['sw'][0], f['port'][0], f.get('label', [''])[0])
            self.send_response(303); self.send_header('Location', '/switch/' + urllib.parse.quote(f['sw'][0])); self.end_headers()
    return H


def poll_once(store, cfgs, srcs, now=None):
    for c in cfgs:
        now = now or time.time()
        try:
            store.ingest(c['name'], c, srcs[c['name']].poll(now), now)
        except Exception as e:
            store.fail(c['name'], c, e, now)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'demo'
    port = 8765
    if mode == 'demo':
        cfgs = [dict(name='XG3100-FW', host='10.0.0.1', kind='firewall', mode='sample'),
                dict(name='NEXUS-CORE-01', host='10.0.0.2', kind='nexus', mode='sample'),
                dict(name='SW-3850-ICU-01', host='10.0.0.11', mode='sample'), dict(name='SW-3850-LAB-02', host='10.0.0.12', mode='sample')]
        db = ':memory:'
        interval = 5
    else:
        cfg = json.load(open(sys.argv[2]))
        cfgs, db, interval, port = cfg['switches'], cfg.get('db', 'netwatch.db'), cfg.get('interval', 60), cfg.get('port', 8765)
    store = Store(db)
    srcs = {c['name']: (SimSource(c) if c.get('mode') == 'sample' else SnmpSource(c)) for c in cfgs}
    if mode == 'demo':  # back-fill 6 hours of 1-minute history
        t = time.time() - 6 * 3600
        while t < time.time():
            poll_once(store, cfgs, srcs, t); t += 60
    def loop():
        while True:
            time.sleep(interval if mode != 'demo' else 60)
            poll_once(store, cfgs, srcs)
    if mode != 'demo': poll_once(store, cfgs, srcs)
    threading.Thread(target=loop, daemon=True).start()
    print('NOC on http://localhost:%d' % port)
    ThreadingHTTPServer(('0.0.0.0', port), make_handler(App(store, cfgs, mode == 'demo'))).serve_forever()


if __name__ == '__main__':
    main()
