"""Exercises the real SNMP code path against fake net-snmp tools that return canned Catalyst-style output.
This proves parsing and failure handling; it does not replace a test against a real device."""
import os, stat, sys, tempfile, textwrap, unittest, json
from sources import SnmpSource, DeviceError
from store import Store
from poller import Poller

FIX = {
 '1.3.6.1.2.1.1.1.0': 'Cisco IOS Software [Fuji], Catalyst L3 Switch Software, Version 16.9.4',
 '1.3.6.1.2.1.1.5.0': 'SW-TEST', '1.3.6.1.2.1.1.3.0': '(36000000) 4 days, 4:00:00.00',
 '1.3.6.1.2.1.31.1.1.1.1.10101': 'Gi1/0/1', '1.3.6.1.2.1.31.1.1.1.1.10102': 'Gi1/0/2', '1.3.6.1.2.1.31.1.1.1.1.5000': 'Vlan1',
 '1.3.6.1.2.1.31.1.1.1.15.10101': '1000', '1.3.6.1.2.1.31.1.1.1.15.10102': '1000',
 '1.3.6.1.2.1.31.1.1.1.6.10101': '123456789012', '1.3.6.1.2.1.31.1.1.1.6.10102': '5',
 '1.3.6.1.2.1.31.1.1.1.10.10101': '99', '1.3.6.1.2.1.31.1.1.1.10.10102': '5',
 '1.3.6.1.2.1.2.2.1.7.10101': '1', '1.3.6.1.2.1.2.2.1.7.10102': '1',
 '1.3.6.1.2.1.2.2.1.8.10101': '1', '1.3.6.1.2.1.2.2.1.8.10102': '2',
 '1.3.6.1.2.1.17.1.4.1.2.1': '10101', '1.3.6.1.2.1.17.1.4.1.2.2': '10102',
 '1.3.6.1.4.1.9.9.46.1.3.1.1.2.1.20': '1', '1.3.6.1.4.1.9.9.46.1.3.1.1.2.1.1002': '1',
 '1.3.6.1.2.1.17.4.3.1.2.0.27.17.1.2.3': '1',
 '1.3.6.1.2.1.4.22.1.2.5000.10.20.11.21': '00 1B 11 01 02 03',
 '1.3.6.1.4.1.9.9.23.1.2.1.1.6.10101.1': 'AP-TEST', '1.3.6.1.4.1.9.9.23.1.2.1.1.8.10101.1': 'AIR-AP2802I',
 '1.3.6.1.4.1.9.9.109.1.1.1.1.7.1': '12',
}
FAKE = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, sys
    fix = json.load(open(%r)); oid = sys.argv[-1].lstrip('.')
    if 'DOWN' in sys.argv: sys.stderr.write('Timeout: No Response from host\\n'); sys.exit(1)
    for k, v in sorted(fix.items()):
        if k == oid or k.startswith(oid + '.'): print('.' + k, v)
''')


class T(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp(); fx = os.path.join(d, 'fix.json'); json.dump(FIX, open(fx, 'w'))
        for tool in ('snmpget', 'snmpbulkwalk'):
            p = os.path.join(d, tool); open(p, 'w').write(FAKE % fx); os.chmod(p, 0o755)
        os.environ['PATH'] = d + os.pathsep + os.environ['PATH']

    def test_catalyst_parse(self):
        r = SnmpSource(dict(name='SW-TEST', host='1.2.3.4', community='x')).poll(1000)
        self.assertEqual(r['system']['ios'], '16.9.4'); self.assertEqual(r['system']['uptime_s'], 360000)
        self.assertEqual(sorted(i['name'] for i in r['ifs'].values()), ['Gi1/0/1', 'Gi1/0/2'])  # Vlan1 filtered
        self.assertEqual(r['ifs'][10101]['in_oct'], 123456789012)
        self.assertIn(('00:1b:11:01:02:03', 'Gi1/0/1', 20), r['macs'])
        self.assertEqual(r['arp']['00:1b:11:01:02:03'], '10.20.11.21')
        self.assertEqual(r['nbr']['Gi1/0/1'][0], 'AP-TEST'); self.assertEqual(r['metrics']['cpu_pct'], 12.0)

    def test_down_device_does_not_stop_others(self):
        store = Store(':memory:')
        good = dict(name='A', host='1.1.1.1', community='x'); bad = dict(name='B', host='2.2.2.2', community='x', walk_timeout=5)
        class Dead(SnmpSource):
            def _run(self, *a, **k): raise DeviceError('SNMP timeout on 2.2.2.2')
        p = Poller(store, [good, bad], {'A': SnmpSource(good), 'B': Dead(bad)}, 60)
        p.poll_all(1000); p.poll_all(1060)
        rows = {r['name']: r for r in store.q('SELECT * FROM switches')}
        self.assertIsNone(rows['A']['last_err']); self.assertIn('timeout', rows['B']['last_err'])
        self.assertTrue(store.q("SELECT 1 FROM samples WHERE sw='A'"))

unittest.main() if __name__ == '__main__' else None
