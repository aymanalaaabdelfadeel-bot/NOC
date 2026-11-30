import time, unittest
from store import Store

CFG = {'host': 'x'}
def data(inoct, outoct):
    return dict(system={}, ifs={1: dict(name='Gi1/0/1', alias='', speed_mbps=1000, admin=1, oper=1, in_oct=inoct, out_oct=outoct, in_err=0, out_err=0)},
                macs=[], arp={}, nbr={})

class T(unittest.TestCase):
    def test_bandwidth(self):
        s = Store(':memory:'); s.ingest('a', CFG, data(0, 0), 1000); s.ingest('a', CFG, data(7_500_000, 1_250_000), 1060)
        r = s.q("SELECT * FROM samples ORDER BY ts DESC LIMIT 1")[0]
        self.assertAlmostEqual(r['in_bps'], 1_000_000); self.assertAlmostEqual(r['out_bps'], 166666.67, 0)
        self.assertAlmostEqual(r['util'], 0.1, 2)
    def test_wrap(self):
        s = Store(':memory:'); top = 2**64 - 1000
        s.ingest('a', CFG, data(top, 0), 1000); s.ingest('a', CFG, data(6000, 0), 1060)
        self.assertAlmostEqual(s.q("SELECT in_bps FROM samples ORDER BY ts DESC LIMIT 1")[0][0], 7000 * 8 / 60)
unittest.main() if __name__ == '__main__' else None
