"""Data sources: SnmpSource (real switch, read-only) and SimSource (sample data)."""
import atexit, math, os, random, re, shutil, subprocess, tempfile, time

PHYS = re.compile(r'^(Gi|Te|Fa|Twe|Fo|Eth|Po)\d', re.I)
FW_PHYS = re.compile(r'^(Port|eth|LAG|bridge|wan|lan)', re.I)

# ---------------------------------------------------------------- real SNMP
O = dict(
    sysDescr='1.3.6.1.2.1.1.1.0', sysName='1.3.6.1.2.1.1.5.0', sysUpTime='1.3.6.1.2.1.1.3.0',
    ifName='1.3.6.1.2.1.31.1.1.1.1', ifAlias='1.3.6.1.2.1.31.1.1.1.18',
    ifHighSpeed='1.3.6.1.2.1.31.1.1.1.15', ifHCIn='1.3.6.1.2.1.31.1.1.1.6',
    ifHCOut='1.3.6.1.2.1.31.1.1.1.10', ifAdmin='1.3.6.1.2.1.2.2.1.7',
    ifOper='1.3.6.1.2.1.2.2.1.8', ifInErr='1.3.6.1.2.1.2.2.1.14', ifOutErr='1.3.6.1.2.1.2.2.1.20',
    bridgePort='1.3.6.1.2.1.17.1.4.1.2', qFdbPort='1.3.6.1.2.1.17.7.1.2.2.1.2',
    dot1dFdbPort='1.3.6.1.2.1.17.4.3.1.2', arpMac='1.3.6.1.2.1.4.22.1.2',
    lldpName='1.0.8802.1.1.2.1.4.1.1.9', lldpPortDesc='1.0.8802.1.1.2.1.4.1.1.8',
    cdpId='1.3.6.1.4.1.9.9.23.1.2.1.1.6', cdpPlat='1.3.6.1.4.1.9.9.23.1.2.1.1.8',
    vtpVlan='1.3.6.1.4.1.9.9.46.1.3.1.1.2',
    cpu1min='1.3.6.1.4.1.9.9.109.1.1.1.1.7',          # CISCO-PROCESS-MIB cpmCPUTotal1minRev (3850 and Nexus)
    sfName='1.3.6.1.4.1.2604.5.1.1.1.0', sfFw='1.3.6.1.4.1.2604.5.1.1.3.0',  # SFOS-FIREWALL-MIB (Sophos)
    sfUp='1.3.6.1.4.1.2604.5.1.2.2.0', sfLive='1.3.6.1.4.1.2604.5.1.2.6.0',
    sfDisk='1.3.6.1.4.1.2604.5.1.2.4.2.0', sfMem='1.3.6.1.4.1.2604.5.1.2.5.2.0')


class DeviceError(Exception):
    pass


class SnmpSource:
    """Uses the net-snmp command line tools (snmpget / snmpbulkwalk). Read-only: only GET/WALK are used.
    Supports v2c and v3 (authPriv / authNoPriv)."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.host = cfg['host']
        self.kind = cfg.get('kind', 'switch')  # switch | nexus | firewall
        self._confs = {}

    def _auth(self, community_suffix=''):
        """Non-secret options only. Secrets (community, auth/priv passphrases) never go on argv, where `ps` shows
        them to every local user; they are written to a private snmp.conf (see _conf_dir)."""
        c = self.cfg
        if c.get('version', '2c') == '3':
            a = ['-v3', '-l', c.get('level', 'authPriv'), '-u', c['user']]
            if c.get('level', 'authPriv') != 'noAuthNoPriv':
                a += ['-a', c.get('auth_proto', 'SHA')]
            if c.get('level', 'authPriv') == 'authPriv':
                a += ['-x', c.get('priv_proto', 'AES')]
            if community_suffix:  # per-VLAN context
                a += ['-n', 'vlan-' + community_suffix.lstrip('@')]
            return a
        return ['-v2c']

    def _conf_dir(self, suffix=''):
        """Directory (mode 0700) holding a 0600 snmp.conf with this device's secrets, used via SNMPCONFPATH."""
        d = self._confs.get(suffix)
        if d:
            return d
        c = self.cfg
        if c.get('version', '2c') == '3':
            sec = {'defAuthPassphrase': c.get('auth_pass', ''), 'defPrivPassphrase': c.get('priv_pass', '')}
        else:
            sec = {'defCommunity': c['community'] + suffix}
        for k, v in sec.items():
            if any(ch in v for ch in '\r\n\0'):
                raise DeviceError('%s contains a line break; refusing to write it to the SNMP config' % k)
        d = tempfile.mkdtemp(prefix='noc-snmp-')  # mkdtemp creates it 0700
        atexit.register(shutil.rmtree, d, True)
        fd = os.open(os.path.join(d, 'snmp.conf'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(''.join('%s %s\n' % (k, v) for k, v in sec.items() if v))
        self._confs[suffix] = d
        return d

    def _run(self, tool, oid, suffix='', extra=()):
        cmd = [tool, '-On', '-Oq', '-t', '3', '-r', '1', *extra, *self._auth(suffix), self.host, oid]
        env = dict(os.environ, SNMPCONFPATH=self._conf_dir(suffix))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=self.cfg.get('walk_timeout', 60))
        except FileNotFoundError:
            raise DeviceError('net-snmp tools not installed (snmpget/snmpbulkwalk); install the "snmp" package')
        except subprocess.TimeoutExpired:
            raise DeviceError('SNMP timeout on %s (%s)' % (self.host, oid))
        if r.returncode != 0 and not r.stdout.strip():
            raise DeviceError((r.stderr.strip().splitlines() or ['snmp error'])[-1][:200])
        out = {}
        for line in r.stdout.splitlines():
            if ' ' not in line:
                continue
            k, v = line.split(' ', 1)
            out[k.lstrip('.')] = v.strip().strip('"')
        return out

    def get(self, oid):
        return next(iter(self._run('snmpget', oid).values()), '')

    def walk(self, oid, suffix='', extra=()):
        res = self._run('snmpbulkwalk', oid, suffix, extra)
        base = oid + '.'
        return {k[len(base):]: v for k, v in res.items() if k.startswith(base)}

    @staticmethod
    def _mac(v):
        h = re.findall(r'[0-9A-Fa-f]{1,2}', v)
        return ':'.join(x.zfill(2) for x in h).lower() if len(h) == 6 else v.lower()

    # ---- parts of a poll. The interface part is required; the rest may fail without losing the device.
    def _system(self):
        descr = self.get(O['sysDescr'])
        if not descr:
            raise DeviceError('no SNMP answer from %s (check IP, credentials, SNMP ACL)' % self.host)
        m = re.search(r'Version ([\w\.\(\)]+)', descr)
        up = self.get(O['sysUpTime'])
        mu = re.match(r'\(?(\d+)\)?', up or '')
        return dict(name=self.get(O['sysName']), descr=descr, ios=m.group(1) if m else '',
                    uptime_s=int(mu.group(1)) // 100 if mu else 0)

    def _interfaces(self):
        w = self.walk
        names = w(O['ifName'])
        if not names:
            raise DeviceError('device answered but returned no interfaces (IF-MIB view blocked?)')
        alias, spd = w(O['ifAlias']), w(O['ifHighSpeed'])
        ain, aout, adm, opr = w(O['ifHCIn']), w(O['ifHCOut']), w(O['ifAdmin']), w(O['ifOper'])
        ein, eout = w(O['ifInErr']), w(O['ifOutErr'])
        keep = FW_PHYS if self.kind == 'firewall' else PHYS
        ifs = {}
        for idx, nm in names.items():
            if not keep.match(nm):
                continue
            num = lambda d: int(re.sub(r'\D.*', '', d.get(idx, '0')) or 0)
            ifs[int(idx)] = dict(name=nm, alias=alias.get(idx, ''), speed_mbps=num(spd), admin=num(adm) or 1,
                                 oper=num(opr) or 2, in_oct=num(ain), out_oct=num(aout),
                                 in_err=num(ein), out_err=num(eout))
        return ifs

    def _macs(self, ifs):
        """MAC table -> (mac, port name, vlan).
        Nexus: Q-BRIDGE (one table, index vlan.mac). Catalyst: per-VLAN BRIDGE-MIB (community@vlan or v3 context),
        falling back to Q-BRIDGE, then to the plain BRIDGE-MIB table."""
        bport = {k: int(v) for k, v in self.walk(O['bridgePort']).items() if v.isdigit()}
        def port_of(bp):
            ix = bport.get(str(bp), 0)
            return ifs[ix]['name'] if ix in ifs else None
        def q():
            out = []
            for k, v in self.walk(O['qFdbPort']).items():
                p = k.split('.')
                if len(p) != 7 or not v.isdigit():
                    continue
                name = port_of(int(v))
                if name:
                    out.append((':'.join('%02x' % int(x) for x in p[1:]), name, int(p[0])))
            return out
        def plain(suffix=''):
            out = []
            for k, v in self.walk(O['dot1dFdbPort'], suffix).items():
                p = k.split('.')
                if len(p) != 6 or not v.isdigit():
                    continue
                name = port_of(int(v))
                if name:
                    out.append((':'.join('%02x' % int(x) for x in p), name, suffix.lstrip('@') or '0'))
            return out
        if self.kind == 'nexus':
            return q() or plain()
        res = []
        try:
            vlans = sorted({int(k.split('.')[-1]) for k in self.walk(O['vtpVlan'])}) or [1]
        except DeviceError:
            vlans = [1]
        for vl in vlans:
            if 1002 <= vl <= 1005:
                continue
            try:
                for mac, name, _ in plain('@%d' % vl):
                    res.append((mac, name, vl))
            except DeviceError:
                continue  # one VLAN context failing must not lose the others
        return res or q() or plain()

    def _arp(self):
        return {self._mac(v): '.'.join(k.split('.')[-4:]) for k, v in self.walk(O['arpMac']).items()}

    def _neighbors(self, ifs):
        w, bport, nbr = self.walk, {k: int(v) for k, v in self.walk(O['bridgePort']).items() if v.isdigit()}, {}
        try:
            plat = w(O['cdpPlat'])
            for k, v in w(O['cdpId']).items():
                ix = int(k.split('.')[0])
                if ix in ifs:
                    nbr[ifs[ix]['name']] = (v, plat.get(k, ''), 'CDP')
        except DeviceError:
            pass
        for k, v in w(O['lldpName']).items():
            lp = int(k.split('.')[1])
            ix = bport.get(str(lp), lp)
            if ix in ifs and ifs[ix]['name'] not in nbr:
                nbr[ifs[ix]['name']] = (v, '', 'LLDP')
        return nbr

    def poll(self, now):
        system, ifs, warn, metrics = self._system(), self._interfaces(), [], {}
        def optional(label, fn, default):
            try:
                return fn()
            except Exception as e:
                warn.append('%s: %s' % (label, e))
                return default
        if self.kind == 'firewall':
            g = lambda k: self.get(O[k])
            def fw():
                system.update(name=g('sfName') or system['name'], ios='SFOS ' + g('sfFw'), model='Sophos XG 3100')
                for key, o in (('mem_pct', 'sfMem'), ('disk_pct', 'sfDisk'), ('live_users', 'sfLive')):
                    v = re.sub(r'\D.*', '', g(o) or '')
                    if v:
                        metrics[key] = float(v)
            optional('sophos health', fw, None)
            return dict(system=system, ifs=ifs, macs=[], arp={}, nbr={}, metrics=metrics, warnings=warn)
        cpu = optional('cpu', lambda: [int(v) for v in self.walk(O['cpu1min']).values() if v.isdigit()], [])
        if cpu:
            metrics['cpu_pct'] = float(max(cpu))
        macs = optional('mac table', lambda: self._macs(ifs), [])
        arp = optional('arp', self._arp, {})
        nbr = optional('cdp/lldp', lambda: self._neighbors(ifs), {})
        return dict(system=system, ifs=ifs, macs=macs, arp=arp, nbr=nbr, metrics=metrics, warnings=warn)


# ------------------------------------------------------------------ sample
SERVERS = ['SRV-PACS', 'SRV-FILESHARE-NILEHOPE', 'SRV-DC01', 'SRV-VEEAM', 'SRV-HIS-DB', 'SRV-HYPERV-01']
USERDEV = ['PACS-Server', 'RIS-Workstation', 'CCU-Nurse-PC', 'CCU-Bedside-PC', 'Lab-Analyzer', 'Printer-HP-ICU',
           'AP-Floor3-A', 'AP-Floor3-B', 'IPPhone-3001', 'IPPhone-3002', 'Reception-PC', 'Pharmacy-PC',
           'CT-Console', 'Xray-DR-Room1', 'Camera-Corridor-3', 'Fingerprint-FaceID2']


class SimSource:
    """Pretends to be a Catalyst 3850, a Nexus core or a Sophos XG so NOC can be shown without a network."""
    def __init__(self, cfg):
        self.cfg, self.kind = cfg, cfg.get('kind', 'switch')
        r = self.r = random.Random(cfg['name'])
        self.t0 = time.time() - 86400 * (41 if self.kind == 'switch' else 120)
        self.ports, self.dev, self.nbr, self.cnt = {}, {}, {}, {}
        mac = lambda i: '00:1b:%02x:%02x:%02x:%02x' % (r.randint(0, 255), r.randint(0, 255), 0x10 + i, r.randint(0, 255))
        def add(i, name, up, speed, base, alias='', disabled=False, err=False):
            self.ports[i] = dict(name=name, up=up, speed=speed, base=base * r.uniform(.3, 1.3), alias=alias,
                                 disabled=disabled, err=err, phase=r.uniform(0, 6.28))
            self.cnt[i] = [r.randint(10**11, 10**12), r.randint(10**10, 10**11), 0, 0]
        if self.kind == 'switch':
            for i in range(1, 23):
                add(i, 'Gi1/0/%d' % i, i <= 17 or i in (19, 21), 1000, 1.2e7, disabled=(i == 20), err=(i == 5))
            add(23, 'Te1/1/1', True, 10000, 6e7, 'to-core-nexus'); add(24, 'Te1/1/2', False, 10000, 0)
            for i in range(1, 17):
                self.dev[i] = [(mac(i), '10.20.%d.%d' % (10 + i % 4, 20 + i), USERDEV[(i - 1) % len(USERDEV)])]
            self.dev[19] = [(mac(19), '10.20.14.%d' % (30 + j), 'Floor3-Desktop-%d' % j) for j in range(1, 6)]
            self.dev[17] = [(mac(17), '10.20.10.9', 'Mini-Switch-Ward3')]
            self.dev[21] = [(mac(21), '10.20.12.200', 'Printer-Xerox-Corridor')]
            self.nbr = {'Te1/1/1': ('NEXUS-CORE-01', 'N9K-C93180YC-FX', 'CDP'), 'Gi1/0/7': ('AP-Floor3-A', 'AIR-AP2802I', 'CDP'),
                        'Gi1/0/8': ('AP-Floor3-B', 'AIR-AP2802I', 'CDP'), 'Gi1/0/9': ('SEP00AABB3001', 'Cisco IP Phone 8845', 'LLDP')}
            self.model, self.ios, self.os = 'WS-C3850-24XU', '16.9.4', 'Cisco IOS Software [Fuji], Catalyst L3 Switch Software, Version 16.9.4'
        elif self.kind == 'nexus':
            for i in range(1, 17):
                add(i, 'Eth1/%d' % i, i <= 11, 10000, 8e7 if i <= 6 else 1.5e8)
            for i, n in enumerate(SERVERS, 1):
                self.dev[i] = [(mac(i), '10.10.1.%d' % (10 + i), n)]
            for i, n in zip(range(7, 11), ['SW-3850-ICU-01', 'SW-3850-LAB-02', 'SW-3850-OPD-03', 'SW-3850-RAD-04']):
                self.nbr['Eth1/%d' % i] = (n, 'WS-C3850-24XU', 'CDP'); self.ports[i]['alias'] = 'to-' + n
            self.nbr['Eth1/11'] = ('XG3100-FW', 'Sophos XG 3100', 'LLDP'); self.ports[11]['alias'] = 'to-firewall'
            self.model, self.ios, self.os = 'N9K-C93180YC-FX', '9.3(8)', 'Cisco Nexus Operating System (NX-OS) Software, Version 9.3(8)'
        else:  # firewall
            add(1, 'Port1', True, 1000, 2.2e7, 'LAN-to-core'); add(2, 'Port2', True, 1000, 1.0e7, 'WAN-ISP1')
            add(3, 'Port3', True, 1000, 2e6, 'WAN-ISP2'); add(4, 'Port4', True, 1000, 3e6, 'DMZ')
            add(5, 'Port5', False, 1000, 0); add(6, 'Port6', False, 1000, 0)
            self.nbr = {'Port1': ('NEXUS-CORE-01', 'N9K-C93180YC-FX', 'LLDP')}
            self.model, self.ios, self.os = 'Sophos XG 3100', 'SFOS 19.5.3 MR-3', 'Sophos Firewall XG 3100'
        self._last = None

    def _rate(self, p, now):
        if not p['up']:
            return 0.0, 0.0
        h = (now % 86400) / 3600.0
        day = 0.55 + 0.45 * math.sin((h - 9) / 24 * 6.2832 + p['phase'] * .05)
        burst = 1 + (2.5 if int(now // 60 + p['phase'] * 10) % 17 == 0 else 0)
        out = p['base'] * day * burst * (0.8 + 0.4 * self.r.random())
        cap = p['speed'] * 1e6 / 8
        return min(out, cap * .95), min(out * 0.35 * (0.8 + 0.4 * self.r.random()), cap)

    def poll(self, now):
        dt = 60 if self._last is None else max(1, now - self._last)
        self._last = now
        ifs = {}
        for i, p in self.ports.items():
            rin, rout = self._rate(p, now)
            c = self.cnt[i]
            c[0] += int(rin * dt); c[1] += int(rout * dt)
            if p['err'] and p['up'] and self.r.random() < .3:
                c[2] += self.r.randint(1, 40)
            ifs[i] = dict(name=p['name'], alias=p['alias'], speed_mbps=p['speed'], admin=2 if p['disabled'] else 1,
                          oper=1 if p['up'] else 2, in_oct=c[0], out_oct=c[1], in_err=c[2], out_err=c[3])
        macs, arp, hn = [], {}, {}
        for i, lst in self.dev.items():
            for m, ip, h in lst:
                macs.append((m, self.ports[i]['name'], 20 + i % 4)); arp[m] = ip; hn[m] = h
        h = (now % 86400) / 3600.0
        load = 0.5 + 0.5 * math.sin((h - 9) / 24 * 6.2832)
        metrics = {}
        if self.kind == 'firewall':
            metrics = dict(live_users=round(180 + 320 * load + self.r.randint(0, 20)), mem_pct=round(58 + 6 * load + self.r.random(), 1), disk_pct=34.0)
        else:
            metrics = dict(cpu_pct=round(6 + 14 * load + self.r.random() * 4))
        system = dict(name=self.cfg['name'], descr=self.os, ios=self.ios, model=self.model, uptime_s=int(now - self.t0))
        return dict(system=system, ifs=ifs, macs=macs, arp=arp, nbr=self.nbr, hostnames=hn, metrics=metrics)
