"""Sophos Firewall XML API client (read-only use: <Get> only).
Needs: API access enabled (Administration > Device access / API) and the NOC server IP allowed, an admin user,
HTTPS on port 4444 (default). Verified request shape from Sophos docs: POST form field `reqxml` to
https://<fw>:4444/webconsole/APIController with <Request><Login>...</Login><Get><Tag/></Get></Request>.
NOT yet run against a real firewall. The live concurrent-connection count is not exposed by SNMP; which Get tag (if any)
returns it must be found on the real device with `python3 sophos_api.py probe ...`, then wired into poll metrics."""
import ssl, sys, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


class SophosApi:
    def __init__(self, host, user, password, port=4444, verify_tls=False, timeout=15):
        self.url = 'https://%s:%d/webconsole/APIController' % (host, port)
        self.user, self.password, self.timeout = user, password, timeout
        self.ctx = ssl.create_default_context()
        if not verify_tls:  # appliances ship with a self-signed certificate
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def get(self, tag):
        if not tag.isalnum():
            raise ValueError('bad tag')
        xml = '<Request><Login><Username>%s</Username><Password>%s</Password></Login><Get><%s/></Get></Request>' % (
            escape(self.user), escape(self.password), tag)
        data = urllib.parse.urlencode({'reqxml': xml}).encode()
        with urllib.request.urlopen(urllib.request.Request(self.url, data), timeout=self.timeout, context=self.ctx) as r:
            root = ET.fromstring(r.read())
        status = root.find('./Login/status')
        if status is not None and 'success' not in (status.text or '').lower():
            raise PermissionError('Sophos API login failed: %s' % status.text)
        return root


if __name__ == '__main__':  # python3 sophos_api.py probe HOST USER PASSWORD_FILE TAG [TAG...]
    if len(sys.argv) < 6 or sys.argv[1] != 'probe':
        sys.exit(__doc__)
    api = SophosApi(sys.argv[2], sys.argv[3], open(sys.argv[4]).read().strip())
    for t in sys.argv[5:]:
        try:
            print(t, '->', ET.tostring(api.get(t), encoding='unicode')[:600])
        except Exception as e:
            print(t, 'ERROR', e)
