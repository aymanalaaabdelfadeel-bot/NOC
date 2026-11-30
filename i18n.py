"""Arabic-first UI. One interface: English page text is translated at render time.
Device names, IPs, MACs, models, port names and protocol names stay as they are."""
import re

AR = {
 'Devices': 'الأجهزة', 'Device': 'الجهاز', 'Type': 'النوع', 'Status': 'الحالة', 'Model': 'الموديل',
 'IOS': 'الإصدار', 'Uptime': 'مدة التشغيل', 'Ports up': 'المنافذ العاملة',
 'Sophos firewall': 'جدار حماية Sophos', 'Nexus core': 'الكور Nexus', 'Catalyst switch': 'سويتش Catalyst',
 'reachable': 'متصل', 'unreachable': 'لا يستجيب', 'up': 'يعمل', 'down': 'متوقف', 'disabled': 'معطّل',
 'DEMO MODE: all numbers are simulated sample data, nothing is read from your network.':
   'وضع تجريبي: كل الأرقام بيانات محاكاة، ولا يتم قراءة أي شيء من شبكتك.',
 'read-only prototype': 'نموذج أولي للقراءة فقط',
 'software version': 'إصدار النظام', 'uptime': 'مدة التشغيل', 'ports up': 'منافذ تعمل',
 'traffic in now': 'الوارد الآن', 'traffic out now': 'الصادر الآن',
 'devices seen (MAC table)': 'أجهزة متصلة (جدول MAC)', 'CPU (1 min)': 'المعالج (دقيقة)',
 'memory used': 'الذاكرة المستخدمة', 'disk used': 'القرص المستخدم', 'live users (captive portal)': 'مستخدمون متصلون الآن',
 'Total traffic, last 6 hours': 'إجمالي الترافيك، آخر 6 ساعات',
 'in (to switch)': 'وارد (إلى الجهاز)', 'out (from switch)': 'صادر (من الجهاز)', 'in': 'وارد', 'out': 'صادر',
 'Ports': 'المنافذ', 'Port': 'المنفذ', 'Name': 'الاسم', 'Speed': 'السرعة', 'Utilisation': 'الاستخدام',
 'In / Out': 'وارد / صادر', 'Last hour': 'آخر ساعة', 'Connected device': 'الجهاز المتصل', 'Override name': 'تغيير الاسم',
 'override name': 'اكتب اسمًا بدلاً من التلقائي', 'clear to use auto name': 'امسح للرجوع للاسم التلقائي', 'Save': 'حفظ',
 'nothing learned': 'لم يتم التعرف على شيء', 'Not identified': 'غير معروف',
 'formatted report': 'التقرير المنسق', 'CSV': 'CSV', 'Back to dashboard': 'الرجوع للوحة',
 'set by you': 'من تسميتك', 'auto: CDP/LLDP': 'تلقائي: CDP/LLDP', 'auto: MAC/ARP': 'تلقائي: MAC/ARP',
 'Names default to the connected device. Your override is stored in NOC only; nothing is written to the switch.':
   'الاسم الافتراضي هو اسم الجهاز المتصل. الاسم الذي تكتبه يُحفظ في NOC فقط، ولا يتم الكتابة على السويتش.',
 'peak in': 'أعلى وارد', 'peak out': 'أعلى صادر', 'average utilisation': 'متوسط الاستخدام',
 'Bandwidth, last 6 hours': 'عرض النطاق، آخر 6 ساعات', 'Utilisation, last 6 hours': 'نسبة الاستخدام، آخر 6 ساعات',
 'Devices on this port': 'الأجهزة على هذا المنفذ', 'IP': 'IP', 'MAC': 'MAC', 'none': 'لا يوجد', 'on': 'على',
 'Port inventory': 'جرد المنافذ', 'Neighbor': 'الجار', 'Avg in / out': 'متوسط وارد / صادر',
 'Peak in / out': 'أعلى وارد / صادر', 'Peak util': 'أعلى استخدام', 'Errors': 'الأخطاء',
 'ports with errors': 'منافذ بها أخطاء', 'busiest port (peak)': 'أكثر منفذ ازدحامًا', 'devices seen': 'أجهزة ظاهرة',
 'No data yet': 'لا توجد بيانات بعد', 'Light': 'EN', 'Switch report': 'تقرير السويتش',
 'use Print / Save as PDF in your browser.': 'للطباعة أو الحفظ PDF استخدم أمر الطباعة في المتصفح.',
}
RULES = [
 (re.compile(r'^\+?(\d+) more devices$'), lambda m: '%s أجهزة أخرى' % m.group(1)),
 (re.compile(r'^\+(\d+) more devices$'), lambda m: '+%s أجهزة أخرى' % m.group(1)),
 (re.compile(r'^(.*) \+(\d+) more$'), lambda m: '%s +%s أخرى' % (m.group(1), m.group(2))),
 (re.compile(r'^(.*) \(MAC only\)$'), lambda m: '%s (MAC فقط)' % m.group(1)),
 (re.compile(r'^(\d+) devices \(MAC only\)$'), lambda m: '%s أجهزة (MAC فقط)' % m.group(1)),
 (re.compile(r'^Switch report: (.*)$'), lambda m: 'تقرير السويتش: ' + m.group(1)),
 (re.compile(r'^Report (.*)$'), lambda m: 'تقرير ' + m.group(1)),
 (re.compile(r'^Generated (.*?) (?:·|&middot;) period: last 24 hours (?:·|&middot;) (.*?) (?:·|&middot;) IOS (.*?) (?:·|&middot;) uptime (\d+)d (\d+)h$'),
  lambda m: 'أُنشئ %s · الفترة: آخر 24 ساعة · %s · الإصدار %s · مدة التشغيل %s يوم %s ساعة' % m.groups()),
 (re.compile(r'^(\d+)d (\d+)h$'), lambda m: '%s يوم %s ساعة' % m.groups()),
 (re.compile(r'^VLAN (\d+)$'), lambda m: 'VLAN %s' % m.group(1)),
]
TEXT = re.compile(r'>([^<>]+)<')
ATTR = re.compile(r'(placeholder|title)="([^"]*)"')


def tr(s):
    core = s.strip()
    if not core:
        return s
    if core in AR:
        out = AR[core]
    else:
        out = None
        for rx, f in RULES:
            m = rx.match(core)
            if m:
                out = f(m); break
        if out is None:
            return s
    lead = s[:len(s) - len(s.lstrip())]
    trail = s[len(s.rstrip()):]
    return lead + out + trail


def localize(html, lang, path='/'):
    toggle = '<a class=lang href="?lang=%s">%s</a>' % (('en', 'English') if lang == 'ar' else ('ar', 'العربية'))
    html = html.replace('<!--LANG-->', toggle)
    if lang != 'ar':
        return html.replace('<!doctype html>', '<!doctype html><html lang="en" dir="ltr">', 1)
    html = TEXT.sub(lambda m: '>' + tr(m.group(1)) + '<', html)
    html = ATTR.sub(lambda m: '%s="%s"' % (m.group(1), tr(m.group(2))), html)
    return html.replace('<!doctype html>', '<!doctype html><html lang="ar" dir="rtl">', 1)
