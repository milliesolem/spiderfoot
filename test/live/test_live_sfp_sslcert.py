import time
import unittest

from modules.sfp_sslcert import sfp_sslcert
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget

OPTS = {'_debug': False, '__logging': False, '_useragent': 'SpiderFoot', '_dnsserver': '', '_fetchtimeout': 20,
        '_socks1type': '', '_internettlds': '// ===BEGIN ICANN DOMAINS===\ncom\nnet\norg\n// ===END ICANN DOMAINS==='}


class TestLiveSslCert(unittest.TestCase):
    """sfp_sslcert fetches real certificates, sending SNI so shared hosts return the right one."""

    def scan(self, target, event_type, data, attempts=3):
        # badssl.com resets roughly one TLS handshake in six (seen 2026-11-29), so retry a failed connection
        for attempt in range(attempts):
            sf = SpiderFoot(OPTS)
            module = sfp_sslcert()
            module.opts = dict(module.opts)
            module.setup(sf, dict(OPTS, ssltimeout=20))
            module.setTarget(SpiderFootTarget(target, 'INTERNET_NAME'))
            events = []
            module.notifyListeners = events.append
            root = SpiderFootEvent('ROOT', target, '', None)
            module.handleEvent(SpiderFootEvent(event_type, data, 'sfp_test', root))
            if events:
                break
            time.sleep(2)
        return {e.eventType: [x.data for x in events if x.eventType == e.eventType] for e in events}

    def test_hostname_on_shared_hosting(self):
        # spiderfoot.net is on Vercel, which answers with "no-sni.vercel-infra.com" when no SNI is sent
        found = self.scan('spiderfoot.net', 'INTERNET_NAME', 'spiderfoot.net')
        self.assertEqual(['spiderfoot.net:443'], found['TCP_PORT_OPEN'])
        self.assertIn('CN=spiderfoot.net', found['SSL_CERTIFICATE_ISSUED'][0])
        self.assertNotIn('SSL_CERTIFICATE_MISMATCH', found)

    def test_ip_address(self):
        found = self.scan('spiderfoot.net', 'IP_ADDRESS', '1.1.1.1')
        self.assertEqual(['1.1.1.1:443'], found['TCP_PORT_OPEN'])
        self.assertIn('one.one.one.one', found['CO_HOSTED_SITE'])

    def test_expired_certificate(self):
        found = self.scan('badssl.com', 'INTERNET_NAME', 'expired.badssl.com')
        self.assertEqual(['2015-04-12 23:59:59'], found['SSL_CERTIFICATE_EXPIRED'])

    def test_tls_1_0_only_server(self):
        # The default Python 3.12 context refuses TLS 1.0; the module relaxes it to still read the certificate
        found = self.scan('badssl.com', 'LINKED_URL_INTERNAL', 'https://tls-v1-0.badssl.com:1010/')
        self.assertIn('SSL_CERTIFICATE_RAW', found)
        self.assertIn('badssl.com', found['INTERNET_NAME'])
