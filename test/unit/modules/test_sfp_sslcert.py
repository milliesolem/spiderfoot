# Fixtures (test/unit/modules/fixtures/sfp_sslcert/), captured on 2026-11-29 with
# "openssl s_client -connect <host>:443 -servername <host> | openssl x509":
#   spiderfoot.net.pem         Let's Encrypt certificate served for spiderfoot.net (SAN spiderfoot.net). Without
#                              SNI the same server answers with a "no-sni.vercel-infra.com" certificate instead,
#                              which is why the module now sends the hostname.
#   wrong.host.badssl.com.pem  *.badssl.com / badssl.com, the certificate behind wrong.host.badssl.com
#   expired.badssl.com.pem     the long-expired (2015-04-12) *.badssl.com certificate of expired.badssl.com
#   public_suffix_list.dat     the com/net/org entries of the public suffix list
# The TLS connection itself is replaced by a fake that hands back these certificates, and the clock is
# pinned so expiry checks do not drift.
import ssl
import unittest
from unittest.mock import MagicMock, patch

from modules.sfp_sslcert import sfp_sslcert
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

# 2026-12-01T00:00:00Z: spiderfoot.net's certificate has ~57 days left, *.badssl.com's ~28
NOW = 1796083200


def der(name):
    return ssl.PEM_cert_to_DER_cert(fixture_text(f'sfp_sslcert/{name}.pem'))


class FakeTLS:
    """Stands in for a TLS connection: records how the module set it up."""

    def __init__(self, certs, error=None):
        self.certs = certs
        self.error = error
        self.connects = []
        self.contexts = []
        self.handshakes = []

    def safeSocket(self, host, port, timeout):
        self.connects.append((host, port, timeout))
        if isinstance(self.error, OSError) and not isinstance(self.error, ssl.SSLError):
            raise self.error
        sock = MagicMock(name=f'socket {host}:{port}')
        sock.host = host
        return sock

    def context(self, protocol):
        fake = self

        class Context:
            check_hostname = True
            verify_mode = ssl.CERT_REQUIRED
            minimum_version = ssl.TLSVersion.TLSv1_2
            ciphers = None

            def set_ciphers(self, ciphers):
                self.ciphers = ciphers

            def wrap_socket(self, sock, server_hostname=None):
                fake.handshakes.append(server_hostname)
                if isinstance(fake.error, ssl.SSLError):
                    raise fake.error
                tls = MagicMock()
                tls.__enter__.return_value = tls
                tls.getpeercert.side_effect = lambda binary_form=False: fake.certs[sock.host]
                return tls

        ctx = Context()
        self.contexts.append((protocol, ctx))
        return ctx


class TestModuleSslCert(unittest.TestCase):

    def test_opts(self):
        module = sfp_sslcert()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_sslcert()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_sslcert()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_sslcert()
        self.assertIsInstance(module.producedEvents(), list)

    def run_with(self, target, events, certs, error=None, **opts):
        """Feed events to the module with TLS faked; return (harness, fake)."""
        options = dict(self.default_options, _internettlds=fixture_text('sfp_sslcert/public_suffix_list.dat'), **opts)
        h = ModuleHarness(sfp_sslcert, self.default_options, opts=options, target_value=target)
        fake = FakeTLS(certs, error)
        h.sf.safeSocket = fake.safeSocket
        with patch('modules.sfp_sslcert.ssl.SSLContext', side_effect=fake.context), \
                patch('sflib.time.time', return_value=NOW):
            for event_type, data in events:
                h.run(event_type, data)
        h.close()
        return h, fake

    def test_handleEvent_hostname_certificate(self):
        # No DNS answer is registered, so with 'verify' on the SAN comes out unresolved
        h, fake = self.run_with('spiderfoot.net', [('INTERNET_NAME', 'spiderfoot.net')],
                                {'spiderfoot.net': der('spiderfoot.net')})

        self.assertEqual(['TCP_PORT_OPEN', 'SSL_CERTIFICATE_RAW', 'SSL_CERTIFICATE_ISSUED', 'SSL_CERTIFICATE_ISSUER',
                          'INTERNET_NAME_UNRESOLVED', 'DOMAIN_NAME'], [e.eventType for e in h.emitted()])
        self.assertEqual(['spiderfoot.net:443'], h.data('TCP_PORT_OPEN'))
        # RFC 4514 names from sflib.parseCert, most specific attribute first
        self.assertEqual(['CN=spiderfoot.net'], h.data('SSL_CERTIFICATE_ISSUED'))
        self.assertEqual(["CN=YR2,O=Let's Encrypt,C=US"], h.data('SSL_CERTIFICATE_ISSUER'))
        self.assertIn('Not After : Jan 27 11:58:17 2027 GMT', h.data('SSL_CERTIFICATE_RAW')[0])
        self.assertIn('DNS:spiderfoot.net', h.data('SSL_CERTIFICATE_RAW')[0])
        self.assertEqual(['spiderfoot.net'], h.data('DOMAIN_NAME'))
        self.assertTrue(all(e.sourceEvent.eventType == 'INTERNET_NAME' for e in h.emitted()))

        # The hostname goes out as SNI, the certificate is fetched without validation
        self.assertEqual([('spiderfoot.net', 443, 10)], fake.connects)
        self.assertEqual(['spiderfoot.net'], fake.handshakes)
        protocol, ctx = fake.contexts[0]
        self.assertEqual(ssl.PROTOCOL_TLS_CLIENT, protocol)
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(ssl.CERT_NONE, ctx.verify_mode)
        # TLS 1.0/1.1-only servers are still examined
        self.assertEqual(ssl.TLSVersion.MINIMUM_SUPPORTED, ctx.minimum_version)
        self.assertEqual('ALL:@SECLEVEL=0', ctx.ciphers)

    def test_getPeerCertificate_real_context_accepts_legacy_protocols(self):
        # No connection is made: wrap_socket is faked, but the SSLContext is the real one
        options = dict(self.default_options, _internettlds=fixture_text('sfp_sslcert/public_suffix_list.dat'))
        with ModuleHarness(sfp_sslcert, self.default_options, opts=options) as h:
            h.sf.safeSocket = MagicMock(return_value=MagicMock())
            seen = []

            def wrap_socket(ctx, sock, server_hostname=None, **kwargs):
                seen.append((ctx.minimum_version, ctx.verify_mode, ctx.check_hostname, server_hostname))
                tls = MagicMock()
                tls.__enter__.return_value = tls
                tls.getpeercert.return_value = der('spiderfoot.net')
                return tls

            with patch.object(ssl.SSLContext, 'wrap_socket', wrap_socket):
                self.assertEqual(der('spiderfoot.net'), h.module.getPeerCertificate('spiderfoot.net', 443))

            self.assertEqual([(ssl.TLSVersion.MINIMUM_SUPPORTED, ssl.CERT_NONE, False, 'spiderfoot.net')], seen)
            h.sf.safeSocket.return_value.close.assert_called_once_with()

    def test_handleEvent_resolvable_san_is_an_internet_name(self):
        options = dict(self.default_options, _internettlds=fixture_text('sfp_sslcert/public_suffix_list.dat'))
        with ModuleHarness(sfp_sslcert, self.default_options, opts=options, target_value='spiderfoot.net') as h:
            fake = FakeTLS({'spiderfoot.net': der('spiderfoot.net')})
            h.sf.safeSocket = fake.safeSocket
            h.dns_answer('A', 'spiderfoot.net', ['216.150.1.1'])
            with patch('modules.sfp_sslcert.ssl.SSLContext', side_effect=fake.context), \
                    patch('sflib.time.time', return_value=NOW):
                h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(['spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('SSL_CERTIFICATE_MISMATCH'))
            self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRING'))

    def test_handleEvent_ip_address_certificate_is_co_hosted_and_expiring(self):
        h, fake = self.run_with('spiderfoot.net', [('IP_ADDRESS', '192.0.2.10')],
                                {'192.0.2.10': der('wrong.host.badssl.com')})

        self.assertEqual(['192.0.2.10:443'], h.data('TCP_PORT_OPEN'))
        # *.badssl.com and badssl.com are one name
        self.assertEqual(['badssl.com'], h.data('CO_HOSTED_SITE'))
        self.assertEqual(['badssl.com'], h.data('CO_HOSTED_SITE_DOMAIN'))
        # A certificate never names the IP it was fetched from, so no mismatch for IPs
        self.assertEqual([], h.data('SSL_CERTIFICATE_MISMATCH'))
        self.assertEqual(['2026-12-28 20:02:55'], h.data('SSL_CERTIFICATE_EXPIRING'))
        self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRED'))
        # No SNI for an IP address
        self.assertEqual([None], fake.handshakes)

    def test_handleEvent_certificate_for_another_host_is_a_mismatch(self):
        h, fake = self.run_with('badssl.com', [('INTERNET_NAME', 'wrong.host.badssl.com')],
                                {'wrong.host.badssl.com': der('wrong.host.badssl.com')}, verify=False)

        self.assertEqual(['*.badssl.com, badssl.com'], h.data('SSL_CERTIFICATE_MISMATCH'))
        self.assertEqual(['badssl.com'], h.data('INTERNET_NAME'))
        self.assertEqual(['badssl.com'], h.data('DOMAIN_NAME'))
        self.assertEqual([], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_expired_certificate_on_linked_url(self):
        h, fake = self.run_with('badssl.com', [('LINKED_URL_INTERNAL', 'https://expired.badssl.com/index.html')],
                                {'expired.badssl.com': der('expired.badssl.com')}, verify=False)

        self.assertEqual(['2015-04-12 23:59:59'], h.data('SSL_CERTIFICATE_EXPIRED'))
        self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRING'))
        self.assertEqual([], h.data('SSL_CERTIFICATE_MISMATCH'))
        # Only hostnames and IPs give a TCP_PORT_OPEN, not URLs
        self.assertEqual([], h.data('TCP_PORT_OPEN'))
        self.assertIn('COMODO RSA Domain Validation Secure Server CA', h.data('SSL_CERTIFICATE_ISSUER')[0])
        self.assertEqual([('expired.badssl.com', 443, 10)], fake.connects)

    def test_handleEvent_linked_url_ports_and_dedup(self):
        certs = {'spiderfoot.net': der('spiderfoot.net')}
        h, fake = self.run_with('spiderfoot.net', [
            ('LINKED_URL_INTERNAL', 'https://spiderfoot.net:8443/admin'),
            ('LINKED_URL_INTERNAL', 'https://spiderfoot.net:8443/other'),
            # an explicit port on http:// is a plain HTTP port, try the HTTPS default instead
            ('LINKED_URL_INTERNAL', 'http://spiderfoot.net:8080/'),
            ('INTERNET_NAME', 'spiderfoot.net'),
        ], certs, verify=False)

        self.assertEqual([('spiderfoot.net', 8443, 10), ('spiderfoot.net', 443, 10)], fake.connects)

        h, fake = self.run_with('spiderfoot.net', [('LINKED_URL_INTERNAL', 'http://spiderfoot.net/')], certs,
                                tryhttp=False)
        self.assertEqual([], fake.connects)
        self.assertEqual([], h.emitted())

    def test_handleEvent_connection_refused_emits_nothing(self):
        h, fake = self.run_with('spiderfoot.net', [('INTERNET_NAME', 'spiderfoot.net')], {},
                                error=ConnectionRefusedError(111, 'Connection refused'))

        self.assertEqual([], h.emitted())
        self.assertEqual(1, len(fake.connects))

    def test_handleEvent_tls_handshake_failure_emits_nothing(self):
        h, fake = self.run_with('spiderfoot.net', [('INTERNET_NAME', 'spiderfoot.net')], {},
                                error=ssl.SSLError(1, '[SSL: WRONG_VERSION_NUMBER] wrong version number'))

        self.assertEqual([], h.emitted())
        self.assertEqual(['spiderfoot.net'], fake.handshakes)

    def test_handleEvent_unparsable_certificate_only_reports_the_open_port(self):
        h, fake = self.run_with('spiderfoot.net', [('INTERNET_NAME', 'spiderfoot.net')],
                                {'spiderfoot.net': b'\x30\x03\x02\x01\x00'})

        self.assertEqual(['TCP_PORT_OPEN'], [e.eventType for e in h.emitted()])
