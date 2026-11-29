"""Live check for sfp_filemeta.

Downloads public sample documents the way the module does (raw bytes,
size limit) and runs the module's own parsers on them, so a change in the
document libraries or in how fetchUrl returns binary content shows up here.
"""

import unittest

from modules.sfp_filemeta import sfp_filemeta
from test.live.conftest import live_fetch


class TestLiveFilemeta(unittest.TestCase):

    def _download(self, url):
        res = live_fetch(url, disableContentEncoding=True, sizeLimit=10000000, verify=False)
        self.assertEqual('200', res['code'])
        self.assertIsInstance(res['content'], bytes)
        self.assertGreater(len(res['content']), 512)
        return res['content']

    def test_pdf_document_info(self):
        content = self._download('https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf')
        self.assertTrue(content.startswith(b'%PDF'))
        meta, software = sfp_filemeta().parsePdf(content)
        self.assertIn('/Producer', meta)
        self.assertTrue(software)

    def test_jpeg_exif(self):
        content = self._download('https://raw.githubusercontent.com/ianare/exif-samples/master/jpg/Canon_40D.jpg')
        meta, software = sfp_filemeta().parseExif(content)
        self.assertIn('Image Make: Canon', meta)
        self.assertEqual(['GIMP 2.4.5'], software)

    def test_docx_core_properties_and_application(self):
        content = self._download('https://raw.githubusercontent.com/python-openxml/python-docx/master/tests/test_files/test.docx')
        meta, software = sfp_filemeta().parseOffice(content, 'docx')
        self.assertTrue(meta)
        self.assertTrue(software)
