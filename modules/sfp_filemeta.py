# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_filemeta
# Purpose:      From Spidering and from searching search engines, extracts file
#               meta data from files matching certain file extensions.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     25/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import io
import re
import zipfile
from urllib.parse import parse_qsl, unquote, urlparse

import PyPDF2

import docx

import exifread

import openpyxl

import pptx

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# File extensions this module knows how to read, by parser.
PARSERS = {
    'pdf': 'pdf',
    'docx': 'docx',
    'pptx': 'pptx',
    'xlsx': 'xlsx',
    'jpg': 'exif',
    'jpeg': 'exif',
    'tif': 'exif',
    'tiff': 'exif',
}

# EXIF entries that are binary blobs rather than meta data.
EXIF_SKIP = ('JPEGThumbnail', 'TIFFThumbnail', 'Thumbnail ')

# Leading bytes of the formats each parser reads (Office Open XML files are
# ZIP archives). A soft-404 or login page served with HTTP 200 for a .pdf or
# .docx URL fails this check and is skipped instead of logged as a parse error.
MAGIC = {
    'docx': (b'PK\x03\x04',),
    'pptx': (b'PK\x03\x04',),
    'xlsx': (b'PK\x03\x04',),
    'exif': (b'\xff\xd8\xff', b'II*\x00', b'MM\x00*'),
}


# Largest total uncompressed size of a DOCX/PPTX/XLSX archive that is parsed.
OFFICE_MAX_INFLATED = 200 * 1024 * 1024


def looksLike(kind: str, content: bytes) -> bool:
    """Whether content starts like a file the given parser can read."""
    if kind == 'pdf':
        # The %PDF header may follow up to 1 KB of leading junk
        return b'%PDF-' in content[:1024]
    return content.startswith(MAGIC.get(kind, (b'',)))


class sfp_filemeta(SpiderFootPlugin):

    meta = {
        'name': "File Metadata Extractor",
        'summary': "Extracts meta data from documents and images.",
        'flags': [],
        'useCases': ["Footprint"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {
        'fileexts': ["docx", "pptx", 'xlsx', 'pdf', 'jpg', 'jpeg', 'tiff', 'tif'],
        'timeout': 300
    }

    # Option descriptions
    optdescs = {
        'fileexts': "File extensions of files you want to analyze the meta data of (only PDF, DOCX, XLSX, PPTX, JPEG and TIFF are supported.)",
        'timeout': "Download timeout for files, in seconds."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL", "INTERESTING_FILE"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["RAW_FILE_META_DATA", "SOFTWARE_USED"]

    def fileExtension(self, url: str) -> str:
        """Return the configured extension of the file a URL points to.

        The file name is taken from the URL path, or from a query string
        value for download scripts such as download.php?file=report.pdf.

        Args:
            url (str): URL

        Returns:
            str: matching extension, or None
        """
        try:
            parsed = urlparse(url)
        except ValueError:
            return None

        candidates = [unquote(parsed.path)]
        candidates.extend(v for _, v in parse_qsl(parsed.query))

        # Longest first, so a .tiff file is read once as tiff, not also as tif
        exts = sorted({str(e).lower().lstrip('.') for e in self.opts['fileexts'] if e}, key=len, reverse=True)
        for candidate in candidates:
            candidate = candidate.lower().rstrip('/')
            for ext in exts:
                if candidate.endswith("." + ext):
                    return ext

        return None

    @staticmethod
    def officeApplication(content: bytes) -> list:
        """Application and version from an Office Open XML docProps/app.xml.

        Args:
            content (bytes): DOCX, PPTX or XLSX file

        Returns:
            list: e.g. ["Microsoft Office Word 16.0000"], or empty
        """
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as z:
                info = z.getinfo('docProps/app.xml')
                if info.file_size > 1000000:
                    return []
                app = z.read(info)
        except (KeyError, zipfile.BadZipFile, OSError, RuntimeError, ValueError):
            return []

        name = re.search(rb'<(?:\w+:)?Application>([^<]{1,200})</(?:\w+:)?Application>', app)
        if not name:
            return []

        software = name.group(1).decode('utf-8', errors='replace').strip()
        version = re.search(rb'<(?:\w+:)?AppVersion>([^<]{1,50})</(?:\w+:)?AppVersion>', app)
        if version:
            software = f"{software} {version.group(1).decode('utf-8', errors='replace').strip()}"

        return [software] if software else []

    def parsePdf(self, content: bytes):
        """Return (meta data text, list of software) for a PDF document."""
        reader = getattr(PyPDF2, 'PdfReader', None) or PyPDF2.PdfFileReader
        pdf = reader(io.BytesIO(content), strict=False)
        data = pdf.metadata if hasattr(pdf, 'metadata') else pdf.getDocumentInfo()
        if not data:
            return None, []

        software = list()
        for key in ['/Producer', '/Creator']:
            if key in data:
                v = data[key]
                if v and not isinstance(v, PyPDF2.generic.NullObject):
                    software.append(str(v))

        return str(data), software

    def parseOffice(self, content: bytes, kind: str):
        """Return (meta data text, list of software) for DOCX, PPTX or XLSX."""
        # The document libraries inflate whole archive members. zipfile never
        # inflates a member beyond its declared size, so capping the declared
        # total keeps a compression bomb from a hostile site out of memory.
        with zipfile.ZipFile(io.BytesIO(content)) as z:
            if sum(i.file_size for i in z.infolist()) > OFFICE_MAX_INFLATED:
                raise ValueError("archive inflates to more than 200 MB")

        c = io.BytesIO(content)
        if kind == 'docx':
            props = docx.Document(c).core_properties
            fields = [props.author, props.comments, props.last_modified_by]
        elif kind == 'pptx':
            props = pptx.Presentation(c).core_properties
            fields = [props.author, props.comments, props.last_modified_by]
        else:
            wb = openpyxl.load_workbook(c, read_only=True)
            try:
                props = wb.properties
                fields = [props.creator, props.description, props.lastModifiedBy]
            finally:
                wb.close()

        data = list()
        for f in fields:
            if f and f not in data:
                data.append(f)

        if not data:
            return None, []

        return ", ".join(data), self.officeApplication(content)

    def parseExif(self, content: bytes):
        """Return (meta data text, list of software) for a JPEG or TIFF image."""
        tags = exifread.process_file(io.BytesIO(content), details=False)
        if not tags:
            return None, []

        lines = list()
        for key, value in tags.items():
            if key.startswith(EXIF_SKIP):
                continue
            lines.append(f"{key}: {value}")

        if not lines:
            return None, []

        software = list()
        if 'Image Software' in tags:
            software.append(str(tags['Image Software']))

        return "\n".join(lines), software

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        fileExt = self.fileExtension(eventData)
        if not fileExt:
            return

        kind = PARSERS.get(fileExt)
        if not kind:
            self.debug(f"No meta data parser for .{fileExt} files, skipping {eventData}")
            return

        if self.checkForStop():
            return

        # Fetch the file, allow much more time given that these files are
        # typically large.
        ret = self.sf.fetchUrl(eventData, timeout=self.opts['timeout'],
                               useragent=self.opts['_useragent'], disableContentEncoding=True,
                               sizeLimit=10000000,
                               verify=False)
        if ret['content'] is None:
            self.error(f"Unable to fetch file for meta analysis: {eventData}")
            return

        if ret['code'] != "200":
            self.debug(f"Unable to fetch file for meta analysis: {eventData} (HTTP {ret['code']})")
            return

        content = ret['content']
        if isinstance(content, str):
            content = content.encode('utf-8', errors='surrogateescape')

        if len(content) < 512:
            self.debug(f"Strange content encountered, size of {len(content)}")
            return

        if not looksLike(kind, content):
            self.debug(f"Content of {eventData} is not a {fileExt} file, skipping")
            return

        try:
            if kind == 'pdf':
                meta, software = self.parsePdf(content)
            elif kind == 'exif':
                meta, software = self.parseExif(content)
            else:
                meta, software = self.parseOffice(content, kind)
        except Exception as e:
            self.error(f"Unable to parse meta data from: {eventData} ({e})")
            return

        if not meta:
            self.debug(f"No meta data found in {eventData}")
            return

        self.debug("Obtained meta data from " + eventData)
        rawevt = SpiderFootEvent("RAW_FILE_META_DATA", meta, self.__name__, event)
        self.notifyListeners(rawevt)

        for v in software:
            # Strip non-ASCII
            v = ''.join([i if ord(i) < 128 else ' ' for i in v]).strip()
            if not v:
                continue
            evt = SpiderFootEvent("SOFTWARE_USED", v, self.__name__, rawevt)
            self.notifyListeners(evt)

# End of sfp_filemeta class
