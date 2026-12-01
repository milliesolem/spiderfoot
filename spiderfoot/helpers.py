#  -*- coding: utf-8 -*-
import functools
import html
import json
import os
import os.path
import random
import re
import ssl
import sys
import types
import typing
import urllib.parse
import uuid
from pathlib import Path
from importlib import resources

import networkx as nx
from bs4 import BeautifulSoup, SoupStrainer
from networkx.readwrite.gexf import GEXFWriter
import phonenumbers

from spiderfoot import cryptocurrency


if sys.version_info >= (3, 8):  # PEP 589 support (TypedDict)
    class _GraphNode(typing.TypedDict):
        id: str  # noqa: A003
        label: str
        x: int
        y: int
        size: str
        color: str

    class _GraphEdge(typing.TypedDict):
        id: str  # noqa: A003
        source: str
        target: str

    class _Graph(typing.TypedDict, total=False):
        nodes: typing.List[_GraphNode]
        edges: typing.List[_GraphEdge]

    class Tree(typing.TypedDict):
        name: str
        children: typing.Optional[typing.List["Tree"]]

    class ExtractedLink(typing.TypedDict):
        source: str
        original: str
else:
    _GraphNode = typing.Dict[str, typing.Union[str, int]]

    _GraphEdge = typing.Dict[str, str]

    _GraphObject = typing.Union[_GraphNode, _GraphEdge]

    _Graph = typing.Dict[str, typing.List[_GraphObject]]

    _Tree_name = str

    _Tree_children = typing.Optional[typing.List["Tree"]]

    Tree = typing.Dict[str, typing.Union[_Tree_name, _Tree_children]]

    ExtractedLink = typing.Dict[str, str]


EmptyTree = typing.Dict[None, object]

# CSV exports (the web UI's and sf.py -o csv): a cell starting with one of these
# is read as a formula by Excel, LibreOffice and Google Sheets (=HYPERLINK(...),
# +cmd|..., @SUM(...)).
CSV_FORMULA_START = ('=', '+', '-', '@', '\t', '\r')
# ASCII digits only: "-١" (an Arabic-Indic one) is no number to a spreadsheet
_CSV_PLAIN_NUMBER = re.compile(r'[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?', re.ASCII)


class SpiderFootHelpers():
    """SpiderFoot helper functions.

    This class is used to store static helper functions which are
    designed to function independent of scan config or global config.

    Todo:
       Eventually split this class into separate files.
    """

    @staticmethod
    def dataPath() -> str:
        """Returns the file system location of SpiderFoot data and configuration files.

        Returns:
            str: SpiderFoot data file system path
        """
        path = os.environ.get('SPIDERFOOT_DATA')
        if not path:
            path = f"{Path.home()}/.spiderfoot/"
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
        return path

    @staticmethod
    def cachePath() -> str:
        """Returns the file system location of the cacha data files.

        Returns:
            str: SpiderFoot cache file system path
        """
        path = os.environ.get('SPIDERFOOT_CACHE')
        if not path:
            path = f"{Path.home()}/.spiderfoot/cache"
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
        return path

    @staticmethod
    def logPath() -> str:
        """Returns the file system location of SpiderFoot log files.

        Returns:
            str: SpiderFoot data file system path
        """
        path = os.environ.get('SPIDERFOOT_LOGS')
        if not path:
            path = f"{Path.home()}/.spiderfoot/logs"
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
        return path

    @staticmethod
    def loadModulesAsDict(path: str, ignore_files: typing.Optional[typing.List[str]] = None) -> dict:
        """Load modules from modules directory.

        Args:
            path (str): file system path for modules directory
            ignore_files (list): List of module file names to ignore

        Returns:
            dict: SpiderFoot modules

        Raises:
            TypeError: ignore file list was invalid
            ValueError: module path does not exist
            SyntaxError: module data is malformed
        """
        if not ignore_files:
            ignore_files = []

        if not isinstance(ignore_files, list):
            raise TypeError(f"ignore_files is {type(ignore_files)}; expected list()")

        if not os.path.isdir(path):
            raise ValueError(f"Modules directory does not exist: {path}")

        sfModules = dict()
        valid_categories = ["Content Analysis", "Crawling and Scanning", "DNS",
                            "Leaks, Dumps and Breaches", "Passive DNS",
                            "Public Registries", "Real World", "Reputation Systems",
                            "Search Engines", "Secondary Networks", "Social Media"]

        for filename in os.listdir(path):
            if not filename.startswith("sfp_"):
                continue
            if not filename.endswith(".py"):
                continue
            if filename in ignore_files:
                continue

            modName = filename.split('.')[0]
            sfModules[modName] = dict()
            mod = __import__('modules.' + modName, globals(), locals(), [modName])
            sfModules[modName]['object'] = getattr(mod, modName)()
            mod_dict = sfModules[modName]['object'].asdict()
            sfModules[modName].update(mod_dict)

            if len(sfModules[modName]['cats']) > 1:
                raise SyntaxError(f"Module {modName} has multiple categories defined but only one is supported.")

            if sfModules[modName]['cats'] and sfModules[modName]['cats'][0] not in valid_categories:
                raise SyntaxError(f"Module {modName} has invalid category '{sfModules[modName]['cats']}'.")

        return sfModules

    @staticmethod
    def loadCorrelationRulesRaw(path: str, ignore_files: typing.Optional[typing.List[str]] = None) -> typing.Dict[str, str]:
        """Load correlation rules from correlations directory.

        Args:
            path (str): file system path for correlations directory
            ignore_files (list[str]): List of module file names to ignore

        Returns:
            dict[str, str]: raw correlation rules

        Raises:
            TypeError: ignore file list was invalid
            ValueError: module path does not exist
        """
        if not ignore_files:
            ignore_files = []

        if not isinstance(ignore_files, list):
            raise TypeError(f"ignore_files is {type(ignore_files)}; expected list()")

        if not os.path.isdir(path):
            raise ValueError(f"Correlations directory does not exist: {path}")

        correlationRulesRaw: typing.Dict[str, str] = dict()
        for filename in os.listdir(path):
            if not filename.endswith(".yaml"):
                continue
            if filename in ignore_files:
                continue

            ruleName = filename.split('.')[0]
            with open(path + filename, 'r') as f:
                correlationRulesRaw[ruleName] = f.read()

        return correlationRulesRaw

    @staticmethod
    def targetTypeFromString(target: str) -> typing.Optional[str]:
        """Return the scan target seed data type for the specified scan target input.

        Args:
            target (str): scan target seed input

        Returns:
            str: scan target seed data type
        """
        if not target:
            return None

        # Cryptocurrency addresses are recognised by their checksums, not by
        # their shape. None of them can be any other kind of target: the raw
        # TON form "0:<64 hex digits>" matches the IPv6 pattern below, but no
        # IPv6 address has a group of more than four hex digits.
        coin = cryptocurrency.detect(target)
        if coin:
            return coin

        # NOTE: the regex order is important
        regexToType = [
            {r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$": "IP_ADDRESS"},
            {r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/\d+$": "NETBLOCK_OWNER"},
            {r"^.*@.*$": "EMAILADDR"},
            {r"^\+[0-9]+$": "PHONE_NUMBER"},
            {r"^\".+\s+.+\"$": "HUMAN_NAME"},
            {r"^\".+\"$": "USERNAME"},
            {r"^[0-9]+$": "BGP_AS_OWNER"},
            {r"^[0-9a-f:]+$": "IPV6_ADDRESS"},
            {r"^[0-9a-f:]+::/[0-9]+$": "NETBLOCKV6_OWNER"},
            {r"^(([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])\.)+([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])$": "INTERNET_NAME"},
        ]

        # Parse the target and set the target type
        for rxpair in regexToType:
            rx = list(rxpair.keys())[0]
            if re.match(rx, target, re.IGNORECASE | re.UNICODE):
                return list(rxpair.values())[0]

        return None

    @staticmethod
    def urlRelativeToAbsolute(url: str) -> typing.Optional[str]:
        """Turn a relative URL path into an absolute path.

        Args:
            url (str): URL

        Returns:
            str: URL relative path
        """
        if not url:
            return None

        if not isinstance(url, str):
            return None

        if '..' not in url:
            return url

        finalBits: typing.List[str] = list()

        for chunk in url.split('/'):
            if chunk != '..':
                finalBits.append(chunk)
                continue

            # Don't pop the last item off if we're at the top
            if len(finalBits) <= 1:
                continue

            # Don't pop the last item off if the first bits are not the path
            if '://' in url and len(finalBits) <= 3:
                continue

            finalBits.pop()

        return '/'.join(finalBits)

    @staticmethod
    def _urlWithoutQuery(url: str) -> str:
        """Remove the query string and fragment from a URL.

        A '/' inside them ('index.php?id=1/2', 'post.html#x/y') is not
        part of the path.

        Args:
            url (str): URL

        Returns:
            str: URL up to the first '?' or '#'
        """
        return re.split(r'[?#]', url, maxsplit=1)[0]

    @staticmethod
    def urlBaseDir(url: str) -> typing.Optional[str]:
        """Extract the top level directory from a URL

        The query string and fragment are ignored.

        Args:
            url (str): URL

        Returns:
            str: base directory
        """
        if not url:
            return None

        if not isinstance(url, str):
            return None

        url = SpiderFootHelpers._urlWithoutQuery(url)

        bits = url.split('/')

        # For cases like 'www.somesite.com'
        if len(bits) == 0:
            return url + '/'

        # For cases like 'http://www.blah.com'
        if '://' in url and url.count('/') < 3:
            return url + '/'

        base = '/'.join(bits[:-1])

        return base + '/'

    @staticmethod
    def urlBaseUrl(url: str) -> typing.Optional[str]:
        """Extract the scheme and domain from a URL.

        Note: Does not return the trailing slash! So you can do .endswith() checks.
        The query string and fragment are ignored.

        Args:
            url (str): URL

        Returns:
            str: base URL without trailing slash
        """
        if not url:
            return None

        if not isinstance(url, str):
            return None

        url = SpiderFootHelpers._urlWithoutQuery(url)

        if '://' in url:
            bits = re.match(r'(\w+://.[^/:\?]*)[:/\?].*', url)
        else:
            bits = re.match(r'(.[^/:\?]*)[:/\?]', url)

        if bits is None:
            return url.lower()

        return bits.group(1).lower()

    @staticmethod
    def turkishLower(text: str) -> str:
        """Lowercase text with Turkish case rules.

        str.lower() turns "I" into "i" (Turkish: "ı") and "İ" into "i"
        plus a combining dot above (Turkish: "i").

        Args:
            text (str): text

        Returns:
            str: lowercase text
        """
        if not isinstance(text, str):
            return text

        return text.replace('İ', 'i').replace('I', 'ı').lower()

    @staticmethod
    def _turkishLookupForms(entry: str) -> typing.Set[str]:
        """Return the forms under which a Turkish word list entry is stored.

        The entry is folded with Turkish rules. Callers that lowercase with
        str.lower() instead, or that first fold "İ" to "I" (as sfp_names
        does), get other strings for words with I/İ ("Işık" becomes "işık").
        Those forms are stored as well, for the entry as written and for its
        capitalised spelling, as text shows it at the start of a sentence or
        in a name.

        Args:
            entry (str): word list entry

        Returns:
            set[str]: lookup forms
        """
        folded = SpiderFootHelpers.turkishLower(entry)
        if not folded:
            return set()

        first = {'i': 'İ', 'ı': 'I'}.get(folded[0], folded[0].upper())
        forms = {folded}
        for spelling in (entry, first + folded[1:]):
            forms.add(spelling.lower())
            forms.add(spelling.replace('İ', 'I').lower())

        return forms

    # Word lists outside spiderfoot/dicts/ispell: name -> (package, file name).
    # These are Turkish and are case-folded with Turkish rules.
    _TURKISH_WORDLISTS = {
        "turkish": ("spiderfoot.dicts.tr", "turkish.dict"),
        "turkish-names": ("spiderfoot.dicts.tr", "turkish-names.dict"),
    }

    @staticmethod
    def _wordsFromDictFiles(wordlists: typing.List[str]) -> typing.Set[str]:
        """Read words from dictionary files, lowercased and without ispell affix flags.

        Args:
            wordlists (list[str]): word list names: files in spiderfoot/dicts/ispell
                (excluding the .dict extension), or "turkish" / "turkish-names".

        Returns:
            set[str]: words

        Raises:
            IOError: Error reading wordlist file
        """
        words: typing.Set[str] = set()

        for d in wordlists:
            package, filename = SpiderFootHelpers._TURKISH_WORDLISTS.get(d, ('spiderfoot.dicts.ispell', f"{d}.dict"))
            turkish = d in SpiderFootHelpers._TURKISH_WORDLISTS
            try:
                with resources.files(package).joinpath(filename).open('r', encoding='utf-8', errors='ignore') as dict_file:
                    for w in dict_file:
                        w = w.strip().split('/')[0]
                        if turkish:
                            words.update(SpiderFootHelpers._turkishLookupForms(w))
                        else:
                            words.add(w.lower())
            except BaseException as e:
                raise IOError(f"Could not read wordlist file '{filename}'") from e

        return words

    @staticmethod
    def dictionaryWordsFromWordlists(wordlists: typing.Optional[typing.List[str]] = None) -> typing.Set[str]:
        """Return dictionary words from several language dictionaries.

        Args:
            wordlists (list[str]): list of wordlist file names to read (excluding file extension).
                The default is English, German, French, Spanish and Turkish.

        Returns:
            set[str]: words from dictionaries

        Raises:
            IOError: Error reading wordlist file
        """
        if wordlists is None:
            wordlists = ["english", "german", "french", "spanish", "turkish"]

        return SpiderFootHelpers._wordsFromDictFiles(wordlists)

    @staticmethod
    def humanNamesFromWordlists(wordlists: typing.Optional[typing.List[str]] = None) -> typing.Set[str]:
        """Return list of human names from wordlist file.

        Args:
            wordlists (list[str]): list of wordlist file names to read (excluding file extension).
                The default is the ispell first-name list ("names") and the Turkish one.

        Returns:
            set[str]: human names from wordlists

        Raises:
            IOError: Error reading wordlist file
        """
        if wordlists is None:
            wordlists = ["names", "turkish-names"]

        return SpiderFootHelpers._wordsFromDictFiles(wordlists)

    @staticmethod
    def usernamesFromWordlists(wordlists: typing.Optional[typing.List[str]] = None) -> typing.Set[str]:
        """Return list of usernames from wordlist file.

        Args:
            wordlists (list[str]): list of wordlist file names to read (excluding file extension).

        Returns:
            set[str]: usernames from wordlists

        Raises:
            IOError: Error reading wordlist file
        """
        words: typing.Set[str] = set()

        if wordlists is None:
            wordlists = ["generic-usernames"]

        for d in wordlists:
            try:
                with resources.open_text('spiderfoot.dicts', f"{d}.txt", errors='ignore') as dict_file:
                    for w in dict_file.readlines():
                        words.add(w.strip().lower().split('/')[0])
            except BaseException as e:
                raise IOError(f"Could not read wordlist file '{d}.txt'") from e

        return words

    @staticmethod
    def buildGraphGexf(root: str, title: str, data: typing.List[str], flt: typing.Optional[typing.List[str]] = None) -> str:
        """Convert supplied raw data into GEXF (Graph Exchange XML Format) format (e.g. for Gephi).

        Args:
            root (str): TBD
            title (str): unused
            data (list[str]): Scan result as list
            flt (list[str]): List of event types to include. If not set everything is included.

        Returns:
            str: GEXF formatted XML
        """
        if not flt:
            flt = []

        mapping = SpiderFootHelpers.buildGraphData(data, flt)
        graph = nx.Graph()

        nodelist: typing.Dict[str, int] = dict()
        ncounter = 0
        for pair in mapping:
            (dst, src) = pair

            # Leave out this special case
            if dst == "ROOT" or src == "ROOT":
                continue

            color = {
                'r': 0,
                'g': 0,
                'b': 0,
                'a': 0
            }

            if dst not in nodelist:
                ncounter = ncounter + 1
                if dst in root:
                    color['r'] = 255
                graph.add_node(dst)
                graph.nodes[dst]['viz'] = {'color': color}
                nodelist[dst] = ncounter

            if src not in nodelist:
                ncounter = ncounter + 1
                if src in root:
                    color['r'] = 255
                graph.add_node(src)
                graph.nodes[src]['viz'] = {'color': color}
                nodelist[src] = ncounter

            graph.add_edge(src, dst)

        gexf = GEXFWriter(graph=graph)
        return str(gexf).encode('utf-8')

    @staticmethod
    def buildGraphJson(root: str, data: typing.List[str], flt: typing.Optional[typing.List[str]] = None) -> str:
        """Convert supplied raw data into JSON format for SigmaJS.

        Args:
            root (str): TBD
            data (list[str]): Scan result as list
            flt (list[str]): List of event types to include. If not set everything is included.

        Returns:
            str: TBD
        """
        if not flt:
            flt = []

        mapping = SpiderFootHelpers.buildGraphData(data, flt)
        ret: _Graph = {}
        ret['nodes'] = list()
        ret['edges'] = list()

        nodelist: typing.Dict[str, int] = dict()
        ecounter = 0
        ncounter = 0
        for pair in mapping:
            (dst, src) = pair
            col = "#000"

            # Leave out this special case
            if dst == "ROOT" or src == "ROOT":
                continue

            if dst not in nodelist:
                ncounter = ncounter + 1

                if dst in root:
                    col = "#f00"

                ret['nodes'].append({
                    'id': str(ncounter),
                    'label': str(dst),
                    'x': random.SystemRandom().randint(1, 1000),
                    'y': random.SystemRandom().randint(1, 1000),
                    'size': "1",
                    'color': col
                })

                nodelist[dst] = ncounter

            if src not in nodelist:
                ncounter = ncounter + 1

                if src in root:
                    col = "#f00"

                ret['nodes'].append({
                    'id': str(ncounter),
                    'label': str(src),
                    'x': random.SystemRandom().randint(1, 1000),
                    'y': random.SystemRandom().randint(1, 1000),
                    'size': "1",
                    'color': col
                })

                nodelist[src] = ncounter

            ecounter = ecounter + 1

            ret['edges'].append({
                'id': str(ecounter),
                'source': str(nodelist[src]),
                'target': str(nodelist[dst])
            })

        return json.dumps(ret)

    @staticmethod
    def buildGraphData(data: typing.List[str], flt: typing.Optional[typing.List[str]] = None) -> typing.Set[typing.Tuple[str, str]]:
        """Return a format-agnostic collection of tuples to use as the
        basis for building graphs in various formats.

        Args:
            data (list[str]): Scan result as list
            flt (list[str]): List of event types to include. If not set everything is included.

        Returns:
            set[tuple[str, str]]: TBD

        Raises:
            ValueError: data value was invalid
            TypeError: data type was invalid
        """
        if not flt:
            flt = []

        if not isinstance(data, list):
            raise TypeError(f"data is {type(data)}; expected list()")

        if not data:
            raise ValueError("data is empty")

        def get_next_parent_entities(item: str, pids: typing.Optional[typing.List[str]] = None) -> typing.List[str]:
            if not pids:
                pids = []

            ret: typing.List[str] = list()

            for [parent, entity_id] in parents[item]:
                if entity_id in pids:
                    continue
                if parent in entities:
                    ret.append(parent)
                else:
                    pids.append(entity_id)
                    for p in get_next_parent_entities(parent, pids):
                        ret.append(p)
            return ret

        mapping: typing.Set[typing.Tuple[str, str]] = set()
        entities: typing.Dict[str, bool] = dict()
        parents: typing.Dict[str, typing.List[typing.List[str]]] = dict()

        for row in data:
            if len(row) != 15:
                raise ValueError(f"data row length is {len(row)}; expected 15")

            if row[11] == "ENTITY" or row[11] == "INTERNAL":
                # List of all valid entity values
                if len(flt) > 0:
                    if row[4] in flt or row[11] == "INTERNAL":
                        entities[row[1]] = True
                else:
                    entities[row[1]] = True

            if row[1] not in parents:
                parents[row[1]] = list()
            parents[row[1]].append([row[2], row[8]])

        for entity in entities:
            for [parent, _id] in parents[entity]:
                if parent in entities:
                    if entity != parent:
                        # Add entity parent
                        mapping.add((entity, parent))
                else:
                    # Check parent for entityship.
                    next_parents = get_next_parent_entities(parent)
                    for next_parent in next_parents:
                        if entity != next_parent:
                            # Add next entity parent
                            mapping.add((entity, next_parent))
        return mapping

    @staticmethod
    def dataParentChildToTree(data: typing.Dict[str, typing.Optional[typing.List[str]]]) -> typing.Union[Tree, EmptyTree]:
        """Converts a dictionary of k -> array to a nested
        tree that can be digested by d3 for visualizations.

        Args:
            data (dict): dictionary of k -> array

        Returns:
            dict: nested tree

        Raises:
            ValueError: data value was invalid
            TypeError: data type was invalid
        """
        if not isinstance(data, dict):
            raise TypeError(f"data is {type(data)}; expected dict()")

        if not data:
            raise ValueError("data is empty")

        def get_children(needle: str, haystack: typing.Dict[str, typing.Optional[typing.List[str]]]) -> typing.Optional[typing.List[Tree]]:
            ret: typing.List[Tree] = list()

            if needle not in list(haystack.keys()):
                return None

            if haystack[needle] is None:
                return None

            for c in haystack[needle]:
                ret.append({"name": c, "children": get_children(c, haystack)})
            return ret

        # Find the element with no parents, that's our root.
        root = None
        for k in list(data.keys()):
            if data[k] is None:
                continue

            contender = True
            for ck in list(data.keys()):
                if data[ck] is None:
                    continue

                if k in data[ck]:
                    contender = False

            if contender:
                root = k
                break

        if root is None:
            return {}

        return {"name": root, "children": get_children(root, data)}

    @staticmethod
    def validLEI(lei: str) -> bool:
        """Check if the provided string is a valid Legal Entity Identifier (LEI).

        Args:
            lei (str): The LEI number to check.

        Returns:
            bool: string is a valid LEI

        Note:
            ISO 17442 has been withdrawn and is not accurate
            https://www.gleif.org/en/about-lei/iso-17442-the-lei-code-structure
        """
        if not isinstance(lei, str):
            return False

        if not re.match(r'^[A-Z0-9]{18}[0-9]{2}$', lei, re.IGNORECASE):
            return False

        return True

    @staticmethod
    def validEmail(email: str) -> bool:
        """Check if the provided string is a valid email address.

        Args:
            email (str): The email address to check.

        Returns:
            bool: email is a valid email address
        """
        if not isinstance(email, str):
            return False

        if "@" not in email:
            return False

        if not re.match(r'^([\%a-zA-Z\.0-9_\-\+]+@[a-zA-Z\.0-9\-]+\.[a-zA-Z\.0-9\-]+)$', email):
            return False

        if len(email) < 6:
            return False

        # Skip strings with messed up URL encoding
        if "%" in email:
            return False

        # Skip strings which may have been truncated
        if "..." in email:
            return False

        return True

    @staticmethod
    def validPhoneNumber(phone: str) -> bool:
        """Check if the provided string is a valid phone number.

        Args:
            phone (str): The phone number to check.

        Returns:
            bool: string is a valid phone number
        """
        if not isinstance(phone, str):
            return False

        try:
            return phonenumbers.is_valid_number(phonenumbers.parse(phone))
        except Exception:
            return False

    @staticmethod
    def genScanInstanceId() -> str:
        """Generate an globally unique ID for this scan.

        Returns:
            str: scan instance unique ID
        """
        return str(uuid.uuid4()).split("-")[0].upper()

    @staticmethod
    def extractLinksFromHtml(url: str, data: str, domains: typing.Optional[typing.List[str]]) -> typing.Dict[str, ExtractedLink]:
        """Find all URLs within the supplied content.

        This function does not fetch any URLs.

        A dictionary will be returned, where each link will have the keys:
          'source': The URL where the link was obtained from
          'original': What the link looked like in the content it was obtained from

        The key will be the *absolute* URL of the link obtained, so for example if
        the link '/abc' was obtained from 'http://xyz.com', the key in the dict will
        be 'http://xyz.com/abc' with the 'original' attribute set to '/abc'

        Args:
            url (str): base URL used to construct absolute URLs from relative URLs
            data (str): data to examine for links
            domains: TBD

        Returns:
            dict: links

        Raises:
            TypeError: argument was invalid type
        """
        returnLinks: typing.Dict[str, ExtractedLink] = dict()

        if not isinstance(url, str):
            raise TypeError(f"url {type(url)}; expected str()")

        if not isinstance(data, str):
            raise TypeError(f"data {type(data)}; expected str()")

        if isinstance(domains, str):
            domains = [domains]

        tags = {
            'a': 'href',
            'img': 'src',
            'script': 'src',
            'link': 'href',
            'area': 'href',
            'base': 'href',
            'form': 'action'
        }

        links: typing.List[typing.Union[typing.List[str], str]] = []

        try:
            for t in list(tags.keys()):
                for lnk in BeautifulSoup(data, features="lxml", parse_only=SoupStrainer(t)).find_all(t):
                    if lnk.has_attr(tags[t]):
                        links.append(lnk[tags[t]])
        except BaseException:
            return returnLinks

        try:
            proto = url.split(":")[0]
        except BaseException:
            proto = "http"

        # Loop through all the URLs/links found
        for link in links:
            if not isinstance(link, str):
                link = str(link)

            link = link.strip()

            if len(link) < 1:
                continue

            # Don't include stuff likely part of some dynamically built incomplete
            # URL found in Javascript code (character is part of some logic)
            if link[len(link) - 1] in ['.', '#'] or link[0] == '+' or 'javascript:' in link.lower() or '()' in link \
               or '+"' in link or '"+' in link or "+'" in link or "'+" in link or "data:image" in link \
               or ' +' in link or '+ ' in link:
                continue

            # Filter in-page links
            if re.match('.*#.[^/]+', link):
                continue

            # Ignore mail links
            if 'mailto:' in link.lower():
                continue

            # URL decode links
            if '%2f' in link.lower():
                link = urllib.parse.unquote(link)

            absLink = None

            # Capture the absolute link:
            # If the link contains ://, it is already an absolute link
            if '://' in link:
                absLink = link

            # If the link starts with //, it is likely a protocol relative URL
            elif link.startswith('//'):
                absLink = proto + ':' + link

            # If the link starts with a /, the absolute link is off the base URL
            elif link.startswith('/'):
                absLink = SpiderFootHelpers.urlBaseUrl(url) + link

            # Maybe the domain was just mentioned and not a link, so we make it one
            for domain in domains:
                if absLink is None and domain.lower() in link.lower():
                    absLink = proto + '://' + link

            # Otherwise, it's a flat link within the current directory
            if absLink is None:
                absLink = SpiderFootHelpers.urlBaseDir(url) + link

            # Translate any relative pathing (../)
            absLink = SpiderFootHelpers.urlRelativeToAbsolute(absLink)
            returnLinks[absLink] = {'source': url, 'original': link}

        return returnLinks

    @staticmethod
    def extractHashesFromText(data: str) -> typing.List[typing.Tuple[str, str]]:
        """Extract all hashes within the supplied content.

        Args:
            data (str): text to search for hashes

        Returns:
            list[tuple[str, str]]: list of hashes
        """
        ret: typing.List[typing.Tuple[str, str]] = list()

        if not isinstance(data, str):
            return ret

        # A hex string of the right length, not part of a longer one and not
        # written as a 0x... number: 40 hex digits after 0x are an
        # Ethereum/EVM address, 64 an EVM transaction hash or storage word,
        # neither of them SHA1 or SHA256.
        hashes = {
            "MD5": re.compile(r"(?<![a-fA-F\d])(?<!0[xX])([a-fA-F\d]{32})(?![a-fA-F\d])"),
            "SHA1": re.compile(r"(?<![a-fA-F\d])(?<!0[xX])([a-fA-F\d]{40})(?![a-fA-F\d])"),
            "SHA256": re.compile(r"(?<![a-fA-F\d])(?<!0[xX])([a-fA-F\d]{64})(?![a-fA-F\d])"),
            "SHA512": re.compile(r"(?<![a-fA-F\d])(?<!0[xX])([a-fA-F\d]{128})(?![a-fA-F\d])")
        }

        for h in hashes:
            matches = re.findall(hashes[h], data)
            for m in matches:
                ret.append((h, m))

        return ret

    @staticmethod
    def extractUrlsFromRobotsTxt(robotsTxtData: str, userAgent: typing.Optional[str] = None) -> typing.List[str]:
        """Parse the contents of robots.txt.

        Only the rules meant for SpiderFoot are returned (RFC 9309 groups):
        those of the groups whose User-agent is "SpiderFoot" or the product
        token of userAgent (the text before its first "/"), and otherwise
        those of the "User-agent: *" groups. Disallow lines before any
        User-agent line are treated as part of a "*" group.

        Args:
            robotsTxtData (str): robots.txt file contents
            userAgent (str): User-Agent header SpiderFoot sends, if not only "SpiderFoot"

        Returns:
            list[str]: list of patterns which should not be followed
        """
        returnArr: typing.List[str] = list()

        if not isinstance(robotsTxtData, str):
            return returnArr

        ourAgents = {'spiderfoot'}
        if isinstance(userAgent, str) and userAgent.strip():
            ourAgents.add(re.split(r'[/\s]', userAgent.strip(), maxsplit=1)[0].lower())

        # Each group: (set of user agents, list of disallowed paths)
        ungrouped: typing.List[str] = list()
        groups: typing.List[typing.Tuple[typing.Set[str], typing.List[str]]] = list()
        readingAgents = False

        for line in robotsTxtData.lstrip('\ufeff').splitlines():
            line = line.split('#', 1)[0].strip()
            if ':' not in line:
                continue

            field, value = line.split(':', 1)
            field = field.strip().lower()
            value = value.strip()

            if field in ('user-agent', 'useragent'):
                # Consecutive User-agent lines share the rules that follow them
                if not readingAgents:
                    groups.append((set(), list()))
                    readingAgents = True
                agent = value.split('/')[0].strip().lower()
                if agent:
                    groups[-1][0].add(agent)
                continue

            # Sitemap lines stand outside groups
            if field == 'sitemap':
                continue

            readingAgents = False

            if field != 'disallow' or not value:
                continue

            path = value.split()[0]
            if groups:
                groups[-1][1].append(path)
            else:
                ungrouped.append(path)

        ours = [paths for agents, paths in groups if agents & ourAgents]
        if not ours:
            ours = [ungrouped] + [paths for agents, paths in groups if '*' in agents]

        for paths in ours:
            returnArr.extend(paths)

        return list(dict.fromkeys(returnArr))

    @staticmethod
    def extractPgpKeysFromText(data: str) -> typing.List[str]:
        """Extract all PGP keys within the supplied content.

        Args:
            data (str): text to search for PGP keys

        Returns:
            list[str]: list of PGP keys
        """
        if not isinstance(data, str):
            return list()

        keys: typing.Set[str] = set()

        pattern = re.compile("(-----BEGIN.*?END.*?BLOCK-----)", re.MULTILINE | re.DOTALL)
        for key in re.findall(pattern, data):
            if len(key) >= 300:
                keys.add(key)

        return list(keys)

    @staticmethod
    def extractEmailsFromText(data: str) -> typing.List[str]:
        """Extract all email addresses within the supplied content.

        Args:
            data (str): text to search for email addresses

        Returns:
            list[str]: list of email addresses
        """
        if not isinstance(data, str):
            return list()

        emails: typing.Dict[str, None] = dict()
        matches = re.findall(r'([\%a-zA-Z\.0-9_\-\+]+@[a-zA-Z\.0-9\-]+\.[a-zA-Z\.0-9\-]+)', data)

        for match in matches:
            # A full stop ending the sentence is not part of the address
            # ("write to admin@example.com."). An ellipsis may mean the
            # address was truncated, which validEmail() rejects.
            if not match.endswith('...'):
                match = match.rstrip('.')

            if SpiderFootHelpers.validEmail(match):
                emails[match] = None

        return list(emails)

    @staticmethod
    def validIban(iban: str) -> bool:
        """Check if the provided string is a valid International Bank Account Number (IBAN).

        Checks the length for the country and the mod 97 check digits.

        Args:
            iban (str): IBAN without spaces

        Returns:
            bool: string is a valid IBAN
        """
        if not isinstance(iban, str):
            return False

        iban = iban.upper()

        if not re.match(r'^[A-Z]{2}[0-9]{2}[A-Z0-9]+$', iban):
            return False

        # Dictionary of country codes and their respective IBAN lengths
        ibanCountryLengths = {
            "AL": 28, "AD": 24, "AT": 20, "AZ": 28,
            "ME": 22, "BH": 22, "BY": 28, "BE": 16,
            "BA": 20, "BR": 29, "BG": 22, "CR": 22,
            "HR": 21, "CY": 28, "CZ": 24, "DK": 18,
            "DO": 28, "EG": 29, "SV": 28, "FO": 18,
            "FI": 18, "FR": 27, "GE": 22, "DE": 22,
            "GI": 23, "GR": 27, "GL": 18, "GT": 28,
            "VA": 22, "HU": 28, "IS": 26, "IQ": 23,
            "IE": 22, "IL": 23, "JO": 30, "KZ": 20,
            "XK": 20, "KW": 30, "LV": 21, "LB": 28,
            "LI": 21, "LT": 20, "LU": 20, "MT": 31,
            "MR": 27, "MU": 30, "MD": 24, "MC": 27,
            "DZ": 24, "AO": 25, "BJ": 28, "VG": 24,
            "BF": 27, "BI": 16, "CM": 27, "CV": 25,
            "CG": 27, "EE": 20, "GA": 27, "GG": 22,
            "IR": 26, "IM": 22, "IT": 27, "CI": 28,
            "JE": 22, "MK": 19, "MG": 27, "ML": 28,
            "MZ": 25, "NL": 18, "NO": 15, "PK": 24,
            "PS": 29, "PL": 28, "PT": 25, "QA": 29,
            "RO": 24, "LC": 32, "SM": 27, "ST": 25,
            "SA": 24, "SN": 28, "RS": 22, "SC": 31,
            "SK": 24, "SI": 19, "ES": 24, "CH": 21,
            "TL": 23, "TN": 24, "TR": 26, "UA": 29,
            "AE": 23, "GB": 22, "SE": 24
        }

        if ibanCountryLengths.get(iban[0:2]) != len(iban):
            return False

        # Move the first 4 characters to the end of the string, then convert
        # every character to a number, where 0-9 = 0-9, A = 10, ..., Z = 35;
        # the remainder mod 97 must be 1.
        rearranged = iban[4:] + iban[0:4]
        return int(''.join(str(int(c, 36)) for c in rearranged)) % 97 == 1

    @staticmethod
    def _ibanGroupedCandidates(data: str, start: int) -> typing.List[str]:
        """Return the possible IBANs starting at an offset of printed text.

        IBANs are printed compact or in groups separated by spaces, and
        are often followed by more words on the same line ("IBAN DE89
        3704 0044 0532 0130 00 BIC COBADEFFXXX"). Every prefix that ends at a
        group boundary is a candidate, so the following words are never
        joined onto the IBAN.

        Args:
            data (str): text, with non-breaking spaces replaced by spaces
            start (int): offset of the country code

        Returns:
            list[str]: candidates without spaces, uppercase, shortest first
        """
        compact = ""
        boundaries: typing.List[int] = list()
        i = start
        while i < len(data):
            c = data[i]
            if c.isascii() and c.isalnum():
                compact += c.upper()
                if len(compact) > 34:
                    break
            elif c == " ":
                # A group ends at one or more spaces
                boundaries.append(len(compact))
                while i < len(data) and data[i] == " ":
                    i += 1
                if i < len(data) and data[i].isascii() and data[i].isalnum():
                    continue
                break
            else:
                boundaries.append(len(compact))
                break
            i += 1
        else:
            boundaries.append(len(compact))

        return [compact[:b] for b in boundaries if 15 <= b <= 34]

    @staticmethod
    def extractIbansFromText(data: str) -> typing.List[str]:
        """Find all International Bank Account Numbers (IBANs) within the supplied content.

        Finds IBANs written compact or in groups separated by spaces
        (including non-breaking spaces and &nbsp;), in either case, without
        joining the words around them onto the IBAN, and checks each
        candidate with validIban().

        Args:
            data (str): text to search for IBANs

        Returns:
            list[str]: IBANs without spaces, uppercase, in order of appearance
        """
        if not isinstance(data, str):
            return list()

        ibans: typing.Dict[str, None] = dict()

        # Web pages often group IBANs with non-breaking spaces
        data = re.sub(r"&nbsp;|&#160;|&#xa0;|[\u00a0\u2007\u202f]", " ", data, flags=re.IGNORECASE)

        # A country code and check digits, not inside a longer word
        for m in re.finditer(r"(?<![A-Za-z0-9])[A-Za-z]{2}[0-9]{2}", data):
            for candidate in SpiderFootHelpers._ibanGroupedCandidates(data, m.start()):
                if SpiderFootHelpers.validIban(candidate):
                    ibans[candidate] = None
                    break

        return list(ibans)

    @staticmethod
    def creditCardIssuerMatches(number: str) -> bool:
        """Check a number against the issuer prefixes (IIN) and lengths of card networks in use.

        Luhn alone accepts one in ten random numbers, such as millisecond
        timestamps and order numbers; real card numbers also start with
        a prefix assigned to a card network.

        Args:
            number (str): card number, digits only

        Returns:
            bool: number is plausible for a card network
        """
        if not isinstance(number, str) or not (number.isascii() and number.isdigit()):
            return False

        n = len(number)
        if n < 12 or n > 19:
            return False

        d2 = int(number[:2])
        d3 = int(number[:3])
        d4 = int(number[:4])

        if number[0] == '4':                                    # Visa
            return n in (13, 16, 19)
        if 51 <= d2 <= 55 or 2221 <= d4 <= 2720:                # Mastercard
            return n == 16
        if d2 in (34, 37):                                      # American Express
            return n == 15
        if 2200 <= d4 <= 2204:                                  # Mir
            return n >= 16
        if 300 <= d3 <= 305 or d2 in (36, 38, 39):              # Diners Club
            return n >= 14
        if 3528 <= d4 <= 3589:                                  # JCB
            return n >= 16
        if d2 in (62, 81):                                      # UnionPay
            return n >= 16
        if d4 == 9792:                                          # Troy (Türkiye)
            return n == 16
        if d2 == 82 or d3 == 508:                               # RuPay
            return n == 16
        if number[0] == '6' or d2 in (50, 56, 57, 58):          # Discover, Maestro, RuPay, Troy (65)
            return n >= 12

        return False

    @staticmethod
    def validCreditCard(number: str) -> bool:
        """Check if the provided string is a plausible payment card number.

        The number must have 13 to 19 digits, pass the Luhn check and start
        with the issuer prefix of a card network (creditCardIssuerMatches()).

        Args:
            number (str): card number, digits only

        Returns:
            bool: string is a valid card number
        """
        if not isinstance(number, str) or not (number.isascii() and number.isdigit()):
            return False

        if not 13 <= len(number) <= 19 or int(number) == 0:
            return False

        total = 0
        for i, digit in enumerate(reversed(number)):
            d = int(digit)
            if i % 2:
                d *= 2
                if d > 9:
                    d -= 9
            total += d

        if total % 10 != 0:
            return False

        return SpiderFootHelpers.creditCardIssuerMatches(number)

    @staticmethod
    def extractCreditCardsFromText(data: str) -> typing.List[str]:
        """Find all credit card numbers with the supplied content.

        Finds numbers of 13 to 19 digits written compact, or in the groups
        cards are printed in, separated by single spaces or dashes:
        4-4-4-4 (most networks), 4-4-4-4-3 (19 digit cards), 4-6-5 (Amex)
        and 4-6-4 (Diners). Neighbouring numbers are never joined together.
        Each candidate is checked with validCreditCard().

        Args:
            data (str): text to search for credit card numbers

        Returns:
            list[str]: credit card numbers, digits only, in order of appearance
        """
        if not isinstance(data, str):
            return list()

        patterns = [
            re.compile(r"(?<![0-9])([0-9]{13,19})(?![0-9])"),
            re.compile(r"(?<![0-9])([0-9]{4}([ -])[0-9]{4}\2[0-9]{4}\2[0-9]{4})(?![0-9])"),
            re.compile(r"(?<![0-9])([0-9]{4}([ -])[0-9]{4}\2[0-9]{4}\2[0-9]{4}\2[0-9]{3})(?![0-9])"),
            re.compile(r"(?<![0-9])([0-9]{4}([ -])[0-9]{6}\2[0-9]{4,5})(?![0-9])"),
        ]

        found: typing.List[typing.Tuple[int, str]] = list()
        for pattern in patterns:
            for match in pattern.finditer(data):
                number = re.sub(r"[ -]", "", match.group(1))
                if SpiderFootHelpers.validCreditCard(number):
                    found.append((match.start(), number))

        return list(dict.fromkeys(number for _, number in sorted(found)))

    @staticmethod
    def extractUrlsFromText(content: str) -> typing.List[str]:
        """Extract all URLs from a string.

        Args:
            content (str): text to search for URLs

        Returns:
            list[str]: list of identified URLs
        """
        if not isinstance(content, str):
            return []

        urls: typing.List[str] = list()

        # https://tools.ietf.org/html/rfc3986#section-3.3
        for url in re.findall(r"(https?://[a-zA-Z0-9-\.:]+/[\-\._~!\$&'\(\)\*\+\,\;=:@/a-zA-Z0-9]*)", html.unescape(content)):
            urls.append(SpiderFootHelpers._trimUrlPunctuation(url))

        return urls

    @staticmethod
    def _trimUrlPunctuation(url: str) -> str:
        """Remove punctuation that ends the text around a URL rather than the URL.

        RFC 3986 allows ' ( ) , ; . : ! in a path, so a URL in prose,
        Markdown or a string literal picks up the closing quote, bracket or
        full stop: 'https://example.com/a', or (https://example.com/a).
        A trailing ')' is kept when it closes a '(' in the URL, as in
        https://en.wikipedia.org/wiki/Example_(disambiguation).

        Args:
            url (str): URL

        Returns:
            str: URL without trailing punctuation
        """
        while url:
            last = url[-1]
            if last in ".,;:!'":
                url = url[:-1]
            elif last == ')' and url.count(')') > url.count('('):
                url = url[:-1]
            else:
                break

        return url

    @staticmethod
    def sslDerToPem(der_cert: bytes) -> str:
        """Given a certificate as a DER-encoded blob of bytes, returns a PEM-encoded string version of the same certificate.

        Args:
            der_cert (bytes): certificate in DER format

        Returns:
            str: PEM-encoded certificate as a byte string

        Raises:
            TypeError: arg type was invalid
        """
        if not isinstance(der_cert, bytes):
            raise TypeError(f"der_cert is {type(der_cert)}; expected bytes()")

        return ssl.DER_cert_to_PEM_cert(der_cert)

    @staticmethod
    def countryNameFromCountryCode(countryCode: str) -> typing.Optional[str]:
        """Convert a country code to full country name.

        Args:
            countryCode (str): country code

        Returns:
            str: country name
        """
        if not isinstance(countryCode, str):
            return None

        return SpiderFootHelpers.countryCodes().get(countryCode.upper())

    @staticmethod
    def countryNameFromTld(tld: str) -> typing.Optional[str]:
        """Retrieve the country name associated with a TLD.

        Args:
            tld (str): Top level domain

        Returns:
            str: country name
        """
        if not isinstance(tld, str):
            return None

        country_name = SpiderFootHelpers.countryCodes().get(tld.upper())

        if country_name:
            return country_name

        country_tlds = {
            # List of TLD not associated with any country
            "COM": "United States",
            "NET": "United States",
            "ORG": "United States",
            "GOV": "United States",
            "MIL": "United States"
        }

        country_name = country_tlds.get(tld.upper())

        if country_name:
            return country_name

        return None

    @staticmethod
    def countryCodes() -> typing.Dict[str, str]:
        """Dictionary of country codes and associated country names.

        Returns:
            dict[str, str]: country codes and associated country names
        """

        return {
            "AF": "Afghanistan",
            "AX": "Aland Islands",
            "AL": "Albania",
            "DZ": "Algeria",
            "AS": "American Samoa",
            "AD": "Andorra",
            "AO": "Angola",
            "AI": "Anguilla",
            "AQ": "Antarctica",
            "AG": "Antigua and Barbuda",
            "AR": "Argentina",
            "AM": "Armenia",
            "AW": "Aruba",
            "AU": "Australia",
            "AT": "Austria",
            "AZ": "Azerbaijan",
            "BS": "Bahamas",
            "BH": "Bahrain",
            "BD": "Bangladesh",
            "BB": "Barbados",
            "BY": "Belarus",
            "BE": "Belgium",
            "BZ": "Belize",
            "BJ": "Benin",
            "BM": "Bermuda",
            "BT": "Bhutan",
            "BO": "Bolivia",
            "BQ": "Bonaire, Saint Eustatius and Saba",
            "BA": "Bosnia and Herzegovina",
            "BW": "Botswana",
            "BV": "Bouvet Island",
            "BR": "Brazil",
            "IO": "British Indian Ocean Territory",
            "VG": "British Virgin Islands",
            "BN": "Brunei",
            "BG": "Bulgaria",
            "BF": "Burkina Faso",
            "BI": "Burundi",
            "KH": "Cambodia",
            "CM": "Cameroon",
            "CA": "Canada",
            "CV": "Cape Verde",
            "KY": "Cayman Islands",
            "CF": "Central African Republic",
            "TD": "Chad",
            "CL": "Chile",
            "CN": "China",
            "CX": "Christmas Island",
            "CC": "Cocos Islands",
            "CO": "Colombia",
            "KM": "Comoros",
            "CK": "Cook Islands",
            "CR": "Costa Rica",
            "HR": "Croatia",
            "CU": "Cuba",
            "CW": "Curacao",
            "CY": "Cyprus",
            "CZ": "Czech Republic",
            "CD": "Democratic Republic of the Congo",
            "DK": "Denmark",
            "DJ": "Djibouti",
            "DM": "Dominica",
            "DO": "Dominican Republic",
            "TL": "East Timor",
            "EC": "Ecuador",
            "EG": "Egypt",
            "SV": "El Salvador",
            "GQ": "Equatorial Guinea",
            "ER": "Eritrea",
            "EE": "Estonia",
            "ET": "Ethiopia",
            "FK": "Falkland Islands",
            "FO": "Faroe Islands",
            "FJ": "Fiji",
            "FI": "Finland",
            "FR": "France",
            "GF": "French Guiana",
            "PF": "French Polynesia",
            "TF": "French Southern Territories",
            "GA": "Gabon",
            "GM": "Gambia",
            "GE": "Georgia",
            "DE": "Germany",
            "GH": "Ghana",
            "GI": "Gibraltar",
            "GR": "Greece",
            "GL": "Greenland",
            "GD": "Grenada",
            "GP": "Guadeloupe",
            "GU": "Guam",
            "GT": "Guatemala",
            "GG": "Guernsey",
            "GN": "Guinea",
            "GW": "Guinea-Bissau",
            "GY": "Guyana",
            "HT": "Haiti",
            "HM": "Heard Island and McDonald Islands",
            "HN": "Honduras",
            "HK": "Hong Kong",
            "HU": "Hungary",
            "IS": "Iceland",
            "IN": "India",
            "ID": "Indonesia",
            "IR": "Iran",
            "IQ": "Iraq",
            "IE": "Ireland",
            "IM": "Isle of Man",
            "IL": "Israel",
            "IT": "Italy",
            "CI": "Ivory Coast",
            "JM": "Jamaica",
            "JP": "Japan",
            "JE": "Jersey",
            "JO": "Jordan",
            "KZ": "Kazakhstan",
            "KE": "Kenya",
            "KI": "Kiribati",
            "XK": "Kosovo",
            "KW": "Kuwait",
            "KG": "Kyrgyzstan",
            "LA": "Laos",
            "LV": "Latvia",
            "LB": "Lebanon",
            "LS": "Lesotho",
            "LR": "Liberia",
            "LY": "Libya",
            "LI": "Liechtenstein",
            "LT": "Lithuania",
            "LU": "Luxembourg",
            "MO": "Macao",
            "MK": "Macedonia",
            "MG": "Madagascar",
            "MW": "Malawi",
            "MY": "Malaysia",
            "MV": "Maldives",
            "ML": "Mali",
            "MT": "Malta",
            "MH": "Marshall Islands",
            "MQ": "Martinique",
            "MR": "Mauritania",
            "MU": "Mauritius",
            "YT": "Mayotte",
            "MX": "Mexico",
            "FM": "Micronesia",
            "MD": "Moldova",
            "MC": "Monaco",
            "MN": "Mongolia",
            "ME": "Montenegro",
            "MS": "Montserrat",
            "MA": "Morocco",
            "MZ": "Mozambique",
            "MM": "Myanmar",
            "NA": "Namibia",
            "NR": "Nauru",
            "NP": "Nepal",
            "NL": "Netherlands",
            "AN": "Netherlands Antilles",
            "NC": "New Caledonia",
            "NZ": "New Zealand",
            "NI": "Nicaragua",
            "NE": "Niger",
            "NG": "Nigeria",
            "NU": "Niue",
            "NF": "Norfolk Island",
            "KP": "North Korea",
            "MP": "Northern Mariana Islands",
            "NO": "Norway",
            "OM": "Oman",
            "PK": "Pakistan",
            "PW": "Palau",
            "PS": "Palestinian Territory",
            "PA": "Panama",
            "PG": "Papua New Guinea",
            "PY": "Paraguay",
            "PE": "Peru",
            "PH": "Philippines",
            "PN": "Pitcairn",
            "PL": "Poland",
            "PT": "Portugal",
            "PR": "Puerto Rico",
            "QA": "Qatar",
            "CG": "Republic of the Congo",
            "RE": "Reunion",
            "RO": "Romania",
            "RU": "Russia",
            "RW": "Rwanda",
            "BL": "Saint Barthelemy",
            "SH": "Saint Helena",
            "KN": "Saint Kitts and Nevis",
            "LC": "Saint Lucia",
            "MF": "Saint Martin",
            "PM": "Saint Pierre and Miquelon",
            "VC": "Saint Vincent and the Grenadines",
            "WS": "Samoa",
            "SM": "San Marino",
            "ST": "Sao Tome and Principe",
            "SA": "Saudi Arabia",
            "SN": "Senegal",
            "RS": "Serbia",
            "CS": "Serbia and Montenegro",
            "SC": "Seychelles",
            "SL": "Sierra Leone",
            "SG": "Singapore",
            "SX": "Sint Maarten",
            "SK": "Slovakia",
            "SI": "Slovenia",
            "SB": "Solomon Islands",
            "SO": "Somalia",
            "ZA": "South Africa",
            "GS": "South Georgia and the South Sandwich Islands",
            "KR": "South Korea",
            "SS": "South Sudan",
            "ES": "Spain",
            "LK": "Sri Lanka",
            "SD": "Sudan",
            "SR": "Suriname",
            "SJ": "Svalbard and Jan Mayen",
            "SZ": "Swaziland",
            "SE": "Sweden",
            "CH": "Switzerland",
            "SY": "Syria",
            "TW": "Taiwan",
            "TJ": "Tajikistan",
            "TZ": "Tanzania",
            "TH": "Thailand",
            "TG": "Togo",
            "TK": "Tokelau",
            "TO": "Tonga",
            "TT": "Trinidad and Tobago",
            "TN": "Tunisia",
            "TR": "Turkey",
            "TM": "Turkmenistan",
            "TC": "Turks and Caicos Islands",
            "TV": "Tuvalu",
            "VI": "U.S. Virgin Islands",
            "UG": "Uganda",
            "UA": "Ukraine",
            "AE": "United Arab Emirates",
            "GB": "United Kingdom",
            "US": "United States",
            "UM": "United States Minor Outlying Islands",
            "UY": "Uruguay",
            "UZ": "Uzbekistan",
            "VU": "Vanuatu",
            "VA": "Vatican",
            "VE": "Venezuela",
            "VN": "Vietnam",
            "WF": "Wallis and Futuna",
            "EH": "Western Sahara",
            "YE": "Yemen",
            "ZM": "Zambia",
            "ZW": "Zimbabwe",
            # Below are not country codes but recognized as regions / TLDs
            "AC": "Ascension Island",
            "EU": "European Union",
            "SU": "Soviet Union",
            "UK": "United Kingdom"
        }

    @staticmethod
    def countryNameAliases() -> typing.Dict[str, str]:
        """Dictionary of other names for countries, mapped to the name countryCodes() uses.

        countryCodes() keeps the names SpiderFoot has always reported in
        COUNTRY_NAME events ("Turkey", "Czech Republic", "Ivory Coast"), so
        existing data, correlation rules and callers comparing names keep
        working. Registries, WHOIS servers and geolocation APIs today use the
        current official names ("Türkiye", "Czechia", "Côte d'Ivoire") or ISO
        3166 long forms ("Korea, Republic of"); this maps them to those
        names. Use countryNameFromName() to look a name up.

        Returns:
            dict[str, str]: other country name -> name used by countryCodes()
        """
        return {
            # Current official short names
            "Türkiye": "Turkey",
            "Turkiye": "Turkey",
            "Republic of Türkiye": "Turkey",
            "Republic of Turkey": "Turkey",
            "Czechia": "Czech Republic",
            "North Macedonia": "Macedonia",
            "Republic of North Macedonia": "Macedonia",
            "Eswatini": "Swaziland",
            "Kingdom of Eswatini": "Swaziland",
            "Côte d'Ivoire": "Ivory Coast",
            "Côte d’Ivoire": "Ivory Coast",
            "Cote d'Ivoire": "Ivory Coast",
            "Cote d’Ivoire": "Ivory Coast",
            "Cabo Verde": "Cape Verde",
            "Timor-Leste": "East Timor",
            "Burma": "Myanmar",
            "Holy See": "Vatican",
            "Vatican City": "Vatican",
            "Vatican City State": "Vatican",
            "State of Palestine": "Palestinian Territory",
            "Palestine": "Palestinian Territory",
            "Palestinian Territories": "Palestinian Territory",
            # ISO 3166 / UN long and inverted forms
            "United States of America": "United States",
            "United Kingdom of Great Britain and Northern Ireland": "United Kingdom",
            "Great Britain": "United Kingdom",
            "Russian Federation": "Russia",
            "Republic of Korea": "South Korea",
            "Korea, Republic of": "South Korea",
            "Democratic People's Republic of Korea": "North Korea",
            "Korea, Democratic People's Republic of": "North Korea",
            "Viet Nam": "Vietnam",
            "Lao People's Democratic Republic": "Laos",
            "Iran, Islamic Republic of": "Iran",
            "Islamic Republic of Iran": "Iran",
            "Syrian Arab Republic": "Syria",
            "Republic of Moldova": "Moldova",
            "Moldova, Republic of": "Moldova",
            "United Republic of Tanzania": "Tanzania",
            "Tanzania, United Republic of": "Tanzania",
            "Plurinational State of Bolivia": "Bolivia",
            "Bolivia, Plurinational State of": "Bolivia",
            "Bolivarian Republic of Venezuela": "Venezuela",
            "Venezuela, Bolivarian Republic of": "Venezuela",
            "Brunei Darussalam": "Brunei",
            "Federated States of Micronesia": "Micronesia",
            "Micronesia, Federated States of": "Micronesia",
            "Taiwan, Province of China": "Taiwan",
            "Palestine, State of": "Palestinian Territory",
            "Congo, The Democratic Republic of the": "Democratic Republic of the Congo",
            "Democratic Republic of Congo": "Democratic Republic of the Congo",
            "DR Congo": "Democratic Republic of the Congo",
            "Republic of Congo": "Republic of the Congo",
            "Congo Republic": "Republic of the Congo",
            "Kyrgyz Republic": "Kyrgyzstan",
            "Slovak Republic": "Slovakia",
            "Republic of Ireland": "Ireland",
            "Falkland Islands (Malvinas)": "Falkland Islands",
            "Cocos (Keeling) Islands": "Cocos Islands",
            "Pitcairn Islands": "Pitcairn",
            "Virgin Islands, British": "British Virgin Islands",
            "Virgin Islands, U.S.": "U.S. Virgin Islands",
            "United States Virgin Islands": "U.S. Virgin Islands",
            "Saint Martin (French part)": "Saint Martin",
            "Sint Maarten (Dutch part)": "Sint Maarten",
            "Bonaire, Sint Eustatius and Saba": "Bonaire, Saint Eustatius and Saba",
            "Saint Helena, Ascension and Tristan da Cunha": "Saint Helena",
            "The Bahamas": "Bahamas",
            "The Gambia": "Gambia",
            # Names geolocation databases (MaxMind GeoIP2/GeoLite2 and the
            # APIs built on them) report
            "The Netherlands": "Netherlands",
            "Kingdom of the Netherlands": "Netherlands",
            "Republic of Lithuania": "Lithuania",
            "Hashemite Kingdom of Jordan": "Jordan",
            "Bonaire, Sint Eustatius, and Saba": "Bonaire, Saint Eustatius and Saba",
            # Spellings with diacritics
            "Åland Islands": "Aland Islands",
            "Curaçao": "Curacao",
            "Réunion": "Reunion",
            "Saint Barthélemy": "Saint Barthelemy",
            "São Tomé and Príncipe": "Sao Tome and Principe",
            "Macau": "Macao",
        }

    @staticmethod
    def countryNameFromName(name: str) -> typing.Optional[str]:
        """Return the name countryCodes() uses for a country name or one of its other names.

        Case, surrounding whitespace and the apostrophe style are ignored,
        with Turkish capitals handled ("TÜRKİYE" is "Türkiye").

        Args:
            name (str): country name, such as "Türkiye", "Czechia" or "Korea, Republic of"

        Returns:
            str: country name, or None if the name is not a known country
        """
        if not isinstance(name, str):
            return None

        def fold(s: str) -> str:
            return " ".join(s.replace('İ', 'I').replace('’', "'").casefold().split())

        names = {fold(n): n for n in SpiderFootHelpers.countryCodes().values()}
        for alias, canonical in SpiderFootHelpers.countryNameAliases().items():
            names.setdefault(fold(alias), canonical)

        return names.get(fold(name))

    @staticmethod
    @functools.lru_cache(maxsize=1)
    def multiTenantHosts() -> typing.FrozenSet[str]:
        """Host names shared by many tenants, read from spiderfoot/dicts/multitenant-hosts.txt.

        On these hosts anyone can publish pages, files, forms or short links
        under the platform's own host name (docs.google.com, github.com,
        bit.ly, t.co, www.dropbox.com). A URL on one of them in a phishing or
        malware feed says something about that URL, not about the host, so
        URL-feed modules should not report the host itself as malicious.

        Returns:
            frozenset[str]: lowercase host names, without "www."

        Raises:
            IOError: Error reading the host list
        """
        try:
            with resources.files('spiderfoot.dicts').joinpath('multitenant-hosts.txt').open('r', encoding='utf-8') as f:
                hosts = (line.split('#', 1)[0].strip().lower() for line in f)
                return frozenset(h for h in hosts if h)
        except BaseException as e:
            raise IOError("Could not read multi-tenant host list 'multitenant-hosts.txt'") from e

    @staticmethod
    def isMultiTenantHost(host: str) -> bool:
        """Check whether a host name (or the host of a URL) is a multi-tenant platform host.

        See multiTenantHosts(). Matching is exact, ignoring case, a trailing
        dot and a leading "www.": "www.dropbox.com" matches, but a tenant's
        own subdomain such as "someone.github.io" does not.

        Args:
            host (str): host name or URL

        Returns:
            bool: host is shared by many tenants
        """
        if not isinstance(host, str) or not host.strip():
            return False

        host = host.strip()
        if '://' in host or host.startswith('//'):
            # Feed URLs are untrusted; a malformed one ("http://[abc") is no host
            try:
                host = urllib.parse.urlsplit(host if '://' in host else f"http:{host}").hostname or ''
            except ValueError:
                return False

        host = host.lower().rstrip('.')
        if host.startswith('www.'):
            host = host[4:]

        return host in SpiderFootHelpers.multiTenantHosts()

    @staticmethod
    @functools.lru_cache(maxsize=1)
    def accountSites() -> typing.Mapping[str, typing.Tuple[str, str, typing.Optional[str]]]:
        """Sites that more than one module reports accounts on, read from spiderfoot/dicts/account-sites.json.

        sfp_accounts, sfp_tool_userscanner, sfp_gamingprofiles, sfp_youtube,
        sfp_telegram and sfp_discord can find the same account; they build its
        ACCOUNT_EXTERNAL_OWNED data with accountEventData() so that it merges.
        The convention is documented at the top of modules/sfp_accounts.py.

        Returns:
            Mapping[str, tuple]: read-only; site key -> (label, category,
            profile URL template with one "{account}", or None for a site
            with no public profile page)

        Raises:
            IOError: Error reading the site list
        """
        try:
            text = resources.files('spiderfoot.dicts').joinpath('account-sites.json').read_text(encoding='utf-8')
            sites = {
                str(key): (str(site['label']), str(site['category']), site.get('url'))
                for key, site in json.loads(text)['sites'].items()
            }
        except Exception as e:
            raise IOError("Could not read account site list 'account-sites.json'") from e

        return types.MappingProxyType(sites)

    @staticmethod
    def accountEventData(siteKey: str, name: str) -> str:
        """ACCOUNT_EXTERNAL_OWNED data for an account on one of the accountSites().

        Every module that reports an account on a shared site uses this, so
        the same account is reported with byte-identical data:
        "{label} (Category: {category})\\n<SFURL>{url}</SFURL>", where the
        URL is the site's profile page for the name exactly as it was looked
        up (the USERNAME, not the platform's spelling of it or a numeric id),
        percent-encoded. For a site with no public profile page (Discord) it
        is "{label} (Category: {category})\\nUsername {name} is registered
        ({label} has no public profile URL)", with the name lower-cased.

        Args:
            siteKey (str): accountSites() key, such as "steam" or "telegram"
            name (str): the name as looked up

        Returns:
            str: event data

        Raises:
            KeyError: siteKey is not one of the accountSites()
            ValueError: name is empty or not a string
        """
        sites = SpiderFootHelpers.accountSites()
        if siteKey not in sites:
            raise KeyError(f"Not a shared account site: {siteKey}")
        if not isinstance(name, str) or not name:
            raise ValueError(f"No account name given for {siteKey}")

        label, category, template = sites[siteKey]
        if template is None:
            return f"{label} (Category: {category})\nUsername {name.lower()} is registered ({label} has no public profile URL)"

        url = template.replace('{account}', urllib.parse.quote(name, safe=''))
        return f"{label} (Category: {category})\n<SFURL>{url}</SFURL>"

    @staticmethod
    def sanitiseInput(cmd: str, extra: typing.Optional[typing.List[str]] = None) -> bool:
        """Verify input command is safe to execute

        Args:
            cmd (str): The command to check
            extra (list[str]): Additional characters to consider safe

        Returns:
            bool: command is "safe"
        """
        if not extra:
            extra = []

        chars = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
                 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                 '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '.']

        if extra:
            chars.extend(extra)

        for c in cmd:
            if c.lower() not in chars:
                return False

        if '..' in cmd:
            return False

        if cmd.startswith("-"):
            return False

        if len(cmd) < 3:
            return False

        return True

    @staticmethod
    def csvCell(value: typing.Any) -> typing.Any:
        """A value for a CSV export, neutralised so a spreadsheet never runs it as a formula.

        Args:
            value: cell value; only text is changed

        Returns:
            the value, with a leading single quote when it is text starting with
            =, +, -, @, a tab or a carriage return, unless it is a plain number ("-5", "+1.5e3")
        """
        if isinstance(value, str) and value.startswith(CSV_FORMULA_START) and not _CSV_PLAIN_NUMBER.fullmatch(value):
            return "'" + value
        return value
