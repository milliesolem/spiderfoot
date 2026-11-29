# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_portscan_tcp
# Purpose:      SpiderFoot plug-in for performing a basic TCP port scan of IP
#               addresses identified.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     20/02/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import random
import threading

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_portscan_tcp(SpiderFootPlugin):

    meta = {
        'name': "Port Scanner - TCP",
        'summary': "Scans for commonly open TCP ports on Internet-facing systems.",
        'flags': ["slow", "invasive"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Crawling and Scanning"]
    }

    # Default options
    opts = {
        # Commonly used ports on external-facing systems
        'ports': ['21', '22', '23', '25', '53', '79', '80', '81', '88', '110', '111',
                  '113', '119', '123', '137', '138', '139', '143', '161', '179',
                  '389', '443', '445', '465', '512', '513', '514', '515', '3306',
                  '5432', '1521', '2638', '1433', '3389', '5900', '5901', '5902',
                  '5903', '5631', '631', '636',
                  '990', '992', '993', '995', '1080', '8080', '8888', '9000'],
        'timeout': 15,
        'maxthreads': 10,
        'randomize': True,
        'netblockscan': True,
        'netblockscanmax': 24
    }

    # Option descriptions
    optdescs = {
        'maxthreads': "Number of ports to try to open simultaneously (number of threads to spawn at once.)",
        'ports': r"The TCP ports to scan. Prefix with an '@' to iterate through a file containing ports to try (one per line), e.g. @C:\ports.txt or @/home/bob/ports.txt. Or supply a URL to load the list from there.",
        'timeout': "Seconds before giving up on a port.",
        'randomize': "Randomize the order of ports scanned.",
        'netblockscan': "Port scan all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to scan IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    portlist = list()
    portResults = dict()
    lock = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Network"
        self.lock = threading.Lock()
        self.errorState = False
        # Instance copies: the class attributes are shared by every instance,
        # so appending to them would pile up ports from earlier scans.
        self.portlist = list()
        self.portResults = dict()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        ports = self.opts['ports']
        if isinstance(ports, str):
            ports = ports.split(",")

        portlist = list()
        first = str(ports[0]).strip() if ports else ''
        if first.startswith("http://") or first.startswith("https://") or first.startswith("@"):
            file_ports = self.sf.optValueToData(first)
            if file_ports:
                portlist = file_ports.split("\n")
            else:
                self.error(f"Could not load ports from {first}")
        else:
            portlist = ports

        # Convert to integers
        for port in set(portlist):
            try:
                port = int(port)
            except (TypeError, ValueError):
                self.debug(f"Skipping invalid port '{port}' specified in port list")
                continue
            if not 0 < port < 65536:
                self.debug(f"Skipping out of range port '{port}' specified in port list")
                continue
            if port not in self.portlist:
                self.portlist.append(port)

        if self.opts['randomize']:
            random.SystemRandom().shuffle(self.portlist)
        else:
            self.portlist.sort()

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['IP_ADDRESS', 'NETBLOCK_OWNER']

    # What events this module produces
    def producedEvents(self):
        return ["TCP_PORT_OPEN", "TCP_PORT_OPEN_BANNER"]

    def tryPort(self, ip, port):
        peer = f"{ip}:{port}"

        try:
            sock = self.sf.safeSocket(ip, port, self.opts['timeout'])
        except Exception:
            with self.lock:
                self.portResults[peer] = False
            return

        # The port is open, see if the service greets us with a banner.
        # Read outside the lock: recv() can block for the whole timeout and
        # holding the lock meanwhile would serialise every other port check.
        result = True
        try:
            banner = sock.recv(4096)
            if banner:
                result = banner
        except Exception:
            # No banner within the timeout, but the port is open
            pass
        finally:
            sock.close()

        with self.lock:
            self.portResults[peer] = result

    def tryPortWrapper(self, ip, portList):
        self.portResults = dict()
        threads = []

        # Spawn threads for scanning
        for port in portList:
            self.info(f"Spawning thread to check port: {port} on {ip}")
            t = threading.Thread(name=f"sfp_portscan_tcp_{port}", target=self.tryPort, args=(ip, port))
            t.start()
            threads.append(t)

        # Block until this batch is finished. Joining our own threads (rather
        # than polling every thread in the process by name) keeps concurrent
        # scans from waiting on each other.
        for t in threads:
            t.join()

        # Report in scan order, not in the order the threads finished
        return {f"{ip}:{port}": self.portResults[f"{ip}:{port}"]
                for port in portList if f"{ip}:{port}" in self.portResults}

    # Generate TCP_PORT_OPEN_BANNER event
    def sendEvent(self, resArray, srcEvent):
        for cp in resArray:
            if not resArray[cp]:
                continue

            self.info(f"TCP port {cp} found to be OPEN.")
            evt = SpiderFootEvent("TCP_PORT_OPEN", cp, self.__name__, srcEvent)
            self.notifyListeners(evt)

            if resArray[cp] is not True:
                banner = str(resArray[cp], 'utf-8', errors='replace')
                bevt = SpiderFootEvent("TCP_PORT_OPEN_BANNER", banner, self.__name__, evt)
                self.notifyListeners(bevt)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not self.portlist:
            self.error('No ports specified in port list')
            self.errorState = True
            return

        scanIps = list()
        if eventName == "NETBLOCK_OWNER":
            if not self.opts['netblockscan']:
                self.debug(f"Scanning of owned netblocks is disabled. Skipping netblock {eventData}.")
                return

            try:
                net = IPNetwork(eventData)
            except Exception as e:
                self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
                return

            if net.prefixlen < self.opts['netblockscanmax']:
                self.debug(f"Skipping port scanning of owned net block {eventData}, too big.")
                return

            # Leave out the network and broadcast addresses
            for ip in net.iter_hosts():
                scanIps.append(str(ip))
        else:
            scanIps.append(eventData)

        for ipAddr in scanIps:
            if ipAddr in self.results:
                self.debug(f"Skipping {ipAddr} as already scanned.")
                continue

            self.results[ipAddr] = True

            self.info(f"Scanning {len(set(self.portlist))} ports on {ipAddr}")

            i = 0
            portArr = []
            for port in self.portlist:
                if self.checkForStop():
                    return

                if i < self.opts['maxthreads']:
                    portArr.append(port)
                else:
                    self.sendEvent(self.tryPortWrapper(ipAddr, portArr), event)
                    i = 0
                    portArr = [port]

                i += 1

            # Scan whatever is remaining
            self.sendEvent(self.tryPortWrapper(ipAddr, portArr), event)

# End of sfp_portscan_tcp class
