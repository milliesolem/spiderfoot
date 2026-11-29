"""The SF_OFFLINE=1 network guard of the offline test layers. Standard library only.

test/unit and test/integration (not test/integration/modules) may use
loopback and nothing else. With SF_OFFLINE=1, test/conftest.py adds an audit
hook (sys.addaudithook) to the pytest process: every socket connect, sendto
and name lookup is checked with check() below, and one that would leave the
machine raises as if the network were down and fails the test that made it,
even when the code under test swallowed the error.

Tests also start Python processes of their own: sf.py, sfcli.py and the MCP
server with subprocess, and scanners that the web UI starts with
multiprocessing's "spawn". None of those inherit an audit hook, so
test/conftest.py also puts this directory first on PYTHONPATH. Every Python
process started from a test then imports sitecustomize.py from here, which
calls install_child_guard(): the same check, and each blocked use is also
written to a file in $SF_OFFLINE_REPORT, which test/conftest.py reads after
each test phase and reports against the test that was running.

In the pytest process itself, test/conftest.py sets managed = True: its own
hook attributes network use to the running test, and the child hook is idle.
"""

import contextlib
import errno
import ipaddress
import os
import socket
import sys
import threading

REPORT_ENV = "SF_OFFLINE_REPORT"

# The only name a test may look up: every hosts file answers it, so the
# lookup never reaches DNS. Other "local" names are not answered everywhere:
# glibc sends 'app.localhost', 'localhost.localdomain' and (outside Debian's
# hosts file) 'ip6-localhost' to the configured DNS server, which may answer
# 127.0.0.1 online and fails offline; systemd-resolved answers them locally.
# A test that passes only where they resolve is not offline.
LOCAL_NAMES = ("localhost",)
# The only addresses a reverse lookup may ask for, for the same reason: the
# hosts file names them. Any other address, loopback included (127.0.0.5,
# 0.0.0.0), is a PTR query to the DNS server.
LOCAL_REVERSE = (ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1"))

# True in a pytest process whose test/conftest.py does the guarding
managed = False

_lock = threading.Lock()


def _host(host) -> str:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return str(host).strip("[]").split("%", 1)[0]


def _ip(host):
    """host as an ipaddress object (an IPv4-mapped IPv6 address as IPv4), or None."""
    try:
        ip = ipaddress.ip_address(_host(host))
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip


def is_local_name(host) -> bool:
    """True for no host (a passive or loopback lookup) or 'localhost', which need no DNS.

    Args:
        host (str): name

    Returns:
        bool: looking the name up stays on this machine
    """
    if host is None or host in ("", b""):
        return True
    return _host(host).rstrip(".").lower() in LOCAL_NAMES


def is_local_address(host) -> bool:
    """True for a loopback or unspecified IP address, or a name that is looked up locally.

    Args:
        host (str): address or name

    Returns:
        bool: the host is this machine
    """
    if is_local_name(host):
        return True
    ip = _ip(host)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def is_ip_literal(host) -> bool:
    """True for a numeric IPv4 or IPv6 address, which needs no lookup.

    Args:
        host (str): address or name

    Returns:
        bool: host is an IP address
    """
    try:
        ipaddress.ip_address(_host(host))
    except ValueError:
        return False
    return True


def check(event: str, args: tuple):
    """Classify one audit event.

    Args:
        event (str): audit event name
        args (tuple): audit event arguments

    Returns:
        tuple: (description, exception to raise) for a network use that
        leaves the machine, or None
    """
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        sock, address = args[0], args[1]
        if getattr(sock, "family", None) not in (socket.AF_INET, socket.AF_INET6):
            return None
        if not isinstance(address, tuple) or len(address) < 2:
            return None
        host, port = address[0], address[1]
        # DNS to a loopback stub resolver (127.0.0.53 on Ubuntu) still asks
        # the internet; a test's own fake DNS server listens on a high port.
        if is_local_address(host) and port != 53:
            return None
        return (f"{event} {host}:{port}",
                OSError(errno.ENETUNREACH, f"SF_OFFLINE=1 blocked {event} to {host}:{port}"))
    if event in ("socket.getaddrinfo", "socket.gethostbyname"):
        # gethostbyname_ex raises socket.gethostbyname too
        host = args[0]
        # a numeric address needs no lookup; connecting to it is checked above
        if is_local_name(host) or is_ip_literal(host):
            return None
        return (f"{event} {host!r}",
                socket.gaierror(socket.EAI_NONAME, f"SF_OFFLINE=1 blocked {event} of {host!r}"))
    if event in ("socket.gethostbyaddr", "socket.getnameinfo"):
        # the getnameinfo event carries no flags, so a numeric-only call
        # (NI_NUMERICHOST) cannot be told apart and is held to the same rule
        target = args[0]
        host = target[0] if isinstance(target, tuple) and target else target
        if is_local_name(host) or _ip(host) in LOCAL_REVERSE:
            return None
        return (f"{event} {host!r}",
                socket.herror(1, f"SF_OFFLINE=1 blocked {event} of {host!r}"))
    return None


def _process_label() -> str:
    """What this process runs, for the report: the script or module, not its arguments."""
    argv = list(getattr(sys, "orig_argv", None) or sys.argv)[1:]
    if argv[:1] == ["-m"] and len(argv) > 1:
        return "-m " + argv[1]
    if argv[:1] == ["-c"]:
        return "multiprocessing child" if "--multiprocessing-fork" in argv else "python -c"
    return os.path.basename(argv[0]) if argv else "python"


def _child_audit(event: str, args: tuple) -> None:
    if managed or not event.startswith("socket."):
        return
    found = check(event, args)
    if found is None:
        return
    description, exc = found
    report = os.environ.get(REPORT_ENV)
    if report:
        line = f"{description} (child process {os.getpid()}, {_process_label()})\n"
        with contextlib.suppress(OSError), _lock, \
                open(os.path.join(report, f"child-{os.getpid()}.log"), "a", encoding="utf-8") as fp:
            fp.write(line)
    raise exc


def install_child_guard() -> bool:
    """Guard this process if SF_OFFLINE=1 (called by sitecustomize.py at start-up).

    Returns:
        bool: the guard was installed
    """
    if os.environ.get("SF_OFFLINE") != "1":
        return False
    sys.addaudithook(_child_audit)
    return True
