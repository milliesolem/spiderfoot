# -*- coding: utf-8 -*-
"""Streamable HTTP transport: DNS-rebinding protection and optional bearer token."""

import hmac
import ipaddress
import json
import typing

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings


def is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _host_and_port(name: str) -> typing.Tuple[str, str]:
    """Split 'host', 'host:port', '[v6]', '[v6]:port' or a bare IPv6 address."""
    name = name.strip()
    if name.startswith("["):
        end = name.find("]")
        rest = name[end + 1:]
        return name[:end + 1], rest[1:] if rest.startswith(":") else ""
    if name.count(":") > 1:
        return f"[{name}]", ""
    if ":" in name:
        host, port = name.rsplit(":", 1)
        return host, port
    return name, ""


def transport_security(host: str, extra_hosts: typing.Sequence[str] = ()) -> TransportSecuritySettings:
    """Host/Origin allow-lists for DNS-rebinding protection (always enabled).

    Loopback and wildcard binds accept the loopback names on any port. A bind
    to a specific address accepts that address. ``--allowed-host`` values add
    more names (for example the public name used through a reverse proxy),
    with or without a port.
    """
    hosts: typing.List[str] = []
    origins: typing.List[str] = []

    def allow(name: str) -> None:
        if not name or not name.strip():
            return
        h, port = _host_and_port(name)
        if port:
            new_hosts = [f"{h}:{port}"]
            new_origins = [f"http://{h}:{port}", f"https://{h}:{port}"]
        else:
            new_hosts = [h, f"{h}:*"]
            new_origins = [f"http://{h}", f"https://{h}", f"http://{h}:*", f"https://{h}:*"]
        hosts.extend(x for x in new_hosts if x not in hosts)
        origins.extend(x for x in new_origins if x not in origins)

    wildcard = host in ("0.0.0.0", "::", "")  # nosec B104 - only used to decide which names to allow
    if wildcard or is_loopback(host):
        for name in ("127.0.0.1", "localhost", "[::1]"):
            allow(name)
    if not wildcard and not is_loopback(host):
        allow(host)
    for name in extra_hosts:
        allow(name)
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


class BearerTokenMiddleware:
    """ASGI middleware requiring ``Authorization: Bearer <token>`` on every HTTP request."""

    def __init__(self, app: typing.Any, token: str) -> None:
        if not token or not token.strip():
            raise ValueError("token must not be empty")
        if token != token.strip():
            raise ValueError("token must not have leading or trailing whitespace")
        self.app = app
        self._token = token.encode("utf-8")

    async def __call__(self, scope: dict, receive: typing.Callable, send: typing.Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        supplied = b""
        for name, value in scope.get("headers") or []:
            if name.lower() == b"authorization":
                supplied = value
                break
        scheme, _, credentials = supplied.partition(b" ")
        if scheme.lower() != b"bearer" or not hmac.compare_digest(credentials.strip(), self._token):
            body = json.dumps({"error": "unauthorized", "message": "A valid bearer token is required."}).encode()
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", b'Bearer realm="spiderfoot-mcp"'),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def build_http_app(server: MCPServer, host: str, token: typing.Optional[str] = None,
                   allowed_hosts: typing.Sequence[str] = (), path: str = "/mcp") -> typing.Any:
    """The streamable HTTP ASGI app, wrapped with the bearer check when a token is set."""
    app = server.streamable_http_app(streamable_http_path=path, host=host,
                                     transport_security=transport_security(host, allowed_hosts))
    if token:
        return BearerTokenMiddleware(app, token)
    return app


def run_http(app: typing.Any, host: str, port: int, log_level: str = "warning") -> None:
    """Serve the ASGI app with uvicorn until interrupted."""
    import uvicorn

    config = uvicorn.Config(app, host=host, port=port, log_level=log_level.lower(), access_log=False,
                            server_header=False, proxy_headers=False)
    uvicorn.Server(config).run()
