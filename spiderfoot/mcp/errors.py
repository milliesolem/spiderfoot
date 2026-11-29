# -*- coding: utf-8 -*-
"""Exceptions raised by the SpiderFoot MCP backends.

Every exception in this module carries a message that is safe to show to an
MCP client: no stack traces, no credentials, no raw HTTP bodies. The tool
layer turns them into MCP tool errors (``isError: true``).
"""


class SpiderFootMCPError(Exception):
    """Base class for errors whose message is safe to return to the client."""


class InvalidInputError(SpiderFootMCPError):
    """The caller supplied an argument that failed validation."""


class NotFoundError(SpiderFootMCPError):
    """A scan, result or correlation does not exist."""


class OperationNotAllowedError(SpiderFootMCPError):
    """The operation is valid but not permitted in the current mode or state."""


class BackendUnavailableError(SpiderFootMCPError):
    """The SpiderFoot web UI or database could not be reached."""


class BackendError(SpiderFootMCPError):
    """The backend answered, but with something we could not use."""
