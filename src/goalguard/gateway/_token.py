"""Unforgeable capability token enforcing ToolGateway exclusivity (§5)."""

from __future__ import annotations

import sys
from typing import Final

_SECRET_CAPABILITY: Final[object] = object()
_AUTHORIZED_CALLER_MODULE: Final[str] = "goalguard.gateway.engine"


class GatewayBypassError(PermissionError):
    """Raised when any tool implementation is invoked outside ToolGateway."""


final_cls_doc = "Opaque capability token minted exclusively inside goalguard.gateway.engine."


class _GatewayExecutionToken:
    __doc__ = final_cls_doc
    __slots__ = ("_secret",)

    def __init__(self, secret: object) -> None:
        if secret is not _SECRET_CAPABILITY:
            raise GatewayBypassError(
                "Direct construction of _GatewayExecutionToken is forbidden; "
                "all tool executions must pass through ToolGateway."
            )
        self._secret = secret

    def __init_subclass__(cls) -> None:
        raise GatewayBypassError("Subclassing _GatewayExecutionToken is forbidden.")


def _mint_gateway_token() -> _GatewayExecutionToken:
    """Mint a capability token; fails closed unless called directly from ToolGateway engine."""
    caller_frame = sys._getframe(1)
    caller_module = caller_frame.f_globals.get("__name__", "")
    if caller_module != _AUTHORIZED_CALLER_MODULE:
        raise GatewayBypassError(
            f"Unauthorized token mint attempt from module '{caller_module}'. "
            f"Only '{_AUTHORIZED_CALLER_MODULE}' may mint execution tokens."
        )
    return _GatewayExecutionToken(_SECRET_CAPABILITY)


def verify_gateway_token(token: object) -> None:
    """Fail-closed check required at the entry point of every tool handler."""
    if type(token) is not _GatewayExecutionToken or token._secret is not _SECRET_CAPABILITY:
        raise GatewayBypassError(
            "Tool execution blocked: missing or forged ToolGateway capability token."
        )
