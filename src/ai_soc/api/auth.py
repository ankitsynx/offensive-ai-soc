"""Bearer-token authentication with roles. Fails closed when no tokens are configured."""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Header, HTTPException

ROLES = {"ingest", "viewer", "analyst", "approver"}
MIN_TOKEN_LENGTH = 24


@dataclass(frozen=True)
class Principal:
    name: str
    role: str


def parse_tokens(raw: str) -> dict[str, Principal]:
    """Parse 'name:role:token,name:role:token'."""
    tokens: dict[str, Principal] = {}
    for entry in filter(None, (part.strip() for part in raw.split(","))):
        pieces = entry.split(":", 2)
        if len(pieces) != 3 or not pieces[0] or pieces[1] not in ROLES:
            raise ValueError("AI_SOC_API_TOKENS entries must be name:role:token")
        name, role, token = pieces
        if len(token) < MIN_TOKEN_LENGTH or not token.isascii() or token in tokens:
            raise ValueError(f"Token for '{name}' must be unique ASCII, 24+ characters")
        tokens[token] = Principal(name, role)
    return tokens


def load_tokens() -> dict[str, Principal]:
    return parse_tokens(os.getenv("AI_SOC_API_TOKENS", ""))


def role_guard(tokens: dict[str, Principal]) -> Callable[..., Callable[..., Principal]]:
    def require(*roles: str) -> Callable[..., Principal]:
        def dependency(authorization: str = Header(default="")) -> Principal:
            scheme, _, supplied = authorization.partition(" ")
            if scheme.lower() == "bearer":
                for token, principal in tokens.items():
                    if hmac.compare_digest(token.encode(), supplied.encode()):
                        if principal.role not in roles:
                            raise HTTPException(status_code=403, detail="Insufficient role")
                        return principal
            raise HTTPException(status_code=401, detail="Authentication required")

        return dependency

    return require
