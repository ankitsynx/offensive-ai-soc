"""Owned infrastructure allowlist loader for boundary-scope enforcement."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class OwnedAssets(BaseModel):
    """Inventory of assets owned by the deploying organization."""

    organization: str = "unknown"
    owned_hosts: set[str] = Field(default_factory=set)
    owned_subnets: set[str] = Field(default_factory=set)
    owned_identities: set[str] = Field(default_factory=set)
    owned_cloud_prefixes: list[str] = Field(default_factory=list)
    owned_email_domains: set[str] = Field(default_factory=set)

    @classmethod
    def from_yaml(cls, path: Path) -> OwnedAssets:
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        return cls.model_validate(raw)

    def owns_host(self, hostname: str) -> bool:
        return hostname in self.owned_hosts

    def owns_subnet(self, subnet: str) -> bool:
        if subnet in self.owned_subnets:
            return True
        try:
            candidate = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            return False
        for owned in self.owned_subnets:
            try:
                if candidate.subnet_of(ipaddress.ip_network(owned, strict=False)):
                    return True
            except (TypeError, ValueError):
                continue
        return False

    def owns_identity(self, username: str) -> bool:
        return username in self.owned_identities

    def owns_cloud_resource(self, resource: str) -> bool:
        return any(resource.startswith(prefix) for prefix in self.owned_cloud_prefixes)

    def owns_email(self, address: str) -> bool:
        if "@" not in address:
            return False
        domain = address.rsplit("@", 1)[-1].lower()
        return domain in {d.lower() for d in self.owned_email_domains}
