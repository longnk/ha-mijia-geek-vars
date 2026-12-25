"""实体命名辅助。"""

from __future__ import annotations

import re

from .const import DOMAIN


def hub_key(hub_did: str) -> str:
    """把网关 DID 规范化为实体标识片段。"""
    key = re.sub(r"[^a-z0-9]+", "_", str(hub_did or "").strip().lower()).strip("_")
    return key or "hub"


def entity_unique_id(hub_did: str, suffix: str) -> str:
    return f"{DOMAIN}_{hub_key(hub_did)}_{suffix}"


def entity_id_for(platform: str, hub_did: str, suffix: str) -> str:
    return f"{platform}.{entity_unique_id(hub_did, suffix)}"