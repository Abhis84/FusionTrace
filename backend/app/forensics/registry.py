"""Registry of all five FusionTrace digital forensic engines."""
from __future__ import annotations

from .base import ForensicAdapter
from .browser import BrowserForensicsAdapter
from .disk import DiskForensicsAdapter
from .memory import MemoryForensicsAdapter
from .mobile import MobileForensicsAdapter
from .network import NetworkForensicsAdapter

ENGINES: dict[str, ForensicAdapter] = {
    "disk": DiskForensicsAdapter(),
    "memory": MemoryForensicsAdapter(),
    "network": NetworkForensicsAdapter(),
    "browser": BrowserForensicsAdapter(),
    "mobile": MobileForensicsAdapter(),
}


def get_engine(name: str) -> ForensicAdapter | None:
    return ENGINES.get(name)


def list_engine_statuses() -> list[dict]:
    items: list[dict] = []
    for key, adapter in ENGINES.items():
        deps = adapter.check_dependencies()
        items.append({
            "engine": key,
            "display_name": adapter.display_name,
            "description": adapter.description,
            "supported_types": list(adapter.supported_types),
            **deps,
        })
    return items
