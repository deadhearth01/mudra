"""Hot-reloading view of the Sentinel catalogue (agents.yaml, resources.yaml, tools.yaml).

Every file is re-read when its mtime changes, so judges' runtime edits (a new agent, a reclassified resource, a
remapped tool) apply on the next call with no restart. Reload events are reported to a listener so they land in
the audit trail.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
LEVEL_NAMES = ["Public", "Internal", "Confidential", "Restricted"]


def level(name: str | None, default: int = 1) -> int:
    if name is None:
        return default
    return LEVELS.get(str(name).strip().lower(), default)


@dataclass(frozen=True)
class ToolInfo:
    name: str
    action: str  # read | write | egress | unknown
    resource_template: str


@dataclass(frozen=True)
class ResourceInfo:
    id: str
    classification: int  # 0..3
    owner: str
    external_content: bool
    known: bool  # False: not in the catalogue (runtime-created or unresolved), default classification applied


class Catalog:
    def __init__(self, directory: Path, on_reload: Callable[[str, str], None] | None = None) -> None:
        self.directory = Path(directory)
        self._cache: dict[str, tuple[int, dict, str]] = {}
        self._lock = threading.Lock()
        self._on_reload = on_reload

    def _load(self, name: str) -> dict:
        path = self.directory / f"{name}.yaml"
        mtime = path.stat().st_mtime_ns
        cached = self._cache.get(name)
        if cached is not None and cached[0] == mtime:
            return cached[1]
        with self._lock:
            cached = self._cache.get(name)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            raw = path.read_bytes()
            data = yaml.safe_load(raw) or {}
            digest = hashlib.sha256(raw).hexdigest()[:16]
            changed = cached is not None and cached[2] != digest
            self._cache[name] = (mtime, data, digest)
        if changed and self._on_reload is not None:
            self._on_reload(name, digest)
        return data

    def digest(self) -> dict[str, str]:
        for n in ("agents", "resources", "tools"):
            self._load(n)
        return {n: v[2] for n, v in self._cache.items()}

    # ---- agents -------------------------------------------------------------------------------------------
    def agents(self) -> dict:
        return self._load("agents")

    def agent_for_token(self, token: str) -> str | None:
        """Constant-time comparison against every agent's token. Tokens are never hard-coded: judges rotate
        them in $SENTINEL_CATALOG_DIR/agents.yaml and this re-reads the file when it changes."""
        if not token:
            return None
        found = None
        for agent_id, info in self.agents().items():
            candidate = str((info or {}).get("dev_token") or (info or {}).get("token") or "")
            if candidate and hmac.compare_digest(token.encode(), candidate.encode()):
                found = agent_id
        return found

    def agent_name(self, agent_id: str) -> str:
        info = self.agents().get(agent_id) or {}
        return str(info.get("name") or agent_id)

    # ---- tools ----------------------------------------------------------------------------------------------
    def tool(self, name: str) -> ToolInfo:
        entry = self._load("tools").get(name)
        if not isinstance(entry, dict):
            return ToolInfo(name, "unknown", "unknown")
        return ToolInfo(name, str(entry.get("action", "unknown")), str(entry.get("resource", "unknown")))

    def tool_names(self) -> list[str]:
        return list(self._load("tools").keys())

    @staticmethod
    def resolve(template: str, args: dict) -> str:
        try:
            return template.format(**{k: v for k, v in args.items()})
        except (KeyError, IndexError, ValueError):
            return "unknown"

    # ---- resources ------------------------------------------------------------------------------------------
    def resource(self, resource_id: str, default_level: int = 1) -> ResourceInfo:
        data = self._load("resources")
        entry = (data.get("resources") or {}).get(resource_id)
        if isinstance(entry, dict):
            return ResourceInfo(
                resource_id,
                level(entry.get("classification"), default_level),
                str(entry.get("owner", "")),
                bool(entry.get("contains_external_content", False)),
                True,
            )
        if resource_id in (data.get("egress") or {}):
            return ResourceInfo(resource_id, 0, "", resource_id == "egress.web", True)
        return ResourceInfo(resource_id, default_level, "", False, False)

    def corporate_domains(self) -> set[str]:
        """Corporate email domains, read from the catalogue's egress description ("Corporate domain: x")."""
        egress = (self._load("resources").get("egress") or {}).get("egress.email") or {}
        text = str(egress.get("description", ""))
        return {m.lower() for m in re.findall(r"[Cc]orporate domains?:\s*([a-z0-9.-]+\.[a-z]{2,})", text)}
