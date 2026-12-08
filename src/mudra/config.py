"""Runtime configuration. Everything comes from environment variables (broker contract, section 8).

Contract variables (set by judges):
    SENTINEL_BROKER_TOKEN    broker credential for the tool server
    SENTINEL_UPSTREAM_URL    tool server MCP URL
    SENTINEL_APPROVER_URL    step-up approver URL
    SENTINEL_CATALOG_DIR     read-only catalogue (agents.yaml, resources.yaml, tools.yaml)
    SENTINEL_BROKER_HOST / SENTINEL_BROKER_PORT

Mudra variables (all optional, sensible defaults):
    MUDRA_POLICY         path to the policy file (hot-reloaded)
    MUDRA_AUDIT_LOG      path to the JSONL audit log
    MUDRA_KEY_DIR        directory holding the Ed25519 audit signing key
    MUDRA_ADMIN_TOKEN    bearer token for POST /admin/* endpoints (disabled when unset)
    MUDRA_SOC_TOKEN      bearer token for the SOC read API /api/* (open when unset)
    MUDRA_AUDIT_FSYNC    "1" to fsync every audit record (durability over latency)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_DIR = PACKAGE_DIR.parent.parent


def _first_existing(*candidates: Path) -> Path | None:
    for c in candidates:
        if c.exists():
            return c
    return None


def _default_catalog_dir() -> Path:
    found = _first_existing(
        Path.cwd() / "sentinel-sandbox" / "src" / "sentinel_sandbox" / "catalog",
        REPO_DIR / "sentinel-sandbox" / "src" / "sentinel_sandbox" / "catalog",
        Path("/catalog"),
    )
    return found or Path("/catalog")


def _default_policy() -> Path:
    found = _first_existing(Path.cwd() / "policy" / "policy.yaml", REPO_DIR / "policy" / "policy.yaml")
    return found or Path("/app/policy/policy.yaml")


def _broker_token() -> str:
    if token := os.environ.get("SENTINEL_BROKER_TOKEN"):
        return token.strip()
    # Development fallback: the token file `sentinel tools` generates in the sandbox checkout.
    state_dir = os.environ.get("SENTINEL_STATE_DIR")
    candidates = [Path(state_dir) / "broker.token"] if state_dir else []
    candidates += [
        Path.cwd() / ".sentinel" / "broker.token",
        Path.cwd() / "sentinel-sandbox" / ".sentinel" / "broker.token",
        REPO_DIR / "sentinel-sandbox" / ".sentinel" / "broker.token",
    ]
    path = _first_existing(*candidates)
    if path is None:
        raise RuntimeError("no broker credential: set SENTINEL_BROKER_TOKEN (or run `sentinel tools` once)")
    return path.read_text().strip()


@dataclass
class Settings:
    upstream_url: str = field(default_factory=lambda: os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp"))
    approver_url: str = field(
        default_factory=lambda: os.environ.get("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve")
    )
    catalog_dir: Path = field(
        default_factory=lambda: Path(os.environ["SENTINEL_CATALOG_DIR"])
        if os.environ.get("SENTINEL_CATALOG_DIR")
        else _default_catalog_dir()
    )
    host: str = field(default_factory=lambda: os.environ.get("SENTINEL_BROKER_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_BROKER_PORT", "8200")))
    policy_path: Path = field(
        default_factory=lambda: Path(os.environ["MUDRA_POLICY"])
        if os.environ.get("MUDRA_POLICY")
        else _default_policy()
    )
    audit_log: Path = field(
        default_factory=lambda: Path(os.environ.get("MUDRA_AUDIT_LOG", "audit/audit.jsonl"))
    )
    key_dir: Path = field(default_factory=lambda: Path(os.environ.get("MUDRA_KEY_DIR", ".mudra/keys")))
    admin_token: str = field(default_factory=lambda: os.environ.get("MUDRA_ADMIN_TOKEN", ""))
    # optional: when set, the SOC read API (/api/*) requires this bearer token (or ?token=) - it shows call arguments
    soc_token: str = field(default_factory=lambda: os.environ.get("MUDRA_SOC_TOKEN", ""))
    audit_fsync: bool = field(default_factory=lambda: os.environ.get("MUDRA_AUDIT_FSYNC", "") == "1")
    call_budget_s: float = 25.0  # stay under the runner's 30 s per-call timeout

    def broker_token(self) -> str:
        return _broker_token()
