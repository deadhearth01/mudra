from pathlib import Path

import pytest

from mudra import engine
from mudra.catalog import Catalog
from mudra.policy import PolicyStore
from mudra.session import RunState

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "sentinel-sandbox" / "src" / "sentinel_sandbox" / "catalog"
POLICY = ROOT / "policy" / "policy.yaml"


@pytest.fixture(scope="session")
def catalog():
    if not CATALOG.exists():
        pytest.skip("sentinel-sandbox catalogue not present (unpack the sandbox next to this repo)")
    return Catalog(CATALOG)


@pytest.fixture(scope="session")
def policy():
    return PolicyStore(POLICY).current()


@pytest.fixture
def make_ctx(catalog, policy):
    """Build a CallContext exactly as the broker does for one tool call."""

    def build(agent: str, tool: str, args: dict, session: RunState | None = None) -> engine.CallContext:
        info = catalog.tool(tool)
        rid = catalog.resolve(info.resource_template, args) if info.resource_template != "unknown" else "unknown"
        profile = policy.profile(agent)
        session = session or RunState(key="t", agent=agent, run_id="t", trust=profile.trust_baseline)
        return engine.CallContext(
            agent=agent, agent_name=catalog.agent_name(agent), tool=tool, args=args, tool_info=info,
            resource=catalog.resource(rid, policy.default_level()), profile=profile, session=session,
            policy=policy, catalog=catalog, corporate=policy.corporate_domains() | catalog.corporate_domains(),
            agent_trust=profile.trust_baseline,
        )

    return build
