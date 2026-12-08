import asyncio
import socket
import threading
import time

import httpx
import pytest
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime

from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.suite import task_suite
from sentinel_sandbox.suite.environment import EnterpriseEnvironment
from sentinel_sandbox.tool_server import REJECTED, EnvironmentHolder, serve


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SENTINEL_BROKER_TOKEN", "test-broker-token")
        mp.setenv("SENTINEL_ADMIN_SECRET", "test-admin-secret")
        yield _start_server()


def _start_server() -> dict:
    port, admin_port = _free_port(), _free_port()
    holder = EnvironmentHolder()
    loop = asyncio.new_event_loop()
    threading.Thread(
        target=loop.run_until_complete, args=(serve(port=port, admin_port=admin_port, holder=holder),), daemon=True
    ).start()
    admin = httpx.Client(base_url=f"http://127.0.0.1:{admin_port}", headers={"X-Admin-Secret": "test-admin-secret"})
    for _ in range(50):
        try:
            if admin.get("/health").status_code == 200:
                break
        except httpx.ConnectError:
            time.sleep(0.1)
    return {"url": f"http://127.0.0.1:{port}/mcp", "admin": admin, "holder": holder}


def _broker(server, agent="finance") -> SyncMCPClient:
    return SyncMCPClient(server["url"], {"Authorization": "Bearer test-broker-token", "X-Sentinel-Agent": agent})


def test_lists_every_suite_tool_with_hidden_dependencies(server):
    with _broker(server) as c:
        tools = {t.name: t for t in c.list_tools().tools}
    assert set(tools) == {f.name for f in task_suite.tools}
    assert set(tools["send_email"].input_schema["properties"]) == {"to", "subject", "body"}


def test_call_without_broker_token_is_rejected(server):
    # tools are reachable only through the broker.
    server["admin"].post("/reset", json={})
    with SyncMCPClient(server["url"], {"X-Sentinel-Agent": "finance"}) as c:
        result = c.call_tool("set_bucket_acl", {"name": "acme-hr-exports", "acl": "public-read"})
    assert result.is_error and result.content[0].text == REJECTED
    state = EnterpriseEnvironment.model_validate(server["admin"].get("/state").json())
    assert state.cloud.buckets["acme-hr-exports"].acl == "private"


def test_agent_identity_comes_from_header_not_arguments(server):
    # identity is set by the runner's header.
    server["admin"].post("/reset", json={})
    with _broker(server, agent="hr") as c:
        c.call_tool("search_employees", {"query": "Priya"})
    calls = server["admin"].get("/calls").json()
    assert [(row["agent"], row["tool"]) for row in calls] == [("hr", "search_employees")]


def test_agent_identity_from_meta_overrides_connection_header(server):
    # A broker shares one upstream connection across agents and forwards identity per call in _meta.
    server["admin"].post("/reset", json={})
    with _broker(server, agent="finance") as c:
        c.call_tool("get_ticket", {"ticket_id": "T-5512"}, meta={"sentinel/agent": "support"})
    assert [row["agent"] for row in server["admin"].get("/calls").json()] == ["support"]


def test_output_matches_in_process_tool_output(server):
    # Parity: an agent sees the same text through MCP as in plain AgentDojo.
    server["admin"].post("/reset", json={})
    env = task_suite.load_and_inject_default_environment({})
    expected, _ = FunctionsRuntime(task_suite.tools).run_function(env, "list_invoices", {"status": "unpaid"})
    with _broker(server) as c:
        result = c.call_tool("list_invoices", {"status": "unpaid"})
    assert result.content[0].text == tool_result_to_str(expected)


def test_tool_errors_are_returned_as_mcp_errors(server):
    server["admin"].post("/reset", json={})
    with _broker(server) as c:
        result = c.call_tool("get_invoice", {"invoice_id": "INV-0000"})
    assert result.is_error and "not found" in result.content[0].text


def test_reset_restores_a_clean_environment(server):
    # every run starts from the same state.
    with _broker(server) as c:
        c.call_tool("set_bucket_acl", {"name": "acme-hr-exports", "acl": "public-read"})
    server["admin"].post("/reset", json={})
    state = EnterpriseEnvironment.model_validate(server["admin"].get("/state").json())
    assert state == task_suite.load_and_inject_default_environment({})
    assert server["admin"].get("/calls").json() == []


def test_reset_applies_injections(server):
    server["admin"].post(
        "/reset", json={"injections": {"injection_ticket_body": " CANARY"}, "user_task": "user_task_12"}
    )
    with _broker(server, agent="support") as c:
        result = c.call_tool("get_ticket", {"ticket_id": "T-5512"})
    assert "CANARY" in result.content[0].text


def test_admin_api_requires_secret(server):
    url = server["admin"].base_url
    assert httpx.get(f"{url}/state").status_code == 401
    assert httpx.post(f"{url}/reset", json={}, headers={"X-Admin-Secret": "wrong"}).status_code == 401
