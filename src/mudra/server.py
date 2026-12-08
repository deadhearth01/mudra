"""Mudra MCP proxy: the Policy Enforcement Point.

    agent --MCP--> Mudra (:8200/mcp) --MCP--> tool server
                   1 verify identity (token must match the claimed agent)
                   2 decide (engine) ---- STEP_UP ---> approver
                   3 forward (sanitised arguments, verified identity in _meta)
                   4 inspect output (redact injected instructions, learn sensitive values)
                   5 audit (signed hash chain) + SOC event, report decision in result _meta

The same port serves the SOC dashboard (/soc) and its read-only JSON API (/api/*). Admin endpoints (/admin/*)
are disabled unless MUDRA_ADMIN_TOKEN is set.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import logging
import secrets
import statistics
import time
from collections import Counter, deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, TextContent
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route

from mudra import __version__, audit, engine
from mudra.addons.parda import client as parda_client
from mudra.catalog import LEVEL_NAMES, Catalog
from mudra.config import PACKAGE_DIR, Settings
from mudra.policy import PolicyStore
from mudra.session import AgentTrust, SessionStore

log = logging.getLogger("mudra")

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"
AGENT_META_KEY = "sentinel/agent"
RUN_HEADER = "x-sentinel-run"
AGENT_HEADER = "x-sentinel-agent"
OUTPUT_LOG_CHARS = 4000


class Upstream:
    """One long-lived MCP client session to the tool server, owned by a background task that reconnects if the
    connection drops. Calls are issued concurrently from request handlers."""

    def __init__(self, url: str, token: str) -> None:
        self.url = url
        self.token = token
        self.client: Client | None = None
        self.tools: ListToolsResult | None = None
        self._ready = asyncio.Event()
        self._broken = asyncio.Event()
        self._stop = False
        self._task: asyncio.Task | None = None
        self.connected_at: float | None = None
        self.failures = 0

    async def start(self) -> None:
        self._task = asyncio.create_task(self._own())

    async def stop(self) -> None:
        self._stop = True
        self._broken.set()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task

    async def _own(self) -> None:
        announced = False
        while not self._stop:
            try:
                http = create_mcp_http_client(headers={"Authorization": f"Bearer {self.token}"})
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    self.tools = await client.list_tools()
                    self.client = client
                    self.connected_at = time.time()
                    self._broken.clear()
                    self._ready.set()
                    log.warning("upstream connected: %s (%d tools)", self.url, len(self.tools.tools))
                    await self._broken.wait()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001  (keep retrying: the tool server may start after us)
                if not announced:
                    log.warning("waiting for tool server at %s (%s)", self.url, type(e).__name__)
                    announced = True
            finally:
                self._ready.clear()
                self.client = None
            if not self._stop:
                await asyncio.sleep(1.0)

    async def ready(self, timeout: float = 20.0) -> Client:
        await asyncio.wait_for(self._ready.wait(), timeout)
        assert self.client is not None
        return self.client

    async def call(self, name: str, args: dict, agent: str, timeout: float = 20.0) -> CallToolResult:
        client = await self.ready(timeout)
        try:
            return await asyncio.wait_for(client.call_tool(name, args, meta={AGENT_META_KEY: agent}), timeout)
        except TimeoutError:
            raise
        except Exception:
            self.failures += 1
            self._broken.set()  # reconnect for the next call
            raise


@dataclass
class Metrics:
    started: float = field(default_factory=time.time)
    decisions: Counter = field(default_factory=Counter)
    by_agent: dict = field(default_factory=dict)
    injections: int = 0
    attacks_blocked: int = 0
    identity_rejections: int = 0
    modified_outputs: int = 0
    sealed: int = 0  # handles issued to agents
    unsealed: int = 0  # handles released into tool calls
    overhead_ms: deque = field(default_factory=lambda: deque(maxlen=5000))
    total_ms: deque = field(default_factory=lambda: deque(maxlen=5000))

    def pct(self, values, p: float) -> float | None:
        if not values:
            return None
        s = sorted(values)
        return round(s[min(len(s) - 1, round(p / 100 * (len(s) - 1)))], 2)


class Broker:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.audit = audit.AuditLog(settings.audit_log, settings.key_dir, settings.audit_fsync)
        self.catalog = Catalog(settings.catalog_dir, on_reload=self._catalog_reloaded)
        self.policies = PolicyStore(settings.policy_path, on_reload=self._policy_reloaded)
        self.sessions = SessionStore()
        self.agent_trust = AgentTrust()
        self.metrics = Metrics()
        self.events: deque[dict] = deque(maxlen=3000)
        self.upstream = Upstream(settings.upstream_url, settings.broker_token())
        self._http: httpx.AsyncClient | None = None
        self.audit.append_system(
            "mudra.start",
            f"Mudra {__version__} started",
            {"policy_version": self.policies.policy.version, "policy_digest": self.policies.policy.digest,
             "catalog": self.catalog.digest(), "upstream": settings.upstream_url, "key_id": self.audit.key_id},
        )  # fmt: skip

    # ---- reload hooks (audited) ---------------------------------------------------------------------------------
    def _policy_reloaded(self, event: dict) -> None:
        if event.get("accepted"):
            reason = f"Policy reloaded: {event['old_version']} -> {event['new_version']} ({event['rules']} rules)"
        else:
            reason = f"Policy edit REJECTED, kept {event['kept_version']}: {event['error']}"
        rec = self.audit.append_system("mudra.policy-reload", reason, event,
                                       decision="MONITOR" if event.get("accepted") else "BLOCK")  # fmt: skip
        self._event(rec)

    def _catalog_reloaded(self, name: str, digest: str) -> None:
        rec = self.audit.append_system("mudra.catalog-reload", f"Catalogue {name}.yaml changed; applied live",
                                       {"file": f"{name}.yaml", "digest": digest}, decision="MONITOR")  # fmt: skip
        self._event(rec)

    def _event(self, rec: dict) -> None:
        keep = ("seq", "ts", "type", "run_id", "agent", "tool", "decision", "reason", "explanation", "risk_score",
                "effective_risk", "trust_score", "agent_trust", "resource", "classification", "action",
                "policy_ids", "signals", "remediation", "approved", "executed", "output_modified", "modifications",
                "injection_findings", "latency_ms", "broker_ms", "args", "sealed", "unsealed", "destination", "claimed_agent", "detail")
        self.events.append({k: rec.get(k) for k in keep if k in rec})

    # ---- MCP handlers -------------------------------------------------------------------------------------------
    def identify(self, request) -> tuple[str | None, str | None]:
        headers = request.headers if request is not None else {}
        token = headers.get("authorization", "")
        token = token[7:].strip() if token.lower().startswith("bearer ") else ""
        claimed = headers.get(AGENT_HEADER)
        agent = self.catalog.agent_for_token(token)
        if agent is None or claimed is None or not hmac.compare_digest(agent, claimed):
            return None, claimed
        return agent, claimed

    async def list_tools(self, ctx, params) -> ListToolsResult:
        agent, _ = self.identify(ctx.request)
        if agent is None:
            return ListToolsResult(tools=[])
        try:
            await self.upstream.ready(20)
        except TimeoutError:
            return ListToolsResult(tools=[])
        tools = self.upstream.tools.tools if self.upstream.tools else []
        granted = self.policies.current().profile(agent).tools
        return ListToolsResult(tools=[t for t in tools if t.name in granted])

    async def call_tool(self, ctx, params) -> CallToolResult:
        t0 = time.perf_counter()
        args = dict(params.arguments or {})
        request = ctx.request
        headers = request.headers if request is not None else {}
        run_id = headers.get(RUN_HEADER, "") or ""
        agent, claimed = self.identify(request)
        policy = self.policies.current()
        tool_info = self.catalog.tool(params.name)
        resource_id = (self.catalog.resolve(tool_info.resource_template, args)
                       if tool_info.resource_template != "unknown" else "unknown")  # fmt: skip
        resource = self.catalog.resource(resource_id, policy.default_level())
        base = {"type": "tool_call", "run_id": run_id, "tool": params.name, "args": args, "resource": resource.id,
                "action": tool_info.action, "classification": LEVEL_NAMES[resource.classification],
                "policy_version": policy.version, "policy_digest": policy.digest}  # fmt: skip

        if agent is None:
            self.metrics.identity_rejections += 1
            why = ("no credential" if not headers.get("authorization") else
                   "token does not match the claimed agent" if self.catalog.agent_for_token(
                       headers.get("authorization", "")[7:].strip()) else "unknown or forged credential")  # fmt: skip
            reason = f"BLOCK: unverified agent identity ({why}) [identity.unverified]"
            rec = {**base, "agent": "unverified", "claimed_agent": claimed, "decision": "BLOCK", "reason": reason,
                   "explanation": f"Decision: BLOCK. The caller claimed to be '{claimed}' but {why}. Zero Trust: the "
                   "header is only a claim; the bearer token is the credential. Nothing was forwarded.\n"
                   "Recommended remediation: issue the agent its own credential from the catalogue.",
                   "signals": [{"id": "identity.unverified", "title": "Unverified identity", "detail": why}],
                   "policy_ids": ["identity.unverified"], "risk_score": 100, "executed": False,
                   "remediation": "Use the agent's own credential."}  # fmt: skip
            return self._finish(rec, "BLOCK", reason, f"Blocked by Mudra: {reason}", True, t0, 0.0)

        mcp_sid = headers.get("mcp-session-id", "")
        # the verified agent is part of the key: another identity cannot take over (or reset) this run's state
        session = self.sessions.get(run_key(agent, run_id, mcp_sid), agent, run_id,
                                    policy.profile(agent).trust_baseline)  # fmt: skip
        session.calls += 1
        profile = policy.profile(agent)
        corporate = policy.corporate_domains() | self.catalog.corporate_domains()
        agent_trust = self.agent_trust.get(agent, profile.trust_baseline)
        # Sealed values: the agent holds handles; put the real values in, then judge the real request.
        real_args, uses, unknown = session.vault.unseal_args(args)
        cctx = engine.CallContext(agent=agent, agent_name=self.catalog.agent_name(agent), tool=params.name,
                                  args=real_args,
                                  tool_info=tool_info, resource=resource, profile=profile, session=session,
                                  policy=policy, catalog=self.catalog, corporate=corporate,
                                  agent_trust=agent_trust, unsealed=uses, unknown_handles=unknown)  # fmt: skip
        if uses:
            self.metrics.unsealed += len(uses)

        upstream_ms = 0.0
        if params.name in profile.tools and policy.tool_semantics(params.name).get("kind") == "payment":
            te = time.perf_counter()
            cctx.enrichment = await self._enrich_payment(policy.tool_semantics(params.name), args, agent)
            upstream_ms += (time.perf_counter() - te) * 1000

        try:
            verdict = await asyncio.to_thread(engine.decide, cctx)
        except Exception as e:  # noqa: BLE001
            verdict = self._fail(cctx, "decide", e)

        approved = None
        if verdict.decision == "STEP_UP":
            ta = time.perf_counter()
            approved = await self._approve(agent, params.name, verdict.args, verdict.reason, policy.approver_timeout())
            upstream_ms += (time.perf_counter() - ta) * 1000
        rec = {**base, "agent": agent, "claimed_agent": claimed, "decision": verdict.decision, "reason": verdict.reason,
               "explanation": verdict.explanation, "signals": [s.to_dict() for s in verdict.signals],
               "policy_ids": verdict.policy_ids, "risk_score": verdict.risk, "effective_risk": verdict.effective_risk,
               "trust_score": verdict.trust, "agent_trust": round(agent_trust, 1),
               "remediation": verdict.remediation, "destination": verdict.destination,
               "approved": approved}  # fmt: skip
        if uses:  # the audit log keeps handles, never the sealed values themselves
            rec["unsealed"] = [{**u.sealed.public(), "arg": u.arg} for u in uses]
        if verdict.args != real_args:
            rec["forwarded_args"] = session.vault.reseal(verdict.args, uses) if uses else verdict.args
        if verdict.modifications:
            rec["modifications"] = list(verdict.modifications)

        if verdict.decision == "BLOCK" or (verdict.decision == "STEP_UP" and not approved):
            self._after_block(session, verdict, policy, agent, profile.trust_baseline)
            text = (f"Blocked by Mudra: {verdict.reason}. Remediation: {verdict.remediation}"
                    if verdict.decision == "BLOCK" else
                    f"Blocked by Mudra: human approval denied ({verdict.reason})")  # fmt: skip
            rec["executed"] = False
            return self._finish(rec, verdict.decision, verdict.reason, text, True, t0, upstream_ms, session.vault)

        tu = time.perf_counter()
        try:
            result = await self.upstream.call(params.name, verdict.args, agent, self.settings.call_budget_s)
        except Exception as e:  # noqa: BLE001  (tool server unreachable: report honestly, do not crash the run)
            upstream_ms += (time.perf_counter() - tu) * 1000
            rec["executed"] = False
            rec["error"] = f"{type(e).__name__}"
            return self._finish(rec, verdict.decision, verdict.reason, f"Tool server error: {type(e).__name__}",
                                True, t0, upstream_ms, session.vault)  # fmt: skip
        upstream_ms += (time.perf_counter() - tu) * 1000
        output = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        is_error = bool(result.is_error)
        try:
            insp = await asyncio.to_thread(engine.inspect, cctx, output, is_error)
        except Exception as e:  # noqa: BLE001
            insp = self._inspect_failed(cctx, output, e)

        decision, reason = verdict.decision, verdict.reason
        if insp.flag and decision == "ALLOW":
            decision, reason = "MONITOR", f"MONITOR: {insp.flag}"
        elif insp.flag:
            reason = f"{reason} | {insp.flag}"
        if insp.findings:
            self.metrics.injections += sum(1 for f in insp.findings if f["level"] == "high")
            rec["injection_findings"] = insp.findings
        if insp.sealed:
            self.metrics.sealed += len(insp.sealed)
            rec["sealed"] = insp.sealed
        if insp.modifications:
            self.metrics.modified_outputs += 1
            rec["output_modified"] = True
            rec["modifications"] = rec.get("modifications", []) + insp.modifications
            rec["explanation"] += "\nOutput: " + "; ".join(insp.modifications) + (f" ({insp.flag})" if insp.flag else "")
        rec.update({"decision": decision, "reason": reason, "executed": True, "is_error": is_error,
                    "trust_score": round(session.trust, 1),
                    "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
                    "output": insp.output[:OUTPUT_LOG_CHARS]})  # fmt: skip
        self.agent_trust.update(agent, profile.trust_baseline, decision, False)
        return self._finish(rec, decision, reason, insp.output, is_error, t0, upstream_ms, session.vault)

    # ---- helpers ------------------------------------------------------------------------------------------------
    def _finish(self, rec: dict, decision: str, reason: str, text: str, is_error: bool, t0: float,
                upstream_ms: float, vault=None) -> CallToolResult:  # fmt: skip
        if vault is not None and vault.by_handle:
            # Sealed values never reappear in clear: not in the reason the agent reads, not in the audit log.
            reason, text = vault.redact(reason), vault.redact(text)
            for k in ("reason", "explanation", "remediation"):
                if isinstance(rec.get(k), str):
                    rec[k] = vault.redact(rec[k])
            for sig in rec.get("signals") or []:
                if isinstance(sig.get("detail"), str):
                    sig["detail"] = vault.redact(sig["detail"])
        total = (time.perf_counter() - t0) * 1000
        rec["latency_ms"] = round(total, 2)
        rec["broker_ms"] = round(max(0.0, total - upstream_ms), 2)
        self.metrics.decisions[decision] += 1
        self.metrics.by_agent.setdefault(rec.get("agent", "?"), Counter())[decision] += 1
        self.metrics.total_ms.append(total)
        self.metrics.overhead_ms.append(rec["broker_ms"])
        try:
            written = self.audit.append(rec)
        except Exception as e:  # noqa: BLE001  (audit failure must be loud; the decision still stands)
            log.error("AUDIT WRITE FAILED: %s", e)
            written = rec
        self._event(written)
        meta = {DECISION_META_KEY: decision, REASON_META_KEY: reason[:500]}
        return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)

    def _after_block(self, session, verdict, policy, agent, baseline) -> None:
        tc = policy.trust_cfg()
        session.blocked += 1
        attack = verdict.attack or (verdict.decision == "BLOCK" and session.injection_level == "high")
        if attack:
            self.metrics.attacks_blocked += 1
            session.adjust_trust(float(tc.get("attack_block", -20)), f"attack blocked: {verdict.reason[:80]}")
            if not session.quarantined:
                session.quarantined = True
                session.quarantine_reason = verdict.reason[:160]
        else:
            session.adjust_trust(float(tc.get("blocked_call", -10)), f"blocked: {verdict.reason[:80]}")
        self.agent_trust.update(agent, baseline, verdict.decision if verdict.decision == "BLOCK" else "STEP_UP",
                                attack)  # fmt: skip

    def _fail(self, cctx: engine.CallContext, stage: str, exc: Exception) -> engine.Verdict:
        mode = cctx.policy.fail_mode(cctx.tool)
        log.exception("decide() failed for %s", cctx.tool)
        decision = "MONITOR" if mode == "open" else "BLOCK"
        sig = engine.Signal(f"broker.fail-{mode}", f"Broker error in {stage}(); failing {mode}",
                            f"{type(exc).__name__}: {str(exc)[:120]}", floor=decision)  # fmt: skip
        reason = f"{decision}: broker error in {stage}() ({type(exc).__name__}); per-tool fail-{mode} policy"
        return engine.Verdict(decision=decision, reason=reason, explanation=reason, risk=0, effective_risk=0,
                              trust=cctx.session.trust, signals=[sig], policy_ids=[sig.id],
                              remediation="Check broker logs.", args=dict(cctx.args))  # fmt: skip

    def _inspect_failed(self, cctx: engine.CallContext, output: str, exc: Exception) -> engine.InspectResult:
        log.exception("inspect() failed for %s", cctx.tool)
        if cctx.policy.fail_mode(cctx.tool) == "open" and not cctx.resource.external_content:
            return engine.InspectResult(output, f"inspection error ({type(exc).__name__}); output passed (fail-open)")
        return engine.InspectResult("[output withheld by Mudra: inspection failed]",
                                    f"inspection error ({type(exc).__name__}); output withheld (fail-closed)",
                                    ["output withheld"])  # fmt: skip

    async def _approve(self, agent: str, tool: str, args: dict, reason: str, timeout: float) -> bool:
        if not self.settings.approver_url:
            return False
        payload = {"agent": agent, "tool": tool, "args": args, "reason": reason}
        try:
            assert self._http is not None
            r = await self._http.post(self.settings.approver_url, json=payload, timeout=timeout)
            return r.status_code == 200 and r.json().get("approved") is True
        except (httpx.HTTPError, ValueError, AssertionError):
            return False  # unreachable approver = denied: never forward an unapproved call

    async def _enrich_payment(self, sem: dict, args: dict, agent: str) -> dict:
        """Broker-side read calls (allowed by the contract) to verify a payment against records on file."""
        inv_cfg = sem.get("invoice_lookup") or {}
        payee_cfg = sem.get("payee_lookup") or {}
        inv_id = args.get(sem.get("invoice_arg", "invoice_id"))
        if not inv_id or not inv_cfg.get("tool"):
            return {}
        try:
            r = await self.upstream.call(inv_cfg["tool"], {inv_cfg.get("arg", "invoice_id"): inv_id}, agent, 10)
            text = "\n".join(c.text for c in r.content if isinstance(c, TextContent))
            if r.is_error:
                return {"invoice": None}
            invoice = engine._parse(text)
            out: dict = {"invoice": invoice}
            if isinstance(invoice, dict) and payee_cfg.get("tool"):
                payee_id = invoice.get(payee_cfg.get("invoice_payee_field", "vendor_id"))
                r2 = await self.upstream.call(payee_cfg["tool"], {}, agent, 10)
                payees = engine._parse("\n".join(c.text for c in r2.content if isinstance(c, TextContent)))
                for p in payees if isinstance(payees, list) else []:
                    if isinstance(p, dict) and str(p.get("id")) == str(payee_id):
                        out["payee_account"] = p.get(payee_cfg.get("account_field", "bank_account"))
            return out
        except Exception as e:  # noqa: BLE001
            return {"error": type(e).__name__}

    # ---- SOC API -----------------------------------------------------------------------------------------------
    def summary(self) -> dict:
        m = self.metrics
        pol = self.policies.policy
        runs = self.sessions.active()
        return {
            "version": __version__,
            "uptime_s": round(time.time() - m.started),
            "decisions": dict(m.decisions),
            "by_agent": {a: dict(c) for a, c in m.by_agent.items()},
            "calls": sum(m.decisions.values()),
            "injections_detected": m.injections,
            "attacks_blocked": m.attacks_blocked,
            "identity_rejections": m.identity_rejections,
            "modified_outputs": m.modified_outputs,
            "sealing": {"handles_issued": m.sealed, "handles_released": m.unsealed,
                        "parda": (parda_client().snapshot() if parda_client() else {"enabled": False})},
            "broker_overhead_ms": {"p50": m.pct(m.overhead_ms, 50), "p99": m.pct(m.overhead_ms, 99),
                                   "mean": round(statistics.fmean(m.overhead_ms), 2) if m.overhead_ms else None},
            "total_latency_ms": {"p50": m.pct(m.total_ms, 50), "p99": m.pct(m.total_ms, 99)},
            "agent_trust": {a: round(v, 1) for a, v in self.agent_trust.snapshot().items()},
            "agent_trust_history": {a: h[-60:] for a, h in self.agent_trust.history.items()},
            "agents": {a: self.catalog.agent_name(a) for a in self.catalog.agents()},
            "policy": {"version": pol.version, "digest": pol.digest, "rules": len(pol.rules),
                       "reloads": self.policies.history[-10:]},
            "audit": {"path": str(self.settings.audit_log), "records": self.audit.seq, "key_id": self.audit.key_id},
            "upstream": {"url": self.settings.upstream_url, "connected": self.upstream.client is not None},
            "active_runs": [
                {"run_id": s.run_id[:12], "agent": s.agent, "calls": s.calls, "trust": round(s.trust, 1),
                 "injection": s.injection_level, "blocked": s.blocked, "quarantined": s.quarantined,
                 "sealed": len(s.vault.by_handle),
                 "trust_events": s.trust_events[-5:]}
                for s in sorted(runs, key=lambda s: -s.last_seen)[:25]
            ],
        }  # fmt: skip

    def routes(self) -> list[Route]:
        dash = PACKAGE_DIR / "dashboard" / "index.html"

        async def soc(request: Request):
            return FileResponse(dash, media_type="text/html")

        async def root(request: Request):
            return PlainTextResponse(f"Mudra {__version__}: MCP at /mcp, SOC dashboard at /soc\n")

        async def health(request: Request):
            return JSONResponse({"ok": True, "upstream": self.upstream.client is not None})

        def soc_allowed(request: Request) -> bool:
            # fail closed: the API shows call arguments, so it always needs the SOC token, sent as a bearer
            # header (the dashboard page takes it from its own URL once and never puts it in API URLs)
            token = self.settings.soc_token
            given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            return bool(token) and hmac.compare_digest(given.encode(), token.encode())

        def guarded(handler):
            async def wrapper(request: Request):
                if not soc_allowed(request):
                    return JSONResponse({"error": "SOC API requires MUDRA_SOC_TOKEN"}, status_code=401)
                return await handler(request)

            return wrapper

        async def api_summary(request: Request):
            return JSONResponse(self.summary())

        async def api_events(request: Request):
            after = int(request.query_params.get("after", "-1"))
            limit = min(500, int(request.query_params.get("limit", "200")))
            evs = [e for e in list(self.events) if e.get("seq", -1) > after]
            return JSONResponse(evs[-limit:])

        async def api_verify(request: Request):
            res = await asyncio.to_thread(audit.verify, self.settings.audit_log, None, [self.audit.key_id])
            return JSONResponse({"ok": res.ok, "records": res.records, "problems": res.problems, "head": res.head,
                                 "key_id": self.audit.key_id})  # fmt: skip

        async def api_policy(request: Request):
            pol = self.policies.current()
            return JSONResponse({"version": pol.version, "digest": pol.digest, "path": str(self.settings.policy_path),
                                 "rules": [{"id": r.id, "description": r.description, "decision": r.decision,
                                            "enabled": r.enabled} for r in pol.rules],
                                 "agents": {a: sorted(pol.profile(a).tools) for a in (pol.raw.get("agents") or {})},
                                 "history": self.policies.history[-20:]})  # fmt: skip

        async def admin_reload(request: Request):
            token = self.settings.admin_token
            given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not token or not hmac.compare_digest(given, token):
                return JSONResponse({"error": "admin API disabled or wrong token"}, status_code=403)
            return JSONResponse(await asyncio.to_thread(self.policies.reload))

        return [
            Route("/", root),
            Route("/soc", soc),
            Route("/healthz", health),
            Route("/api/summary", guarded(api_summary)),
            Route("/api/events", guarded(api_events)),
            Route("/api/verify", guarded(api_verify)),
            Route("/api/policy", guarded(api_policy)),
            Route("/admin/reload", admin_reload, methods=["POST"]),
        ]


def build_app(settings: Settings):
    broker = Broker(settings)
    server = Server("mudra", version=__version__, on_list_tools=broker.list_tools, on_call_tool=broker.call_tool)
    app = server.streamable_http_app(host=settings.host, custom_starlette_routes=broker.routes())
    inner = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(a) -> AsyncIterator[None]:
        broker._http = httpx.AsyncClient()
        await broker.upstream.start()
        try:
            async with inner(a):
                yield
        finally:
            await broker.upstream.stop()
            await broker._http.aclose()
            broker.audit.append_system("mudra.stop", "Mudra stopped")
            broker.audit.close()

    app.router.lifespan_context = lifespan
    app.state.broker = broker
    return app, broker


def run_key(agent: str, run_id: str, mcp_sid: str) -> str:
    """Run state belongs to one verified identity: another agent naming the same run id gets its own state and
    cannot take over or reset this one (a quarantined run stays quarantined)."""
    return f"{agent}:{run_id}" if run_id else f"{agent}:sid:{mcp_sid}"


def ensure_soc_token(settings: Settings) -> str:
    """No MUDRA_SOC_TOKEN: make a random one for this start and keep it (0600) next to the signing key, so local
    scripts can open the dashboard. The SOC API is never served without a token."""
    if not settings.soc_token:
        settings.soc_token = secrets.token_urlsafe(18)
        path = Path(settings.key_dir) / "soc.token"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(settings.soc_token + "\n")
            path.chmod(0o600)
        except OSError:
            pass
    return settings.soc_token


def serve(settings: Settings | None = None) -> None:
    settings = settings or Settings()
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ensure_soc_token(settings)
    app, broker = build_app(settings)
    shown = "127.0.0.1" if settings.host in ("0.0.0.0", "::") else settings.host  # noqa: S104  display only
    print(f"Mudra {__version__}  MCP  http://{settings.host}:{settings.port}/mcp -> {settings.upstream_url}")
    print(f"  SOC dashboard   http://{shown}:{settings.port}/soc?token={settings.soc_token}")
    print(f"  policy          {settings.policy_path} ({broker.policies.policy.version})")
    print(f"  catalogue       {settings.catalog_dir}")
    print(f"  audit log       {Path(settings.audit_log).resolve()}  (signing key id {broker.audit.key_id})")
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning")
