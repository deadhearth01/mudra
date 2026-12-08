"""`mudra` command line.

    mudra serve                         run the broker (MCP proxy + SOC dashboard) from env configuration
    mudra audit verify LOG              exit 0 if intact, non-zero with the first bad record otherwise
    mudra audit export LOG --format ecs SIEM-ready NDJSON (Elastic Common Schema) or a JSON array
    mudra audit view LOG                human-readable timeline (filters: --decision, --agent, --run)
    mudra policy check [FILE]           validate a policy file before saving it over the live one
    mudra stats [LOG]                   allowed / watched / needs-a-human / blocked, sealed values, parda use
    mudra watch [LOG]                   live terminal view of decisions
    mudra explain LOG SEQ               full explanation of one decision
    mudra parda [TEXT]                  check the optional parda engine add-on
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click


@click.group()
@click.version_option(package_name="mudra")
def main() -> None:
    """Mudra: Zero Trust security broker for AI agents."""


@main.command()
def serve() -> None:
    """Run the broker. Configuration comes only from environment variables (see mudra.config)."""
    from mudra.server import serve as run

    run()


@main.group()
def audit() -> None:
    """Verify, export and read the tamper-evident audit log."""


@audit.command("verify")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--pubkey", help="Public key (base64), or a .pub JSON file, to verify against.")
@click.option("--expect-key", multiple=True, help="Pin the signing key fingerprint(s) (key_id).")
@click.option("--no-head", is_flag=True, help="Do not require the signed head file (truncation check).")
@click.option("--quiet", "-q", is_flag=True)
def audit_verify(log: Path, pubkey: str | None, expect_key: tuple[str, ...], no_head: bool, quiet: bool) -> None:
    """Check the chain, signatures and signed head. Exit 0 = intact; 1 = tampered."""
    from mudra.audit import verify

    res = verify(log, pubkey, list(expect_key) or None, require_head=not no_head)
    if res.ok:
        if not quiet:
            click.echo(f"AUDIT LOG INTACT: {res.records} records, hash chain + Ed25519 signatures valid, "
                       f"signed head {res.head or 'n/a'}, key(s) {', '.join(res.key_ids)}")  # fmt: skip
        sys.exit(0)
    click.echo(f"AUDIT LOG TAMPERED: {res.first()}", err=True)
    click.echo(f"  verified {res.records} record(s) before the first failure", err=True)
    sys.exit(1)


@audit.command("export")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--format", "fmt", type=click.Choice(["ecs", "json", "ndjson"]), default="ecs", show_default=True)
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), help="Output file (default stdout).")
def audit_export(log: Path, fmt: str, out: Path | None) -> None:
    """Export for SIEM ingestion: ECS NDJSON (Elastic/OpenSearch/Splunk HEC), raw NDJSON or a JSON array."""
    from mudra.audit import to_ecs

    records = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    if fmt == "ecs":
        text = "\n".join(json.dumps(to_ecs(r), default=str) for r in records) + "\n"
    elif fmt == "ndjson":
        text = "\n".join(json.dumps(r, default=str) for r in records) + "\n"
    else:
        text = json.dumps(records, indent=2, default=str)
    if out:
        out.write_text(text)
        click.echo(f"wrote {len(records)} records to {out}")
    else:
        click.echo(text, nl=False)


@audit.command("view")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--decision", multiple=True, type=click.Choice(["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]))
@click.option("--agent", multiple=True)
@click.option("--run", "run_id", help="Run id prefix.")
@click.option("--tail", type=int, default=0, help="Only the last N matching records.")
@click.option("--verbose", "-v", is_flag=True, help="Full explanations.")
def audit_view(log: Path, decision, agent, run_id, tail, verbose) -> None:
    """Human-readable view of the audit trail."""
    from mudra.audit import render

    rows = []
    for line in log.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if decision and r.get("decision") not in decision:
            continue
        if agent and r.get("agent") not in agent:
            continue
        if run_id and not str(r.get("run_id", "")).startswith(run_id):
            continue
        rows.append(r)
    for r in rows[-tail:] if tail else rows:
        click.echo(render(r, verbose))


def _default_log(log: Path | None) -> Path:
    from mudra.config import Settings

    path = log or Settings().audit_log
    if not Path(path).exists():
        click.echo(f"No audit log at {path}. Pass the path, or set MUDRA_AUDIT_LOG.", err=True)
        sys.exit(2)
    return Path(path)


@main.command()
@click.argument("log", type=click.Path(dir_okay=False, path_type=Path), required=False)
@click.option("--no-verify", is_flag=True, help="Skip the signature check.")
@click.option("--svg", type=click.Path(dir_okay=False, path_type=Path), help="Also save the view as an SVG image.")
def stats(log: Path | None, no_verify: bool, svg: Path | None) -> None:
    """Summary: allowed / watched / needs-a-human / blocked, sealed values, parda use, latency, integrity."""
    from mudra.console import stats as show

    sys.exit(show(_default_log(log), verify=not no_verify, svg=svg))


@main.command()
@click.argument("log", type=click.Path(dir_okay=False, path_type=Path), required=False)
def watch(log: Path | None) -> None:
    """Live view of decisions as agents work (follows the audit log)."""
    from mudra.config import Settings
    from mudra.console import watch as live

    live(log or Settings().audit_log)


@main.command()
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("seq", type=int)
def explain(log: Path, seq: int) -> None:
    """Full plain-language explanation of one decision (by audit sequence number)."""
    from mudra.console import read_records

    for r in read_records(log):
        if r.get("seq") == seq:
            click.echo(f"#{seq} {r.get('agent')} -> {r.get('tool')}  {r.get('decision')}")
            click.echo(r.get("explanation") or r.get("reason") or "")
            for key in ("sealed", "unsealed"):
                for s in r.get(key) or []:
                    click.echo(f"  {key}: {s.get('handle')} {s.get('kind')} from {s.get('tool')} "
                               f"({'trusted' if s.get('trusted') else 'untrusted'})" +
                               (f" -> {s['arg']}" if s.get("arg") else ""))  # fmt: skip
            return
    click.echo(f"no record #{seq}", err=True)
    sys.exit(1)


@main.command("parda")
@click.argument("text", required=False)
def parda_cmd(text: str | None) -> None:
    """Check the optional parda engine add-on (MUDRA_PARDA_SOCKET) and scan a sample."""
    from mudra.addons.parda import client

    pc = client()
    if pc is None:
        click.echo("parda add-on: off (set MUDRA_PARDA_SOCKET=$PARDA_HOME/run/parda.sock and run `parda daemon`)")
        sys.exit(1)
    sample = text or "Call Priya on +91 98765 43210 at 14 MG Road, Bengaluru; PAN ABCPE1234F."
    dets = pc.scan(sample)
    if dets is None:
        click.echo(f"parda add-on: configured but not reachable at {pc.path} (Mudra's own rules still apply)")
        sys.exit(1)
    click.echo(f"parda add-on: connected at {pc.path}")
    for d in dets:
        click.echo(f"  {d.get('kind'):14} {float(d.get('score', 0)):.2f}  {d.get('text')}")
    click.echo(f"sealable by Mudra: {pc.sealable(sample)}")


@main.group()
def policy() -> None:
    """Policy tools."""


@policy.command("check")
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=False)
def policy_check(file: Path | None) -> None:
    """Validate a policy file (what the live broker would accept on reload)."""
    from mudra.config import Settings
    from mudra.policy import PolicyError, parse

    path = file or Settings().policy_path
    try:
        pol = parse(path.read_bytes())
    except (PolicyError, Exception) as e:  # noqa: BLE001
        click.echo(f"INVALID {path}: {e}", err=True)
        sys.exit(1)
    agents = pol.raw.get("agents") or {}
    click.echo(f"OK {path}: version {pol.version}, {len(agents)} agents, {len(pol.rules)} rules "
               f"({sum(r.enabled for r in pol.rules)} enabled), digest {pol.digest}")  # fmt: skip
    for a in agents:
        click.echo(f"  {a:10} {', '.join(sorted(pol.profile(a).tools))}")


if __name__ == "__main__":
    main()
