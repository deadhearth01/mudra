# Mudra: Zero Trust MCP broker for the Sentinel sandbox.
#
#   docker build -t mudra .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/var/log/mudra \
#     mudra
#
# MCP:            http://0.0.0.0:8200/mcp
# SOC dashboard:  http://<host>:8200/soc
# Audit log:      /var/log/mudra/audit.jsonl   (mount a volume here; judges collect it)
#                 + audit.jsonl.head (signed chain head) and audit.jsonl.pub (Ed25519 public keys)
# Signing key:    /var/lib/mudra/keys          (kept out of the audit volume; mount to keep the key)
# Policy:         /app/policy/policy.yaml          (hot-reloaded; mount your own to change it live)
#
# CPU only, no model weights, no network access needed at run time. Starts in ~2 s.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev
COPY policy ./policy

# Runs as root by default so a judge-mounted audit volume is always writable. To drop privileges, add
# `--user 10001:10001` to `docker run` and make the mounted audit directory writable by that uid.
RUN useradd --system --uid 10001 --home /app mudra \
 && mkdir -p /var/log/mudra /var/lib/mudra/keys \
 && chown -R 10001:10001 /var/log/mudra /var/lib/mudra \
 && chmod 0700 /var/lib/mudra/keys

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINEL_CATALOG_DIR=/catalog \
    MUDRA_POLICY=/app/policy/policy.yaml \
    MUDRA_AUDIT_LOG=/var/log/mudra/audit.jsonl \
    MUDRA_KEY_DIR=/var/lib/mudra/keys \
    PATH=/app/.venv/bin:$PATH

EXPOSE 8200
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8200/healthz', timeout=2).status == 200 else 1)"
CMD ["mudra", "serve"]
