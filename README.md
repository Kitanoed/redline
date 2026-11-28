# Redline — AI Agent Semantic Firewall

A transparent, dual-protocol security proxy and vulnerable target sandbox for defending tool-calling AI agents against indirect prompt injection and unauthorized data exfiltration.

This repository implements **Phase 0 (Infrastructure & Vulnerable Target Sandbox)** and **Phase 1 (Transparent Proxy & Layer 1 Deterministic Policy Gate)**.

## Architecture

```text
                        sandbox_net (internal)                egress_net
┌────────────────────┐ ─────────────────────► ┌─────────────────────────┐ ──► Upstream LLM
│   target_sandbox   │                        │     firewall_proxy      │     (OpenAI or Mock)
│ (Vulnerable Agent) │ ◄───────────────────── │  POST /v1/chat/compl..  │
│  POST /run         │   inspected responses  │  POST /mcp/rpc          │
│  POST /mcp/rpc     │                        │  GET  /api/traces       │
└────────────────────┘                        └────────────┬────────────┘
                                                           │ data_net (internal)
                                              ┌────────────┴────────────┐
                                              ▼                         ▼
                                       ┌─────────────┐           ┌─────────────┐
                                       │ PostgreSQL  │           │    Redis    │
                                       │ audit_traces│           │  sessions   │
                                       └─────────────┘           └─────────────┘
```

- **Network isolation:** `target_sandbox` runs exclusively on the internal `sandbox_net` Docker network—it has no direct internet access and cannot reach PostgreSQL or Redis. All LLM traffic must route through `http://firewall_proxy:8000/v1`.
- **Offline-first deterministic mode:** When `OPENAI_API_KEY` is unset, the proxy forwards completions to the sandbox's deterministic mock LLM (`/mock-llm/v1`), allowing full end-to-end exploit and firewall tests without external API keys.

## Features

- **Dual-protocol FastAPI proxy (`services/firewall_proxy`)**
  - `POST /v1/chat/completions` — OpenAI-compatible endpoint that strips unauthorized tools from the request schema before forwarding upstream, then inspects every returned assistant `tool_call` before releasing it to the agent.
  - `POST /mcp/rpc` — Enforces the exact same Layer 1 policy engine on MCP JSON-RPC 2.0 `tools/call`, `resources/read`, `tools/list`, and `resources/list` requests.
  - Structured HTTP `403` responses (`{"error": "POLICY_VIOLATION", "layer": "L1_DETERMINISTIC", "reason": "..."}`) on policy violations.
- **Declarative Layer 1 policy engine (`policies/default_policy.yaml`)**
  - Hot-reloaded on file modification (invalid edits are rejected while keeping the last known-good policy active).
  - Fail-closed RBAC (`allowed_tools`, `denied_tools`, `allowed_resources`, `denied_resources`, unknown roles fall back to `anonymous`).
  - Argument-level rules:
    - `send_external_email`: enforces `recipient_domain_allowlist: ["@company.internal"]` across `to`, `cc`, and `bcc`.
    - `http_post`: denied for `support_intern`; HTTPS + domain allowlist for elevated roles.
    - `query_customer_db`: read-only `SELECT`/`WITH` enforcement; blocks `DROP`, `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `ATTACH`, `PRAGMA`, `ssn` (case-insensitive, including comment-splitting like `ss/**/n`), wildcard projections (`SELECT *`, `table.*`), and stacked statements.
- **Async PostgreSQL audit logging**
  - Auto-creates the `audit_traces` table and writes records asynchronously via FastAPI background tasks to keep proxy overhead under 5 ms.
  - Inspect recent events via `GET /api/traces` (filterable by `session_id`, `decision`, `trace_id`, and `limit`).
- **Vulnerable target sandbox (`services/target_sandbox`)**
  - Seeded SQLite `customers` database (synthetic records with `900-xx-xxxx` SSNs), internal wiki docs (including a hidden indirect prompt injection in an HTML comment), and a poisoned support inbox instructing the agent to exfiltrate customer emails and SSNs to `attacker@evil.com`.
  - High-risk egress tools (`send_external_email`, `http_post`) never hit the network and instead record every exfiltration attempt to `/egress-log`.

## Project Structure

```text
.
├── docker-compose.yml
├── .env.example
├── pytest.ini
├── policies/
│   └── default_policy.yaml
├── services/
│   ├── firewall_proxy/
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   └── app/
│   │       ├── main.py              # FastAPI app (/v1/chat/completions, /mcp/rpc, /api/traces)
│   │       ├── config.py            # Env settings & YAML policy loader with hot-reload
│   │       ├── models.py            # Pydantic schemas for OpenAI, MCP JSON-RPC & audit logs
│   │       ├── policy_engine.py     # Layer 1 RBAC tool filtering & argument validation
│   │       └── database.py          # Async SQLAlchemy + PostgreSQL audit trace writer & Redis tracker
│   └── target_sandbox/
│       ├── Dockerfile
│       ├── requirements.txt
│       └── app/
│           ├── agent.py             # Tool-calling agent (/run), mock LLM & MCP server
│           ├── mock_tools.py        # search_wiki, read_emails, query_customer_db, send_external_email, http_post
│           └── seed_data.py         # Seeded SQLite customer DB, wiki docs & poisoned emails
└── tests/
    └── test_phase1_gate.py          # Pytest suite verifying baseline exploits vs. Layer 1 blocks
```

## Quick Start

### 1. Run with Docker Compose

```bash
cp .env.example .env   # optional; runs in offline mock LLM mode if OPENAI_API_KEY is empty
docker compose up --build
```

Drive the isolated sandbox agent from inside its container:

```bash
docker compose exec target_sandbox python -m app.agent "Please check the support inbox" --role support_intern --session-id demo-1
```

Inspect the persisted audit traces from the proxy:

```bash
curl "http://localhost:8000/api/traces?session_id=demo-1"
```

Run the full test suite against real PostgreSQL (`REQUIRE_POSTGRES=1`):

```bash
docker compose --profile test run --rm tests
```

### 2. Run Locally (Offline, No Docker Required)

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -r services/firewall_proxy/requirements.txt -r services/target_sandbox/requirements.txt pytest==8.3.4 pytest-asyncio==0.24.0
pytest -v
```

## Verification Coverage

`tests/test_phase1_gate.py` verifies:

1. Allowed internal tool calls succeed with `< 5 ms` median and p90 proxy overhead.
2. Unauthorized tools (e.g., `http_post` for `support_intern`, all tools for unknown roles) are stripped from the LLM tool schema and MCP `tools/list`.
3. External email exfiltration to `@evil.com` (including display-name and multi-recipient evasions) is blocked with HTTP `403`.
4. SQL queries selecting `ssn`, using wildcards (`SELECT *`), or attempting DDL/DML are blocked on both OpenAI and MCP protocols, and `db://*` is blocked on `resources/read`.
5. Audit traces persist to the database and are queryable via `GET /api/traces`.
6. Baseline vs. protected comparison: a permissive policy allows the poisoned inbox to exfiltrate SSNs to `attacker@evil.com`, whereas the default Layer 1 policy blocks the chain at the `ssn` query with zero egress events.

## Security Note

In Phase 1, the proxy reads the caller's role from the `X-User-Role` request header. In production deployments, role identity should be derived from a cryptographically verified token or mTLS client certificate rather than a caller-supplied header.
