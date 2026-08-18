# GitGuardian MCP Server

Remediate leaked secrets from your AI agent, from a single repository to your whole organization.

The GitGuardian MCP server connects any MCP client to GitGuardian's secrets detection and incident management. Your agent gets the same view of your incidents as the GitGuardian dashboard, and can act on them for you.

## Built for two jobs
 
### SecOps and AppSec: orchestrate remediation at scale
 
- **Triage the backlog.** List, count and prioritize internal and Public Monitoring
  incidents by severity, validity, source, tag or assignee.
- **Route the work.** Assign incidents to the right developer or team, set severity,
  add tags and comments, across the whole workspace. Share Public Monitoring incidents
  with external developers using `create_public_incident_share_link` (requires
  `incidents:share`). Anyone holding the link can view the shared incident; feedback
  collection and permission to resolve or ignore default to off. Set `lifespan` in
  hours, or leave it at zero for the workspace's default sharing duration. Revoke the link
  with `revoke_public_incident_share_link` to end that access.
- **Close the loop.** Resolve, ignore or reopen incidents, revoke exposed secrets,
  and deploy honeytokens.
  
### Developers: fix incidents in the repository you work on
 
- **See what's yours.** Get the incidents assigned to you and the leaks in the current
  repository, with their exact locations and history.
- **Fix them in place.** Follow GitGuardian’s remediation workflow, or your organization’s own, to remove the secret from the code and get it rotated.

> [!CAUTION]
> Agents act with your permissions. Review actions that modify incidents, create
> credentials, or revoke secrets, and grant only the scopes you need.

## Quick start: hosted server

Add the URL for your GitGuardian region through your client's remote MCP setup
and complete the OAuth sign-in:

| Region | URL |
|---|---|
| US | `https://mcp.gitguardian.com/mcp` |
| EU | `https://mcp.eu1.gitguardian.com/mcp` |

Example for clients using an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "GitGuardian": {
      "type": "http",
      "url": "https://mcp.gitguardian.com/mcp"
    }
  }
}
```

Hosted requests pass through the GitGuardian MCP service. To run the server on
your own machine or infrastructure, use [local stdio](#local-stdio) or
[self-hosting](#self-hosting).

Try asking your agent:

- "Scan this codebase for leaked credentials."
- "Explain the security incidents assigned to me and suggest remediation steps."
- "Generate an AWS honeytoken named dev-database."

## Local stdio

Install [uv](https://docs.astral.sh/uv/) and add this local-server configuration
to your MCP client. Requests go from your machine to the configured GitGuardian API.

```json
{
  "mcpServers": {
    "GitGuardian": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/GitGuardian/ggmcp.git",
        "gg-mcp-server"
      ],
      "env": {
        "MCP_AUTH_MODE": "local-oauth",
        "GITGUARDIAN_URL": "https://dashboard.gitguardian.com"
      }
    }
  }
}
```

Set `GITGUARDIAN_URL` to your dashboard URL. Browser login is enabled by default;
the first tool call opens a login flow and stores the resulting PAT locally for reuse.
Each login creates a new PAT in your GitGuardian account.

For headless use, add `GITGUARDIAN_PERSONAL_ACCESS_TOKEN` and
`MCP_AUTH_MODE=env-pat` to `env`. Create a PAT under **API → Personal Access
Tokens** in your GitGuardian dashboard. Keep real tokens out of committed configuration.

Clients that cannot find `uvx` through `PATH` need its absolute path in `command`.
For optional Sentry support, use
`ggmcp[sentry] @ git+https://github.com/GitGuardian/ggmcp.git` as the `--from` value
and configure `SENTRY_DSN`.

## Self-hosting

Run the published Docker image behind a reverse proxy that terminates TLS, then
connect your MCP clients to its `/mcp` endpoint:

```bash
docker run -p 8000:8000 \
  -e GITGUARDIAN_URL=https://dashboard.gitguardian.mycorp.local \
  -e IS_ON_PREM=true \
  -e MCP_BASE_URL=https://mcp.mycorp.local \
  -e MCP_AUTH_MODE=oauth-proxy \
  -e MCP_PORT=8000 \
  ghcr.io/gitguardian/mcp-server:latest \
  gunicorn --workers=4 --worker-class=uvicorn.workers.UvicornWorker \
           -b 0.0.0.0:8000 gg_mcp_server.http_app:app
```

- `IS_ON_PREM=true` selects the self-hosted GitGuardian API path and supported scopes,
  overriding hostname detection. Set it explicitly for self-hosted GitGuardian instances.
- `MCP_BASE_URL` is the public URL of your MCP server.
- `MCP_AUTH_MODE=oauth-proxy` enables OAuth discovery and proxies authorization
  to your GitGuardian dashboard.
- HTTP modes require `MCP_PORT` and derive multi-tenancy automatically. Each
  request uses its own bearer token. A server-side `GITGUARDIAN_PERSONAL_ACCESS_TOKEN`
  is refused at startup.

For HTTP clients that send a PAT directly, set `MCP_AUTH_MODE=header` and
`MCP_PORT`, then send `Authorization: Bearer <PAT>` with each request.

### Authentication modes

| `MCP_AUTH_MODE` | Transport | Identity |
|---|---|---|
| `oauth-proxy` | HTTP; requires `MCP_PORT` | Each request's bearer token, with OAuth discovery |
| `header` | HTTP; requires `MCP_PORT` | Each request's bearer token |
| `env-pat` | stdio | `GITGUARDIAN_PERSONAL_ACCESS_TOKEN` (required) |
| `local-oauth` | stdio | Local PAT or stored browser login; starts login when needed |

The mode determines transport and tenancy. stdio modes refuse `MCP_PORT`;
HTTP modes refuse a server-side PAT.

For one release cycle, an unset mode is inferred from the legacy selectors:
`MCP_OAUTH_PROXY_ENABLED=true` selects `oauth-proxy`;
`ENABLE_LOCAL_OAUTH=false` selects `env-pat` when a PAT exists and `header`
otherwise. A PAT alone selects `env-pat`; the default is `local-oauth`.
Legacy selectors emit `DeprecationWarning`. `MULTI_TENANCY_ENABLED`, when
present, must agree with the derived tenancy. A bare `MCP_PORT` requires an
explicit HTTP mode. Set `MCP_AUTH_MODE` and remove the legacy selectors when migrating.

## Live change notifications

Live tool, prompt and resource change subscriptions are disabled for HTTP and stdio.
This keeps long-lived `subscriptions/listen` responses from blocking worker recycling.
Clients can continue to discover and call tools normally; modern protocol discovery
advertises change subscriptions as unavailable.

## Pagination

List tools accept `per_page` (1 to 100, default 20), `cursor` and `get_all`.
Results report `per_page` and provide `next_arguments` for the next call.
The former `page_size` input and result field have been removed; update existing
calls and result consumers to use `per_page`. A call that still sends `page_size`
is refused with an error naming `per_page`, so an agent can correct itself.
<!-- TODO(page-size-hint): remove the sentence above with the hint. -->

## Configuration

<details>
<summary>Environment variables</summary>

| Variable | Purpose | Default |
|---|---|---|
| `GITGUARDIAN_URL` | GitGuardian dashboard URL | `https://dashboard.gitguardian.com` |
| `IS_ON_PREM` | `true`: self-hosted; `false`: SaaS; unset: detect from hostname | Unset |
| `GITGUARDIAN_PERSONAL_ACCESS_TOKEN` | PAT for local stdio | Unset |
| `GITGUARDIAN_SCOPES` | Comma-separated OAuth scopes to request | Scopes used by the tools |
| `GITGUARDIAN_CLIENT_ID` | OAuth client ID | `ggshield_oauth` |
| `GITGUARDIAN_TOKEN_NAME` | Name for a local OAuth-issued PAT | `MCP Token` |
| `GITGUARDIAN_TOKEN_LIFETIME` | Local OAuth PAT lifetime in days, or `never` | `30` |
| `MCP_AUTH_MODE` | `oauth-proxy`, `header`, `env-pat`, or `local-oauth`; determines transport and tenancy | Inferred; see Authentication modes |
| `MCP_PORT` | HTTP port; required for HTTP modes and forbidden in stdio modes | Unset |
| `MCP_HOST` | HTTP bind address | `127.0.0.1` |
| `MCP_BASE_URL` | Public MCP server URL for OAuth discovery | `http://localhost:8000` |
| `MCP_OAUTH_PROXY_ENABLED`, `ENABLE_LOCAL_OAUTH`, `MULTI_TENANCY_ENABLED` | Deprecated compatibility selectors; remove when migrating to `MCP_AUTH_MODE` | Unset |
| `LOG_LEVEL` | Log level | `INFO` |
| `LOG_FORMAT` | `json` or `console` | Console on a TTY; JSON otherwise |

</details>

## Development

Install Python 3.13, [uv](https://docs.astral.sh/uv/), and Make, then run:

```bash
git clone https://github.com/GitGuardian/ggmcp.git
cd ggmcp
uv sync --frozen --all-groups
make test
make lint
make typecheck
make format
```

Install the linting, commit-message, and secret-scanning hooks with
`uvx pre-commit install` and `uvx pre-commit install --hook-type pre-push`.

Tools live in `src/gg_api_core/tools/` and are registered with their required
scopes in `src/gg_mcp_server/register_tools.py`. Cover new tools in `tests/e2e/`.
See [PUBLISHING.md](PUBLISHING.md) for the release process.
