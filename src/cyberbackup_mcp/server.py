"""Control-plane MCP server for Cyber Backup 19 management servers.

Read and write (protection plans/policies, applying/revoking them). Use an
account with the Administrator role — plan writes need it. One section per
site in the config file:

    [DEFAULT]
    proxy = socks5://127.0.0.1:1080
    ca_file = /path/to/issuing-ca.crt
    ; ssh_host takes priority over proxy: own ssh subprocess per MCP server
    ; (local forward to a unix socket), torn down on exit.
    ; ssh_host = jumpbox.example.com

    [site1]
    url = https://cyberbackup-ms01.example.com:9877
    user = admin

The password of a site comes from CYBERBACKUP_<SITE>_PASSWORD.
"""

import configparser
import os
import ssl
import time

from contextlib import asynccontextmanager

import httpx
from httpx_socks import AsyncProxyTransport
from mcp.server.fastmcp import FastMCP

from .ssh_forward import SSHForward


@asynccontextmanager
async def _lifespan(_server):
    try:
        yield {}
    finally:
        for forward in _ssh_forwards.values():
            await forward.close()


mcp = FastMCP("cyberbackup", lifespan=_lifespan)

_tokens: dict[str, tuple[str, float]] = {}
_ssh_forwards: dict[str, SSHForward] = {}


def _config() -> configparser.ConfigParser:
    path = os.path.expanduser(os.environ.get("CYBERBACKUP_MCP_CONFIG", "~/work/mcp-cyberbackup/config.ini"))
    parser = configparser.ConfigParser()
    if not parser.read(path):
        raise RuntimeError(f"config not found: {path}")
    return parser


def _site(name: str) -> configparser.SectionProxy:
    config = _config()
    sites = config.sections()
    if not name:
        if len(sites) != 1:
            raise ValueError(f"pass site, one of: {', '.join(sites)}")
        name = sites[0]
    if name not in sites:
        raise ValueError(f"unknown site '{name}', configured: {', '.join(sites)}")
    return config[name]


async def _client(site: configparser.SectionProxy) -> httpx.AsyncClient:
    context = ssl.create_default_context()
    if site.get("ca_file"):
        context.load_verify_locations(os.path.expanduser(site["ca_file"]))
    kwargs: dict = {"base_url": site["url"], "timeout": 60.0}
    ssh_host = site.get("ssh_host", "").strip()
    if ssh_host:
        forward = _ssh_forwards.get(site.name)
        if forward is None:
            forward = SSHForward(ssh_host, site["url"])
            _ssh_forwards[site.name] = forward
        socket_path = await forward.socket_path()
        kwargs["transport"] = httpx.AsyncHTTPTransport(uds=socket_path, verify=context)
    elif site.get("proxy"):
        kwargs["transport"] = AsyncProxyTransport.from_url(site["proxy"], verify=context)
    else:
        kwargs["verify"] = context
    return httpx.AsyncClient(**kwargs)


async def _token(client: httpx.AsyncClient, site: configparser.SectionProxy) -> str:
    cached = _tokens.get(site.name)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    variable = f"CYBERBACKUP_{site.name.upper()}_PASSWORD"
    password = os.environ.get(variable)
    if not password:
        raise RuntimeError(f"{variable} is not set")
    response = await client.post(
        "/idp/token", data={"grant_type": "password", "username": site["user"], "password": password}
    )
    if response.status_code != 200:
        # never echo the request, it carries the password
        raise RuntimeError(f"token request failed: HTTP {response.status_code} {response.text[:200]}")
    body = response.json()
    _tokens[site.name] = (body["access_token"], time.time() + int(body.get("expires_in", 600)))
    return body["access_token"]


async def _request(site_name: str, method: str, path: str, params: dict | None = None,
                    json_body: dict | None = None) -> httpx.Response:
    site = _site(site_name)
    async with await _client(site) as client:
        headers = {"Authorization": f"Bearer {await _token(client, site)}"}
        response = await client.request(method, path, params=params, json=json_body, headers=headers)
        if response.status_code == 401:
            _tokens.pop(site.name, None)
            headers = {"Authorization": f"Bearer {await _token(client, site)}"}
            response = await client.request(method, path, params=params, json=json_body, headers=headers)
        return response


async def _get(site_name: str, path: str, params: dict | None = None) -> dict:
    response = await _request(site_name, "GET", path, params=params)
    response.raise_for_status()
    return response.json()


def _write_result(response: httpx.Response) -> str:
    # vendor API returns issues[] with HTTP 2xx on partial failure too — surface the body either way
    body = response.text
    return f"HTTP {response.status_code}\n{body}" if body else f"HTTP {response.status_code} (no body)"


def _more(data: dict, shown: int) -> str:
    after = data.get("paging", {}).get("cursors", {}).get("after")
    return f"\n(showing {shown}, there are more: raise limit)" if after else ""


def _result(item: dict) -> str:
    result = item.get("result") or {}
    code = result.get("code", "")
    error = result.get("error") or {}
    reason = error.get("reason") or error.get("message") or error.get("code") if isinstance(error, dict) else error
    return f"{code} {reason}".strip() if reason else str(code)


def _title(item: dict) -> str:
    context = item.get("context") or {}
    parts = [context.get(k) for k in ("title", "MachineName", "resource_name", "plan_name") if context.get(k)]
    return " | ".join(parts) or item.get("type", "")


@mcp.tool()
async def list_sites() -> str:
    """List configured Cyber Backup sites (management servers)."""
    config = _config()
    return "\n".join(f"{n}: {config[n]['url']} (account {config[n]['user']})" for n in config.sections())


@mcp.tool()
async def list_agents(site: str = "") -> str:
    """List registered agents and VMware appliances with their online state and version."""
    data = await _get(site, "/api/agent_manager/v2/agents")
    lines = []
    for a in (data.get("items") or []):
        build = (a.get("core_version") or {}).get("current", {})
        lines.append(
            f"{a.get('hostname')}: online={a.get('online')} enabled={a.get('enabled')} "
            f"version={build.get('release_id')}.{build.get('build')} registered={a.get('registration_date', '')}"
        )
    return "\n".join(lines) or "No agents."


@mcp.tool()
async def list_resources(site: str = "", name_filter: str = "", type_filter: str = "resource.machine",
                         limit: int = 500) -> str:
    """List protected or protectable resources (machines, virtual machines). Empty type_filter shows every
    type including groups; name_filter is a case-insensitive substring."""
    data = await _get(site, "/api/resource_management/v4/resources", {"limit": limit})
    items = (data.get("items") or [])
    lines = [
        f"{i.get('name')}  type={i.get('type')}  id={i.get('id')}"
        for i in items
        if (not type_filter or str(i.get("type", "")).startswith(type_filter))
        and name_filter.lower() in str(i.get("name", "")).lower()
    ]
    return ("\n".join(lines) or "No matching resources.") + _more(data, len(items))


@mcp.tool()
async def list_plans(site: str = "") -> str:
    """List protection plans."""
    data = await _get(site, "/api/policy_management/v4/policies")
    lines = []
    for item in (data.get("items") or []):
        # an item is a group of policies: the plan itself and its parts
        for policy in (item.get("policy") or [item]):
            lines.append(
                f"{policy.get('name')}  type={policy.get('type')}  enabled={policy.get('enabled')}  id={policy.get('id')}"
            )
    return "\n".join(lines) or "No protection plans."


@mcp.tool()
async def create_plan(site: str, policy: list[dict]) -> str:
    """Create a protection plan: a policy.protection.total root plus its child policies
    (e.g. policy.backup.machine) in one call, linked via parent_ids. Each dict needs at
    least id (client-generated uuid4), type, origin ("upstream"), enabled, name (root only).
    A backup child (e.g. policy.backup.machine) also needs source_type ("machines"),
    settings_schema ("2.0") and settings — see the vendor's own OpenAPI schema at
    https://cb-api.cyberprotect.ru/policies (download pattern: /<section>/v1/openapi_<code>.json,
    the policies section has a vendor typo: /policies/v1/oopenapi_pm.json) for the authoritative
    field list; the calling project's docs/projects/cyberbackup/reference.md "API планов защиты"
    section has a working example and two confirmed gotchas vs. the superficially similar Acronis
    Cyber Protect cloud docs: weekday values are UPPERCASE ("MON" not "mon"), and settings.destination
    (archive location + retention) is required — its absence is what an empty-LocationType error means.
    The vendor API returns 422 with an issues[] array describing exactly what is missing/wrong;
    nothing is persisted on a 422 (confirmed empirically). POST /api/policy_management/v4/policies."""
    response = await _request(site, "POST", "/api/policy_management/v4/policies", json_body={"subject": {"policy": policy}})
    return _write_result(response)


@mcp.tool()
async def update_plan(site: str, policy_id: str, patch: dict) -> str:
    """Patch one field set on an existing policy/plan (e.g. {"enabled": false} to disable
    it). PATCH /api/policy_management/v4/policies/{policy_id}, body {"subject":{"policy":[patch]}}."""
    response = await _request(site, "PATCH", f"/api/policy_management/v4/policies/{policy_id}",
                               json_body={"subject": {"policy": [patch]}})
    return _write_result(response)


@mcp.tool()
async def delete_plan(site: str, policy_id: str) -> str:
    """Delete one plan/policy by id (also removes its children). Irreversible — list_plans
    first to confirm the id and name. DELETE /api/policy_management/v4/policies/{policy_id}."""
    response = await _request(site, "DELETE", f"/api/policy_management/v4/policies/{policy_id}")
    return _write_result(response)


@mcp.tool()
async def apply_plan(site: str, policy_id: str, resource_ids: list[str]) -> str:
    """Apply (assign) a plan to one or more resources (machines/VMs) — the step that makes
    a created plan actually protect something. POST /api/policy_management/v4/applications,
    body {"policy_id":..., "context":{"items": resource_ids}}."""
    response = await _request(site, "POST", "/api/policy_management/v4/applications",
                               json_body={"policy_id": policy_id, "context": {"items": resource_ids}})
    return _write_result(response)


@mcp.tool()
async def revoke_plan(site: str, policy_id: str, context_id: str) -> str:
    """Revoke (unassign) a plan from a resource. context_id is the resource's id as applied
    (see list_plans/applications; not yet confirmed how to pass several at once — vendor docs
    suggest context_id=or(id1,id2) but this is unverified on this installation).
    DELETE /api/policy_management/v4/applications?policy_id=...&context_id=..."""
    response = await _request(site, "DELETE", "/api/policy_management/v4/applications",
                               params={"policy_id": policy_id, "context_id": context_id})
    return _write_result(response)


@mcp.tool()
async def run_plan(site: str, policy_id: str) -> str:
    """Trigger a plan's root (policy.protection.total) policy_id to run now, on all resources
    it is applied to, without waiting for its schedule. Not the same base path as the other
    policy_management/v4 calls — this endpoint only exists at /api/v1/, confirmed empirically
    (project docs/projects/cyberbackup/reference.md "Ручной запуск плана"). Returns 202 Accepted
    with no body on success; check list_tasks/list_activities afterwards for the actual result."""
    response = await _request(site, "POST", "/api/v1/policy_applications:run",
                               json_body={"state": "RUNNING", "policy_id": policy_id})
    return _write_result(response)


async def _history(site: str, path: str, limit: int, failed_only: bool) -> str:
    data = await _get(site, path, {"limit": limit, "order": "desc(createdAt)" if path.endswith("activities") else "desc(enqueuedAt)"})
    lines = []
    for item in (data.get("items") or []):
        code = (item.get("result") or {}).get("code")
        if failed_only and code in (None, "ok"):
            continue
        started = item.get("startedAt") or item.get("createdAt") or item.get("enqueuedAt") or ""
        lines.append(f"{started[:19]}Z  {item.get('state')}  {_result(item)}  {_title(item)}  id={item.get('uuid')}")
    return ("\n".join(lines) or "Nothing found.") + _more(data, len((data.get("items") or [])))


@mcp.tool()
async def list_activities(site: str = "", limit: int = 30, failed_only: bool = False) -> str:
    """Recent activities (journal of operations and their results), newest first. Times are UTC."""
    return await _history(site, "/api/task_manager/v2/activities", limit, failed_only)


@mcp.tool()
async def list_tasks(site: str = "", limit: int = 30, failed_only: bool = False) -> str:
    """Recent tasks (backup, recovery and service jobs), newest first. Times are UTC."""
    return await _history(site, "/api/task_manager/v2/tasks", limit, failed_only)


@mcp.tool()
async def list_alerts(site: str = "") -> str:
    """Current alerts."""
    data = await _get(site, "/api/alert_manager/v1/alerts")
    lines = [
        f"{a.get('createdAt', '')[:19]}  {a.get('severity')}  {a.get('type')}  "
        f"{(a.get('details') or {}).get('title', '')}  {(a.get('details') or {}).get('resourceName', '')}"
        for a in (data.get("items") or [])
    ]
    return "\n".join(lines) or "No alerts."


@mcp.tool()
async def list_vaults(site: str = "") -> str:
    """Backup locations known to the management server."""
    data = await _get(site, "/api/vault_manager/v1/vaults")
    return "\n".join(str(v) for v in (data.get("items") or [])) or "No backup locations."


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
