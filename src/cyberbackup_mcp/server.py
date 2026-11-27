"""Read-only MCP server for Cyber Backup 19 management servers.

Only GET requests are made (plus the token request). Use an account with the
monitoring (read-only) role. One section per site in the config file:

    [DEFAULT]
    proxy = socks5://127.0.0.1:1080
    ca_file = /path/to/issuing-ca.crt

    [site1]
    url = https://cyberbackup-ms01.example.com:9877
    user = monitor

The password of a site comes from CYBERBACKUP_<SITE>_PASSWORD.
"""

import configparser
import os
import ssl
import time

import httpx
from httpx_socks import AsyncProxyTransport
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cyberbackup")

_tokens: dict[str, tuple[str, float]] = {}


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


def _client(site: configparser.SectionProxy) -> httpx.AsyncClient:
    context = ssl.create_default_context()
    if site.get("ca_file"):
        context.load_verify_locations(os.path.expanduser(site["ca_file"]))
    kwargs: dict = {"base_url": site["url"], "timeout": 60.0}
    if site.get("proxy"):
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


async def _get(site_name: str, path: str, params: dict | None = None) -> dict:
    site = _site(site_name)
    async with _client(site) as client:
        headers = {"Authorization": f"Bearer {await _token(client, site)}"}
        response = await client.get(path, params=params, headers=headers)
        if response.status_code == 401:
            _tokens.pop(site.name, None)
            headers = {"Authorization": f"Bearer {await _token(client, site)}"}
            response = await client.get(path, params=params, headers=headers)
        response.raise_for_status()
        return response.json()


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
