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

from .schedule import decode_plan, format_plan, strip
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
        f"{i.get('name')}  type={i.get('type')}  id={i.get('id')}{_comment_suffix(i)}"
        for i in items
        if (not type_filter or str(i.get("type", "")).startswith(type_filter))
        and name_filter.lower() in str(i.get("name", "")).lower()
    ]
    return ("\n".join(lines) or "No matching resources.") + _more(data, len(items))


def _comment_suffix(item: dict) -> str:
    # built-in groups carry their own name as comment; show only comments that add something
    comment = item.get("comment") or ""
    return f"  comment={comment!r}" if comment and comment != item.get("name") else ""


@mcp.tool()
async def set_resource_comment(site: str, comments: dict[str, str]) -> str:
    """Set the console comment of resources, e.g. why a VM is or is not backed up.
    comments maps full resource id (see list_resources) to the new text; "" clears it.
    Writes PUT /api/resource_manager/v1/epm/resources/{id}/comment (204 on success; verified
    22.12.2026). Each line of the result shows the previous comment, so overwrites are visible."""
    data = await _get(site, "/api/resource_management/v4/resources", {"limit": 1000})
    current = {i.get("id"): i for i in (data.get("items") or [])}
    lines = []
    for resource_id, comment in comments.items():
        item = current.get(resource_id)
        if item is None:
            lines.append(f"{resource_id}: not found, skipped")
            continue
        previous = item.get("comment") or ""
        if previous == comment:
            lines.append(f"{item.get('name')}: unchanged")
            continue
        response = await _request(site, "PUT", f"/api/resource_manager/v1/epm/resources/{resource_id}/comment",
                                  json_body={"comment": comment})
        status = "ok" if response.status_code == 204 else _write_result(response)
        lines.append(f"{item.get('name')}: {status} (was {previous!r})")
    return "\n".join(lines) or "Nothing to do."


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
async def get_plan(site: str, policy_id: str) -> str:
    """Full raw JSON of one policy/plan by id, including its settings (archive, scheduling,
    destination, error_handling, silent_mode_enabled, ...) — needed before a safe PATCH via
    update_plan, since the vendor API's merge-vs-replace semantics for nested fields like
    "settings" aren't documented. GET /api/policy_management/v4/policies, filtered client-side
    (no documented single-item GET)."""
    import json
    data = await _get(site, "/api/policy_management/v4/policies", {"include_settings": "true"})
    for item in (data.get("items") or []):
        for policy in (item.get("policy") or [item]):
            if policy.get("id") == policy_id:
                return json.dumps(policy, indent=2, ensure_ascii=False)
    return f"No policy with id {policy_id}."


@mcp.tool()
async def get_plan_single(site: str, policy_id: str) -> str:
    """Diagnostic: GET /api/policy_management/v4/policies/{policy_id}?include_settings=true
    (singular endpoint, as opposed to get_plan's listing-based lookup) — checking whether this
    form returns settings in the public schema instead of the internal legacyPlan/Gtob blob."""
    import json
    data = await _get(site, f"/api/policy_management/v4/policies/{policy_id}", {"include_settings": "true"})
    return json.dumps(data, indent=2, ensure_ascii=False)


@mcp.tool()
async def get_plan_schedule(site: str, policy_id: str = "") -> str:
    """Read-only summary of machine-backup schedules under protection roots.

    Decoding is reverse-engineered from the typed legacyPlan tree. Codes not
    in the verified decoding table are shown as ?<n>. Times are server-local
    unless explicitly suffixed UTC. Optionally select one backup child by its
    id, or all backup children under a root by passing the root id.
    """
    import json

    data = await _get(
        site,
        "/api/policy_management/v4/policies",
        {"include_settings": "true"},
    )

    roots = {}
    backups = []
    for item in (data.get("items") or []):
        for policy in (item.get("policy") or [item]):
            policy_type = policy.get("type")
            if policy_type == "policy.protection.total":
                roots[policy.get("id")] = policy
            elif policy_type == "policy.backup.machine":
                backups.append(policy)

    blocks = []
    for child in backups:
        parent_ids = child.get("parent_ids")
        root_id = (
            parent_ids[0]
            if isinstance(parent_ids, list) and parent_ids
            else None
        )
        if (
            policy_id
            and child.get("id") != policy_id
            and root_id != policy_id
        ):
            continue

        name = str(child.get("name") or child.get("id") or "?")
        root = roots.get(root_id)
        root_enabled = root.get("enabled") if root else None
        settings = child.get("settings")
        plan_text = (
            settings.get("plan") if isinstance(settings, dict) else None
        )

        if not isinstance(plan_text, str) or not plan_text.strip():
            blocks.append(
                f"{name}: skipped (settings.plan is absent or not a JSON string)."
            )
            continue

        try:
            parsed = json.loads(plan_text)
            if not isinstance(parsed, dict):
                raise ValueError("plan JSON is not an object")
            legacy_plan = strip(parsed.get("legacyPlan"))
            if not isinstance(legacy_plan, dict):
                raise ValueError("legacyPlan is missing or not an object")
            decoded = decode_plan(legacy_plan)
            blocks.append(format_plan(
                name,
                decoded,
                child.get("enabled"),
                root_enabled,
            ))
        except Exception as exc:
            # One malformed policy must not prevent decoding the others.
            blocks.append(f"{name}: skipped (invalid settings.plan: {exc}).")

    if blocks:
        return "\n\n".join(blocks)
    if policy_id:
        return f"No machine backup policy matched id or root id {policy_id}."
    return "No machine backup policies found."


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
    it). PATCH /api/policy_management/v4/policies/{policy_id}, body {"subject":{"policy":[patch]}}.
    The server's Go type for subject.policy is CompositePolicyChanges (confirmed empirically,
    16.12: a bare object there fails JSON unmarshal with a 400 naming that type) — the array
    form is the one that actually deserializes; a 422 PolicySettingsNotSet past that point is
    a business-rule rejection, not a shape problem with the array wrapping itself."""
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
async def list_applications(site: str, policy_id: str) -> str:
    """Resources (context_id) a plan is currently applied to. GET /api/policy_management/v4/applications
    filtered by policy_id — needed before revoke_plan (one context_id at a time) or before
    re-applying the same resource set to a replacement plan."""
    data = await _get(site, "/api/policy_management/v4/applications", {"policy_id": policy_id})
    items = data.get("items") if isinstance(data, dict) else data
    return "\n".join(str(a) for a in (items or [])) or "No applications."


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
async def get_alert_raw(site: str = "", resource_name: str = "") -> str:
    """Full raw JSON of current alerts (details object included, not just title/resourceName
    as in list_alerts). resource_name narrows to alerts whose details.resourceName contains it
    (case-insensitive substring); empty returns all. GET /api/alert_manager/v1/alerts."""
    import json
    data = await _get(site, "/api/alert_manager/v1/alerts")
    items = [
        a for a in (data.get("items") or [])
        if resource_name.lower() in str((a.get("details") or {}).get("resourceName", "")).lower()
    ]
    return json.dumps(items, indent=2, ensure_ascii=False) or "No alerts."


@mcp.tool()
async def list_vaults(site: str = "") -> str:
    """Backup locations known to the management server."""
    data = await _get(site, "/api/vault_manager/v1/vaults")
    return "\n".join(str(v) for v in (data.get("items") or [])) or "No backup locations."


@mcp.tool()
async def get_credential(site: str, credential_id: str) -> str:
    """One registered credentials object by id (identity/scope, never the secret).
    GET /api/v1/credentials/{id} — there is no list endpoint. Useful to check
    which stored identity a plan's destination.location.settings.credentials
    id actually points to."""
    import json
    data = await _get(site, f"/api/v1/credentials/{credential_id}")
    data.pop("secret", None)
    data.pop("bytes", None)
    return json.dumps(data, indent=2, ensure_ascii=False)


@mcp.tool()
async def list_archives(site: str, vault_id: str = "", name: str = "", wildcard: bool = False,
                        backup_plan_id: str = "", limit: int = 200) -> str:
    """Backup archives in a vault. GET /api/v1/archives (spec: cb-api.cyberprotect.ru/archives/v1/openapi_vm.json).
    name filters by archive name; with wildcard=True it accepts * patterns (e.g. "*-KirovWave").
    Prints id, agent_id (the machine_id delete_archive needs), plan, last backup time and size."""
    params: dict = {"limit": limit}
    for key, value in (("vault_id", vault_id), ("name", name), ("backup_plan_id", backup_plan_id)):
        if value:
            params[key] = value
    if wildcard:
        params["wildcard"] = "true"
    data = await _get(site, "/api/v1/archives", params)
    items = data.get("items") or []
    total = 0
    lines = []
    for a in items:
        size = a.get("size") or 0
        total += size
        lines.append(f"{a.get('name')}  plan={a.get('backup_plan_name') or '-'}  last={a.get('last_backup_created_at')}  "
                     f"size={size / 2**30:.1f}GiB  deleted={a.get('deleted')}  id={a.get('id')}  "
                     f"vault_id={a.get('vault_id')}  agent_id={a.get('agent_id')}")
    lines.append(f"total: {len(items)} archives, {total / 2**30:.1f} GiB")
    return "\n".join(lines) + _more(data, len(items))


@mcp.tool()
async def delete_archive(site: str, vault_id: str, archive_id: str, machine_id: str) -> str:
    """Delete one backup archive with all its backups. Irreversible — list_archives first to confirm
    the id and name. machine_id is the agent that performs the deletion (the archive's/vault's agent_id).
    DELETE /api/v1/archives?vault_id=&archive_id=&machine_id= → 200 {"activity_uuid": ...} on this
    install (the spec says {"items":[task ids]}); the archive drops out of list_archives within ~30 s."""
    response = await _request(site, "DELETE", "/api/v1/archives",
                              params={"vault_id": vault_id, "archive_id": archive_id, "machine_id": machine_id})
    return _write_result(response)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
