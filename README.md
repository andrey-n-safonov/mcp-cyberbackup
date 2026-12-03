# mcp-cyberbackup

Control-plane MCP server for Cyber Backup 19 management servers: read-only listing plus
protection-plan CRUD (create/update/delete/apply/revoke). Use an account with the Administrator
role — plan writes need it. Monitoring/alerting is expected to live elsewhere (e.g. Zabbix polling
a read-only account directly), not in this tool.

Config (`config.ini`, path in `CYBERBACKUP_MCP_CONFIG`, see `config.example.ini`): one section per
site with `url` and `user`; `proxy` and `ca_file` in `[DEFAULT]`. Passwords:
`CYBERBACKUP_<SITE>_PASSWORD` in the MCP client config.

Read tools: list_sites, list_agents, list_resources, list_plans, list_activities, list_tasks,
list_alerts, list_vaults.

Write tools: create_plan, update_plan, delete_plan, apply_plan, revoke_plan — thin passthrough to
`/api/policy_management/v4/policies` and `/applications`; the vendor API's own validation errors
(`issues[]`) are returned as-is. The `settings` schema is documented by the vendor's own (easy to
miss) OpenAPI reference at https://cb-api.cyberprotect.ru — see create_plan's docstring for the
exact download URL pattern and the two gotchas that differ from the superficially similar Acronis
Cyber Protect cloud API docs (weekday casing, required destination field).
