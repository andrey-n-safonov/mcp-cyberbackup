# mcp-cyberbackup

Read-only MCP server for Cyber Backup 19 management servers. Only GET requests plus the token
request; use an account with the monitoring role.

Config (`config.ini`, path in `CYBERBACKUP_MCP_CONFIG`, see `config.example.ini`): one section per
site with `url` and `user`; `proxy` and `ca_file` in `[DEFAULT]`. Passwords:
`CYBERBACKUP_<SITE>_PASSWORD` in the MCP client config.

Tools: list_sites, list_agents, list_resources, list_plans, list_activities, list_tasks, list_alerts,
list_vaults.
