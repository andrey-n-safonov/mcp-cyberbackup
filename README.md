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

## Schedule decoding (`get_plan_schedule`)

The public v4 API returns a plan's schedule only inside `settings.plan` → `legacyPlan`, a typed
tree (`{"__tp", "__tr", "__vl"}`). `get_plan_schedule` unwraps it and decodes the fields below
(`src/cyberbackup_mcp/schedule.py`, tests in `tests/`). The codes were found by creating test
plans with each public `scheme` value and reading them back; anything else is shown as `?<n>`.

| Field (unwrapped legacyPlan) | Codes |
|---|---|
| `Scheme.Type` | 20 ALWAYS_FULL, 21 ALWAYS_INCREMENTAL, 22 WEEKLY_FULL_DAILY_INCREMENTAL, 5 CUSTOM |
| `Scheme.Parameters.Items[].Kind.Type` (CUSTOM only) | 0 FULL, 1 INCR (DIFF not verified) |
| `...Schedule.Type` | 2 DAILY, 4 WEEKLY |
| `...Alarm.impl.Calendar.Calendar.impl.Days` | bitmask of days **excluded**: SUN 1, MON 2, TUE 4, WED 8, THU 16, FRI 32, SAT 64; 0 = every day |
| `...Alarm.impl.StartTime` | server-local time unless `UtcBasedSettings` |
| `Options.BackupOptions.Additional.WeeklyBackupDay` (scheme 22) | 6 = SAT verified, 0 = SUN assumed |
| `Route.Stages[0]...DeleteOlderBackupsTimePeriod` | `PeriodType` 4 = days |
| `Options.BackupOptions.IncrementalBackup.CbtUsage` | 0 = USE_IF_ENABLED |

Non-CUSTOM schemes keep one schedule at `Scheme.Parameters.BackupSchedule.Schedule`, with
`BackupTypeRule` beside `BackupSchedule` (0 for ALWAYS_FULL, 1 otherwise; meaning unknown).
Tests: `uv run --with pytest pytest -q tests`.
