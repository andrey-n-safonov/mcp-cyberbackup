"""Pure helpers for decoding Cyber Backup legacyPlan schedules."""

_DAY_NAMES = ("SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT")
_SCHEME_NAMES = {
    20: "ALWAYS_FULL",
    21: "ALWAYS_INCREMENTAL",
    22: "WEEKLY_FULL_DAILY_INCREMENTAL",
    5: "CUSTOM",
}
_SCHEDULE_TYPES = {2: "DAILY", 4: "WEEKLY"}
_CUSTOM_KINDS = {0: "FULL", 1: "INCR"}


def strip(node):
    """Recursively unwrap legacyPlan values and remove type metadata."""
    if isinstance(node, dict):
        if "__vl" in node:
            return strip(node["__vl"])
        return {
            key: strip(value)
            for key, value in node.items()
            if key not in ("__tp", "__tr")
        }
    if isinstance(node, list):
        return [strip(value) for value in node]
    return node


def days_from_mask(mask: int) -> list[str]:
    """Return run days; mask bits identify excluded days, SUN through SAT."""
    if not isinstance(mask, int):
        return []
    run_mask = (~mask) & 0x7F
    return [
        day
        for bit, day in enumerate(_DAY_NAMES)
        if run_mask & (1 << bit)
    ]


def _path(node, *keys):
    """Safely follow dictionary keys, returning None on any mismatch."""
    current = node
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _code_label(mapping, code):
    if code is None:
        return "?"
    try:
        if code in mapping:
            return mapping[code]
    except TypeError:
        # An unhashable value is malformed input, not a reason to fail a plan.
        pass
    return f"?{code}"


def _weekly_day(code):
    if code is None:
        return None
    # Assumed numbering: 0=SUN through 6=SAT; only SAT=6 was verified.
    if isinstance(code, int) and 0 <= code <= 6:
        return _DAY_NAMES[code]
    return f"?{code}"


def _decode_alarms(schedule):
    """Decode each alarm, retaining one placeholder if none is usable."""
    schedule_type = _code_label(
        _SCHEDULE_TYPES, _path(schedule, "Type")
    )
    alarms = _path(schedule, "Alarms")
    if not isinstance(alarms, list) or not alarms:
        alarms = [None]

    decoded = []
    for alarm in alarms:
        impl = _path(alarm, "Alarm", "impl")
        mask = _path(
            impl, "Calendar", "Calendar", "impl", "Days"
        )
        days = days_from_mask(mask) if isinstance(mask, int) else ["?"]

        hour = _path(impl, "StartTime", "Hour")
        minute = _path(impl, "StartTime", "Minute")
        if isinstance(hour, int) and isinstance(minute, int):
            time = f"{hour:02d}:{minute:02d}"
        else:
            time = "?"
        if _path(impl, "UtcBasedSettings") is True:
            time += " UTC"

        decoded.append({
            "days": days,
            "time": time,
            "schedule_type": schedule_type,
        })
    return decoded


def _run(kind, days, alarm):
    return {
        "type": kind,
        "days": list(days),
        "time": alarm["time"],
        "schedule_type": alarm["schedule_type"],
    }


def _simple_runs(schedule, kind):
    return [
        _run(kind, alarm["days"], alarm)
        for alarm in _decode_alarms(schedule)
    ]


def _retention(stage):
    result = []
    rules = _path(stage, "Configuration", "StagingRulesSet")
    if not isinstance(rules, list):
        return result

    for rule in rules:
        period_type = _path(
            rule, "DeleteOlderBackupsTimePeriod", "PeriodType"
        )
        value = _path(rule, "DeleteOlderBackupsTimePeriod", "Value")
        display_value = "?" if value is None else str(value)
        if period_type == 4:
            unit = "day" if value == 1 else "days"
            result.append(f"{display_value} {unit}")
        else:
            # Preserve both the unknown period code and its raw value.
            result.append(
                f"{_code_label({}, period_type)} {display_value}"
            )
    return result


def decode_plan(lp: dict) -> dict:
    """Decode an unwrapped legacyPlan without modifying it."""
    if not isinstance(lp, dict):
        lp = {}

    scheme_code = _path(lp, "Scheme", "Type")
    scheme = _code_label(_SCHEME_NAMES, scheme_code)
    parameters = _path(lp, "Scheme", "Parameters")

    weekly_full_day = None
    if scheme_code == 22:
        weekly_full_day = _weekly_day(_path(
            lp,
            "Options",
            "BackupOptions",
            "Additional",
            "WeeklyBackupDay",
        ))

    runs = []
    backup_type_rule = None

    if scheme_code == 5:
        items = _path(parameters, "Items")
        if isinstance(items, list):
            for item in items:
                kind = _code_label(
                    _CUSTOM_KINDS, _path(item, "Kind", "Type")
                )
                runs.extend(_simple_runs(
                    _path(item, "Schedule"), kind
                ))
    else:
        backup_type_rule = _path(parameters, "BackupTypeRule")
        # Non-CUSTOM: Parameters = {BackupSchedule: {Kind, Schedule}, BackupTypeRule}
        schedule = _path(parameters, "BackupSchedule", "Schedule")

        if scheme_code == 20:
            runs = _simple_runs(schedule, "FULL")
        elif scheme_code == 21:
            # The first increment in an empty archive is effectively a full.
            runs = _simple_runs(schedule, "INCR")
        elif scheme_code == 22:
            for alarm in _decode_alarms(schedule):
                days = alarm["days"]
                if weekly_full_day in days:
                    runs.append(_run(
                        "FULL", [weekly_full_day], alarm
                    ))
                    incremental_days = [
                        day for day in days if day != weekly_full_day
                    ]
                else:
                    incremental_days = days
                runs.append(_run(
                    "INCR", incremental_days, alarm
                ))

    stages = _path(lp, "Route", "Stages")
    stage = (
        stages[0]
        if isinstance(stages, list) and stages
        and isinstance(stages[0], dict)
        else {}
    )
    locations = _path(lp, "__cache", "Locations")
    vault = (
        _path(locations[0], "DisplayName")
        if isinstance(locations, list) and locations
        else None
    )

    cbt_code = _path(
        lp, "Options", "BackupOptions", "IncrementalBackup", "CbtUsage"
    )
    cbt = "USE_IF_ENABLED" if cbt_code == 0 else cbt_code

    return {
        "scheme": scheme,
        "scheme_code": scheme_code,
        "runs": runs,
        "weekly_full_day": weekly_full_day,
        "backup_type_rule": backup_type_rule,
        "retention": _retention(stage),
        "archive_name": _path(stage, "ArchiveName"),
        "location": _path(stage, "LocationUri"),
        "vault": vault,
        "cbt": cbt,
        "quiesce": _path(
            lp,
            "Options",
            "BackupOptions",
            "VMBackup",
            "Snapshot",
            "Quiesce",
        ),
    }


def format_plan(
    name: str,
    decoded: dict,
    enabled: bool | None,
    root_enabled: bool | None,
) -> str:
    """Format a decoded plan as two compact human-readable lines."""
    if root_enabled is False:
        status = "paused: root disabled"
    elif enabled is True:
        status = "enabled"
    elif enabled is False:
        status = "disabled"
    else:
        status = "state ?"

    run_texts = []
    runs = decoded.get("runs")
    if isinstance(runs, list):
        for run in runs:
            if not isinstance(run, dict):
                continue
            days = run.get("days")
            if isinstance(days, list):
                days_text = (
                    ",".join(str(day) for day in days)
                    if days else "no days"
                )
            else:
                days_text = "?"
            run_texts.append(
                f"{run.get('type') or '?'} {days_text} "
                f"{run.get('time') or '?'} "
                f"({run.get('schedule_type') or '?'})"
            )

    first_parts = [
        f"{name} [{status}] {decoded.get('scheme') or '?'}"
    ]
    if decoded.get("weekly_full_day") is not None:
        first_parts.append(
            f"weekly full {decoded['weekly_full_day']}"
        )
    first_parts.append(
        "; ".join(run_texts) if run_texts else "runs ?"
    )

    retention = decoded.get("retention")
    retention_text = (
        ", ".join(str(value) for value in retention)
        if isinstance(retention, list) and retention
        else "?"
    )

    vault = decoded.get("vault")
    location = decoded.get("location")
    if vault and location:
        target = f"{vault} ({location})"
    else:
        target = vault or location or "?"

    quiesce = decoded.get("quiesce")
    quiesce_text = (
        "on" if quiesce is True
        else "off" if quiesce is False
        else "?"
    )
    cbt = decoded.get("cbt")
    archive_name = decoded.get("archive_name") or "?"

    return (
        f"{' | '.join(first_parts)}\n"
        f"retention {retention_text} | archive {archive_name} @ {target} | "
        f"cbt {cbt if cbt is not None else '?'}, quiesce {quiesce_text}"
    )
