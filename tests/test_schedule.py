import json
from pathlib import Path

import pytest

from cyberbackup_mcp.schedule import (
    days_from_mask,
    decode_plan,
    format_plan,
    strip,
)


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "plans_stripped.json"
SUN_FRI = ["SUN", "MON", "TUE", "WED", "THU", "FRI"]
ALL_DAYS = SUN_FRI + ["SAT"]


@pytest.fixture(scope="module")
def plans():
    with FIXTURE_PATH.open(encoding="utf-8") as fixture_file:
        return json.load(fixture_file)


def run_view(decoded):
    return [
        (run["type"], run["days"], run["time"])
        for run in decoded["runs"]
    ]


def test_strip_raw_example():
    raw = {
        "__tp": 16,
        "__tr": {"Is": ["X"]},
        "__vl": {
            "Days": {"__tp": 2, "__vl": 64},
            "Flag": True,
        },
    }
    assert strip(raw) == {"Days": 64, "Flag": True}


def test_strip_is_idempotent_on_all_fixtures(plans):
    for legacy_plan in plans.values():
        assert strip(legacy_plan) == legacy_plan


@pytest.mark.parametrize(
    ("mask", "expected"),
    [
        (0, ALL_DAYS),
        (63, ["SAT"]),
        (64, SUN_FRI),
        (127, []),
    ],
)
def test_days_from_mask(mask, expected):
    assert days_from_mask(mask) == expected


@pytest.mark.parametrize(
    ("fixture_key", "scheme", "expected_runs"),
    [
        (
            "weekly_custom_full_sat",
            "CUSTOM",
            [("FULL", ["SAT"], "23:00")],
        ),
        (
            "daily_incr_sun_fri",
            "ALWAYS_INCREMENTAL",
            [("INCR", SUN_FRI, "23:00")],
        ),
        (
            "calib_weekly_full_daily_incr",
            "WEEKLY_FULL_DAILY_INCREMENTAL",
            [
                ("FULL", ["SAT"], "23:00"),
                ("INCR", SUN_FRI, "23:00"),
            ],
        ),
        (
            "calib_custom_full_sat_incr_sun_fri",
            "CUSTOM",
            [
                ("FULL", ["SAT"], "22:30"),
                ("INCR", SUN_FRI, "23:15"),
            ],
        ),
        (
            "calib_always_full_weekly_sat",
            "ALWAYS_FULL",
            [("FULL", ["SAT"], "23:00")],
        ),
        (
            "vor_weekly_incr_sat",
            "ALWAYS_INCREMENTAL",
            [("INCR", ["SAT"], "23:00")],
        ),
        (
            "vor_daily_incr_sun_fri",
            "ALWAYS_INCREMENTAL",
            [("INCR", SUN_FRI, "23:00")],
        ),
    ],
)
def test_fixture_runs(plans, fixture_key, scheme, expected_runs):
    decoded = decode_plan(plans[fixture_key])
    assert decoded["scheme"] == scheme
    assert run_view(decoded) == expected_runs


def test_daily_retention_and_archive_details(plans):
    decoded = decode_plan(plans["daily_incr_sun_fri"])
    assert decoded["retention"] == ["21 days"]
    assert decoded["archive_name"] == "[machine name]-SiteADaily"
    assert decoded["location"] == "//192.0.2.10/cyberbackup-site-a/"
    assert decoded["vault"] == "cyberbackup-site-a"
    assert decoded["cbt"] == "USE_IF_ENABLED"
    assert decoded["quiesce"] is False


def test_weekly_full_day_is_only_used_for_weekly_scheme(plans):
    weekly = decode_plan(plans["calib_weekly_full_daily_incr"])
    daily = decode_plan(plans["daily_incr_sun_fri"])
    assert weekly["weekly_full_day"] == "SAT"
    assert daily["weekly_full_day"] is None


def test_always_full_schedule_type_and_backup_type_rule(plans):
    decoded = decode_plan(plans["calib_always_full_weekly_sat"])
    assert decoded["runs"][0]["schedule_type"] == "WEEKLY"
    assert decoded["backup_type_rule"] == 0


def test_unknown_scheme_does_not_raise():
    decoded = decode_plan({"Scheme": {"Type": 99}})
    assert decoded["scheme"] == "?99"
    assert decoded["scheme_code"] == 99
    assert decoded["runs"] == []


def test_missing_scheme_does_not_raise():
    decoded = decode_plan({})
    assert decoded["scheme"] == "?"
    assert decoded["scheme_code"] is None
    assert decoded["runs"] == []


def test_unknown_custom_kind_and_schedule_are_preserved():
    decoded = decode_plan({
        "Scheme": {
            "Type": 5,
            "Parameters": {
                "Items": [
                    {
                        "Kind": {"Type": 2},
                        "Schedule": {"Type": 9, "Alarms": []},
                    }
                ]
            },
        }
    })
    assert decoded["runs"] == [{
        "type": "?2",
        "days": ["?"],
        "time": "?",
        "schedule_type": "?9",
    }]


def test_format_plan_marks_disabled_root(plans):
    decoded = decode_plan(plans["daily_incr_sun_fri"])
    text = format_plan("Kirov Daily", decoded, True, False)
    assert "[paused: root disabled]" in text
    assert "retention 21 days" in text
    assert "cbt USE_IF_ENABLED, quiesce off" in text
    assert 2 <= len(text.splitlines()) <= 4
