"""The Needs Attention engine is pure: plain dicts in, a sorted list out."""

from __future__ import annotations

from datetime import timedelta

import pytest

from home_pulse.db import iso
from home_pulse.services import build_attention, firmware_state, today_local

from .conftest import NOW


def house(id=1, name="Home", seen_ago=30, timeout=180):
    last = iso(NOW - timedelta(seconds=seen_ago)) if seen_ago is not None else None
    return {"id": id, "name": name, "last_seen_at": last, "heartbeat_timeout_sec": timeout}


def device(id=1, household_id=1, role_mode="always_on", status="offline", archived=0, parent=None):
    return {
        "id": id, "household_id": household_id, "name": f"Device {id}", "role_mode": role_mode,
        "status": status, "archived": archived, "admin_url": "http://192.0.2.1/",
        "last_seen_at": iso(NOW - timedelta(hours=2)), "parent_device_id": parent,
        "service_hints": None,
    }  # fmt: skip


def firmware(device_id=1, status="unknown", verified_days_ago=None, tier="checkin", interval=90,
             archived=0):  # fmt: skip
    verified = iso(NOW - timedelta(days=verified_days_ago)) if verified_days_ago is not None else None
    return {
        "device_id": device_id, "household_id": 1, "name": f"Device {device_id}", "tier": tier,
        "archived": archived, "admin_url": None, "release_url": "https://example.com/fw",
        "eol_product": None, "update_status": status, "current_version": "1.0",
        "latest_version": "1.1",
        "check_interval_days": interval, "last_verified_at": verified,
        "last_checked_at": None, "eol_date": None, "vendor_eol": 0,
    }  # fmt: skip


def term(id=1, days=10, status="active", item_type="renewal", auto_renews=0):
    expiry = (today_local(NOW) + timedelta(days=days)).isoformat() if days is not None else None
    return {
        "id": id, "household_id": 1, "device_id": None, "title": f"Item {id}",
        "item_type": item_type, "expiry_date": expiry, "status": status, "auto_renews": auto_renews,
    }  # fmt: skip


def triage(households=None, devices=(), fw=(), lifecycle=(), pending=None):
    return build_attention(
        households=[house()] if households is None else households, devices=devices,
        firmware=fw, lifecycle=lifecycle, pending=pending or {}, now=NOW,
    )  # fmt: skip


def kinds(items):
    return [item.kind for item in items]


# ------------------------------------------------------------ site outages


def test_household_that_never_had_a_probe_is_not_an_outage():
    assert triage(households=[house(seen_ago=None)]) == []


def test_household_within_heartbeat_timeout_is_fine():
    assert triage(households=[house(seen_ago=180)]) == []


def test_household_past_heartbeat_timeout_is_unreachable():
    items = triage(households=[house(seen_ago=181)])
    assert kinds(items) == ["site_outage"]
    assert items[0].severity == 0 and items[0].tone == "err"


def test_heartbeat_timeout_is_per_household():
    items = triage(households=[house(1, "A", seen_ago=400, timeout=600),
                               house(2, "B", seen_ago=400, timeout=300)])  # fmt: skip
    assert [(i.kind, i.household_id) for i in items] == [("site_outage", 2)]


# ----------------------------------------------------------------- devices


def test_offline_always_on_device_alerts():
    items = triage(devices=[device()])
    assert kinds(items) == ["device_offline"]
    assert items[0].device_id == 1 and items[0].admin_url == "http://192.0.2.1/"


def test_passive_and_manual_devices_never_alert():
    assert triage(devices=[device(1, role_mode="passive"), device(2, role_mode="manual")]) == []


def test_unknown_degraded_and_online_are_not_offline():
    statuses = [device(n, status=s) for n, s in enumerate(["unknown", "degraded", "online"], 1)]
    assert triage(devices=statuses) == []


def test_archived_device_does_not_alert():
    assert triage(devices=[device(archived=1)]) == []


def test_stale_offline_is_unknown_when_the_probe_is_silent():
    """With the probe down we cannot know the device state: show the outage, not a guess."""
    items = triage(households=[house(seen_ago=4000)], devices=[device()])
    assert kinds(items) == ["site_outage"]


def test_offline_without_any_probe_history_does_not_alert():
    assert triage(households=[house(seen_ago=None)], devices=[device()]) == []


# ---------------------------------------------------- warranties, renewals


def test_expiry_window_is_30_days_inclusive():
    items = triage(lifecycle=[term(1, days=30), term(2, days=31), term(3, days=0)])
    assert sorted((i.lifecycle_id, i.kind) for i in items) == [
        (1, "lifecycle_expiring"), (3, "lifecycle_expiring"),
    ]  # fmt: skip


def test_past_expiry_is_overdue_and_ranks_above_expiring():
    items = triage(lifecycle=[term(1, days=5), term(2, days=-1)])
    assert [(i.lifecycle_id, i.kind) for i in items] == [
        (2, "lifecycle_overdue"), (1, "lifecycle_expiring"),
    ]  # fmt: skip
    assert "1 day ago" in items[0].detail


def test_closed_or_undated_items_are_quiet():
    quiet = [term(1, days=-5, status="renewed"), term(2, days=3, status="cancelled"),
             term(3, days=-9, status="expired"), term(4, days=None)]  # fmt: skip
    assert triage(lifecycle=quiet) == []


def test_auto_renewing_item_is_still_shown_with_a_note():
    items = triage(lifecycle=[term(days=3, auto_renews=1)])
    assert "renew automatically" in items[0].detail


# ---------------------------------------------------------------- firmware


def test_update_available_alerts_even_when_recently_verified():
    items = triage(fw=[firmware(status="update_available", verified_days_ago=1)])
    assert kinds(items) == ["firmware_update"]
    assert "1.0 to 1.1" in items[0].detail


def test_never_verified_firmware_is_check_due():
    assert kinds(triage(fw=[firmware(status="unknown", verified_days_ago=None)])) == [
        "firmware_check_due"
    ]


def test_verification_older_than_interval_is_check_due():
    assert kinds(triage(fw=[firmware(status="up_to_date", verified_days_ago=91)])) == [
        "firmware_check_due"
    ]
    assert triage(fw=[firmware(status="up_to_date", verified_days_ago=89)]) == []


def test_auto_tier_freshly_confirmed_up_to_date_is_quiet():
    record = firmware(status="up_to_date", verified_days_ago=2, tier="auto", interval=30)
    assert triage(fw=[record]) == []
    assert firmware_state(record, NOW) == "up_to_date"


def test_fresh_unknown_stays_unknown_and_does_not_nag():
    record = firmware(status="unknown", verified_days_ago=3)
    assert firmware_state(record, NOW) == "unknown"
    assert triage(fw=[record]) == []


def probe_found(**changes):
    """What the probe leaves behind when it reads a version: a tracked record with the
    installed version only (no latest, no release page, no endoflife.date product)."""
    record = firmware(status="unknown", verified_days_ago=None, tier="tracked")
    record.update(release_url=None, latest_version=None, eol_product=None)
    return record | changes


def test_a_version_the_probe_found_with_nothing_to_check_it_against_stays_unknown():
    record = probe_found()
    assert firmware_state(record, NOW) == "unknown"
    assert triage(fw=[record]) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"release_url": "https://www.tp-link.com/in/x"},
        {"eol_product": "macos"},
        {"latest_version": "1.1"},
        {"tier": "checkin"},
        {"tier": "auto"},
    ],
)
def test_a_source_to_check_or_a_checkin_reminder_still_asks_for_a_check(changes):
    record = probe_found(**changes)
    assert firmware_state(record, NOW) == "check_due"
    assert kinds(triage(fw=[record])) == ["firmware_check_due"]


def test_archived_device_firmware_is_quiet():
    assert triage(fw=[firmware(status="update_available", archived=1)]) == []


# --------------------------------------------------- discovery and ordering


def test_pending_discoveries_are_one_calm_note_per_household():
    items = triage(pending={1: 3, 2: 0})
    assert kinds(items) == ["discovered_pending"]
    assert (items[0].severity, items[0].tone, items[0].count) == (4, "info", 3)


def test_most_urgent_first():
    items = triage(
        households=[house(1, "A"), house(2, "B", seen_ago=9999)],
        devices=[device()],
        fw=[firmware(2, status="update_available"), firmware(3, verified_days_ago=None)],
        lifecycle=[term(1, days=4), term(2, days=-2)],
        pending={1: 1},
    )
    assert kinds(items) == [
        "site_outage", "device_offline", "firmware_update", "lifecycle_overdue",
        "lifecycle_expiring", "firmware_check_due", "discovered_pending",
    ]  # fmt: skip
    assert [i.severity for i in items] == sorted(i.severity for i in items)


# ------------------------------------------- one outage upstream, one alert


def offline(devices, **kwargs):
    """The outages shown: which device, and how many more it stands for."""
    return {i.device_id: i.suppressed_count for i in triage(devices=devices, **kwargs)
            if i.kind == "device_offline"}  # fmt: skip


def test_a_single_offline_leaf_alerts_by_itself():
    leaf = [device(1, status="online"), device(2, parent=1)]
    assert offline(leaf) == {2: 0}
    assert triage(devices=leaf)[0].detail == "Last seen 2 h ago."


def test_a_dead_router_speaks_for_everything_behind_it():
    items = triage(devices=[device(1), *(device(n, parent=1) for n in (2, 3, 4))])
    assert [(i.device_id, i.suppressed_count) for i in items] == [(1, 3)]
    assert items[0].detail == (
        "Last seen 2 h ago. 3 connected devices behind it are also unreachable.")  # fmt: skip
    [item] = triage(devices=[device(1), device(2, parent=1)])
    assert item.detail.endswith(" 1 connected device behind it is also unreachable.")


def test_nested_outages_are_counted_once_at_the_top():
    chain = [device(1), device(2, parent=1), device(3, parent=2)]  # router, switch, camera
    assert offline(chain) == {1: 2} and offline(chain[::-1]) == {1: 2}  # in any order


@pytest.mark.parametrize("between", [
    {"role_mode": "manual", "status": "unknown"}, {"role_mode": "passive", "status": "offline"},
    {"role_mode": "passive", "status": "online"}, {"status": "unknown"},
])  # fmt: skip
def test_something_in_between_that_proves_nothing_does_not_break_the_chain(between):
    """ONT down, a switch nobody can check, recorder down: still one outage, the ONT's."""
    assert offline([device(1), device(2, parent=1, **between), device(3, parent=2)]) == {1: 1}


@pytest.mark.parametrize("status", ["online", "degraded"])
def test_an_always_on_device_that_answers_in_between_ends_the_search(status):
    """ONT down, router answering, recorder down: the probe gets past the ONT, so the ONT is
    not why the recorder is silent, and hiding the recorder would hide a second fault."""
    answering = device(2, parent=1, status=status)
    assert offline([device(1), answering, device(3, parent=2)]) == {1: 0, 3: 0}
    # The nearest outage below it still speaks for what is behind it, and only for that.
    chain = [device(1), answering, device(3, parent=2), device(4, parent=3), device(5, parent=4)]
    assert offline(chain) == {1: 0, 3: 2} and offline(chain[::-1]) == {1: 0, 3: 2}


@pytest.mark.parametrize("upstream", [
    device(1, role_mode="passive"), device(1, role_mode="manual"), device(1, status="online"),
    device(1, status="unknown"), device(1, status="degraded"), device(1, archived=1),
])  # fmt: skip
def test_only_an_upstream_device_that_alerts_silences_one(upstream):
    """Otherwise the outage would be told nowhere."""
    assert offline([upstream, device(2, parent=1)]) == {2: 0}


@pytest.mark.parametrize("links", [
    {1: 1}, {1: 2, 2: 1}, {1: 2, 2: 3, 3: 1}, {1: 2, 2: 1, 3: 1},
])  # fmt: skip
def test_devices_linked_in_a_loop_still_alert(links):
    """Bad data must neither hang the page nor hide an outage."""
    assert offline([device(n, parent=parent) for n, parent in links.items()]) == dict.fromkeys(links, 0)


def test_a_parent_in_another_home_or_missing_explains_nothing():
    houses = [house(1, "A"), house(2, "B")]
    pair = [device(1, household_id=2), device(2, household_id=1, parent=1)]
    assert offline(pair, households=houses) == {1: 0, 2: 0}
    assert offline([device(2, parent=99)]) == {2: 0}


def test_a_silent_probe_leaves_the_site_outage_only():
    devices = [device(1), device(2, parent=1)]
    assert kinds(triage(households=[house(seen_ago=999)], devices=devices)) == ["site_outage"]
