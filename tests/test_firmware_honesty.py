"""Firmware honesty (#22): the end of vendor support, "a source was checked" apart from "Naveen
verified it", unknown that stays unknown, and Macs that find their own endoflife.date page."""

from __future__ import annotations

from datetime import timedelta

import pytest

from home_pulse import dashboard, models, services
from home_pulse.db import iso
from home_pulse.models import FirmwareIn, FirmwareSyncIn, ProbeReport, ProbeResult

from .conftest import NOW, add_device, add_household
from .test_read_only import actions_in, render_everything

TODAY = services.today_local(NOW).isoformat()
CYCLES = [
    {"cycle": "27", "latest": "27.3", "eol": False},
    {"cycle": "26", "latest": "26.7", "eol": "2099-09-01"},
    {"cycle": "24", "latest": "24.9.1", "eol": "2025-11-30"},
    {"cycle": "10.15", "latest": "10.15.7", "eol": True},
    {"cycle": "10", "latest": "10.14.6", "eol": False},
]


@pytest.fixture
def home(conn) -> int:
    return add_household(conn)


@pytest.fixture
def mac(conn, home) -> int:
    return add_device(conn, home, name="Mac", category="computer")


def track(conn, device, **fields):
    services.save_firmware(conn, device, FirmwareIn(**{"tier": "auto", "eol_product": "macos",
                                                       **fields}))  # fmt: skip


def record(conn, device) -> dict:
    return dict(services.get_row(conn, "firmware_records", device, key="device_id"))


def state(conn, device, now=NOW) -> str:
    return services.firmware_state(record(conn, device), now)


def installed(conn, home, device, version, now=NOW):
    services.ingest_report(conn, services.get_row(conn, "households", home), ProbeReport(
        probe_version="test", results=[ProbeResult(device_id=device, status="online",
                                                   installed_version=version)]), now)  # fmt: skip


# ----------------------------------------------------------------- unknown stays unknown


@pytest.mark.parametrize("tier", ["auto", "tracked"])
@pytest.mark.parametrize(
    "known", [{"latest_version": "27.3"}, {"release_url": "https://example.com/fw"},
              {"eol_product": "macos"}, {}],
)  # fmt: skip
def test_nothing_installed_is_unknown_not_check_due(conn, mac, tier, known):
    services.save_firmware(conn, mac, FirmwareIn(tier=tier, **known))
    assert state(conn, mac) == "unknown"
    assert services.load_attention(conn, NOW) == []
    services.apply_firmware_sync(conn, mac, FirmwareSyncIn(latest_version="28.0"), NOW)
    assert state(conn, mac) == "unknown"  # knowing the latest does not say what is installed


def test_a_scheduled_check_in_still_falls_due(conn, mac):
    services.save_firmware(conn, mac, FirmwareIn(tier="checkin"))
    assert state(conn, mac) == "check_due"


def test_a_false_answer_stored_by_an_older_build_no_longer_counts(conn, mac):
    for wrong, current, latest in (("up_to_date", "20240101", "1.3.0"),
                                   ("up_to_date", "R7000-V1.0.11.136", "V1.0.11.148"),
                                   ("update_available", "1.3.0", "20240101")):  # fmt: skip
        track(conn, mac, tier="tracked", current_version=current, latest_version=latest)
        conn.execute("UPDATE firmware_records SET update_status = ?, last_verified_at = ?",
                     (wrong, iso(NOW)))  # fmt: skip
        assert state(conn, mac) == "unknown"


def test_versions_that_cannot_be_compared_never_say_up_to_date(conn, home, mac):
    track(conn, mac, tier="tracked", current_version="1.3.0", latest_version="1.3.0")
    services.verify_firmware(conn, mac, NOW)
    assert state(conn, mac) == "up_to_date"
    installed(conn, home, mac, "20240101")
    assert record(conn, mac)["update_status"] == "unknown" and state(conn, mac) == "unknown"
    services.apply_firmware_sync(conn, mac, FirmwareSyncIn(latest_version="1.4.0"), NOW)
    assert record(conn, mac)["update_status"] == "unknown"
    track(conn, mac, tier="tracked", current_version="20240101", latest_version="1.4.0")
    assert record(conn, mac)["update_status"] == "unknown"


# ------------------------------------------------------- checked is not the same as verified


def test_a_source_check_moves_its_own_date_only(conn, mac):
    track(conn, mac, current_version="27.3")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    row = record(conn, mac)
    assert (row["last_checked_at"], row["last_verified_at"]) == (iso(NOW), None)
    assert state(conn, mac) == "up_to_date"  # the source named the very version it runs
    assert state(conn, mac, NOW + timedelta(days=91)) == "check_due"
    services.verify_firmware(conn, mac, NOW + timedelta(days=10))
    row = record(conn, mac)
    assert (row["last_checked_at"], row["last_verified_at"]) == (
        iso(NOW), iso(NOW + timedelta(days=10)))  # fmt: skip


def test_a_page_that_named_no_version_does_not_keep_an_old_answer_fresh(conn, mac):
    track(conn, mac, tier="tracked", eol_product=None, current_version="1.2.4")
    services.apply_firmware_sync(conn, mac, FirmwareSyncIn(latest_version="1.2.4"), NOW)
    later = NOW + timedelta(days=80)
    services.apply_firmware_sync(conn, mac, FirmwareSyncIn(summary="Nothing found."), later)
    assert record(conn, mac)["last_checked_at"] == iso(NOW)
    assert state(conn, mac, NOW + timedelta(days=91)) == "check_due"


def test_a_check_that_could_not_compare_does_not_count_as_fresh(conn, mac):
    track(conn, mac, tier="tracked", eol_product=None, current_version="20240101")
    services.apply_firmware_sync(conn, mac, FirmwareSyncIn(latest_version="1.2.4"), NOW)
    assert state(conn, mac) == "check_due"
    (item,) = services.load_attention(conn, NOW)
    assert "Source checked just now" in item.detail and "compare" in item.detail


@pytest.mark.parametrize(
    "typed", [{"latest_version": "28.0"}, {"eol_product": "ios"}, {"latest_version": None}]
)
def test_typing_another_latest_version_or_source_forgets_the_check(conn, mac, typed):
    track(conn, mac, current_version="27.3")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    same = {"current_version": "27.3", "latest_version": "27.3"}
    track(conn, mac, **same, notes="only a note")
    assert record(conn, mac)["last_checked_at"] == iso(NOW)
    track(conn, mac, **(same | typed))
    assert record(conn, mac)["last_checked_at"] is None


# ------------------------------------------------------------------- vendor end of life


@pytest.mark.parametrize(
    ("current", "ended", "on", "latest"),
    [
        ("27.2.1", 0, None, "27.3"),
        ("26.7", 0, None, "26.7"),  # an end date that has not come yet
        ("24.9.1", 1, "2025-11-30", "27.3"),  # fully patched, and still out of support
        ("macOS 24.2", 1, "2025-11-30", "27.3"),
        ("10.15.7", 1, None, "27.3"),  # the most specific line, and ended without a date
        ("10.14.6", 0, None, "10.14.6"),
        ("25.1", 0, None, "27.3"),  # not listed: nothing is claimed about it
        ("28.0", 0, None, "27.3"),
        (None, 0, None, "27.3"),
    ],
)
def test_support_is_judged_by_the_installed_release_line(conn, mac, current, ended, on, latest):
    track(conn, mac, current_version=current)
    notice = services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    row = record(conn, mac)
    assert (row["vendor_eol"], row["eol_date"], row["latest_version"]) == (ended, on, latest)
    assert (state(conn, mac) == "vendor_eol") == bool(ended) == (notice == "eol_ended")


@pytest.mark.parametrize(
    ("eol", "ended"),
    [(TODAY, 1), ((services.today_local(NOW) + timedelta(days=1)).isoformat(), 0), (True, 1),
     (False, 0), (None, 0), ("soon", 0), ("2025-13-40", 0), (7, 0), ("", 0)],
)  # fmt: skip
def test_only_a_clear_end_of_life_counts(conn, mac, eol, ended):
    track(conn, mac, current_version="5.1")
    services.apply_eol_cycles(conn, mac, [{"cycle": "5", "latest": "5.1", "eol": eol}], NOW)
    assert record(conn, mac)["vendor_eol"] == ended


@pytest.mark.parametrize(
    ("current", "ended"), [("1.0", 1), (None, 1), ("3.0", 0), ("20240101", 0)]
)
def test_a_product_that_ended_altogether(conn, mac, current, ended):
    """The newest line ended: older or unknown versions are out of support too, but a version
    newer than anything listed, or one nobody can compare, is not called so."""
    track(conn, mac, current_version=current)
    services.apply_eol_cycles(conn, mac, [{"cycle": "2", "latest": "2.9", "eol": "2024-01-01"}], NOW)
    assert record(conn, mac)["vendor_eol"] == ended


def test_an_ended_line_without_a_latest_version_still_counts(conn, mac):
    track(conn, mac, current_version="9.1")
    services.apply_eol_cycles(conn, mac, [{"cycle": "10", "latest": "10.2", "eol": False},
                                          {"cycle": "9", "eol": "2020-01-01"}], NOW)  # fmt: skip
    assert record(conn, mac)["vendor_eol"] == 1


DSM = [
    {"cycle": "7.2", "latest": "7.2.2", "eol": False},
    {"cycle": "7.1", "latest": "7.1.1", "eol": "2025-01-31"},
]
OLD_MACS = [
    {"cycle": "10.15", "latest": "10.15.7", "eol": False},
    {"cycle": "10.14", "latest": "10.14.6", "eol": "2021-10-25"},
]


@pytest.mark.parametrize("how", ["mark verified", "edit", "probe"])
def test_the_badge_goes_at_once_on_a_newer_line_with_the_same_first_number(conn, home, mac, how):
    cycles, old, new = (OLD_MACS, "10.14.6", "10.15.7") if how == "probe" else (
        DSM, "7.1.1", "7.2.2")  # fmt: skip
    track(conn, mac, eol_product="made-up", current_version=old)
    assert services.apply_eol_cycles(conn, mac, cycles, NOW) == "eol_ended"
    assert state(conn, mac) == "vendor_eol"
    if how == "mark verified":
        services.verify_firmware(conn, mac, NOW)
    elif how == "edit":
        track(conn, mac, eol_product="made-up", current_version=new, latest_version=new)
    else:
        installed(conn, home, mac, f"macOS {new}")
    row = record(conn, mac)
    assert (row["current_version"], row["vendor_eol"], row["eol_date"]) == (new, 0, None)
    assert state(conn, mac) == "up_to_date"
    services.apply_eol_cycles(conn, mac, cycles, NOW)
    assert record(conn, mac)["vendor_eol"] == 0


def test_any_other_version_waits_for_the_next_check(conn, home, mac):
    """Patched, but still on the ended line: the badge goes with the version it was about, and
    the next check brings it back."""
    track(conn, mac, current_version="24.8")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    installed(conn, home, mac, "macOS 24.9.1")
    assert record(conn, mac)["vendor_eol"] == 0 and state(conn, mac) == "update_available"
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    assert state(conn, mac) == "vendor_eol"
    services.verify_firmware(conn, mac, NOW)  # "I run the latest": that is 27.3 now
    assert state(conn, mac) == "up_to_date" and record(conn, mac)["eol_date"] is None


def test_the_same_version_keeps_the_badge(conn, home, mac):
    track(conn, mac, current_version="24.9.1")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    installed(conn, home, mac, "macOS 24.9.1")
    track(conn, mac, current_version=" V24.9.1", latest_version="27.3")  # only written otherwise
    assert state(conn, mac) == "vendor_eol"
    ended = [{"cycle": "2", "latest": "2.9", "eol": True}]
    track(conn, mac, current_version="2.9", eol_product="made-up")
    services.apply_eol_cycles(conn, mac, ended, NOW)
    services.verify_firmware(conn, mac, NOW)  # verifying does not bring support back
    assert record(conn, mac)["current_version"] == "2.9" and state(conn, mac) == "vendor_eol"


def test_the_badge_goes_when_the_vendor_extends_support(conn, mac):
    track(conn, mac, current_version="24.9.1")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    services.apply_eol_cycles(conn, mac, [c | {"eol": "2099-01-01"} for c in CYCLES], NOW)
    assert record(conn, mac)["vendor_eol"] == 0


@pytest.mark.parametrize("change", [{"eol_product": "ios"}, {"current_version": "27.1"},
                                    {"current_version": None}])  # fmt: skip
def test_editing_the_record_drops_a_claim_about_something_else(conn, mac, change):
    track(conn, mac, current_version="24.9.1")
    services.apply_eol_cycles(conn, mac, CYCLES, NOW)
    kept = {"current_version": "24.9.1", "latest_version": "27.3"}
    track(conn, mac, **kept, notes="a note changes nothing")
    assert record(conn, mac)["vendor_eol"] == 1
    track(conn, mac, **(kept | change))
    assert record(conn, mac)["vendor_eol"] == 0 and record(conn, mac)["eol_date"] is None


# -------------------------------------------------------------------- Macs link themselves


def test_a_reported_mac_links_itself_to_endoflife_date(conn, home, mac):
    installed(conn, home, mac, "macOS 27.2.1")
    row = record(conn, mac)
    assert (row["tier"], row["current_version"], row["eol_product"]) == (
        "tracked", "27.2.1", "macos")  # fmt: skip
    assert services.apply_eol_cycles(conn, mac, CYCLES, NOW) == "eol_update"
    installed(conn, home, mac, "macOS 27.3")
    assert record(conn, mac)["update_status"] == "up_to_date" and state(conn, mac) == "up_to_date"


def test_an_existing_record_is_linked_too_but_never_relinked(conn, home, mac):
    installed(conn, home, mac, "27.2.1")  # an older probe sends the bare number
    assert record(conn, mac)["eol_product"] is None
    installed(conn, home, mac, "macOS 27.2.1")  # the same version, now named
    assert (record(conn, mac)["current_version"], record(conn, mac)["eol_product"]) == (
        "27.2.1", "macos")  # fmt: skip
    track(conn, mac, current_version="27.2.1", eol_product="my-own-choice")
    installed(conn, home, mac, "macOS 27.3")
    assert record(conn, mac)["eol_product"] == "my-own-choice"


@pytest.mark.parametrize("version", ["3.0.1.208681", "macOS", "macOS Tahoe", "notmacOS 27.1"])
def test_other_devices_are_not_taken_for_macs(conn, home, mac, version):
    installed(conn, home, mac, version)
    assert record(conn, mac)["current_version"] == version
    assert record(conn, mac)["eol_product"] is None


# --------------------------------------------------------------------- where it is shown


@pytest.fixture
def ended(conn, home, mac) -> int:
    conn.execute("UPDATE households SET last_seen_at = ?", (iso(NOW),))
    track(conn, mac, current_version="24.9.1")
    services.verify_firmware(conn, mac, NOW - timedelta(days=14))
    services.apply_eol_cycles(conn, mac, CYCLES, NOW - timedelta(hours=2))
    return mac


def test_it_needs_attention_says_since_when_and_costs_points(conn, ended):
    (item,) = [i for i in services.load_attention(conn, NOW) if i.kind == "firmware_eol"]
    assert (item.severity, item.tone) == (1, "warn")
    assert "Security support ended 2025-11-30" in item.detail and "27.3" in item.detail
    built = dashboard.build_state(conn, NOW, mode="live", version="t")
    summary = built["summary"]["all"]
    assert (summary["firmware_eol"], summary["firmware_updates"], summary["firmware_due"]) == (1, 0, 0)
    assert (summary["firmware_tracked"], summary["firmware_current"]) == (1, 0)
    assert {"firmware_eol"} <= {d["key"] for d in summary["shield"]["deductions"]}
    firmware = built["devices"][0]["firmware"]
    assert (firmware["state"], firmware["vendor_eol"], firmware["eol_date"]) == (
        "vendor_eol", True, "2025-11-30")  # fmt: skip
    assert ["vendor_eol", "Vendor EOL"] in [list(x)[:2] for x in built["vocab"]["firmware_states"]]


def test_the_health_check_time_is_not_mistaken_for_the_source_check(conn, mac):
    conn.execute("UPDATE devices SET last_checked_at = ?", (iso(NOW),))
    track(conn, mac, tier="tracked", current_version="1.0", latest_version="1.0")
    (view,) = services.device_views(conn, NOW)
    assert view["firmware_checked_at"] is None and view["last_checked_at"] == iso(NOW)
    assert view["firmware_state"] == "check_due" == state(conn, mac)
    device = dashboard.build_state(conn, NOW, mode="live", version="t")["devices"][0]
    assert device["firmware"]["last_checked_at"] is None
    house = services.build_household_debug_snapshot(conn, device["household_id"], NOW)
    assert "Check due" in house["markdown"]


def test_snapshots_tell_the_two_dates_apart(conn, home, ended):
    page = services.build_device_debug_snapshot(conn, ended, NOW)["markdown"]
    assert "Source checked: 2026-12-16 09:30 IST" in page
    assert "Last verified: 2026-12-02 11:30 IST" in page
    assert "Security support ended 2025-11-30" in page and "Vendor EOL" in page
    assert "Vendor EOL" in services.build_household_debug_snapshot(conn, home, NOW)["markdown"]


@pytest.mark.parametrize("read_only", [False, True])
def test_the_page_shows_badge_date_and_both_checks(conn, ended, tmp_path, read_only):
    built = dashboard.build_state(conn, NOW, mode="live", version="t", read_only=read_only)
    drawn = render_everything(tmp_path, built)
    table, drawer = drawn["tabs"]["firmware"], drawn["drawer"][1]
    for page in (table, drawer):
        assert 'class="sig warn" title="Security support ended 2025-11-30">Vendor EOL<' in page
        assert "2 h ago" in page and "14 days ago" in page
    assert "1 past vendor support" in table and "Source checked 2 h ago" in table
    assert "Source checked" in drawer and "Owner verified" in drawer
    assert "Move to 27.3" in drawer
    overview, security = drawn["tabs"]["overview"], drawn["tabs"]["security"]
    assert "1 device past vendor support" in overview
    assert "Security support ended 2025-11-30" in overview
    assert "Security support ended 2025-11-30" in security
    rows = [row for row in overview.split('<div class="inbox-row">')[1:]
            if "is past vendor support" in row]  # fmt: skip
    assert len(rows) == 1 and "open-device" in actions_in(rows[0])
    assert "fw-verify" not in actions_in(rows[0])  # verifying would not bring support back


def test_every_state_has_a_name():
    assert set(models.FIRMWARE_STATES) == {"vendor_eol", "update_available", "check_due",
                                           "up_to_date", "unknown"}  # fmt: skip
