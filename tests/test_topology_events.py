"""Schema v2 behaviour in the services: the device map (upstream links), network history,
the device gate (approve, guest, flag, ignore), the safety checklist and the Shield Score."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from home_pulse import dashboard, services
from home_pulse.db import iso
from home_pulse.models import (
    HARDENING_DEFAULTS,
    DeviceIn,
    ProbeNeighbour,
    ProbeReport,
    ProbeResult,
    hw_icon_for,
)

from .conftest import NOW, add_device, add_household


def ingest(conn, home, *, results=(), discovered=(), now=NOW):
    report = ProbeReport(
        probe_version="test",
        results=[ProbeResult(device_id=d, status=s) for d, s in results],
        discovered=[ProbeNeighbour(ip_address=ip, mac_address=mac, hostname=name)
                    for ip, mac, name in discovered],  # fmt: skip
    )
    household = conn.execute("SELECT * FROM households WHERE id = ?", (home,)).fetchone()
    return services.ingest_report(conn, household, report, now)


def events(conn) -> list[tuple[str, str]]:
    return [tuple(r) for r in conn.execute(
        "SELECT event_type, summary FROM network_events ORDER BY id")]  # fmt: skip


def edit(conn, device_id, **changes):
    row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    return services.save_device(conn, services.device_input(row, changes), NOW, device_id)


# ------------------------------------------------------------- device map


def test_upstream_link_must_not_point_at_itself_or_make_a_loop(conn):
    home = add_household(conn)
    ont = add_device(conn, home, name="ONT")
    router = add_device(conn, home, parent_device_id=ont)
    switch = add_device(conn, home, name="Switch", parent_device_id=router)
    camera = add_device(conn, home, name="Camera", parent_device_id=switch)
    with pytest.raises(services.Rejected, match="itself"):
        edit(conn, router, parent_device_id=router)
    with pytest.raises(services.Rejected, match="loop"):
        edit(conn, ont, parent_device_id=camera)  # ONT under its own grandchild
    with pytest.raises(services.Rejected, match="loop"):
        edit(conn, router, parent_device_id=switch)
    edit(conn, camera, parent_device_id=router)  # moving sideways is fine
    links = dict(conn.execute("SELECT id, parent_device_id FROM devices"))
    assert links == {ont: None, router: ont, switch: router, camera: router}


def test_upstream_link_stays_in_the_same_home_and_on_active_devices(conn):
    home = add_household(conn)
    other = add_household(conn, "Other", subnet="198.51.100.0/24")
    far = add_device(conn, other, check_target="198.51.100.1")
    with pytest.raises(services.Rejected, match="same home"):
        add_device(conn, home, name="Switch", parent_device_id=far)
    with pytest.raises(services.Rejected, match="same home"):
        add_device(conn, home, name="Switch", parent_device_id=999)
    router = add_device(conn, home)
    switch = add_device(conn, home, name="Switch", parent_device_id=router)
    services.set_archived(conn, router, True, NOW)
    edit(conn, switch, name="Hall switch")  # an existing link may point at an archived device
    with pytest.raises(services.Rejected, match="active"):
        add_device(conn, home, name="New", parent_device_id=router)  # a new link may not


def test_moving_a_device_to_another_home_drops_links_that_would_cross_homes(conn):
    home = add_household(conn)
    other = add_household(conn, "Other", subnet="198.51.100.0/24")
    router = add_device(conn, home)
    switch = add_device(conn, home, name="Switch", parent_device_id=router)
    with pytest.raises(services.Rejected, match="same home"):  # its own link must go too
        edit(conn, router, household_id=other, parent_device_id=switch)
    edit(conn, switch, household_id=other, parent_device_id=None,
         check_target="198.51.100.2")  # fmt: skip
    edit(conn, router, household_id=other, check_target="198.51.100.1")
    assert conn.execute("SELECT parent_device_id FROM devices WHERE id = ?",
                        (switch,)).fetchone()[0] is None  # fmt: skip
    camera = add_device(conn, home, name="Camera", parent_device_id=None)
    child = add_device(conn, home, name="Child", parent_device_id=camera)
    edit(conn, camera, household_id=other, check_target="198.51.100.3")
    assert conn.execute("SELECT parent_device_id FROM devices WHERE id = ?",
                        (child,)).fetchone()[0] is None  # left behind: link cleared


def test_drawing_falls_back_to_the_category():
    assert hw_icon_for("", "router") == "router"
    assert hw_icon_for("", "camera") == "camera_dome"
    assert hw_icon_for("camera_bullet", "camera") == "camera_bullet"
    assert hw_icon_for("", "appliance") == "generic"
    with pytest.raises(ValidationError):
        DeviceIn(household_id=1, name="x", hw_icon="spaceship")
    note = DeviceIn(household_id=1, name="x", security_note="Port\x00 8080\r\n open").security_note
    assert "\x00" not in note and "\n" not in note and "8080" in note


# -------------------------------------------------------- network history


def test_new_devices_are_logged_once_when_they_join(conn):
    home = add_household(conn)
    seen = [("192.0.2.50", "00:00:5e:00:53:50", "printer"),
            ("192.0.2.51", "02:00:00:00:00:51", None)]  # fmt: skip
    assert ingest(conn, home, discovered=seen)["queued"] == 2
    ingest(conn, home, discovered=seen, now=NOW + timedelta(hours=2))
    logged = events(conn)
    assert [kind for kind, _ in logged] == ["joined", "joined"]
    assert "printer (192.0.2.50)" in logged[0][1]
    assert "randomised MAC" in logged[1][1] and "unnamed device" in logged[1][1]


def test_guest_returns_are_logged_only_after_a_real_gap(conn):
    home = add_household(conn)
    phone = [("192.0.2.60", "02:00:00:00:00:60", "guest-phone")]
    ingest(conn, home, discovered=phone)
    services.act_on_discovered(conn, 1, "guest", NOW)
    ingest(conn, home, discovered=phone, now=NOW + timedelta(minutes=10))  # still here
    ingest(conn, home, discovered=phone, now=NOW + timedelta(minutes=35))  # 25 min gap
    assert [kind for kind, _ in events(conn)] == ["joined"]
    ingest(conn, home, discovered=phone, now=NOW + timedelta(hours=3))  # back after a while
    kinds, summary = zip(*events(conn), strict=True)
    assert kinds == ("joined", "guest_seen")
    assert "guest-phone (192.0.2.60)" in summary[1] and "ago" in summary[1]


def test_flagged_and_ignored_devices_return_silently_and_keep_their_state(conn):
    home = add_household(conn)
    seen = [("192.0.2.70", "00:00:5e:00:53:70", None), ("192.0.2.71", "00:00:5e:00:53:71", None)]
    ingest(conn, home, discovered=seen)
    services.act_on_discovered(conn, 1, "quarantine", NOW)
    services.act_on_discovered(conn, 2, "ignore", NOW)
    assert ingest(conn, home, discovered=seen, now=NOW + timedelta(hours=5))["queued"] == 0
    states = [r[0] for r in conn.execute("SELECT state FROM discovered_devices ORDER BY id")]
    assert states == ["quarantined", "ignored"]
    assert [kind for kind, _ in events(conn)] == ["joined", "joined", "quarantined"]


def test_outages_are_logged_for_always_on_devices_only(conn):
    home = add_household(conn)
    router = add_device(conn, home)
    tv = add_device(conn, home, name="TV", role_mode="passive", check_target="192.0.2.5")
    for _ in range(3):  # from unknown: the third miss in a row makes it an outage
        assert events(conn) == []
        ingest(conn, home, results=[(router, "offline"), (tv, "offline")])
    assert events(conn) == [("offline", "Router went offline.")]
    ingest(conn, home, results=[(router, "online"), (tv, "online")])
    assert events(conn)[1:] == [("online", "Router is back online.")]
    ingest(conn, home, results=[(router, "degraded"), (tv, "offline")])
    for _ in range(3):
        ingest(conn, home, results=[(router, "offline"), (tv, "online")])
    ingest(conn, home, results=[(router, "offline")])  # still down: no repeat
    ingest(conn, home, results=[(router, "unknown")])
    ingest(conn, home, results=[(router, "online")])  # unknown to online: not logged
    assert [kind for kind, _ in events(conn)] == ["offline", "online", "offline"]


def test_a_tracked_device_seen_on_a_new_address_is_noted_not_followed(conn):
    """One ARP sighting is not proof a device moved (a stale or spoofed entry looks the same),
    so the saved address and check stay put and the history says where it was seen."""
    home = add_household(conn)
    lamp = add_device(conn, home, name="Lamp", ip_address="192.0.2.20", check_target="192.0.2.20",
                      mac_address="00:00:5e:00:53:20")  # fmt: skip
    nas = add_device(conn, home, name="NAS", ip_address="192.0.2.21",
                     mac_address="00:00:5e:00:53:21", check_type="tcp",
                     check_target="192.0.2.21:445")  # fmt: skip
    plug = add_device(conn, home, name="Plug", role_mode="passive", check_type="none",
                      check_target=None, mac_address="00:00:5e:00:53:22")  # fmt: skip
    sightings = [("192.0.2.30", "00:00:5e:00:53:20", None),
                 ("192.0.2.31", "00:00:5e:00:53:21", None),
                 ("192.0.2.32", "00:00:5e:00:53:22", None)]  # fmt: skip
    ingest(conn, home, discovered=sightings)
    rows = {r["id"]: r for r in conn.execute("SELECT * FROM devices")}
    assert (rows[lamp]["ip_address"], rows[lamp]["check_target"]) == ("192.0.2.20", "192.0.2.20")
    assert (rows[nas]["ip_address"], rows[nas]["check_target"]) == ("192.0.2.21", "192.0.2.21:445")
    # A device added with only a MAC has no address to overwrite: its first one is filled in.
    assert (rows[plug]["ip_address"], rows[plug]["check_target"]) == ("192.0.2.32", None)
    logged = events(conn)
    assert [kind for kind, _ in logged] == ["ip_changed", "ip_changed"]  # plug had no address
    assert "Lamp was seen at 192.0.2.30" in logged[0][1] and "192.0.2.20" in logged[0][1]
    assert all("update it in Edit" in summary for _, summary in logged)
    assert conn.execute("SELECT COUNT(*) FROM discovered_devices").fetchone()[0] == 0

    # The probe reports every minute: the same sighting is noted once, not every time.
    for minutes in (1, 2, 60):
        ingest(conn, home, discovered=sightings, now=NOW + timedelta(minutes=minutes))
    assert len(events(conn)) == 2
    # Back at its saved address: nothing to say. At yet another address: noted once.
    ingest(conn, home, discovered=[("192.0.2.20", "00:00:5e:00:53:20", None)],
           now=NOW + timedelta(minutes=61))  # fmt: skip
    for minutes in (62, 63):
        ingest(conn, home, discovered=[("192.0.2.40", "00:00:5e:00:53:20", None)],
               now=NOW + timedelta(minutes=minutes))  # fmt: skip
    assert [summary for _, summary in events(conn)][2:] == [
        "Lamp was seen at 192.0.2.40, not its saved address 192.0.2.20. Nothing was changed; "
        "if it really moved, update it in Edit.",
    ]
    assert conn.execute("SELECT ip_address FROM devices WHERE id = ?", (lamp,)).fetchone()[0] \
        == "192.0.2.20"


def test_a_noted_address_is_noted_again_after_the_device_is_edited(conn):
    home = add_household(conn)
    lamp = add_device(conn, home, name="Lamp", ip_address="192.0.2.20", check_target="192.0.2.20",
                      mac_address="00:00:5e:00:53:20")  # fmt: skip
    ingest(conn, home, discovered=[("192.0.2.30", "00:00:5e:00:53:20", None)])
    later = NOW + timedelta(hours=2)
    row = conn.execute("SELECT * FROM devices WHERE id = ?", (lamp,)).fetchone()
    services.save_device(conn, services.device_input(row, {"name": "Desk lamp"}), later, lamp)
    ingest(conn, home, discovered=[("192.0.2.30", "00:00:5e:00:53:20", None)],
           now=later + timedelta(minutes=1))  # fmt: skip
    assert [summary.split(" was seen")[0] for _, summary in events(conn)] == ["Lamp", "Desk lamp"]


def test_changing_an_address_by_hand_is_logged(conn):
    home = add_household(conn)
    router = add_device(conn, home, ip_address="192.0.2.1")
    edit(conn, router, ip_address="192.0.2.254", check_target="192.0.2.254")
    edit(conn, router, name="Main router")  # no address change: nothing logged
    assert events(conn) == [
        ("ip_changed", "Router: IP address changed by hand from 192.0.2.1 to 192.0.2.254."),
    ]


def test_old_events_are_pruned_with_each_report(conn):
    home = add_household(conn)
    services.record_event(conn, home, "joined", "old", iso(NOW - timedelta(days=91)))
    services.record_event(conn, home, "joined", "recent", iso(NOW - timedelta(days=1)))
    ingest(conn, home)
    assert [summary for _, summary in events(conn)] == ["recent"]


# ------------------------------------------------------------ device gate


def test_approve_tracks_once_and_logs_once(conn):
    home = add_household(conn)
    ingest(conn, home, discovered=[("192.0.2.80", "00:00:5e:00:53:80", "printer")])
    device = services.act_on_discovered(conn, 1, "promote", NOW)
    assert services.act_on_discovered(conn, 1, "promote", NOW) == device
    row = conn.execute("SELECT name, role_mode, check_type FROM devices").fetchone()
    assert tuple(row) == ("printer", "passive", "none")  # tracked quietly until edited
    assert [kind for kind, _ in events(conn)] == ["joined", "approved"]


def test_gate_states_and_refusals(conn):
    home = add_household(conn)
    ingest(conn, home, discovered=[("192.0.2.81", "00:00:5e:00:53:81", None)])
    assert services.act_on_discovered(conn, 1, "guest", NOW) is None
    services.act_on_discovered(conn, 1, "quarantine", NOW)
    services.act_on_discovered(conn, 1, "quarantine", NOW)  # already flagged: no second line
    assert [kind for kind, _ in events(conn)] == ["joined", "quarantined"]
    services.act_on_discovered(conn, 1, "promote", NOW)  # a flagged device can still be trusted
    with pytest.raises(services.Rejected, match="already tracked"):
        services.act_on_discovered(conn, 1, "ignore", NOW)
    with pytest.raises(services.Rejected, match="Unknown action"):
        services.act_on_discovered(conn, 1, "block", NOW)
    with pytest.raises(services.NotFound):
        services.act_on_discovered(conn, 99, "guest", NOW)


# --------------------------------------------------------- safety checklist


def test_every_new_home_gets_the_checklist_and_toggling_flips_one_item(conn):
    home = add_household(conn)
    rows = conn.execute("SELECT id, check_key, verified FROM hardening_checks "
                        "WHERE household_id = ? ORDER BY id", (home,)).fetchall()  # fmt: skip
    assert [r["check_key"] for r in rows] == [key for key, _, _ in HARDENING_DEFAULTS]
    assert not any(r["verified"] for r in rows)
    services.seed_hardening(conn, home, NOW)  # running again adds nothing
    assert conn.execute("SELECT COUNT(*) FROM hardening_checks").fetchone()[0] == 6
    assert services.toggle_hardening(conn, rows[0]["id"], NOW) is True
    assert services.toggle_hardening(conn, rows[0]["id"], NOW) is False
    with pytest.raises(services.NotFound):
        services.toggle_hardening(conn, 999, NOW)


def checklist(conn, home, now=NOW) -> dict[str, dict]:
    state = dashboard.build_state(conn, now, mode="live", version="t")
    return {h["check_key"]: h for h in state["hardening"] if h["household_id"] == home}


def shield_keys(conn, home, now=NOW) -> dict[str, int]:
    summary = dashboard.build_state(conn, now, mode="live", version="t")["summary"]
    return {d["key"]: d["count"] for d in summary["households"][str(home)]["shield"]["deductions"]}


def add_backup_file(conn, home, uploaded_at, kind="config_backup") -> None:
    conn.execute(
        "INSERT INTO attachments (household_id, kind, original_filename, stored_filename, "
        "size_bytes, uploaded_at) VALUES (?, ?, 'router.cfg', ?, 10, ?)",
        (home, kind, f"{home}-{kind}-{uploaded_at}.bin", iso(uploaded_at)),
    )


def test_a_ticked_config_backup_expires_after_30_days(conn):
    """The item says "under 30 days old", so a tick older than that no longer counts."""
    home = add_household(conn)
    ids = {r["check_key"]: r["id"] for r in conn.execute(
        "SELECT id, check_key FROM hardening_checks WHERE household_id = ?", (home,))}  # fmt: skip
    month_ago = NOW - timedelta(days=31)
    assert services.toggle_hardening(conn, ids["config_backup"], month_ago) is True
    assert services.toggle_hardening(conn, ids["malware_dns"], NOW - timedelta(days=400)) is True
    items = checklist(conn, home, NOW - timedelta(days=2))  # 29 days after the tick: still fine
    assert items["config_backup"]["verified"] is True and items["config_backup"]["expired"] is False
    items = checklist(conn, home)
    backup = items["config_backup"]
    assert backup["verified"] is False and backup["expired"] is True
    assert (backup["verified_by"], backup["verified_at"]) == ("tick", iso(month_ago))
    assert items["malware_dns"]["verified"] is True  # other checks have no time limit
    keys = shield_keys(conn, home)
    assert keys["backup_expired"] == 1 and keys["hardening"] == 4  # counted once, as expired
    summary = dashboard.build_state(conn, NOW, mode="live", version="t")["summary"]["all"]
    assert summary["hardening_verified"] == 1
    # Clicking an expired item verifies it again (today); it does not clear it.
    assert services.toggle_hardening(conn, ids["config_backup"], NOW) is True
    assert checklist(conn, home)["config_backup"]["verified"] is True
    assert "backup_expired" not in shield_keys(conn, home)
    assert services.toggle_hardening(conn, ids["config_backup"], NOW) is False


def test_a_recent_config_backup_file_verifies_the_backup_check(conn):
    home = add_household(conn)
    other = add_household(conn, name="Other Home", subnet="198.51.100.0/24")
    add_backup_file(conn, home, NOW - timedelta(days=40))  # too old
    add_backup_file(conn, other, NOW - timedelta(days=1), kind="receipt")  # not a backup
    backup = checklist(conn, home)["config_backup"]
    assert backup["verified"] is False and backup["expired"] is True
    assert backup["verified_by"] == "backup"
    assert checklist(conn, other)["config_backup"]["expired"] is False  # never backed up
    add_backup_file(conn, home, NOW - timedelta(days=10))
    backup = checklist(conn, home)["config_backup"]
    assert (backup["verified"], backup["expired"]) == (True, False)
    assert (backup["verified_by"], backup["verified_at"]) == ("backup", iso(NOW - timedelta(days=10)))
    assert checklist(conn, other)["config_backup"]["verified"] is False  # files stay per home
    assert "backup_expired" not in shield_keys(conn, home)
    assert shield_keys(conn, other)["hardening"] == 6
    # Twenty-one days later that file is over 30 days old too.
    later = NOW + timedelta(days=21)
    assert checklist(conn, home, later)["config_backup"]["expired"] is True
    assert shield_keys(conn, home, later)["backup_expired"] == 1


# ------------------------------------------------------------ Shield Score


def test_shield_score_is_unknown_without_homes_and_explains_every_point():
    assert dashboard.shield_score({}, 0)["score"] is None
    assert dashboard.shield_score({}, 2) == {"score": 100, "grade": "Strong", "tone": "ok",
                                             "deductions": []}  # fmt: skip
    fair = dashboard.shield_score({"offline": 1, "firmware_update": 1, "hardening": 6}, 1)
    assert fair["score"] == 100 - 8 - 5 - 6 and fair["grade"] == "Fair"
    assert {d["key"]: d["points"] for d in fair["deductions"]} == {
        "offline": 8, "firmware_update": 5, "hardening": 6}  # fmt: skip
    assert fair["deductions"][0]["label"] == "1 always-on device is offline"
    capped = dashboard.shield_score({"offline": 50}, 1)
    assert capped["score"] == 100 - 32  # one noisy kind cannot sink the score alone
    worst = dashboard.shield_score({key: 99 for key, *_ in dashboard.SHIELD_RULES}, 1)
    assert worst["score"] == 0 and worst["grade"] == "Needs work" and worst["tone"] == "err"


@pytest.mark.parametrize(
    ("hardening", "score", "grade", "tone"),
    [(1, 99, "Strong", "ok"), (5, 95, "Strong", "ok"), (6, 94, "Good", "ok")],
)  # fmt: skip
def test_shield_grades_are_strong_good_fair_or_needs_work(hardening, score, grade, tone):
    shield = dashboard.shield_score({"hardening": hardening}, 1)
    assert (shield["score"], shield["grade"], shield["tone"]) == (score, grade, tone)
    assert dashboard.shield_score({"site_silent": 2}, 1)["grade"] == "Needs work"  # 50
    assert dashboard.shield_score({"site_silent": 1, "hardening": 5}, 1)["grade"] == "Fair"  # 70


def test_state_counts_follow_honest_status_rules(conn):
    home = add_household(conn)
    conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (iso(NOW), home))
    router = add_device(conn, home)
    add_device(conn, home, name="TV", role_mode="passive", check_target="192.0.2.5")
    add_device(conn, home, name="NVR", security_level="err", security_note="Port 554 open",
               check_target="192.0.2.6")  # fmt: skip
    ingest(conn, home, results=[(router, "online"), (2, "offline")])
    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    summary = state["summary"]["all"]
    assert summary["offline"] == 0  # a sleeping passive device is not an outage
    keys = {d["key"] for d in summary["shield"]["deductions"]}
    assert "security_err" in keys and "offline" not in keys and "site_silent" not in keys
    assert summary["online"] == 1 and summary["sites_ok"] == 1
    tv = next(d for d in state["devices"] if d["name"] == "TV")
    assert tv["effective_status"] == "offline" and tv["role_mode"] == "passive"
