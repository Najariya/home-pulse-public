from __future__ import annotations

import io
from datetime import date, timedelta

import pytest
from pydantic import ValidationError

from home_pulse import oui, services
from home_pulse.db import iso
from home_pulse.models import (
    DeviceIn,
    FirmwareIn,
    LifecycleIn,
    ProbeNeighbour,
    ProbeReport,
    ProbeResult,
    http_url,
)  # fmt: skip

from .conftest import NOW, add_device, add_household


def neighbour(ip, mac=None, hostname=None, vendor_hint=None, service_hints=None):
    return ProbeNeighbour(ip_address=ip, mac_address=mac, hostname=hostname,
                          vendor_hint=vendor_hint, service_hints=service_hints)  # fmt: skip


def report(results=(), discovered=()):
    """``discovered`` items are (ip, mac[, hostname[, vendor_hint[, service_hints]]])."""
    return ProbeReport(
        probe_version="test",
        results=[ProbeResult(device_id=d, status=s, latency_ms=ms) for d, s, ms in results],
        discovered=[neighbour(*seen) for seen in discovered],
    )


def household(conn, household_id):
    return conn.execute("SELECT * FROM households WHERE id = ?", (household_id,)).fetchone()


# ---------------------------------------------------------------- tokens


def test_probe_token_is_stored_only_as_a_hash(conn):
    home = add_household(conn)
    token = services.rotate_probe_token(conn, home, NOW)
    stored = household(conn, home)["probe_token_hash"]
    assert stored == services.hash_token(token) and len(stored) == 64
    dump = "\n".join(conn.iterdump())
    assert token not in dump


def test_token_lookup_and_rotation(conn):
    home, other = add_household(conn, "A"), add_household(conn, "B", subnet="198.51.100.0/24")
    first = services.rotate_probe_token(conn, home, NOW)
    other_token = services.rotate_probe_token(conn, other, NOW)
    assert services.household_for_token(conn, first)["id"] == home
    assert services.household_for_token(conn, other_token)["id"] == other
    assert services.household_for_token(conn, "wrong") is None
    second = services.rotate_probe_token(conn, home, NOW)
    assert services.household_for_token(conn, first) is None  # old token is dead
    assert services.household_for_token(conn, second)["id"] == home


# ---------------------------------------------------------- probe reports


def test_report_updates_status_history_and_heartbeat(conn):
    home = add_household(conn)
    router = add_device(conn, home)
    camera = add_device(conn, home, name="Camera", role_mode="passive", check_target="192.0.2.30")
    summary = services.ingest_report(
        conn, household(conn, home), report([(router, "online", 2.5), (camera, "offline", 9.9)]), NOW
    )
    assert summary == {"accepted": 2, "rejected": 0, "queued": 0}
    rows = {r["id"]: r for r in conn.execute("SELECT * FROM devices")}
    assert (rows[router]["status"], rows[router]["latency_ms"]) == ("online", 2.5)
    assert rows[router]["last_seen_at"] == iso(NOW)
    assert (rows[camera]["status"], rows[camera]["latency_ms"]) == ("offline", None)
    assert rows[camera]["last_seen_at"] is None  # never seen: stays unknown, not "now"
    assert household(conn, home)["last_seen_at"] == iso(NOW)
    assert conn.execute("SELECT COUNT(*) FROM health_checks").fetchone()[0] == 2


def test_probe_cannot_write_another_households_devices(conn):
    mine, theirs = add_household(conn, "Mine"), add_household(conn, "Theirs", subnet=None)
    their_router = add_device(conn, theirs)
    summary = services.ingest_report(
        conn, household(conn, mine), report([(their_router, "offline", None)]), NOW
    )
    assert summary["accepted"] == 0 and summary["rejected"] == 1
    untouched = conn.execute("SELECT * FROM devices WHERE id = ?", (their_router,)).fetchone()
    assert untouched["status"] == "unknown" and untouched["last_checked_at"] is None
    assert conn.execute("SELECT COUNT(*) FROM health_checks").fetchone()[0] == 0
    assert household(conn, theirs)["last_seen_at"] is None


def test_manual_and_archived_devices_are_not_targets(conn):
    home = add_household(conn)
    router = add_device(conn, home)
    manual = add_device(conn, home, name="Fridge", role_mode="manual")
    gone = add_device(conn, home, name="Old", check_target="192.0.2.9")
    services.set_archived(conn, gone, True, NOW)
    assert [t["device_id"] for t in services.probe_targets(conn, home)] == [router]
    summary = services.ingest_report(
        conn, household(conn, home), report([(manual, "offline", None), (gone, "online", 1)]), NOW
    )
    assert summary["accepted"] == 0


def test_manual_device_form_drops_its_check():
    data = DeviceIn(household_id=1, name="Fridge", role_mode="manual", check_type="ping",
                    check_target="192.0.2.5")  # fmt: skip
    assert (data.check_type, data.check_target) == ("none", None)


def test_ping_defaults_to_the_ip_and_bad_targets_fail_validation():
    data = DeviceIn(household_id=1, name="R", role_mode="always_on", check_type="ping",
                    ip_address="192.0.2.5")  # fmt: skip
    assert data.check_target == "192.0.2.5"
    with pytest.raises(ValidationError):
        DeviceIn(household_id=1, name="R", role_mode="always_on", check_type="ping",
                 check_target="-c 9 192.0.2.5")  # fmt: skip
    with pytest.raises(ValidationError):
        DeviceIn(household_id=1, name="R", admin_url="javascript:alert(1)")


def test_changing_the_check_resets_status_to_unknown(conn):
    home = add_household(conn)
    router = add_device(conn, home)
    services.ingest_report(conn, household(conn, home), report([(router, "online", 1.0)]), NOW)
    services.save_device(conn, DeviceIn(household_id=home, name="Router", role_mode="always_on",
                                        check_type="tcp", check_target="192.0.2.1:443"),
                         NOW, router)  # fmt: skip
    row = conn.execute("SELECT * FROM devices WHERE id = ?", (router,)).fetchone()
    assert (row["status"], row["latency_ms"], row["last_checked_at"]) == ("unknown", None, None)


# ---------------------------------------------------------------- discovery


def test_neighbours_queue_only_inside_the_subnet_and_never_auto_track(conn):
    home = add_household(conn)
    summary = services.ingest_report(conn, household(conn, home), report(discovered=[
        ("192.0.2.50", "00:00:5e:00:53:50"),
        ("198.51.100.9", "00:00:5e:00:53:51"),  # another network: dropped
        ("192.0.2.51", "02:00:00:00:00:01"),  # private (randomised) address
    ]), NOW)  # fmt: skip
    assert summary["queued"] == 2
    rows = conn.execute("SELECT * FROM discovered_devices ORDER BY ip_address").fetchall()
    assert [(r["ip_address"], r["state"]) for r in rows] == [
        ("192.0.2.50", "pending"), ("192.0.2.51", "pending"),
    ]  # fmt: skip
    assert rows[0]["vendor_hint"] is None and "Randomised" in rows[1]["vendor_hint"]
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0


def test_tracked_device_seen_on_lan_refreshes_last_seen_instead_of_queueing(conn):
    home = add_household(conn)
    tv = add_device(conn, home, name="TV", role_mode="passive", check_type="none",
                    mac_address="00:00:5e:00:53:77")  # fmt: skip
    summary = services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.77", "00:00:5e:00:53:77")]), NOW
    )
    assert summary["queued"] == 0
    row = conn.execute("SELECT * FROM devices WHERE id = ?", (tv,)).fetchone()
    assert row["last_seen_at"] == iso(NOW) and row["status"] == "unknown"


def test_ignored_neighbour_stays_ignored_and_repeat_sightings_do_not_duplicate(conn):
    home = add_household(conn)
    sighting = report(discovered=[("192.0.2.50", "00:00:5e:00:53:50")])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    services.ignore_discovered(conn, found)
    later = NOW + timedelta(minutes=5)
    assert services.ingest_report(conn, household(conn, home), sighting, later)["queued"] == 0
    rows = conn.execute("SELECT * FROM discovered_devices").fetchall()
    assert len(rows) == 1
    assert (rows[0]["state"], rows[0]["last_seen_at"]) == ("ignored", iso(later))


def test_promote_creates_a_passive_unprobed_device_once(conn):
    home = add_household(conn)
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.50", "00:00:5e:00:53:50")]), NOW
    )
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    device_id = services.promote_discovered(conn, found, NOW)
    assert services.promote_discovered(conn, found, NOW) == device_id  # second click is harmless
    device = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    assert (device["role_mode"], device["check_type"], device["mac_address"]) == (
        "passive", "none", "00:00:5e:00:53:50",
    )  # fmt: skip
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
    assert services.load_attention(conn, NOW) == []


def test_arp_sighting_never_bumps_last_seen_of_a_device_with_an_active_check(conn):
    """P3-3: a failed check must not read 'last seen just now' because of a stale ARP entry."""
    home = add_household(conn)
    mac = "00:00:5e:00:53:01"
    router = add_device(conn, home, mac_address=mac)
    sighting = [("192.0.2.1", mac)]

    def last_seen():
        return conn.execute("SELECT last_seen_at FROM devices WHERE id = ?", (router,)).fetchone()[0]

    # offline and in the ARP table in the same report: never answered, so never seen
    services.ingest_report(
        conn, household(conn, home), report([(router, "offline", None)], sighting), NOW
    )
    assert last_seen() is None
    # it answers: the check itself sets last seen
    up = NOW + timedelta(minutes=1)
    services.ingest_report(conn, household(conn, home), report([(router, "online", 2.0)]), up)
    assert last_seen() == iso(up)
    # offline again with the ARP entry still around, then an ARP-only report: unchanged
    down = NOW + timedelta(minutes=2)
    services.ingest_report(
        conn, household(conn, home), report([(router, "offline", None)], sighting), down
    )
    services.ingest_report(
        conn, household(conn, home), report(discovered=sighting), NOW + timedelta(minutes=3)
    )
    assert last_seen() == iso(up)
    row = services.get_row(conn, "devices", router)
    assert (row["status"], row["consecutive_failures"]) == ("online", 1)  # one miss is a blip


def test_queued_neighbour_added_by_hand_leaves_the_queue_on_the_next_report(conn):
    """P3-1: seen by the probe, then added manually with the same MAC."""
    home = add_household(conn)
    mac = "00:00:5e:00:53:50"
    sighting = report(discovered=[("192.0.2.50", mac)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    tv = add_device(conn, home, name="TV", role_mode="passive", check_type="none",
                    mac_address=mac)  # fmt: skip
    later = NOW + timedelta(minutes=1)
    assert services.ingest_report(conn, household(conn, home), sighting, later)["queued"] == 0
    rows = conn.execute("SELECT * FROM discovered_devices").fetchall()
    assert [(r["state"], r["promoted_device_id"]) for r in rows] == [("promoted", tv)]
    assert services.list_households(conn, later)[0]["pending_count"] == 0
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1


def test_ignored_neighbour_added_by_hand_stays_ignored(conn):
    home = add_household(conn)
    mac = "00:00:5e:00:53:50"
    sighting = report(discovered=[("192.0.2.50", mac)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    services.ignore_discovered(conn, conn.execute("SELECT id FROM discovered_devices").fetchone()[0])
    add_device(conn, home, name="TV", role_mode="passive", check_type="none", mac_address=mac)
    services.ingest_report(conn, household(conn, home), sighting, NOW + timedelta(minutes=1))
    assert conn.execute("SELECT state FROM discovered_devices").fetchone()[0] == "ignored"


def test_track_reuses_a_device_that_already_has_that_mac(conn):
    """P3-1: pressing Track before the next probe report must not create a duplicate MAC."""
    home = add_household(conn)
    other = add_household(conn, "Other", subnet="198.51.100.0/24")
    mac = "00:00:5e:00:53:50"
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.50", mac)]), NOW
    )
    add_device(conn, other, name="Same MAC elsewhere", role_mode="passive", check_type="none",
               mac_address=mac)  # fmt: skip
    gone = add_device(conn, home, name="Old TV", role_mode="passive", check_type="none",
                      mac_address=mac)  # fmt: skip
    services.set_archived(conn, gone, True, NOW)
    tv = add_device(conn, home, name="TV", role_mode="passive", check_type="none",
                    mac_address=mac)  # fmt: skip
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    assert services.promote_discovered(conn, found, NOW) == tv  # not the other home, not archived
    row = services.get_row(conn, "discovered_devices", found)
    assert (row["state"], row["promoted_device_id"]) == ("promoted", tv)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 3  # nothing new
    assert services.get_row(conn, "devices", tv)["name"] == "TV"  # the existing device is untouched


IP_ONLY_CASES = pytest.mark.parametrize("mac", ["00:00:5e:00:53:50", None], ids=["mac", "no-mac"])


def add_ip_only(conn, household_id, name="TV", ip="192.0.2.50"):
    """A device typed in by hand with an IP address and no MAC."""
    return add_device(conn, household_id, name=name, role_mode="passive", check_type="none",
                      ip_address=ip)  # fmt: skip


def test_queued_neighbour_added_by_hand_with_ip_only_leaves_the_queue_on_the_next_report(conn):
    """P3-1 r2: seen by the probe without a MAC, then added by hand with only an IP. (A row
    with a MAC stays: see the #10 tests below.)"""
    mac = None
    home = add_household(conn)
    sighting = report(discovered=[("192.0.2.50", mac)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    assert services.list_households(conn, NOW)[0]["pending_count"] == 1
    tv = add_ip_only(conn, home)
    later = NOW + timedelta(minutes=1)
    assert services.ingest_report(conn, household(conn, home), sighting, later)["queued"] == 0
    rows = conn.execute("SELECT * FROM discovered_devices").fetchall()
    assert [(r["state"], r["promoted_device_id"]) for r in rows] == [("promoted", tv)]
    assert services.list_households(conn, later)[0]["pending_count"] == 0
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
    assert services.get_row(conn, "devices", tv)["last_seen_at"] == iso(later)
    # a second click on Track for that row is harmless too
    assert services.promote_discovered(conn, rows[0]["id"], later) == tv
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1


@IP_ONLY_CASES
def test_track_reuses_a_device_added_by_hand_with_ip_only(conn, mac):
    """P3-1 r2: pressing Track before the next probe report must not create a twin."""
    home = add_household(conn)
    other = add_household(conn, "Other", subnet="192.0.2.0/24")
    sighting = report(discovered=[("192.0.2.50", mac)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    add_ip_only(conn, other, name="Same IP elsewhere")
    gone = add_ip_only(conn, home, name="Old TV")
    services.set_archived(conn, gone, True, NOW)
    tv = add_ip_only(conn, home)
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    assert services.promote_discovered(conn, found, NOW) == tv  # not the other home, not archived
    row = services.get_row(conn, "discovered_devices", found)
    assert (row["state"], row["promoted_device_id"]) == ("promoted", tv)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 3  # nothing new
    device = services.get_row(conn, "devices", tv)
    # the hand-made device keeps its details and learns the MAC the probe saw (when it saw one)
    assert (device["name"], device["ip_address"], device["mac_address"]) == ("TV", "192.0.2.50", mac)
    assert services.get_row(conn, "devices", gone)["mac_address"] is None
    # the next probe report matches it cleanly: nothing queued, nothing duplicated
    later = NOW + timedelta(minutes=1)
    assert services.ingest_report(conn, household(conn, home), sighting, later)["queued"] == 0
    assert conn.execute("SELECT COUNT(*) FROM discovered_devices").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 3
    assert services.list_households(conn, later)[0]["pending_count"] == 0
    assert services.get_row(conn, "devices", tv)["last_seen_at"] == iso(later)


def test_track_never_takes_over_a_device_that_has_a_different_mac(conn):
    """Same IP, different MAC: two different things, so Track still makes a new device."""
    home = add_household(conn)
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.50", "00:00:5e:00:53:50")]), NOW
    )
    printer = add_device(conn, home, name="Printer", role_mode="passive", check_type="none",
                         ip_address="192.0.2.50", mac_address="00:00:5e:00:53:99")  # fmt: skip
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    device_id = services.promote_discovered(conn, found, NOW)
    assert device_id != printer
    assert services.get_row(conn, "devices", printer)["mac_address"] == "00:00:5e:00:53:99"
    assert services.get_row(conn, "devices", device_id)["mac_address"] == "00:00:5e:00:53:50"
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 2


def test_ignored_neighbour_added_by_hand_with_ip_only_stays_ignored(conn):
    home = add_household(conn)
    sighting = report(discovered=[("192.0.2.50", "00:00:5e:00:53:50"), ("192.0.2.51", None)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    for row in conn.execute("SELECT id FROM discovered_devices").fetchall():
        services.ignore_discovered(conn, row["id"])
    add_ip_only(conn, home, name="TV", ip="192.0.2.50")
    add_ip_only(conn, home, name="Lamp", ip="192.0.2.51")
    later = NOW + timedelta(minutes=1)
    assert services.ingest_report(conn, household(conn, home), sighting, later)["queued"] == 0
    states = [r[0] for r in conn.execute("SELECT state FROM discovered_devices")]
    assert states == ["ignored", "ignored"]


def test_ip_only_match_clears_only_the_queue_rows_for_that_device(conn):
    """Other pending neighbours, a row with a MAC at the same IP (#10) and a stale row with
    another MAC all stay in the queue; only the MAC-less row at the device's IP leaves."""
    home = add_household(conn)
    services.ingest_report(conn, household(conn, home), report(discovered=[
        ("192.0.2.50", None),
        ("192.0.2.60", "00:00:5e:00:53:60"),
        ("192.0.2.61", None),
    ]), NOW)  # fmt: skip
    services.ingest_report(conn, household(conn, home), report(discovered=[
        ("192.0.2.50", "00:00:5e:00:53:50"),
    ]), NOW)  # fmt: skip
    tv = add_ip_only(conn, home)
    later = NOW + timedelta(minutes=1)
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.50", "00:00:5e:00:53:50")]), later
    )
    rows = conn.execute("SELECT * FROM discovered_devices ORDER BY ip_address, id").fetchall()
    assert [(r["ip_address"], r["mac_address"], r["state"], r["promoted_device_id"])
            for r in rows] == [
        ("192.0.2.50", None, "promoted", tv),
        ("192.0.2.50", "00:00:5e:00:53:50", "pending", None),
        ("192.0.2.60", "00:00:5e:00:53:60", "pending", None),
        ("192.0.2.61", None, "pending", None),
    ]  # fmt: skip
    assert services.list_households(conn, later)[0]["pending_count"] == 3


STRANGER = "00:00:5e:00:53:77"


@pytest.mark.parametrize("stranger", [STRANGER, "da:a1:19:00:00:77"], ids=["mac", "randomised"])
def test_10_a_stranger_on_an_ip_only_devices_address_stays_in_the_queue(conn, stranger):
    """#10, the exact scenario: a stranger waits in the review queue; a DHCP reshuffle then
    hands it the address of a device that was added by hand with only an IP. The old code
    marked the stranger "promoted" (linked to that device, without binding its MAC), so it
    left the opt-in queue for good. Only Approve & track may bind a MAC to a device."""
    home = add_household(conn)
    tv = add_ip_only(conn, home, ip="192.0.2.50")
    services.ingest_report(conn, household(conn, home),
                           report(discovered=[("192.0.2.77", stranger, "visitor")]), NOW)  # fmt: skip
    assert services.list_households(conn, NOW)[0]["pending_count"] == 1
    later = NOW + timedelta(minutes=5)
    reshuffled = report(discovered=[("192.0.2.50", stranger, "visitor")])
    assert services.ingest_report(conn, household(conn, home), reshuffled, later)["queued"] == 0
    row = conn.execute("SELECT * FROM discovered_devices WHERE mac_address = ?",
                       (stranger,)).fetchone()  # fmt: skip
    assert (row["state"], row["promoted_device_id"]) == ("pending", None)
    assert services.list_households(conn, later)[0]["pending_count"] == 1
    device = services.get_row(conn, "devices", tv)
    assert device["mac_address"] is None  # nothing bound by a sighting
    assert device["last_seen_at"] == iso(later)  # the TV itself is still recognised by IP
    # the queue row is still there for an explicit decision
    assert services.act_on_discovered(conn, row["id"], "quarantine", later) is None
    assert services.get_row(conn, "discovered_devices", row["id"])["state"] == "quarantined"


def test_10_a_match_by_mac_still_clears_that_macs_waiting_row(conn):
    """The other half of #10: a device added by hand with its MAC is proof of identity, so
    its own waiting row leaves the queue as before."""
    home = add_household(conn)
    services.ingest_report(conn, household(conn, home),
                           report(discovered=[("192.0.2.77", STRANGER)]), NOW)  # fmt: skip
    tv = add_device(conn, home, name="TV", role_mode="passive", check_type="none",
                    mac_address=STRANGER)  # fmt: skip
    services.ingest_report(conn, household(conn, home),
                           report(discovered=[("192.0.2.78", STRANGER)]), NOW)  # fmt: skip
    row = conn.execute("SELECT * FROM discovered_devices").fetchone()
    assert (row["state"], row["promoted_device_id"]) == ("promoted", tv)


@IP_ONLY_CASES
def test_probe_and_track_pick_the_same_device_when_two_share_an_ip(conn, mac):
    """Two hand-made devices on one IP: both paths link to the older one, never to a new one."""
    home = add_household(conn)
    sighting = report(discovered=[("192.0.2.50", mac)])
    services.ingest_report(conn, household(conn, home), sighting, NOW)
    first = add_ip_only(conn, home, name="TV")
    add_ip_only(conn, home, name="TV again")
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    conn.execute("SAVEPOINT before")
    assert services.promote_discovered(conn, found, NOW) == first
    conn.execute("ROLLBACK TO before")
    services.ingest_report(conn, household(conn, home), sighting, NOW + timedelta(minutes=1))
    row = services.get_row(conn, "discovered_devices", found)
    if mac is None:
        assert (row["state"], row["promoted_device_id"]) == ("promoted", first)
    else:  # #10: a sighting by IP never takes a row with a MAC out of the queue
        assert (row["state"], row["promoted_device_id"]) == ("pending", None)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 2


# ----------------------------------------------------------------- firmware


@pytest.mark.parametrize(
    ("current", "latest", "expected"),
    [
        ("1.2.4", "1.3.0", "update_available"),
        ("1.3.0", "1.3.0", "up_to_date"),
        ("v1.3.0", "1.3.0", "up_to_date"),
        ("1.10.0", "1.9.9", "up_to_date"),  # running newer than the recorded "latest"
        ("7.16", "7.16.2", "update_available"),
        (None, "1.0", None),
        ("1.0", None, None),
        ("1.2.0", "1.10.0", "update_available"),  # numbers, not letters
        ("27.2.1", "27.3", "update_available"),
        ("1.2", "1.2.1", "update_available"),
        ("1.2", "1.2.0", "up_to_date"),
        ("macOS 27.2.1", "27.2.1", "up_to_date"),
        ("20240101", "20240615", "update_available"),  # both are dates
        ("2024.06.15", "20240615", "up_to_date"),
        ("2024.6.1", "2024.12.0", "update_available"),
        ("208681", "208700", "update_available"),  # both are build numbers
        ("1.3.0 Build 20240101", "1.3.1 Build 20240615", "update_available"),
        # written in different schemes: nobody can tell, in either direction
        ("20240101", "1.3.0", None),
        ("1.3.0", "20240101", None),
        ("2024.01.01", "27.2.1", None),
        ("27.2.1", "2024.01.01", None),
        ("208681", "1.3.0", None),
        ("1.3.0", "10000", None),
        ("20240101", "208681", None),
        ("beta", "1.3.0", None),
        ("20240101", "20240101", "up_to_date"),  # the very same text always matches
        ("2024-06-01", "20240615", "update_available"),
        ("Version 2.1", "v2.1", "up_to_date"),
        ("Ver. 2.1", "V2.2", "update_available"),
        # a model name is not part of the version, and must not be read as one
        ("R7000-V1.0.11.136", "V1.0.11.148", None),
        ("V1.0.11.136", "R7000-V1.0.11.148", None),
        ("RT-AX88U 3.0.0.4.388", "3.0.0.4.390", None),
        ("3.0.0.4.388", "RT-AX88U 3.0.0.4.390", None),
        ("2600AC 1.0.2", "1.0.11", None),
        ("2600-V1.0.2", "V1.0.11", None),
        ("R7000-V1.0.11.148", "R8000-V1.0.11.136", None),
        ("R7000-V1.0.11.136", "R7000-V1.0.11.148", "update_available"),  # the same one: fine
        ("RT-AX88U 3.0.0.4.390", "rt-ax88u 3.0.0.4.388", "up_to_date"),
        # a prerelease comes before the release it leads to
        ("1.3.0-rc1", "1.3.0", "update_available"),
        ("1.3.0-beta2", "1.3.0", "update_available"),
        ("1.3.0alpha", "1.3.0", "update_available"),
        ("1.3.0 beta 2", "1.3", "update_available"),
        ("1.3.0", "1.3.0-rc1", "up_to_date"),
        ("1.3.0-rc1", "1.3.0-rc2", "update_available"),
        ("1.3.0-rc.2", "1.3.0rc1", "up_to_date"),
        ("1.3.0-beta9", "1.3.0-rc1", "update_available"),
        ("1.3.0-alpha9", "1.3.0-beta1", "update_available"),
        ("1.3.1-rc1", "1.3.0", "up_to_date"),
        ("1.2.9", "1.3.0-rc1", "update_available"),
        # builds of one release: compared when both name one, and never guessed
        ("1.3.0 Build 20240101", "1.3.0 Build 20240615", "update_available"),
        ("7.2.2-72806 Update 4", "7.2.2-72806 Update 3", "up_to_date"),
        ("7.2.2-72806", "7.2.2", "up_to_date"),
        ("7.2.2", "7.2.2-72806", None),
        ("1.3.0 Build 20240101", "1.3.0-5", None),
        # letters nobody explained: 1.0.2k may be older or newer than 1.0.2
        ("1.0.2k", "1.0.2", None),
        ("1.0.2k", "1.0.2u", None),
        ("1.3.0-dev", "1.3.0", None),
        ("1.3.0, 1.4.0", "1.3.0", None),
        ("²", "1.3.0", None),
        ("9" * 60 + " " + "9" * 58 + "x", "1.3.0", None),
    ],
)
def test_compare_versions(current, latest, expected):
    assert services.compare_versions(current, latest) == expected


def test_firmware_save_verify_cycle(conn):
    router = add_device(conn, add_household(conn))
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", current_version="1.2.4",
                                                    latest_version="1.3.0"))  # fmt: skip
    record = services.get_row(conn, "firmware_records", router, key="device_id")
    assert record["update_status"] == "update_available"
    services.verify_firmware(conn, router, NOW)
    record = services.get_row(conn, "firmware_records", router, key="device_id")
    assert (record["update_status"], record["current_version"]) == ("up_to_date", "1.3.0")
    assert record["last_verified_at"] == iso(NOW)
    assert services.firmware_state(record, NOW + timedelta(days=91)) == "check_due"


def test_untracked_device_does_not_nag_until_verified_once(conn):
    router = add_device(conn, add_household(conn))
    assert services.load_attention(conn, NOW) == []
    services.verify_firmware(conn, router, NOW)
    record = services.get_row(conn, "firmware_records", router, key="device_id")
    assert (record["tier"], record["update_status"]) == ("checkin", "up_to_date")


CYCLES = [
    {"cycle": "16", "latest": "16.1", "eol": False},
    {"cycle": "15", "latest": "15.7.2", "eol": "2099-01-01"},
    {"cycle": "14", "latest": "14.8.1", "eol": "2020-01-01"},
]


@pytest.mark.parametrize(
    ("current", "latest", "notice", "status"),
    [
        ("15.7.2", "15.7.2", "eol_current", "up_to_date"),  # supported line, fully patched
        ("15.1", "15.7.2", "eol_update", "update_available"),
        ("14.8.1", "16.1", "eol_ended", "update_available"),  # its line is end-of-life
        (None, "16.1", "eol_latest_only", "unknown"),  # nothing to compare: stays unknown
    ],
)
def test_endoflife_cycles_are_applied_honestly(conn, current, latest, notice, status):
    router = add_device(conn, add_household(conn))
    services.save_firmware(conn, router, FirmwareIn(tier="auto", current_version=current,
                                                    eol_product="macos"))  # fmt: skip
    assert services.apply_eol_cycles(conn, router, CYCLES, NOW) == notice
    record = services.get_row(conn, "firmware_records", router, key="device_id")
    assert (record["latest_version"], record["update_status"]) == (latest, status)
    assert (record["last_checked_at"], record["last_verified_at"]) == (iso(NOW), None)
    assert record["vendor_eol"] == (notice == "eol_ended")


def test_endoflife_empty_answer_changes_nothing(conn):
    router = add_device(conn, add_household(conn))
    services.save_firmware(conn, router, FirmwareIn(tier="auto", eol_product="macos"))
    assert services.apply_eol_cycles(conn, router, [{"cycle": "1"}, "junk"], NOW) == "eol_empty"


# ---------------------------------------------------------------- lifecycle


def item(conn, home, days, **fields):
    today = services.today_local(NOW)
    return services.save_lifecycle(conn, LifecycleIn(
        household_id=home, item_type=fields.pop("item_type", "renewal"), title="Plan",
        expiry_date=today + timedelta(days=days), **fields), NOW)  # fmt: skip


def test_renew_closes_the_old_term_and_opens_the_next_of_equal_length(conn):
    home = add_household(conn)
    today = services.today_local(NOW)
    first = item(conn, home, 10, purchase_date=today + timedelta(days=10) - timedelta(days=365),
                 renewal_cost=1200)  # fmt: skip
    second = services.renew_lifecycle(conn, first, NOW)
    old = services.get_row(conn, "lifecycle_items", first)
    new = services.get_row(conn, "lifecycle_items", second)
    assert old["status"] == "renewed" and new["status"] == "active"
    assert date.fromisoformat(new["purchase_date"]) == (
        date.fromisoformat(old["expiry_date"]) + timedelta(days=1)
    )  # the next term starts the day after the old one ends
    assert date.fromisoformat(new["expiry_date"]) == services._add_months(
        date.fromisoformat(old["expiry_date"]), 12
    )
    assert new["renewal_cost"] == 1200
    assert services.renew_lifecycle(conn, first, NOW) == first  # already renewed: no third row
    assert conn.execute("SELECT COUNT(*) FROM lifecycle_items").fetchone()[0] == 2
    assert services.load_attention(conn, NOW) == []


def test_renewing_a_long_lapsed_item_starts_from_today(conn):
    home = add_household(conn)
    first = item(conn, home, -800)
    new = services.get_row(conn, "lifecycle_items", services.renew_lifecycle(conn, first, NOW))
    assert date.fromisoformat(new["expiry_date"]) > services.today_local(NOW)


@pytest.mark.parametrize(
    ("bought", "expires", "next_start", "next_end"),
    [
        ("2025-04-01", "2026-03-31", "2026-04-01", "2027-03-31"),  # P2-1: was 2027-02-28
        ("2025-01-01", "2025-12-31", "2026-01-01", "2026-12-31"),  # P2-1: was 11 months
        ("2026-01-01", "2026-01-31", "2026-02-01", "2026-02-28"),  # one month
        ("2026-02-01", "2026-02-28", "2026-03-01", "2026-03-31"),  # one month, short February
        ("2026-01-15", "2026-02-14", "2026-02-15", "2026-03-14"),  # one month, mid-month
        ("2024-04-01", "2027-03-31", "2027-04-01", "2030-03-31"),  # three years
        ("2025-01-01", "2026-12-31", "2027-01-01", "2028-12-31"),  # two years
        ("2025-10-01", "2026-03-31", "2026-04-01", "2026-09-30"),  # six months
        ("2027-03-01", "2028-02-29", "2028-03-01", "2029-02-28"),  # ends on a leap day
        ("2023-03-01", "2024-02-29", "2024-03-01", "2025-02-28"),
        ("2027-01-01", "2027-12-31", "2028-01-01", "2028-12-31"),  # leap year inside the term
        ("2025-12-16", "2026-12-16", "2026-12-17", "2027-12-16"),  # end written as the same date
        ("2025-03-31", "2026-03-31", "2026-04-01", "2027-03-31"),  # same date, month end
        ("2026-01-31", "2026-02-28", "2026-03-01", "2026-03-31"),  # same date, clamped month end
        (None, "2026-03-31", "2026-04-01", "2027-03-31"),  # length unknown: one year
    ],
)
def test_renew_keeps_whole_calendar_terms(conn, bought, expires, next_start, next_end):
    home = add_household(conn)
    first = services.save_lifecycle(conn, LifecycleIn(
        household_id=home, item_type="renewal", title="Plan",
        purchase_date=bought, expiry_date=expires), NOW)  # fmt: skip
    long_ago = NOW.replace(year=2020)  # so no term here counts as long lapsed
    new = services.get_row(conn, "lifecycle_items", services.renew_lifecycle(conn, first, long_ago))
    assert (new["purchase_date"], new["expiry_date"]) == (next_start, next_end)


def test_renewing_twice_does_not_drift(conn):
    home = add_household(conn)
    item_id = services.save_lifecycle(conn, LifecycleIn(
        household_id=home, item_type="renewal", title="Plan",
        purchase_date="2025-04-01", expiry_date="2026-03-31"), NOW)  # fmt: skip
    long_ago = NOW.replace(year=2020)
    for _ in range(4):
        item_id = services.renew_lifecycle(conn, item_id, long_ago)
    new = services.get_row(conn, "lifecycle_items", item_id)
    assert (new["purchase_date"], new["expiry_date"]) == ("2029-04-01", "2030-03-31")


def test_add_months_clamps_month_ends():
    assert services._add_months(date(2028, 2, 29), 12) == date(2029, 2, 28)
    assert services._add_months(date(2026, 1, 31), 1) == date(2026, 2, 28)
    assert services._add_months(date(2026, 11, 15), 3) == date(2027, 2, 15)


def test_expire_only_applies_to_overdue_items(conn):
    home = add_household(conn)
    soon, late = item(conn, home, 5), item(conn, home, -5)
    services.expire_lifecycle(conn, soon, NOW)
    services.expire_lifecycle(conn, late, NOW)
    assert services.get_row(conn, "lifecycle_items", soon)["status"] == "active"
    assert services.get_row(conn, "lifecycle_items", late)["status"] == "expired"


def test_item_on_a_device_follows_the_devices_household(conn):
    home, other = add_household(conn, "A"), add_household(conn, "B", subnet=None)
    device = add_device(conn, other)
    created = item(conn, home, 50, device_id=device, item_type="warranty")
    assert services.get_row(conn, "lifecycle_items", created)["household_id"] == other


def test_annual_spend_sums_active_items_due_within_a_year_per_currency(conn):
    home = add_household(conn)
    item(conn, home, 12, renewal_cost=1000)
    item(conn, home, -4, renewal_cost=500)  # overdue still has to be paid
    item(conn, home, 400, renewal_cost=9999)  # beyond 12 months
    item(conn, home, 30, renewal_cost=20, currency="usd")
    closed = item(conn, home, 20, renewal_cost=7000)
    conn.execute("UPDATE lifecycle_items SET status = 'cancelled' WHERE id = ?", (closed,))
    items = services.lifecycle_views(conn, NOW)
    assert services.annual_spend(items, services.today_local(NOW)) == {"INR": 1500.0, "USD": 20.0}


# -------------------------------------------------------------- attachments


def store(conn, uploads, home, data=b"synthetic receipt", name="receipt.pdf", **kwargs):
    return services.store_attachment(
        conn, uploads, io.BytesIO(data), household_id=home, device_id=None,
        lifecycle_item_id=None, kind="receipt", original_filename=name,
        content_type="application/pdf", now=NOW, **kwargs,
    )  # fmt: skip


def test_attachment_is_stored_under_a_uuid_name_inside_uploads(conn, tmp_path):
    uploads = tmp_path / "uploads"
    home = add_household(conn)
    row = services.get_row(conn, "attachments", store(conn, uploads, home, name="../../etc/passwd"))
    assert row["original_filename"] == "passwd"  # display name only, path stripped
    assert len(row["stored_filename"]) == 32 and row["size_bytes"] == 17
    path = services.attachment_path(uploads, row["stored_filename"])
    assert path.parent == uploads.resolve() and path.read_bytes() == b"synthetic receipt"
    assert [p.name for p in uploads.iterdir()] == [row["stored_filename"]]


@pytest.mark.parametrize("name", ["../secret", "..", "a/b", "/etc/passwd", "", "x" * 32, "A" * 32])
def test_attachment_path_rejects_anything_but_a_stored_uuid(tmp_path, name):
    with pytest.raises(services.NotFound):
        services.attachment_path(tmp_path, name)


def test_attachment_path_rejects_a_symlink_that_leaves_uploads(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    name = "a" * 32
    (uploads / name).symlink_to(outside)
    with pytest.raises(services.NotFound):
        services.attachment_path(uploads, name)


def test_oversized_and_empty_uploads_leave_nothing_behind(conn, tmp_path):
    uploads = tmp_path / "uploads"
    home = add_household(conn)
    with pytest.raises(services.AttachmentTooLarge):
        store(conn, uploads, home, data=b"x" * 2049, max_bytes=2048)
    with pytest.raises(ValueError):
        store(conn, uploads, home, data=b"")
    assert list(uploads.iterdir()) == []
    assert conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 0
    assert store(conn, uploads, home, data=b"x" * 2048, max_bytes=2048)  # exactly at the limit


def test_delete_attachment_removes_row_and_file(conn, tmp_path):
    uploads = tmp_path / "uploads"
    attachment = store(conn, uploads, add_household(conn))
    services.delete_attachment(conn, uploads, attachment)
    assert list(uploads.iterdir()) == []
    with pytest.raises(services.NotFound):
        services.get_row(conn, "attachments", attachment)


def test_attachment_needs_a_real_owner(conn, tmp_path):
    with pytest.raises(services.NotFound):
        store(conn, tmp_path / "uploads", 999)
    assert not (tmp_path / "uploads").exists() or list((tmp_path / "uploads").iterdir()) == []


# ---------------------------------------------------------------------- urls


@pytest.mark.parametrize(
    "value",
    ["javascript:alert(1)", "JAVASCRIPT:alert(1)", "data:text/html,x", "file:///etc/passwd",
     "//evil.example", "http://", " http://a b", "vbscript:x", "", None],
)  # fmt: skip
def test_http_url_blocks_everything_but_plain_http_links(value):
    assert http_url(value) is None


def test_http_url_accepts_http_and_https():
    assert http_url("http://192.0.2.1/") == "http://192.0.2.1/"
    assert http_url("https://example.com/fw?x=1") == "https://example.com/fw?x=1"


# ------------------------------------------- v0.2: vendor hints and backfill

TP_LINK = "d4:d6:df:00:00:01"  # synthetic: real public prefix, made-up device bytes
TP_LINK_2 = "d4:d6:df:00:00:02"
CP_PLUS = "14:07:08:00:00:03"
RANDOMISED = "da:a1:19:00:00:07"
ROBOROCK_MAC = "24:9e:7d:00:00:05"


def queue(conn):
    rows = conn.execute("SELECT * FROM discovered_devices ORDER BY ip_address").fetchall()
    return {r["ip_address"]: r for r in rows}


def test_queue_gets_offline_vendor_hints_from_old_and_new_probes(conn):
    home = add_household(conn)
    services.ingest_report(conn, household(conn, home), report(discovered=[
        ("192.0.2.60", TP_LINK),  # an old probe: no hint at all
        ("192.0.2.61", RANDOMISED),
        ("192.0.2.62", CP_PLUS, "nvr.lan", "NVR Viewer"),  # web page title only
        ("192.0.2.63", TP_LINK_2, None, "TP-Link · Archer C6"),  # a new probe's composed hint
        ("192.0.2.64", "00:00:5e:00:53:64"),  # unknown prefix stays unknown
    ]), NOW)  # fmt: skip
    rows = queue(conn)
    assert rows["192.0.2.60"]["vendor_hint"] == "TP-Link"
    assert rows["192.0.2.61"]["vendor_hint"] == oui.RANDOMISED_HINT
    assert (rows["192.0.2.62"]["hostname"], rows["192.0.2.62"]["vendor_hint"]) == (
        "nvr.lan", "CP Plus · NVR Viewer",
    )  # fmt: skip
    assert rows["192.0.2.63"]["vendor_hint"] == "TP-Link · Archer C6"
    assert rows["192.0.2.64"]["vendor_hint"] is None


def test_repeat_sightings_fill_in_details_without_losing_any(conn):
    home = add_household(conn)

    def sight(minutes, *seen):
        services.ingest_report(conn, household(conn, home), report(discovered=[seen]),
                               NOW + timedelta(minutes=minutes))  # fmt: skip
        row = queue(conn)["192.0.2.60"]
        return row["hostname"], row["vendor_hint"]

    # a row stored by the old hub, before vendor hints existed
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, first_seen_at, "
        "last_seen_at) VALUES (?, '192.0.2.60', ?, ?, ?)",
        (home, TP_LINK, iso(NOW), iso(NOW)),
    )
    assert sight(1, "192.0.2.60", TP_LINK) == (None, "TP-Link")  # upgraded
    assert sight(2, "192.0.2.60", TP_LINK, "deco.lan", "TP-Link · Deco M5") == (
        "deco.lan", "TP-Link · Deco M5",
    )  # fmt: skip
    assert sight(3, "192.0.2.60", TP_LINK) == ("deco.lan", "TP-Link · Deco M5")  # kept
    assert conn.execute("SELECT COUNT(*) FROM discovered_devices").fetchone()[0] == 1


def test_sightings_never_teach_an_ip_only_device_a_mac_or_vendor(conn):
    """Review r1 P2-1: whatever holds an IP today (a new DHCP lease, a phone's randomised MAC, a
    Wi-Fi extender answering for its clients) is not proof of who the hand-added device is.
    Only Approve & track binds a MAC; only a match by MAC fills in a vendor."""
    home = add_household(conn)
    tv = add_ip_only(conn, home, ip="192.0.2.50")
    deco = add_device(conn, home, name="Deco", role_mode="passive", check_type="none",
                      ip_address="192.0.2.51", mac_address=TP_LINK_2)  # fmt: skip
    sighting = report(discovered=[("192.0.2.50", TP_LINK), ("192.0.2.51", TP_LINK_2)])
    assert services.ingest_report(conn, household(conn, home), sighting, NOW)["queued"] == 0
    device = services.get_row(conn, "devices", tv)
    assert (device["mac_address"], device["vendor"]) == (None, None)
    assert device["last_seen_at"] == iso(NOW)  # still recognised by its IP, as before
    assert services.get_row(conn, "devices", deco)["vendor"] == "TP-Link"  # matched by MAC
    for minutes, mac in [(1, RANDOMISED), (2, CP_PLUS)]:  # the address changes hands
        services.ingest_report(conn, household(conn, home), report(discovered=[("192.0.2.50", mac)]),
                               NOW + timedelta(minutes=minutes))  # fmt: skip
    device = services.get_row(conn, "devices", tv)
    assert (device["mac_address"], device["vendor"]) == (None, None)


def test_the_mac_owner_wins_over_an_ip_only_device_at_the_same_address(conn):
    home = add_household(conn)
    tv = add_ip_only(conn, home, ip="192.0.2.50")
    deco = add_device(conn, home, name="Deco", role_mode="passive", check_type="none",
                      ip_address="192.0.2.51", mac_address=TP_LINK)  # fmt: skip
    services.ingest_report(conn, household(conn, home), report(discovered=[("192.0.2.50", TP_LINK)]), NOW)
    device = services.get_row(conn, "devices", tv)
    assert (device["mac_address"], device["vendor"], device["last_seen_at"]) == (None, None, None)
    owner = services.get_row(conn, "devices", deco)
    assert (owner["vendor"], owner["last_seen_at"]) == ("TP-Link", iso(NOW))


def test_vendor_is_backfilled_only_when_blank_and_only_from_a_known_prefix(conn):
    home = add_household(conn)

    def passive(name, mac, **fields):
        return add_device(conn, home, name=name, role_mode="passive", check_type="none",
                          mac_address=mac, **fields)  # fmt: skip

    blank = passive("Deco", TP_LINK)
    named = passive("Camera", CP_PLUS, vendor="My Installer")
    unknown = passive("Mystery", "00:00:5e:00:53:66")
    phone = passive("Phone", RANDOMISED)
    services.ingest_report(conn, household(conn, home), report(discovered=[
        ("192.0.2.60", TP_LINK), ("192.0.2.61", CP_PLUS), ("192.0.2.62", "00:00:5e:00:53:66"),
        ("192.0.2.63", RANDOMISED),
    ]), NOW)  # fmt: skip
    vendors = {d: services.get_row(conn, "devices", d)["vendor"] for d in (blank, named, unknown, phone)}
    assert vendors == {blank: "TP-Link", named: "My Installer", unknown: None, phone: None}


@pytest.mark.parametrize(
    ("mac", "hostname", "vendor", "category"),
    [
        (TP_LINK, "Deco-M5", "TP-Link", "router"),
        (CP_PLUS, "front-gate", "CP Plus", "camera"),
        (CP_PLUS, "CPPLUS-NVR", "CP Plus", "nvr"),
        (RANDOMISED, "Pixel-7", None, "other"),
        ("00:00:5e:00:53:70", None, None, "other"),
    ],
)
def test_promote_fills_the_vendor_and_suggests_a_category(conn, mac, hostname, vendor, category):
    home = add_household(conn)
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.70", mac, hostname)]), NOW
    )
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    device = services.get_row(conn, "devices", services.promote_discovered(conn, found, NOW))
    assert (device["vendor"], device["category"]) == (vendor, category)
    assert (device["role_mode"], device["check_type"]) == ("passive", "none")


def test_promote_linking_to_a_tracked_device_leaves_it_untouched(conn):
    home = add_household(conn)
    services.ingest_report(
        conn, household(conn, home), report(discovered=[("192.0.2.70", TP_LINK, "Deco-M5")]), NOW
    )
    tv = add_device(conn, home, name="TV", category="tv", role_mode="passive", check_type="none",
                    mac_address=TP_LINK)  # fmt: skip
    found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    assert services.promote_discovered(conn, found, NOW) == tv
    device = services.get_row(conn, "devices", tv)
    assert (device["category"], device["vendor"]) == ("tv", None)


def test_probe_neighbour_cleans_and_limits_the_vendor_hint():
    seen = ProbeNeighbour(ip_address="192.0.2.9", vendor_hint="  TP-Link\x00 · Deco\x1b  ")
    assert seen.vendor_hint == "TP-Link · Deco"
    assert ProbeNeighbour(ip_address="192.0.2.9", vendor_hint="  ").vendor_hint is None
    with pytest.raises(ValidationError):
        ProbeNeighbour(ip_address="192.0.2.9", vendor_hint="x" * 161)


# ------------------------------------------- v3: service hints and deductions

DREAME = "00:ae:f7:00:00:01"


def sight(conn, home, minutes, *seen):
    services.ingest_report(conn, household(conn, home), report(discovered=[seen]),
                           NOW + timedelta(minutes=minutes))  # fmt: skip
    return conn.execute("SELECT * FROM discovered_devices WHERE ip_address = ?",
                        (seen[0],)).fetchone()  # fmt: skip


def test_new_neighbour_gets_service_hints_and_a_built_in_guess(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.60", CP_PLUS, "front-gate", None, "RTSP")
    assert row["service_hints"] == "RTSP"
    assert (row["deduced_category"], row["deduced_action"], row["deduced_source"]) == (
        "camera", "promote", "heuristic")  # fmt: skip
    assert "CP Plus" in row["deduced_label"] and row["deduced_reason"]
    assert row["deduced_confidence"] in ("high", "medium", "low")
    assert row["deduced_at"] == iso(NOW)


def test_a_quiet_round_keeps_service_hints_and_the_guess(conn):
    home = add_household(conn)
    first = sight(conn, home, 0, "192.0.2.60", CP_PLUS, "front-gate", None, "RTSP")
    again = sight(conn, home, 1, "192.0.2.60", CP_PLUS)  # an old probe, or nothing new
    assert again["service_hints"] == "RTSP" and again["hostname"] == "front-gate"
    assert (again["deduced_label"], again["deduced_at"]) == (first["deduced_label"], iso(NOW))
    assert again["last_seen_at"] == iso(NOW + timedelta(minutes=1))


def test_a_changed_fingerprint_refreshes_the_built_in_guess(conn):
    home = add_household(conn)
    first = sight(conn, home, 0, "192.0.2.60", "00:00:5e:00:53:60")
    assert first["deduced_action"] == "quarantine"  # nothing known yet
    later = sight(conn, home, 2, "192.0.2.60", "00:00:5e:00:53:60", "robot-vacuum")
    assert (later["deduced_label"], later["deduced_category"]) == ("Robot Vacuum", "appliance")
    assert later["deduced_at"] == iso(NOW + timedelta(minutes=2))
    printer = sight(conn, home, 3, "192.0.2.60", "00:00:5e:00:53:60", None, None, "Printer")
    assert printer["service_hints"] == "Printer"
    assert printer["deduced_label"] == "Robot Vacuum"  # the name still says vacuum
    assert printer["deduced_at"] == iso(NOW + timedelta(minutes=3))  # but it was re-checked


def store_model_answer(conn, row_id, label="Dreame L10s robot vacuum", stamp=NOW):
    conn.execute(
        "UPDATE discovered_devices SET deduced_label = ?, deduced_category = 'appliance', "
        "deduced_action = 'promote', deduced_confidence = 'high', deduced_reason = 'Model.', "
        "deduced_source = 'gemma4', deduced_at = ? WHERE id = ?", (label, iso(stamp), row_id))


def test_a_model_answer_is_kept_until_the_fingerprint_changes(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.61", DREAME, "dreame-r2228")
    store_model_answer(conn, row["id"])
    same = sight(conn, home, 1, "192.0.2.61", DREAME, "dreame-r2228")  # nothing new
    assert (same["deduced_source"], same["deduced_label"]) == ("gemma4", "Dreame L10s robot vacuum")
    assert same["deduced_at"] == iso(NOW)
    moved = sight(conn, home, 2, "192.0.2.62", DREAME, "dreame-r2228")  # a new IP is not new info
    assert moved["deduced_source"] == "gemma4"
    renamed = sight(conn, home, 3, "192.0.2.62", DREAME, "living-room-vacuum")
    assert renamed["deduced_source"] == "heuristic"  # re-marked: Re-analyze asks the model again
    assert renamed["deduced_label"] == "Dreame Robot Vacuum"
    hints = sight(conn, home, 4, "192.0.2.62", DREAME, None, None, "SSH")
    assert hints["deduced_source"] == "heuristic" and hints["service_hints"] == "SSH"


def test_a_missed_port_check_keeps_the_known_services_and_the_model_answer(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.69", DREAME, "box", None, "NAS/Web, SSH, SMB")
    store_model_answer(conn, row["id"])
    asked_about = dict(services.get_row(conn, "discovered_devices", row["id"]))
    for minute, answered in enumerate(["SSH, SMB", None, "SMB", "NAS/Web"], start=1):
        same = sight(conn, home, minute, "192.0.2.69", DREAME, "box", None, answered)
        assert same["service_hints"] == "NAS/Web, SSH, SMB", answered
        assert (same["deduced_source"], same["deduced_label"], same["deduced_at"]) == (
            "gemma4", "Dreame L10s robot vacuum", iso(NOW))  # fmt: skip
    # a model still thinking about the row as it was read can store its answer too
    late = {"label": "Late", "category": "computer", "action": "promote", "confidence": "low",
            "reason": "Late.", "source": "gemma4"}  # fmt: skip
    assert services.save_deduction(conn, row["id"], late, NOW, expected=asked_about) is True


def test_a_new_service_is_added_in_port_order_and_refreshes_the_guess(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.69", "00:00:5e:00:53:69", None, None, "SSH, SMB")
    store_model_answer(conn, row["id"])
    found = sight(conn, home, 1, "192.0.2.69", "00:00:5e:00:53:69", None, None, "RTSP, SMB")
    assert found["service_hints"] == "RTSP, SSH, SMB"
    assert (found["deduced_source"], found["deduced_category"]) == ("heuristic", "camera")


def test_merged_service_hints_keep_unknown_labels_and_stay_within_the_limit():
    merge = services.merge_service_hints
    assert merge(None, None) is None and merge("SSH", None) == "SSH" and merge(None, "SSH") == "SSH"
    assert merge("SMB, SSH", "Printer") == "Printer, SSH, SMB"
    assert merge("Zigbee, SSH", "Matter, SSH, Zigbee") == "SSH, Zigbee, Matter"  # a later probe
    full = merge("SSH", ", ".join(f"Unknown-{n:02d}" for n in range(14)))
    grown = merge(full, "One-label-more-than-fits, RTSP")
    assert len(grown) <= 160 and grown.startswith("RTSP, SSH, Unknown-00")
    assert all(len(label) == 10 for label in grown.split(", ")[2:])  # whole labels only


def test_rows_from_before_v3_get_their_first_guess_on_the_next_sighting(conn):
    home = add_household(conn)
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname, "
        "first_seen_at, last_seen_at) VALUES (?, '192.0.2.63', ?, NULL, ?, ?)",
        (home, DREAME, iso(NOW), iso(NOW)),
    )
    row = sight(conn, home, 1, "192.0.2.63", DREAME)
    assert (row["deduced_label"], row["deduced_source"]) == ("Dreame Robot Vacuum", "heuristic")


def test_promote_names_the_device_from_the_guess_when_it_has_no_name(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.64", DREAME)
    device = services.get_row(conn, "devices", services.promote_discovered(conn, row["id"], NOW))
    assert (device["name"], device["category"], device["vendor"]) == (
        "Dreame Robot Vacuum", "appliance", "Dreame")  # fmt: skip
    named = sight(conn, home, 0, "192.0.2.65", ROBOROCK_MAC, "kitchen-bot")
    device = services.get_row(conn, "devices", services.promote_discovered(conn, named["id"], NOW))
    assert (device["name"], device["category"]) == ("kitchen-bot", "appliance")  # the name wins


def test_promote_uses_the_models_category_and_falls_back_to_the_old_guess(conn):
    home = add_household(conn)
    row = sight(conn, home, 0, "192.0.2.66", TP_LINK, "Deco-M5")
    store_model_answer(conn, row["id"], label="TP-Link Deco M5 mesh node")
    conn.execute("UPDATE discovered_devices SET deduced_category = 'tv' WHERE id = ?", (row["id"],))
    device = services.get_row(conn, "devices", services.promote_discovered(conn, row["id"], NOW))
    assert device["category"] == "tv"  # what the model said, once it is a real category
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname, "
        "first_seen_at, last_seen_at) VALUES (?, '192.0.2.67', ?, 'Deco-M5', ?, ?)",
        (home, TP_LINK_2, iso(NOW), iso(NOW)),
    )  # a row from before v3: no guess stored
    old = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = '192.0.2.67'")
    device = services.get_row(conn, "devices",
                              services.promote_discovered(conn, old.fetchone()[0], NOW))  # fmt: skip
    assert (device["name"], device["category"]) == ("Deco-M5", "router")


def test_save_deduction_stores_an_answer_only_while_the_fingerprint_is_unchanged(conn):
    home = add_household(conn)
    row = dict(sight(conn, home, 0, "192.0.2.68", DREAME, "dreame-r2228"))
    answer = {"label": "Dreame L10s", "category": "appliance", "action": "promote",
              "confidence": "high", "reason": "Model said so.", "source": "gemma4"}  # fmt: skip
    later = NOW + timedelta(minutes=1)
    assert services.save_deduction(conn, row["id"], answer, later, expected=row) is True
    stored = services.get_row(conn, "discovered_devices", row["id"])
    assert (stored["deduced_label"], stored["deduced_source"], stored["deduced_at"]) == (
        "Dreame L10s", "gemma4", iso(later))  # fmt: skip
    sight(conn, home, 2, "192.0.2.68", DREAME, "renamed-meanwhile")
    stale = services.save_deduction(conn, row["id"], answer | {"label": "Stale"}, later,
                                    expected=row)  # fmt: skip
    assert stale is False
    assert services.get_row(conn, "discovered_devices", row["id"])["deduced_label"] != "Stale"


def test_pending_for_deduction_skips_model_answers_and_other_states(conn):
    home = add_household(conn)
    ids = [sight(conn, home, n, f"192.0.2.{100 + n}", f"00:00:5e:00:53:{n:02x}")["id"]
           for n in range(14)]  # fmt: skip
    store_model_answer(conn, ids[0])
    conn.execute("UPDATE discovered_devices SET deduced_source = 'llm' WHERE id = ?", (ids[1],))
    conn.execute("UPDATE discovered_devices SET state = 'guest' WHERE id = ?", (ids[2],))
    conn.execute("UPDATE discovered_devices SET deduced_source = NULL WHERE id = ?", (ids[3],))
    found = services.pending_for_deduction(conn, limit=10)
    assert len(found) == 10
    picked = {row["id"] for row in found}
    assert not picked & {ids[0], ids[1], ids[2]}
    assert ids[13] in picked  # newest first
    assert len(services.pending_for_deduction(conn, limit=50)) == 11


def test_probe_neighbour_cleans_and_limits_service_hints():
    seen = ProbeNeighbour(ip_address="192.0.2.9", service_hints=" RTSP,\x00 SSH\x1b ")
    assert seen.service_hints == "RTSP, SSH"
    assert ProbeNeighbour(ip_address="192.0.2.9", service_hints="  ").service_hints is None
    assert ProbeNeighbour(ip_address="192.0.2.9").service_hints is None
    with pytest.raises(ValidationError):
        ProbeNeighbour(ip_address="192.0.2.9", service_hints="x" * 161)
