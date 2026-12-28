"""#7: one malformed LAN neighbour must not cost a home its whole probe report (and heartbeat)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from home_pulse import db, services
from home_pulse.models import MAX_NEIGHBOURS, ProbeNeighbour, ProbeReport

from .conftest import NOW, add_device, add_household

GOOD = {"ip_address": "192.0.2.50", "mac_address": "0:0:5E:0:53:50", "hostname": "printer"}
BAD = [
    {"ip_address": "not-an-ip"},
    {"ip_address": "192.0.2.9", "mac_address": "zz"},
    {"ip_address": 7},
    {"mac_address": "00:00:5e:00:53:09"},  # no address at all
    {"ip_address": "192.0.2.9", "hostname": "x" * 254},
    {"ip_address": "192.0.2.9", "vendor_hint": ["TP-Link"]},
    "192.0.2.9",
    None,
    [],
]


@pytest.mark.parametrize("bad", BAD)
def test_only_the_malformed_neighbour_is_dropped(bad):
    report = ProbeReport.model_validate({"discovered": [bad, GOOD, bad]})
    assert report.discovered == [ProbeNeighbour.model_validate(GOOD)]
    assert report.discovered[0].mac_address == "00:00:5e:00:53:50"  # accepted ones are cleaned
    assert ProbeReport.model_validate({"discovered": [bad]}).discovered == []


@pytest.mark.parametrize("discovered", ["192.0.2.9", {"0": GOOD}, None, 5])
def test_a_neighbour_list_that_is_not_a_list_is_still_refused(discovered):
    with pytest.raises(ValidationError):
        ProbeReport.model_validate({"discovered": discovered})


def test_health_results_stay_strict():
    for result in ({"device_id": 1, "status": "exploded"}, {"status": "online"}, "online",
                   {"device_id": 1, "status": "online", "latency_ms": -1}):  # fmt: skip
        with pytest.raises(ValidationError):
            ProbeReport.model_validate({"results": [result], "discovered": [GOOD]})


def test_an_oversized_neighbour_list_is_cut_not_refused():
    """The cap counts what was sent, good or bad, so junk cannot buy extra checking work."""
    assert MAX_NEIGHBOURS == 1024
    junk = [{"ip_address": "junk"}] * (MAX_NEIGHBOURS - 1)
    assert len(ProbeReport.model_validate({"discovered": [*junk, GOOD, GOOD]}).discovered) == 1
    assert ProbeReport.model_validate({"discovered": [*junk, None, GOOD]}).discovered == []


@pytest.fixture
def home(app_conn) -> int:
    home_id = add_household(app_conn)
    app_conn.commit()
    return home_id


@pytest.fixture
def bearer(app_conn, home) -> dict[str, str]:
    token = services.rotate_probe_token(app_conn, home, NOW)
    app_conn.commit()
    return {"Authorization": f"Bearer {token}"}


def test_old_and_new_probes_report_to_the_same_hub(client, app_conn, home, bearer):
    old = {"ip_address": "192.0.2.61", "mac_address": "00:00:5e:00:53:61", "service_hints": "SSH"}
    new = {**old, "mdns_hints": "AirPlay · Mac14,2", "telnet_closed": True}
    for version, neighbour, announced in (("0.4.0", old, None), ("0.5.0", new, "AirPlay · Mac14,2"),
                                          ("0.4.0", old, "AirPlay · Mac14,2")):  # fmt: skip
        body = {"probe_version": version, "discovered": [neighbour]}
        response = client.post("/api/probe/report", json=body, headers=bearer)
        assert response.status_code == 200
        row = app_conn.execute("SELECT * FROM discovered_devices").fetchone()
        assert (row["service_hints"], row["mdns_hints"]) == ("SSH", announced)


@pytest.mark.parametrize("extra", [BAD, [GOOD] * 3000])
def test_heartbeat_and_results_land_despite_a_bad_neighbour_list(client, app_conn, home, bearer, extra):
    router = add_device(app_conn, home)
    app_conn.commit()
    body = {"probe_version": "t", "results": [{"device_id": router, "status": "online"}],
            "discovered": [*extra, GOOD]}  # fmt: skip
    response = client.post("/api/probe/report", json=body, headers=bearer)
    assert response.status_code == 200
    assert response.json() == {"accepted": 1, "rejected": 0, "queued": 1}
    assert app_conn.execute("SELECT last_seen_at FROM households").fetchone()[0] == db.iso(NOW)
    assert app_conn.execute("SELECT status FROM devices").fetchone()[0] == "online"


def test_a_malformed_result_still_refuses_the_whole_report(client, app_conn, home, bearer):
    body = {"results": [{"device_id": 1, "status": "exploded"}], "discovered": [GOOD]}
    assert client.post("/api/probe/report", json=body, headers=bearer).status_code == 422
    assert app_conn.execute("SELECT last_seen_at FROM households").fetchone()[0] is None


# ---------------- #7 review r1: one MAC at several addresses in one report

MAC = "00:00:5e:00:53:8c"
LIVE = {"ip_address": "192.0.2.140", "mac_address": MAC, "hostname": "tv.lan", "vendor_hint": "Bravia"}
STALE = {"ip_address": "192.0.2.141", "mac_address": MAC, "hostname": "old-name.lan", "vendor_hint": "Login"}


def ingest(conn, home_id, *sightings, minutes=0) -> int:
    report = ProbeReport.model_validate({"discovered": list(sightings)})
    house = conn.execute("SELECT * FROM households WHERE id = ?", (home_id,)).fetchone()
    return services.ingest_report(conn, house, report, NOW + timedelta(minutes=minutes))["queued"]


def waiting(conn):
    (row,) = conn.execute("SELECT * FROM discovered_devices").fetchall()
    return row


def events(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT summary FROM network_events ORDER BY id")]


@pytest.mark.parametrize("order", [(LIVE, STALE), (STALE, LIVE)])
def test_a_stale_address_never_wipes_the_models_answer(conn, order):
    home_id = add_household(conn)
    ingest(conn, home_id, LIVE)
    known = waiting(conn)
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4', deduced_label = 'Sony TV'")
    for minutes in (1, 2, 3):
        assert ingest(conn, home_id, *order, minutes=minutes) == 0
        row = waiting(conn)
        assert (row["deduced_source"], row["deduced_label"]) == ("gemma4", "Sony TV")
        assert (row["ip_address"], row["hostname"]) == ("192.0.2.140", "tv.lan")
        assert row["vendor_hint"] == known["vendor_hint"]
    assert row["last_seen_at"] == db.iso(NOW + timedelta(minutes=3))
    assert len(events(conn)) == 1  # joined, once


def test_the_stored_name_survives_a_round_where_the_live_address_had_no_answer(conn):
    home_id = add_household(conn)
    ingest(conn, home_id, LIVE)
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4'")
    ingest(conn, home_id, STALE, {**LIVE, "hostname": None, "vendor_hint": None}, minutes=1)
    row = waiting(conn)
    assert (row["ip_address"], row["hostname"], row["deduced_source"]) == (
        "192.0.2.140", "tv.lan", "gemma4")  # fmt: skip


@pytest.mark.parametrize("changed", ["hostname", "vendor_hint"])
def test_the_stored_clues_stay_while_any_address_still_gives_them(conn, changed):
    """It moved to .141 and still says who it is there. The address on record, .140, is the
    stale one now, and what is looked up there belongs to someone else."""
    home_id = add_household(conn)
    ingest(conn, home_id, LIVE)
    known = waiting(conn)
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4'")
    ingest(conn, home_id, {**LIVE, changed: "someone-else"}, {**LIVE, "ip_address": "192.0.2.141"},
           minutes=1)  # fmt: skip
    row = waiting(conn)
    assert (row[changed], row["deduced_source"]) == (known[changed], "gemma4")


def test_a_device_that_really_changed_still_gets_a_fresh_guess(conn):
    home_id = add_household(conn)
    ingest(conn, home_id, LIVE)
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4'")
    ingest(conn, home_id, STALE, minutes=1)  # the only sighting now: it moved and was renamed
    row = waiting(conn)
    assert (row["ip_address"], row["hostname"], row["deduced_source"]) == (
        "192.0.2.141", "old-name.lan", "heuristic")  # fmt: skip


@pytest.mark.parametrize("flip", [False, True])
def test_a_new_device_at_two_addresses_joins_once_with_the_best_known_one(conn, flip):
    home_id = add_household(conn)
    bare = {"ip_address": "192.0.2.141", "mac_address": MAC, "service_hints": "SSH"}
    rich = {**LIVE, "service_hints": "AirPlay"}
    assert ingest(conn, home_id, *([rich, bare] if flip else [bare, rich])) == 1
    row = waiting(conn)
    assert (row["ip_address"], row["hostname"]) == ("192.0.2.140", "tv.lan")
    assert row["service_hints"] == "AirPlay, SSH"  # what either address answered
    assert len(events(conn)) == 1 and "192.0.2.140" in events(conn)[0]


def test_a_name_known_only_at_the_other_address_fills_a_blank(conn):
    home_id = add_household(conn)
    bare = {"ip_address": "192.0.2.140", "mac_address": MAC}
    ingest(conn, home_id, bare)
    ingest(conn, home_id, bare, {**STALE, "vendor_hint": None}, minutes=1)
    assert (waiting(conn)["ip_address"], waiting(conn)["hostname"]) == ("192.0.2.140", "old-name.lan")


@pytest.mark.parametrize("order", [(LIVE, STALE), (STALE, LIVE)])
def test_a_tracked_device_at_its_saved_address_is_not_reported_as_moved(conn, order):
    home_id = add_household(conn)
    add_device(conn, home_id, name="TV", ip_address="192.0.2.140", mac_address=MAC)
    ingest(conn, home_id, *order)
    assert events(conn) == []
    ingest(conn, home_id, STALE, minutes=1)  # gone from its saved address: now it is news
    assert len(events(conn)) == 1 and "192.0.2.141" in events(conn)[0]


def test_a_device_saved_with_only_a_mac_gets_one_address_and_no_move(conn):
    home_id = add_household(conn)
    add_device(conn, home_id, name="TV", check_type="none", check_target=None, mac_address=MAC)
    for minutes in range(2):
        ingest(conn, home_id, {"ip_address": "192.0.2.141", "mac_address": MAC}, LIVE, minutes=minutes)
    assert conn.execute("SELECT ip_address FROM devices").fetchone()[0] == "192.0.2.140"
    assert events(conn) == []


def test_devices_known_by_address_stay_separate_behind_one_mac(conn):
    """A Wi-Fi extender answers for all its clients with its own MAC."""
    home_id = add_household(conn)
    for name, ip in (("Lamp", "192.0.2.140"), ("Plug", "192.0.2.141")):
        add_device(conn, home_id, name=name, role_mode="passive", check_type="none",
                   check_target=None, ip_address=ip)  # fmt: skip
    extender = {"ip_address": "192.0.2.2", "mac_address": MAC, "hostname": "extender"}
    assert ingest(conn, home_id, LIVE, STALE, extender) == 1
    seen = [r[0] for r in conn.execute("SELECT last_seen_at FROM devices")]
    assert seen == [db.iso(NOW)] * 2
    assert waiting(conn)["ip_address"] == "192.0.2.2"  # only the address nobody claims waits


@pytest.mark.parametrize("titled", ["192.0.2.140", "192.0.2.141"])
def test_no_hint_yet_is_not_a_match_so_the_first_real_one_is_learned(conn, titled):
    home_id = add_household(conn)
    bare = [{"ip_address": ip, "mac_address": MAC} for ip in ("192.0.2.140", "192.0.2.141")]
    ingest(conn, home_id, *bare)
    assert waiting(conn)["vendor_hint"] is None
    ingest(conn, home_id, *[{**s, "vendor_hint": "Bravia" if s["ip_address"] == titled else None}
                            for s in bare], minutes=1)  # fmt: skip
    assert waiting(conn)["vendor_hint"] == "Bravia"
