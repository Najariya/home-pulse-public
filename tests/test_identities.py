"""One device, many MAC addresses: linking, following a DHCP move, undoing it, and being patient
about missed checks. Synthetic data only: RFC 7042 MACs on made-up private LANs (an address is
followed only on an RFC 1918 network, so the documentation ranges cannot be used here)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from home_pulse import dashboard, services
from home_pulse.db import iso
from home_pulse.models import (
    DiscoveredLinkIn,
    IdentityIn,
    ProbeNeighbour,
    ProbeReport,
    ProbeResult,
)  # fmt: skip

from .conftest import NOW, add_device, add_household
from .test_app import app_js_between, run_node
from .test_read_only import actions_in, run_ui

UI = {"X-Requested-With": "home-pulse"}
ETH = "00:00:5e:00:53:10"
WIFI = "00:00:5e:00:53:11"
DOCK = "00:00:5e:00:53:12"
PRIVATE = "02:00:00:00:00:77"  # what a phone makes up
OLD, NEW, ELSEWHERE = "192.168.50.20", "192.168.50.31", "192.168.50.44"
LAN = "192.168.50.0/24"


@pytest.fixture
def home(conn):
    return add_household(conn, subnet=LAN)


def add_mac_device(conn, home, name="Media Server", **fields):
    values = {"ip_address": OLD, "check_target": OLD, "mac_address": ETH}
    return add_device(conn, home, name=name, **{**values, **fields})


def ingest(conn, home, results=(), seen=(), minutes=0):
    """One probe report: ``results`` are (device, status), ``seen`` are (ip, mac)."""
    house = conn.execute("SELECT * FROM households WHERE id = ?", (home,)).fetchone()
    return services.ingest_report(conn, house, ProbeReport(
        probe_version="test",
        results=[ProbeResult(device_id=d, status=s) for d, s in results],
        discovered=[ProbeNeighbour(ip_address=ip, mac_address=mac) for ip, mac in seen],
    ), NOW + timedelta(minutes=minutes))  # fmt: skip


def row(conn, device_id):
    return dict(services.get_row(conn, "devices", device_id))


def macs(conn, device_id):
    return {r["mac_address"]: r["interface_label"] for r in services.device_macs(conn, device_id)}


def waiting(conn):
    return {r["mac_address"]: r["state"] for r in conn.execute("SELECT * FROM discovered_devices")}


def said(conn, kind="ip_changed"):
    return [r["summary"] for r in conn.execute(
        "SELECT summary FROM network_events WHERE event_type = ? ORDER BY id", (kind,))]  # fmt: skip


def edit(conn, device_id, minutes=0, **changes):
    data = services.device_input(services.get_row(conn, "devices", device_id), changes)
    services.save_device(conn, data, NOW + timedelta(minutes=minutes), device_id)


def link(conn, home, device_id, mac=WIFI, label="Wi-Fi", ip=NEW):
    """The stranger shows up at the gate, and is linked."""
    ingest(conn, home, seen=[(ip, mac)])
    found = conn.execute("SELECT id FROM discovered_devices WHERE mac_address = ?", (mac,))
    services.link_discovered(conn, found.fetchone()["id"],
                             DiscoveredLinkIn(device_id=device_id, interface_label=label), NOW)  # fmt: skip


# --------------------------------------------------- identities follow the device form


def test_the_main_mac_is_an_identity_and_follows_every_edit(conn, home):
    device = add_mac_device(conn, home)
    assert macs(conn, device) == {ETH: ""}
    edit(conn, device, name="Renamed")
    assert macs(conn, device) == {ETH: ""}  # an unrelated edit leaves it alone
    edit(conn, device, mac_address=DOCK)
    assert macs(conn, device) == {DOCK: ""}  # a corrected MAC replaces the wrong one
    services.add_identity(conn, device, IdentityIn(mac_address=WIFI, interface_label="Wi-Fi"), NOW)
    edit(conn, device, mac_address=WIFI)
    assert macs(conn, device) == {DOCK: "", WIFI: "Wi-Fi"}  # the two only swapped places
    edit(conn, device, mac_address="")
    assert macs(conn, device) == {DOCK: ""} and row(conn, device)["mac_address"] is None


def test_one_mac_is_never_two_active_devices(conn, home):
    first = add_mac_device(conn, home)
    services.add_identity(conn, first, IdentityIn(mac_address=WIFI), NOW)
    other = add_mac_device(conn, home, name="Printer", mac_address=None, ip_address=None)
    for mac in (ETH, WIFI):
        with pytest.raises(services.Conflict, match="already belongs to Media Server"):
            services.add_identity(conn, other, IdentityIn(mac_address=mac), NOW)
        with pytest.raises(services.Conflict):
            edit(conn, other, mac_address=mac)
        with pytest.raises(services.Conflict):
            add_mac_device(conn, home, name="Twin", mac_address=mac)
    assert macs(conn, other) == {}
    # Two homes are two networks: the same MAC may be tracked in each.
    away = add_household(conn, "Away", subnet="192.168.60.0/24")
    assert macs(conn, add_mac_device(conn, away)) == {ETH: ""}


def test_an_archived_device_gives_its_mac_up_and_cannot_take_it_back(conn, home):
    old = add_mac_device(conn, home, name="Old Server")
    services.set_archived(conn, old, True, NOW)
    fresh = add_mac_device(conn, home, name="New Server")
    assert macs(conn, old) == {} and macs(conn, fresh) == {ETH: ""}
    assert said(conn, "approved") == [
        f"MAC {ETH} now belongs to New Server; it was on the archived Old Server."]  # fmt: skip
    with pytest.raises(services.Conflict, match="New Server"):
        services.set_archived(conn, old, False, NOW)
    services.set_archived(conn, fresh, True, NOW)
    services.set_archived(conn, old, False, NOW)
    assert macs(conn, old) == {ETH: ""}


def test_a_move_to_another_home_takes_every_mac_along(conn, home):
    device = add_mac_device(conn, home)
    services.add_identity(conn, device, IdentityIn(mac_address=WIFI, interface_label="Wi-Fi"), NOW)
    away = add_household(conn, "Away", subnet="192.168.60.0/24")
    blocker = add_mac_device(conn, away, name="Taken", mac_address=WIFI)
    with pytest.raises(services.Conflict, match="Taken"):
        edit(conn, device, household_id=away)
    edit(conn, blocker, mac_address="")
    edit(conn, device, household_id=away)
    assert macs(conn, device) == {ETH: "", WIFI: "Wi-Fi"}
    homes = conn.execute("SELECT DISTINCT household_id FROM device_identities").fetchall()
    assert [h[0] for h in homes] == [away]


# ------------------------------------------------------------------ the endpoints


@pytest.fixture
def app_conn(app_conn):
    app_conn.isolation_level = None  # every write is saved at once, so the app sees it
    return app_conn


@pytest.fixture
def lan(client, app_conn):
    """Through the API: a tracked server, and its Wi-Fi waiting at the gate."""
    home = add_household(app_conn, subnet=LAN)
    device = add_mac_device(app_conn, home)
    ingest(app_conn, home, seen=[(NEW, WIFI)])
    found = app_conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
    return {"home": home, "device": device, "found": found}


def test_add_and_remove_a_mac_through_the_api(client, app_conn, lan):
    base = f"/api/ui/devices/{lan['device']}/identities"
    added = client.post(base, headers=UI, json={"mac_address": "00-00-5E-00-53-11",
                                                "interface_label": " Wi-Fi\n"})  # fmt: skip
    assert added.status_code == 200 and added.json()["ok"] is True
    assert macs(app_conn, lan["device"]) == {ETH: "", WIFI: "Wi-Fi"}
    assert waiting(app_conn) == {WIFI: "promoted"}  # said by hand to be ours: leaves the gate
    again = client.post(base, headers=UI, json={"mac_address": WIFI, "interface_label": "WLAN"})
    assert again.json()["id"] == added.json()["id"]  # the same address: only its label changes
    assert macs(app_conn, lan["device"])[WIFI] == "WLAN"
    [device] = client.get("/api/ui/state").json()["devices"]
    assert [(i["mac_address"], i["interface_label"], i["is_main"]) for i in device["identities"]] == [
        (ETH, "", True), (WIFI, "WLAN", False)]  # fmt: skip

    gone = client.delete(f"{base}/{added.json()['id']}", headers=UI)
    assert gone.json() == {"ok": True} and macs(app_conn, lan["device"]) == {ETH: ""}
    assert waiting(app_conn) == {WIFI: "pending"}  # nobody's again: back at the gate
    assert client.delete(f"{base}/{added.json()['id']}", headers=UI).status_code == 404


def test_removing_the_main_mac_clears_the_field_and_keeps_the_rest(conn, home):
    device = add_mac_device(conn, home)
    services.add_identity(conn, device, IdentityIn(mac_address=WIFI), NOW)
    [main] = [i for i in services.device_macs(conn, device) if i["mac_address"] == ETH]
    services.remove_identity(conn, device, main["id"], NOW)
    assert row(conn, device)["mac_address"] is None and macs(conn, device) == {WIFI: ""}


@pytest.mark.parametrize("body", [
    {}, {"mac_address": ""}, {"mac_address": "not a mac"}, {"mac_address": "ff:ff:ff:ff:ff:ff"},
    {"mac_address": "01:00:5e:00:00:fb"}, {"mac_address": WIFI, "interface_label": "x" * 41},
])  # fmt: skip
def test_a_bad_mac_is_refused(client, app_conn, lan, body):
    path = f"/api/ui/devices/{lan['device']}/identities"
    assert client.post(path, headers=UI, json=body).status_code in (400, 422)
    assert macs(app_conn, lan["device"]) == {ETH: ""}


def test_identity_endpoints_refuse_wrong_owners_and_missing_rows(client, app_conn, lan):
    other = add_mac_device(app_conn, lan["home"], name="Printer", mac_address=DOCK)
    [theirs] = services.device_macs(app_conn, other)
    path = f"/api/ui/devices/{lan['device']}/identities"
    assert client.delete(f"{path}/{theirs['id']}", headers=UI).status_code == 404  # not this one's
    assert macs(app_conn, other) == {DOCK: ""}
    taken = client.post(path, headers=UI, json={"mac_address": DOCK})
    assert taken.status_code == 409 and "Printer" in taken.text
    assert client.post("/api/ui/devices/999/identities", headers=UI,
                       json={"mac_address": WIFI}).status_code == 404  # fmt: skip
    services.set_archived(app_conn, lan["device"], True, NOW)
    assert client.post(path, headers=UI, json={"mac_address": WIFI}).status_code == 400
    assert client.post(path, json={"mac_address": WIFI}).status_code == 403  # no UI header


def test_link_a_waiting_device_to_a_tracked_one(client, app_conn, lan):
    path = f"/api/ui/discovered/{lan['found']}/link"
    linked = client.post(path, headers=UI, json={"device_id": lan["device"],
                                                 "interface_label": "Wi-Fi"})  # fmt: skip
    assert linked.json() == {"ok": True, "device_id": lan["device"]}
    assert macs(app_conn, lan["device"]) == {ETH: "", WIFI: "Wi-Fi"}
    device = row(app_conn, lan["device"])
    assert (device["ip_address"], device["check_target"], device["mac_address"]) == (OLD, OLD, ETH)
    found = services.get_row(app_conn, "discovered_devices", lan["found"])
    assert (found["state"], found["promoted_device_id"]) == ("promoted", lan["device"])
    assert said(app_conn, "approved") == [f"Linked MAC {WIFI} (Wi-Fi) to Media Server."]
    again = client.post(path, headers=UI, json={"device_id": lan["device"]})
    assert again.status_code == 400 and "already tracked" in again.text


def test_link_only_takes_an_active_device_of_the_same_home(client, app_conn, lan):
    away = add_household(app_conn, "Away", subnet="192.168.60.0/24")
    far = add_mac_device(app_conn, away, name="Far")
    old = add_mac_device(app_conn, lan["home"], name="Old", mac_address=None)
    services.set_archived(app_conn, old, True, NOW)
    path = f"/api/ui/discovered/{lan['found']}/link"
    for device_id, status in [(far, 400), (old, 400), (999, 404), ("1", 422), (True, 422), (0, 422)]:
        answer = client.post(path, headers=UI, json={"device_id": device_id})
        assert answer.status_code == status, (device_id, answer.text)
    assert client.post("/api/ui/discovered/999/link", headers=UI,
                       json={"device_id": lan["device"]}).status_code == 404  # fmt: skip
    assert waiting(app_conn) == {WIFI: "pending"} and WIFI not in macs(app_conn, lan["device"])


def test_linking_to_a_device_without_a_mac_gives_it_its_main_one(conn, home):
    device = add_mac_device(conn, home, mac_address=None)
    link(conn, home, device)
    assert row(conn, device)["mac_address"] == WIFI and macs(conn, device) == {WIFI: "Wi-Fi"}


# ------------------------------------------------------------ recognised by any MAC


def test_a_second_mac_is_recognised_and_never_queued_again(conn, home):
    device = add_mac_device(conn, home, role_mode="passive", check_type="none", check_target=None)
    link(conn, home, device)
    assert ingest(conn, home, seen=[(OLD, ETH), (NEW, WIFI)], minutes=5)["queued"] == 0
    assert ingest(conn, home, seen=[(NEW, WIFI)], minutes=9)["queued"] == 0
    seen = {r["mac_address"]: r["last_seen_at"] for r in services.device_macs(conn, device)}
    assert seen == {ETH: iso(NOW + timedelta(minutes=5)), WIFI: iso(NOW + timedelta(minutes=9))}
    assert row(conn, device)["last_seen_at"] == iso(NOW + timedelta(minutes=9))
    assert waiting(conn) == {WIFI: "promoted"} and row(conn, device)["mac_address"] == ETH


def test_an_archived_devices_second_mac_comes_back_to_the_gate(conn, home):
    device = add_mac_device(conn, home)
    services.add_identity(conn, device, IdentityIn(mac_address=WIFI), NOW)
    services.set_archived(conn, device, True, NOW)
    assert ingest(conn, home, seen=[(NEW, WIFI)])["queued"] == 1


# ------------------------------------------------------- the check follows the address


@pytest.mark.parametrize(("kind", "target", "old", "new", "expected"), [
    ("ping", "192.168.1.1", "192.168.1.1", "192.168.1.9", "192.168.1.9"),
    ("ping", "192.168.1.10", "192.168.1.1", "192.168.1.9", "192.168.1.10"),  # not a prefix match
    ("ping", "router.lan", "192.168.1.1", "192.168.1.9", "router.lan"),
    ("tcp", "192.168.1.1:554", "192.168.1.1", "192.168.1.9", "192.168.1.9:554"),
    ("tcp", "192.168.1.10:554", "192.168.1.1", "192.168.1.9", "192.168.1.10:554"),
    ("tcp", "nvr.lan:554", "192.168.1.1", "192.168.1.9", "nvr.lan:554"),
    ("tcp", "[fd00::1]:554", "fd00::1", "fd00::9", "[fd00::9]:554"),
    ("http", "http://192.168.1.1/", "192.168.1.1", "192.168.1.9", "http://192.168.1.9/"),
    ("http", "https://192.168.1.1:8443/a?next=192.168.1.1#x", "192.168.1.1", "192.168.1.9",
     "https://192.168.1.9:8443/a?next=192.168.1.1#x"),
    ("http", "http://192.168.1.10/", "192.168.1.1", "192.168.1.9", "http://192.168.1.10/"),
    ("http", "http://nas.lan/192.168.1.1", "192.168.1.1", "192.168.1.9",
     "http://nas.lan/192.168.1.1"),
    ("http", "http://[fd00::1]:80/", "fd00::1", "fd00::9", "http://[fd00::9]:80/"),
    ("none", "192.168.1.1", "192.168.1.1", "192.168.1.9", "192.168.1.1"),
    ("ping", None, "192.168.1.1", "192.168.1.9", None),
    ("ping", "192.168.1.1", None, "192.168.1.9", "192.168.1.1"),
    ("ping", "192.168.1.1", "192.168.1.1", None, "192.168.1.1"),
])  # fmt: skip
def test_rewrite_check_target(kind, target, old, new, expected):
    assert services.rewrite_check_target(kind, target, old, new) == expected


def test_editing_the_ip_moves_a_check_that_pointed_at_it(conn, home):
    device = add_mac_device(conn, home, check_type="tcp", check_target=f"{OLD}:554")
    ingest(conn, home, results=[(device, "online")])
    edit(conn, device, ip_address=NEW)
    after = row(conn, device)
    assert (after["ip_address"], after["check_target"]) == (NEW, f"{NEW}:554")
    assert (after["status"], after["consecutive_failures"]) == ("unknown", 0)  # not checked yet


def test_a_check_target_typed_in_the_same_edit_wins(conn, home):
    device = add_mac_device(conn, home)
    edit(conn, device, ip_address=NEW, check_target=ELSEWHERE)
    assert row(conn, device)["check_target"] == ELSEWHERE
    named = add_mac_device(conn, home, name="Named", mac_address=None, check_target="nas.lan")
    ingest(conn, home, results=[(named, "online")])
    edit(conn, named, ip_address=NEW)
    after = row(conn, named)
    assert (after["check_target"], after["status"]) == ("nas.lan", "online")  # same check, same answer


# ------------------------------------------------------------ following a DHCP move


def test_a_move_is_followed_only_when_two_reports_agree(conn, home):
    device = add_mac_device(conn, home, check_type="http", check_target=f"http://{OLD}:8080/x")
    ingest(conn, home, results=[(device, "offline")], seen=[(NEW, ETH)])
    waiting_for = row(conn, device)
    assert (waiting_for["ip_address"], waiting_for["pending_ip"]) == (OLD, NEW)
    assert waiting_for["pending_ip_count"] == 1 and said(conn) == []
    ingest(conn, home, results=[(device, "offline")], seen=[(NEW, ETH)], minutes=1)
    moved = row(conn, device)
    assert (moved["ip_address"], moved["check_target"]) == (NEW, f"http://{NEW}:8080/x")
    assert (moved["previous_ip"], moved["previous_check_target"]) == (OLD, f"http://{OLD}:8080/x")
    assert moved["ip_auto_moved_at"] == iso(NOW + timedelta(minutes=1))
    assert (moved["pending_ip"], moved["pending_ip_count"]) == (None, 0)
    assert moved["consecutive_failures"] == 0  # the misses were at the old address
    assert said(conn) == [
        f"Media Server moved from {OLD} to {NEW} (auto-followed after 2 reports)"]  # fmt: skip
    ingest(conn, home, results=[(device, "online")], seen=[(NEW, ETH)], minutes=2)
    assert len(said(conn)) == 1 and row(conn, device)["previous_ip"] == OLD  # Undo stays on offer


def test_a_third_address_in_between_starts_the_count_again(conn, home):
    device = add_mac_device(conn, home)
    for minute, ip in enumerate([NEW, ELSEWHERE, NEW]):
        ingest(conn, home, seen=[(ip, ETH)], minutes=minute)
        assert row(conn, device)["ip_address"] == OLD
    ingest(conn, home, seen=[(NEW, ETH)], minutes=4)
    assert row(conn, device)["ip_address"] == NEW


@pytest.mark.parametrize("back", [
    {"seen": [(OLD, ETH)]}, {"seen": [(OLD, ETH), (NEW, ETH)]}, {"results": "online"},
    {"results": "degraded"},
])  # fmt: skip
def test_proof_it_never_moved_clears_the_wait(conn, home, back):
    """Seen at its saved address, or its own check answered there: not a move."""
    device = add_mac_device(conn, home)
    ingest(conn, home, seen=[(NEW, ETH)])
    results = [(device, back["results"])] if "results" in back else []
    ingest(conn, home, results=results, seen=back.get("seen", ()), minutes=1)
    assert (row(conn, device)["pending_ip"], row(conn, device)["pending_ip_count"]) == (None, 0)
    ingest(conn, home, seen=[(NEW, ETH)], minutes=2)
    assert row(conn, device)["ip_address"] == OLD


def test_a_report_that_says_nothing_about_the_device_is_neutral(conn, home):
    device = add_mac_device(conn, home)
    ingest(conn, home, seen=[(NEW, ETH)])
    ingest(conn, home, minutes=1)
    ingest(conn, home, seen=[(NEW, ETH)], minutes=2)
    assert row(conn, device)["ip_address"] == NEW


@pytest.mark.parametrize(("fields", "seen", "results"), [
    ({"mac_address": PRIVATE}, [(NEW, PRIVATE)], None),  # a made-up MAC proves nothing
    ({}, [(NEW, ETH), (ELSEWHERE, ETH)], None),  # two candidates: which one?
    ({}, [(NEW, ETH)], "online"),  # it still answers where we think it is
    ({"role_mode": "manual", "check_type": "none", "check_target": None}, [(NEW, ETH)], None),
    ({"ip_address": "100.64.0.9", "check_target": "100.64.0.9"}, [(NEW, ETH)], None),  # not DHCP
])  # fmt: skip
def test_what_does_not_qualify_is_never_followed(conn, home, fields, seen, results):
    device = add_mac_device(conn, home, **fields)
    before = row(conn, device)
    for minute in range(4):
        ingest(conn, home, results=[(device, results)] if results else [], seen=seen, minutes=minute)
    after = row(conn, device)
    for key in ("ip_address", "check_target", "previous_ip", "pending_ip", "ip_auto_moved_at"):
        assert after[key] == before[key], key
    assert len(said(conn)) <= 1  # noted at most once, not at every report


def test_an_address_another_device_has_is_never_taken(conn, home):
    device = add_mac_device(conn, home)
    tenant = add_mac_device(conn, home, name="Tenant", ip_address=NEW, mac_address=None)
    for minute in range(3):
        ingest(conn, home, seen=[(NEW, ETH)], minutes=minute)
    assert row(conn, device)["ip_address"] == OLD
    [note] = said(conn)
    assert "was seen at" in note
    services.set_archived(conn, tenant, True, NOW)
    for minute in (4, 5):
        ingest(conn, home, seen=[(NEW, ETH)], minutes=minute)
    assert row(conn, device)["ip_address"] == NEW  # free now


def test_wifi_next_to_a_live_ethernet_is_neither_a_move_nor_news(conn, home):
    device = add_mac_device(conn, home)
    link(conn, home, device)
    for minute in range(1, 5):  # both visible, or only the Wi-Fi while the check answers
        both = [(OLD, ETH), (NEW, WIFI)] if minute % 2 else [(NEW, WIFI)]
        ingest(conn, home, results=[(device, "online")], seen=both, minutes=minute)
    assert row(conn, device)["ip_address"] == OLD and said(conn) == []


def test_a_device_that_changed_to_wifi_is_followed_by_its_second_mac(conn, home):
    device = add_mac_device(conn, home)
    link(conn, home, device)
    for minute in (1, 2):  # the cable was pulled: only the Wi-Fi is left
        ingest(conn, home, results=[(device, "offline")], seen=[(NEW, WIFI)], minutes=minute)
    after = row(conn, device)
    assert (after["ip_address"], after["check_target"], after["mac_address"]) == (NEW, NEW, ETH)


def test_a_host_name_check_stays_when_the_address_is_followed(conn, home):
    device = add_mac_device(conn, home, check_target="nas.lan")
    for minute in (1, 2):
        ingest(conn, home, results=[(device, "offline")], seen=[(NEW, ETH)], minutes=minute)
    after = row(conn, device)
    assert (after["ip_address"], after["check_target"]) == (NEW, "nas.lan")
    assert after["consecutive_failures"] == 2  # the same check keeps missing: the count goes on


# --------------------------------------------------------------------------- undo


@pytest.fixture
def moved(conn, home):
    device = add_mac_device(conn, home, check_type="tcp", check_target=f"{OLD}:22")
    for minute in (1, 2):
        ingest(conn, home, results=[(device, "offline")], seen=[(NEW, ETH)], minutes=minute)
    assert row(conn, device)["ip_address"] == NEW
    return device


def test_undo_puts_address_and_check_back_and_stays_undone(conn, home, moved):
    services.undo_ip_move(conn, moved, NOW + timedelta(minutes=3))
    after = row(conn, moved)
    assert (after["ip_address"], after["check_target"]) == (OLD, f"{OLD}:22")
    assert (after["previous_ip"], after["previous_check_target"], after["ip_auto_moved_at"]) == (
        None, None, None)  # fmt: skip
    assert (after["status"], after["consecutive_failures"]) == ("unknown", 0)
    assert said(conn)[-1] == f"Reverted Media Server back to {OLD}"
    with pytest.raises(services.Rejected, match="no automatic address change"):
        services.undo_ip_move(conn, moved, NOW + timedelta(minutes=3))
    events = len(said(conn))
    for minute in range(4, 9):  # the MAC is still at the new address: do not argue
        ingest(conn, home, results=[(moved, "offline")], seen=[(NEW, ETH)], minutes=minute)
    assert row(conn, moved)["ip_address"] == OLD and len(said(conn)) == events
    # Another address is another question, and an edit reopens this one.
    for minute in (10, 11):
        ingest(conn, home, seen=[(ELSEWHERE, ETH)], minutes=minute)
    assert row(conn, moved)["ip_address"] == ELSEWHERE


def test_an_edit_lets_an_undone_address_be_followed_again(conn, home, moved):
    services.undo_ip_move(conn, moved, NOW + timedelta(minutes=3))
    edit(conn, moved, minutes=4, notes="checked")
    for minute in (5, 6):
        ingest(conn, home, seen=[(NEW, ETH)], minutes=minute)
    assert row(conn, moved)["ip_address"] == NEW


def test_undo_is_refused_when_the_old_address_is_taken(conn, home, moved):
    add_mac_device(conn, home, name="Squatter", mac_address=None)
    with pytest.raises(services.Conflict, match="Squatter"):
        services.undo_ip_move(conn, moved, NOW)
    assert row(conn, moved)["ip_address"] == NEW


def test_a_hand_edit_settles_the_move(conn, home, moved):
    edit(conn, moved, name="Media Server 2")
    assert row(conn, moved)["previous_ip"] == OLD  # a rename does not take the Undo away
    edit(conn, moved, ip_address=ELSEWHERE)
    assert row(conn, moved)["previous_ip"] is None and row(conn, moved)["ip_auto_moved_at"] is None


def test_undo_endpoint(client, app_conn):
    home = add_household(app_conn, subnet=LAN)
    device = add_mac_device(app_conn, home)
    path = f"/api/ui/devices/{device}/undo-ip-move"
    assert client.post(path, headers=UI).status_code == 400  # nothing to undo
    for minute in (1, 2):
        ingest(app_conn, home, seen=[(NEW, ETH)], minutes=minute)
    [shown] = client.get("/api/ui/state").json()["devices"]
    assert (shown["previous_ip"], shown["ip_address"]) == (OLD, NEW) and shown["ip_auto_moved_at"]
    assert client.post(path).status_code == 403  # no UI header
    assert client.post(path, headers=UI).json() == {"ok": True}
    assert row(app_conn, device)["ip_address"] == OLD
    assert client.post("/api/ui/devices/999/undo-ip-move", headers=UI).status_code == 404


# ------------------------------------------ an Edit form that was open during a move

STALE = "This device changed while you were editing it. Close and reopen Edit to see the latest details."


@pytest.fixture
def editing(client, app_conn):
    """Edit was opened at the old address; while it was open the device was followed."""
    home = add_household(app_conn, subnet=LAN)
    device = add_mac_device(app_conn, home, check_type="tcp", check_target=f"{OLD}:22")
    [shown] = client.get("/api/ui/state").json()["devices"]
    names = ("name", "household_id", "role_mode", "ip_address", "mac_address", "check_type",
             "check_target")  # fmt: skip
    opened_at = row(app_conn, device)["updated_at"]
    form = {key: shown[key] for key in names} | {"expected_updated_at": opened_at}
    for minute in (1, 2):
        ingest(app_conn, home, seen=[(NEW, ETH)], minutes=minute)
    assert row(app_conn, device)["check_target"] == f"{NEW}:22"
    return {"device": device, "form": form, "path": f"/api/ui/devices/{device}"}


@pytest.mark.parametrize("typed", [{"ip_address": NEW}, {"name": "Renamed"}, {}])
def test_a_stale_edit_form_never_undoes_a_followed_move(client, app_conn, editing, typed):
    before = row(app_conn, editing["device"])
    answer = client.patch(editing["path"], headers=UI, json=editing["form"] | typed)
    assert answer.status_code == 409 and answer.json()["messages"] == [STALE]
    assert row(app_conn, editing["device"]) == before  # address, check, name, Undo: all as they were
    assert (before["ip_address"], before["check_target"], before["previous_ip"]) == (
        NEW, f"{NEW}:22", OLD)  # fmt: skip


def test_a_reopened_edit_form_saves(client, app_conn, editing):
    [shown] = client.get("/api/ui/state").json()["devices"]
    fresh = {"name": "Renamed", "ip_address": shown["ip_address"],
             "check_target": shown["check_target"], "expected_updated_at": shown["updated_at"]}  # fmt: skip
    assert client.patch(editing["path"], headers=UI, json=fresh).status_code == 200
    after = row(app_conn, editing["device"])
    assert (after["name"], after["ip_address"], after["check_target"]) == ("Renamed", NEW, f"{NEW}:22")


def test_a_caller_that_does_not_say_what_it_saw_still_saves(client, app_conn, editing):
    for body in ({"notes": "one"}, {"notes": "two", "expected_updated_at": None}):
        assert client.patch(editing["path"], headers=UI, json=body).status_code == 200
        assert row(app_conn, editing["device"])["notes"] == body["notes"]
    for wrong in ("", "yesterday", 5):  # said, but it is not what is stored: refused
        body = {"notes": "three", "expected_updated_at": wrong}
        assert client.patch(editing["path"], headers=UI, json=body).status_code == 409
    old_form = f"/devices/{editing['device']}"  # the plain form route keeps the same promise
    late = client.post(old_form, data={"notes": "three", "expected_updated_at": "yesterday"})
    assert late.status_code == 409 and row(app_conn, editing["device"])["notes"] == "two"


def test_a_background_refresh_leaves_an_open_edit_form_alone(conn, home, tmp_path):
    """Neither what was typed nor the version the form was opened at may change under it: a
    newer version next to old fields would let a stale save through."""
    device = add_mac_device(conn, home)
    then = dashboard.build_state(conn, NOW, mode="live", version="t")
    for minute in (1, 2):
        ingest(conn, home, seen=[(NEW, ETH)], minutes=minute)
    now = dashboard.build_state(conn, NOW, mode="live", version="t")
    stamps = [state["devices"][0]["updated_at"] for state in (then, now)]
    assert stamps[0] != stamps[1]
    shown = run_ui(tmp_path, then, f"""
const opened = drawer({device}, "overview", {{ edit: true }});
ui.data = {json.dumps(now)};
render();
const during = elements["#drawerBody"].innerHTML;
ui.drawer.edit = false; render();
const closed = elements["#drawerBody"].innerHTML;
print({{ opened, during, closed, again: drawer({device}, "overview", {{ edit: true }}) }});
""")
    field = 'name="expected_updated_at" value="{}"'
    assert shown["opened"].count(field.format(stamps[0])) == 1 and shown["during"] == shown["opened"]
    assert "Moved automatically from" in shown["closed"]
    assert field.format(stamps[1]) in shown["again"] and f'value="{NEW}"' in shown["again"]


@pytest.mark.parametrize("saved", [True, False])
def test_a_refused_edit_loads_the_latest_for_when_edit_is_reopened(tmp_path, saved):
    """Reopening Edit right after the refusal must not show the same stale details again."""
    code = app_js_between("  const FORMS = {", "  /** Live form helpers") + f"""
const log = [];
globalThis.ui = {{ drawer: {{ edit: true }} }};
globalThis.formValues = () => ({{ name: "x" }});
globalThis.submit = async (form, method, url, body, done, after) => {{
  log.push(`${{method}} ${{url}}`);
  if (!{json.dumps(saved)}) return null; // submit has shown the reason in the form
  after({{}});
  return {{ ok: true }};
}};
globalThis.refresh = async (quiet) => {{ log.push(`refresh ${{quiet}}`); }};
(async () => {{
  await FORMS["device-edit"]({{ dataset: {{ id: "7" }} }});
  process.stdout.write(JSON.stringify({{ log, open: ui.drawer.edit }}));
}})();
"""
    ran = run_node(tmp_path, "const closeModal = 0;\n" + code)
    patch = "PATCH /api/ui/devices/7"
    assert ran == ({"log": [patch], "open": False} if saved
                   else {"log": [patch, "refresh true"], "open": True})  # fmt: skip


# ------------------------------------------------------------------ alert patience


def raw_checks(conn, device_id):
    return [r["status"] for r in conn.execute(
        "SELECT status FROM health_checks WHERE device_id = ? ORDER BY id", (device_id,))]  # fmt: skip


def run_checks(conn, home, device_id, *answers):
    """Send each answer as its own report; the settled status and miss count after each."""
    start = len(raw_checks(conn, device_id))
    settled = []
    for minute, answer in enumerate(answers, start=start):
        ingest(conn, home, results=[(device_id, answer)], minutes=minute)
        settled.append((row(conn, device_id)["status"], row(conn, device_id)["consecutive_failures"]))
    return settled


def alerts(conn):
    return [i.title for i in services.load_attention(conn, NOW) if i.kind == "device_offline"]


def test_offline_only_after_three_misses_in_a_row(conn, home):
    device = add_mac_device(conn, home)
    assert run_checks(conn, home, device, "online") == [("online", 0)]
    assert run_checks(conn, home, device, "offline") == [("online", 1)]  # 1st: a blip
    assert raw_checks(conn, device) == ["online", "offline"]  # but the history says so
    assert run_checks(conn, home, device, "offline") == [("online", 2)]  # 2nd: still patient
    assert said(conn, "offline") == [] and alerts(conn) == []
    assert run_checks(conn, home, device, "offline") == [("offline", 3)]  # 3rd: an outage
    assert said(conn, "offline") == ["Media Server went offline."]
    assert alerts(conn) == ["Media Server is offline"]
    assert run_checks(conn, home, device, "offline") == [("offline", 4)]
    assert len(said(conn, "offline")) == 1  # said once
    assert run_checks(conn, home, device, "online") == [("online", 0)]  # one answer ends it
    assert said(conn, "online") == ["Media Server is back online."] and alerts(conn) == []
    assert raw_checks(conn, device) == ["online", *["offline"] * 4, "online"]  # nothing is lost


def test_an_answer_after_two_misses_starts_the_count_again(conn, home):
    device = add_mac_device(conn, home)
    assert run_checks(conn, home, device, "online", "offline", "offline", "online", "offline",
                      "offline") == [("online", 0), ("online", 1), ("online", 2), ("online", 0),
                                     ("online", 1), ("online", 2)]  # fmt: skip
    assert said(conn, "offline") == [] and said(conn, "online") == []


def test_a_device_never_seen_up_is_offline_after_three_misses(conn, home):
    device = add_mac_device(conn, home)
    assert run_checks(conn, home, device, "offline", "offline", "offline") == [
        ("unknown", 1), ("unknown", 2), ("offline", 3)]  # fmt: skip
    assert said(conn, "offline") == ["Media Server went offline."]


def test_degraded_is_an_answer_so_the_count_starts_again(conn, home):
    """Slow, but it answered: shown at once, and the misses before it no longer count."""
    device = add_mac_device(conn, home)
    assert run_checks(conn, home, device, "online", "offline", "offline", "degraded", "offline",
                      "offline") == [("online", 0), ("online", 1), ("online", 2), ("degraded", 0),
                                     ("degraded", 1), ("degraded", 2)]  # fmt: skip
    assert said(conn, "offline") == []
    assert run_checks(conn, home, device, "offline") == [("offline", 3)]  # three in a row
    # It ends an outage too, and the next single miss is not a new one.
    assert run_checks(conn, home, device, "degraded", "offline") == [("degraded", 0), ("degraded", 1)]
    assert said(conn, "online") == ["Media Server is back online."]


def test_misses_spread_between_slow_answers_never_make_an_outage(conn, home):
    device = add_mac_device(conn, home)
    settled = run_checks(conn, home, device, *(["degraded"] * 5 + ["offline"]) * 3)
    assert max(missed for _, missed in settled) == 1 and {s for s, _ in settled} == {"degraded"}
    assert said(conn, "offline") == [] and alerts(conn) == []
    assert raw_checks(conn, device).count("offline") == 3  # the misses are in the history


def test_a_check_that_could_not_run_does_not_make_an_outage_twice(conn, home):
    device = add_mac_device(conn, home)
    run_checks(conn, home, device, "offline", "offline", "offline")
    assert run_checks(conn, home, device, "unknown", "offline") == [("unknown", 3), ("offline", 4)]
    assert len(said(conn, "offline")) == 1


def test_patience_is_only_for_devices_that_alert(conn, home):
    device = add_mac_device(conn, home, role_mode="passive")
    assert run_checks(conn, home, device, "online", "offline") == [("online", 0), ("offline", 0)]
    assert said(conn, "offline") == []


def test_a_changed_check_starts_from_zero(conn, home):
    device = add_mac_device(conn, home)
    run_checks(conn, home, device, "online", "offline", "offline")
    edit(conn, device, notes="same check")
    assert row(conn, device)["consecutive_failures"] == 2
    edit(conn, device, check_target=ELSEWHERE)
    assert (row(conn, device)["status"], row(conn, device)["consecutive_failures"]) == ("unknown", 0)


# ----------------------------------------------- one outage, one alert, one deduction


def test_devices_behind_a_dead_switch_cost_one_alert_and_one_deduction(conn, home):
    switch = add_mac_device(conn, home, name="Switch")
    cameras = [add_mac_device(conn, home, name=f"Camera {n}", mac_address=None, ip_address=None,
                              check_target=f"192.168.50.{n}", parent_device_id=switch)
               for n in (61, 62, 63)]  # fmt: skip
    everyone = [switch, *cameras]
    ingest(conn, home, results=[(d, "online") for d in everyone])

    def down(ids):
        for minute in range(3):
            ingest(conn, home, results=[(d, "offline" if d in ids else "online") for d in everyone],
                   minutes=minute)  # fmt: skip
        return dashboard.build_state(conn, NOW, mode="live", version="t")

    state = down(everyone)
    [alert] = [a for a in state["attention"] if a["kind"] == "device_offline"]
    assert (alert["title"], alert["suppressed_count"]) == ("Switch is offline", 3)
    assert "3 connected devices behind it are also unreachable" in alert["detail"]
    assert state["summary"]["all"]["offline"] == 4  # the count of what is down stays honest
    lost = {d["key"]: d["points"] for d in state["summary"]["all"]["shield"]["deductions"]}

    state = down([switch])
    alone = {d["key"]: d["points"] for d in state["summary"]["all"]["shield"]["deductions"]}
    assert lost == alone  # the same outage, the same points
    state = down(cameras)
    assert sum(a["kind"] == "device_offline" for a in state["attention"]) == 3  # nothing upstream


def test_a_second_fault_past_an_answering_router_costs_points_of_its_own(conn, home):
    ont = add_mac_device(conn, home, name="ONT")
    router = add_mac_device(conn, home, name="Router", mac_address=None, ip_address=None,
                            check_target="192.168.50.1", parent_device_id=ont)  # fmt: skip
    nvr = add_mac_device(conn, home, name="NVR", mac_address=None, ip_address=None,
                         check_target="192.168.50.9", parent_device_id=router)  # fmt: skip

    def lost(router_says):
        for minute in range(3):
            ingest(conn, home, results=[(ont, "offline"), (router, router_says), (nvr, "offline")],
                   minutes=minute)  # fmt: skip
        state = dashboard.build_state(conn, NOW, mode="live", version="t")
        points = {d["key"]: d["points"] for d in state["summary"]["all"]["shield"]["deductions"]}
        return alerts(conn), points["offline"]

    two, both = lost("online")
    assert two == ["NVR is offline", "ONT is offline"]
    one, single = lost("offline")  # now the ONT explains everything behind it
    assert one == ["ONT is offline"] and both > single


# ---------------------------------------------------------------------- the page


@pytest.fixture
def state(conn, home):
    """A server with a labelled second MAC that DHCP moved, and two strangers at the gate."""
    device = add_mac_device(conn, home)
    services.add_identity(conn, device, IdentityIn(mac_address=DOCK, interface_label="<b>Dock"), NOW)
    for minute in (-3, -2):
        ingest(conn, home, results=[(device, "offline")], seen=[(NEW, ETH)], minutes=minute)
    ingest(conn, home, results=[(device, "offline")], minutes=0,
           seen=[(NEW, ETH), (ELSEWHERE, WIFI), ("192.168.50.77", PRIVATE)])  # fmt: skip
    return dashboard.build_state(conn, NOW, mode="live", version="t")


def drawn(tmp_path, state):
    return run_ui(tmp_path, state, """
const d = STATE.devices[0].id;
print({ gate: main("security"), panel: drawer(d, "overview"), adding: drawer(d, "overview", { macAdd: true }),
  edit: drawer(d, "overview", { edit: true }),
  links: STATE.discovered.map((x) => modal({ kind: "link", id: x.id })) });
""")  # fmt: skip


def test_the_page_shows_other_macs_the_undo_and_the_link_picker(tmp_path, state):
    page = drawn(tmp_path, state)
    assert page["gate"].count('data-action="link-device"') == 2
    panel = page["panel"]
    assert "Moved automatically from" in panel and 'data-action="undo-move"' in panel
    assert OLD in panel and "1 missed check so far" in panel
    others = panel.split("Other MAC addresses")[1].split("Security &amp; notes")[0]
    assert DOCK in others and ETH not in others  # the main one has its own box above
    assert "&lt;b&gt;Dock" in others and "<b>Dock" not in panel  # labels are text, never markup
    assert 'data-action="ask"' in others and 'data-action="identity-remove"' in others
    assert 'data-form="identity-add"' not in panel and 'data-form="identity-add"' in page["adding"]
    assert "The check target follows a new address." in page["edit"]
    by_mac = dict(zip([x["mac_address"] for x in state["discovered"]], page["links"], strict=True))
    for mac, box in by_mac.items():
        assert mac in box and 'data-form="link-device"' in box and "Media Server" in box
        assert ("private Wi-Fi address" in box) == (mac == PRIVATE)


def test_the_link_picker_offers_only_that_homes_devices(conn, tmp_path, home):
    add_mac_device(conn, home)
    away = add_household(conn, "Away", subnet="192.168.60.0/24")
    add_mac_device(conn, away, name="Far Device")
    empty = add_household(conn, "Empty", subnet="192.168.70.0/24")
    ingest(conn, home, seen=[(NEW, WIFI)])
    ingest(conn, empty, seen=[("192.168.70.5", DOCK)])
    page = drawn(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"))
    assert page["gate"].count('data-action="link-device"') == 1  # nothing to link to in Empty
    [box] = [box for box in page["links"] if WIFI in box]
    assert "Media Server" in box and "Far Device" not in box


def test_a_viewer_sees_masked_macs_and_no_controls(conn, tmp_path, state):
    viewer = dashboard.build_state(conn, NOW, mode="live", version="t", read_only=True)
    text = json.dumps(viewer)
    for mac in (ETH, WIFI, DOCK, PRIVATE):
        assert mac not in text and mac[9:] not in text
    [device] = viewer["devices"]
    assert device["previous_ip"] is None and device["ip_auto_moved_at"] is None
    assert all("id" not in identity for identity in device["identities"])
    page = run_ui(tmp_path, viewer, "print(main('security') + drawer(STATE.devices[0].id, 'overview'));")
    assert "Other MAC addresses" in page and "00:00:5e:••:••:••" in page
    assert not actions_in(page) & {"link-device", "mac-add", "identity-remove", "undo-move", "ask"}
    assert "Moved automatically" not in page and "data-form=" not in page


def test_the_brief_names_the_cause_not_every_device_behind_it(conn, tmp_path, home):
    switch = add_mac_device(conn, home, name="Switch")
    camera = add_mac_device(conn, home, name="Camera", mac_address=None, ip_address=None,
                            check_target=NEW, parent_device_id=switch)  # fmt: skip
    for minute in range(3):
        ingest(conn, home, results=[(switch, "offline"), (camera, "offline")], minutes=minute)
    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    brief = run_ui(tmp_path, state, "print(pulseBrief(scope(), STATE.households));")
    assert brief["headline"] == "Switch is offline" and "1 device behind it is" in brief["text"]
    assert brief["action"]["label"] == "Inspect Switch"


def test_link_action_leaves_nothing_open_behind_the_picker(tmp_path):
    """An armed question or an open menu behind the picker would hold back every refresh."""
    code = app_js_between("  const ACTIONS = {", "  function storeFile(") + """
const log = [];
const menu = { open: true, querySelector: () => ({ focus: () => log.push("summary focused") }) };
globalThis.disarm = () => { log.push("disarmed"); };
globalThis.openModal = (modal) => { log.push(modal); };
ACTIONS["link-device"]({ dataset: { id: "7" }, closest: () => menu });
ACTIONS["link-device"]({ dataset: { id: "8" }, closest: () => null });
process.stdout.write(JSON.stringify({ log, open: menu.open }));
"""
    ran = run_node(tmp_path, "const setTab = 0, closeDrawer = 0, closeModal = 0;\n" + code)
    assert ran == {"open": False, "log": ["disarmed", "summary focused", {"kind": "link", "id": 7},
                                          "disarmed", {"kind": "link", "id": 8}]}  # fmt: skip
