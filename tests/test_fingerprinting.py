"""#21: what devices tell about themselves. The evidence kept on tracked and waiting devices, the
Telnet advisory it feeds, the maker and origin labels, and how all of it is shown and redacted.

Everything is synthetic: documentation addresses, RFC 7042 MACs, or a maker's public prefix with
a made-up rest (00:00:0x)."""

from __future__ import annotations

import io
import json
import re

import pytest

from home_pulse import dashboard, oui, services
from home_pulse.db import iso
from home_pulse.models import DiscoveredLinkIn, IdentityIn, LifecycleIn, ProbeNeighbour, ProbeReport

from .conftest import NOW, add_device, add_household
from .test_read_only import WRITE_ACTIONS, actions_in, render_everything, run_ui

IP, MAC, WIFI = "192.0.2.20", "00:00:5e:00:53:20", "00:00:5e:00:53:21"
MXCHIP, TP_LINK = "88:a6:8d:00:00:01", "d4:d6:df:00:00:02"
CAST = "Google Cast · BRAVIA VU2"
EVIDENCE = ("service_hints", "mdns_hints", "banner_hints")


def seen(conn, home, *sightings, now=NOW):
    """One probe report listing these neighbours, each (ip, mac, fields)."""
    household = conn.execute("SELECT * FROM households WHERE id = ?", (home,)).fetchone()
    services.ingest_report(conn, household, ProbeReport(probe_version="0.5.0", discovered=[
        ProbeNeighbour(ip_address=ip, mac_address=mac, **fields) for ip, mac, fields in sightings
    ]), now)  # fmt: skip


def evidence(conn, device_id):
    row = services.get_row(conn, "devices", device_id)
    return tuple(row[key] for key in EVIDENCE)


def waiting(conn, mac=MAC):
    return conn.execute("SELECT * FROM discovered_devices WHERE mac_address = ?", (mac,)).fetchone()


@pytest.fixture
def home(conn):
    return add_household(conn)


@pytest.fixture
def tracked(conn, home):
    return add_device(conn, home, name="Hall TV", ip_address=IP, mac_address=MAC, check_type="none",
                      check_target=None, role_mode="passive")  # fmt: skip


def state(conn, **options):
    return dashboard.build_state(conn, NOW, mode="live", version="t", **options)


# ------------------------------------------------------------------ the probe's report


def test_an_old_probes_neighbour_is_still_complete():
    old = ProbeNeighbour(ip_address=IP, mac_address=MAC, vendor_hint="Acme", service_hints="SSH")
    assert old.mdns_hints is None and old.telnet_closed is False


def test_mdns_hints_are_cleaned_and_bounded():
    assert ProbeNeighbour(ip_address=IP, mdns_hints="  Air\x00Play \x1b").mdns_hints == "AirPlay"
    assert ProbeNeighbour(ip_address=IP, mdns_hints="\x07 ").mdns_hints is None
    report = ProbeReport(discovered=[{"ip_address": IP, "mdns_hints": "x" * 161},
                                     {"ip_address": "192.0.2.21", "mdns_hints": "x" * 160}])  # fmt: skip
    assert [n.ip_address for n in report.discovered] == ["192.0.2.21"]  # the bad one is left out


# ------------------------------------------------------------- evidence on tracked devices


def test_a_tracked_device_learns_what_it_says_about_itself(conn, home, tracked):
    edited = services.get_row(conn, "devices", tracked)["updated_at"]
    seen(conn, home, (IP, MAC, {"service_hints": "Google Cast", "mdns_hints": CAST,
                                "vendor_hint": "Sony · BRAVIA Setup"}))  # fmt: skip
    assert evidence(conn, tracked) == ("Google Cast", CAST, "BRAVIA Setup")
    assert services.get_row(conn, "devices", tracked)["updated_at"] == edited  # not an edit
    assert waiting(conn) is None


def test_a_quiet_round_wipes_nothing_and_news_is_added(conn, home, tracked):
    seen(conn, home, (IP, MAC, {"service_hints": "SSH", "mdns_hints": CAST, "vendor_hint": "Old"}))
    seen(conn, home, (IP, MAC, {}))  # an old probe, or a round in which nothing answered
    assert evidence(conn, tracked) == ("SSH", CAST, "Old")
    seen(conn, home, (IP, MAC, {"service_hints": "AirPlay", "mdns_hints": "AirPlay · Mac14,2",
                                "vendor_hint": "New page"}))  # fmt: skip
    assert evidence(conn, tracked) == ("AirPlay, SSH", f"{CAST}; AirPlay · Mac14,2", "New page")


@pytest.mark.parametrize("hint", ["Sony", oui.RANDOMISED_HINT])
def test_a_bare_makers_name_is_not_a_page_title(conn, home, tracked, hint):
    seen(conn, home, (IP, MAC, {"vendor_hint": hint}))
    assert evidence(conn, tracked) == (None, None, None)


def test_evidence_also_arrives_by_a_second_mac(conn, home, tracked):
    services.add_identity(conn, tracked, IdentityIn(mac_address=WIFI), NOW)
    seen(conn, home, (IP, MAC, {"service_hints": "SSH"}),
         ("192.0.2.33", WIFI, {"service_hints": "SMB", "mdns_hints": "AirPlay"}))  # fmt: skip
    assert evidence(conn, tracked) == ("SSH, SMB", "AirPlay", None)


def test_a_device_matched_only_by_ip_learns_nothing(conn, home):
    typed = add_device(conn, home, name="Typed in", ip_address=IP, check_type="none",
                       check_target=None)  # fmt: skip
    seen(conn, home, (IP, WIFI, {"service_hints": "Telnet", "mdns_hints": CAST}))
    assert evidence(conn, typed) == (None, None, None)  # it may be someone else's lease


def test_a_mac_at_several_addresses_speaks_only_for_the_saved_one(conn, home, tracked):
    """A Wi-Fi extender answers for its clients: their open ports are not the extender's."""
    seen(conn, home, ("192.0.2.40", MAC, {"service_hints": "Telnet", "mdns_hints": CAST}),
         (IP, MAC, {"service_hints": "SSH"}))  # fmt: skip
    assert evidence(conn, tracked) == ("SSH", None, None)


def test_replacing_the_mac_forgets_what_the_old_hardware_said(conn, home, tracked):
    seen(conn, home, (IP, MAC, {"service_hints": "Telnet", "mdns_hints": CAST}))
    row = services.get_row(conn, "devices", tracked)
    services.save_device(conn, services.device_input(row, {"name": "Renamed"}), NOW, tracked)
    assert evidence(conn, tracked) == ("Telnet", CAST, None)  # any other edit keeps it
    services.save_device(conn, services.device_input(row, {"mac_address": WIFI}), NOW, tracked)
    assert evidence(conn, tracked) == (None, None, None)


# ------------------------------------------------------- from the gate to a tracked device


def test_promoting_carries_the_evidence_over(conn, home):
    seen(conn, home, (IP, MAC, {"service_hints": "Google Cast, Telnet", "mdns_hints": CAST,
                                "vendor_hint": "BRAVIA Setup"}))  # fmt: skip
    row = waiting(conn)
    assert (row["service_hints"], row["mdns_hints"]) == ("Google Cast, Telnet", CAST)
    assert "BRAVIA VU2" in row["deduced_label"]
    device = services.promote_discovered(conn, row["id"], NOW)
    assert evidence(conn, device) == ("Google Cast, Telnet", CAST, "BRAVIA Setup")


def test_promoting_into_a_device_added_by_hand_only_adds(conn, home):
    seen(conn, home, (IP, MAC, {"service_hints": "SSH", "vendor_hint": "Page"}))
    typed = add_device(conn, home, name="Typed in", ip_address=IP, check_type="none",
                       check_target=None)  # fmt: skip
    conn.execute("UPDATE devices SET service_hints = 'RTSP', mdns_hints = ?", (CAST,))
    assert services.promote_discovered(conn, waiting(conn)["id"], NOW) == typed
    assert evidence(conn, typed) == ("RTSP, SSH", CAST, "Page")


def test_linking_merges_and_never_wipes(conn, home, tracked):
    seen(conn, home, (IP, MAC, {"service_hints": "SSH", "mdns_hints": CAST, "vendor_hint": "Page"}),
         ("192.0.2.33", WIFI, {"service_hints": "SMB"}))  # fmt: skip
    services.link_discovered(conn, waiting(conn, WIFI)["id"], DiscoveredLinkIn(device_id=tracked), NOW)
    assert evidence(conn, tracked) == ("SSH, SMB", CAST, "Page")


def test_an_announced_name_refreshes_the_guess_at_the_gate(conn, home):
    seen(conn, home, (IP, MAC, {}))
    assert waiting(conn)["deduced_label"] == "Unidentified network device"
    seen(conn, home, (IP, MAC, {"mdns_hints": "IPP Printer · Brother DCP-L2540DW series"}))
    row = waiting(conn)
    assert row["deduced_label"] == "Brother DCP-L2540DW series printer"
    seen(conn, home, (IP, MAC, {}))
    assert tuple(waiting(conn))[:-1] == tuple(row)[:-1]  # a quiet round changes nothing


def test_a_slow_model_does_not_overwrite_newer_mdns_evidence(conn, home):
    seen(conn, home, (IP, MAC, {}))
    asked = dict(waiting(conn))
    seen(conn, home, (IP, MAC, {"mdns_hints": CAST}))
    guess = services.guess_for(MAC, asked) | {"label": "Stale answer", "source": "gemma4"}
    assert services.save_deduction(conn, asked["id"], guess, NOW, expected=asked) is False


# ----------------------------------------------------------------------- Telnet


@pytest.mark.parametrize(
    ("hints", "is_open"),
    [("Telnet", True), ("SSH, Telnet", True), (" Telnet ,SSH", True), ("SSH", False),
     ("NoTelnet", False), ("Telnet proxy", False), ("", False), (None, False)],
)  # fmt: skip
def test_has_telnet_open_reads_whole_labels(hints, is_open):
    assert services.has_telnet_open(hints) is is_open


def telnet_items(conn):
    return [a for a in services.load_attention(conn, NOW) if a.kind == "telnet_open"]


def shield(conn):
    found = state(conn)["summary"]["all"]["shield"]
    return found["score"], {d["key"]: d for d in found["deductions"]}


def test_open_telnet_warns_costs_points_once_and_clears_on_proof(conn, home, tracked):
    seen(conn, home)  # the home's first report: from here on only Telnet moves the score
    base, lost = shield(conn)
    assert telnet_items(conn) == [] and "telnet_open" not in lost
    for _ in range(2):
        seen(conn, home, (IP, MAC, {"service_hints": "SSH, Telnet"}))
    [item] = telnet_items(conn)
    assert (item.tone, item.title, item.device_id) == ("warn", "Telnet is open on Hall TV", tracked)
    assert item.detail == (
        "Unencrypted Telnet (port 23) is open on Hall TV. Anyone on the network could try to log "
        "in without encryption. Turn Telnet off in the device's settings page.")
    score, lost = shield(conn)
    assert lost["telnet_open"] == {
        "key": "telnet_open", "group": "risk", "count": 1, "points": 4,
        "label": "1 device has unencrypted Telnet open"}  # fmt: skip
    assert score == base - 4 and "security_warn" not in lost
    # silence, or other ports from a probe that does not say, is no proof that it is fixed
    seen(conn, home, (IP, MAC, {}))
    seen(conn, home, (IP, MAC, {"service_hints": "SSH"}))
    assert telnet_items(conn)
    seen(conn, home, (IP, MAC, {"service_hints": "SSH", "telnet_closed": True}))
    assert telnet_items(conn) == [] and evidence(conn, tracked)[0] == "SSH"
    assert shield(conn)[0] == base


def test_telnet_as_the_only_service_can_clear_too(conn, home, tracked):
    seen(conn, home, (IP, MAC, {"service_hints": "Telnet"}))
    seen(conn, home, (IP, MAC, {"telnet_closed": True}))
    assert evidence(conn, tracked) == (None, None, None) and telnet_items(conn) == []


def test_telnet_open_on_one_connection_outweighs_closed_on_the_other(conn, home, tracked):
    services.add_identity(conn, tracked, IdentityIn(mac_address=WIFI), NOW)
    for order in (1, -1):
        seen(conn, home, *[(IP, MAC, {"service_hints": "Telnet"}),
                           ("192.0.2.33", WIFI, {"telnet_closed": True})][::order])  # fmt: skip
        assert services.has_telnet_open(evidence(conn, tracked)[0])


def test_telnet_points_are_capped_and_archived_devices_do_not_count(conn, home):
    for n in range(5):
        add_device(conn, home, name=f"Box {n}", mac_address=f"00:00:5e:00:53:3{n}")
    conn.execute("UPDATE devices SET service_hints = 'Telnet'")
    assert shield(conn)[1]["telnet_open"]["points"] == 12
    services.set_archived(conn, 1, True, NOW)
    assert len(telnet_items(conn)) == shield(conn)[1]["telnet_open"]["count"] == 4


def test_telnet_at_the_gate_is_marked_but_is_not_a_tracked_devices_problem(conn, home):
    seen(conn, home, (IP, MAC, {"service_hints": "Telnet"}))
    [row] = state(conn)["discovered"]
    assert row["telnet_open"] is True and telnet_items(conn) == []
    assert "telnet_open" not in shield(conn)[1]  # it already costs points as an unknown device
    seen(conn, home, (IP, MAC, {"telnet_closed": True}))
    assert state(conn)["discovered"][0]["telnet_open"] is False


# ----------------------------------------------------------------- makers and origin


def test_state_says_who_made_the_network_part(conn, home):
    add_device(conn, home, name="AC", vendor="Coolwind", mac_address=MXCHIP)
    add_device(conn, home, name="Mac", vendor="apple")  # no MAC: a maker typed in by hand
    add_device(conn, home, name="Fan", vendor="Northwind")
    seen(conn, home, (IP, TP_LINK, {}), ("192.0.2.21", "da:a1:19:00:00:07", {}))
    for options in ({}, {"read_only": True}):
        data = state(conn, **options)
        found = {d["name"]: (d["vendor_maker"], d["vendor_origin"], d["vendor_role"])
                 for d in data["devices"]}  # fmt: skip
        assert found == {"AC": ("Shanghai MXCHIP", "China", "module_maker"),
                         "Mac": ("Apple", "United States", "brand"),
                         "Fan": (None, None, None)}  # fmt: skip
        assert {x["ip_address"]: x["vendor_maker"] for x in data["discovered"]} == {
            IP: "TP-Link", "192.0.2.21": None}  # fmt: skip


# ----------------------------------------------------------------------- redaction


def test_debug_snapshots_redact_what_a_device_says(conn, home, tracked):
    conn.execute("UPDATE devices SET serial_number = 'SYN-4242', service_hints = 'SSH, Telnet', "
                 "mdns_hints = ?, banner_hints = ? WHERE id = ?",
                 (f"Google Cast · TV{MAC.replace(':', '')} | SYN-4242",
                  f"Login {MAC} at 192.0.2.88", tracked))  # fmt: skip
    text = services.build_device_debug_snapshot(conn, tracked, NOW)["markdown"]
    assert ("- Says about itself: web page Login 00:00:5e:••:••:•• at [ip] · mDNS Google Cast · "
            "TV[mac] \\| [redacted] · UPnP — · TLS certificate — · open services SSH, "
            "Telnet") in text  # fmt: skip
    everything = text + services.build_household_debug_snapshot(conn, home, NOW)["markdown"]
    for secret in ("SYN-4242", MAC, MAC.replace(":", ""), "192.0.2.88"):
        assert secret not in everything, secret


PRINTER, PRINTER_NAME = "30:05:5c:12:34:56", "BRN30055C123456"  # its whole MAC, glued to letters
ESP, ESP_NAME = "24:0a:c4:ab:cd:ef", "ESP_ABCDEF"  # half of its MAC; the masked one shows the rest


def assert_no_mac_can_be_read(text):
    digits = re.sub(r"[^0-9a-z]", "", text.lower())
    for half in ("123456", "abcdef"):
        assert half not in digits, half


@pytest.fixture
def named_after_macs(conn, home):
    """Devices whose own names hold their MAC address: two tracked in one home (the second by
    its other MAC, on the first), the same two at the gate of another home, with history."""
    printer = add_device(conn, home, name=PRINTER_NAME, ip_address=IP, mac_address=PRINTER)
    sensor = add_device(conn, home, name=ESP_NAME, ip_address="192.0.2.21", mac_address=MAC,
                        parent_device_id=printer, vendor=f"Maker of {ESP_NAME}",
                        security_level="warn", security_note=f"Label says {ESP_NAME}")  # fmt: skip
    services.add_identity(conn, sensor, IdentityIn(mac_address=ESP, interface_label=ESP_NAME), NOW)
    services.save_lifecycle(conn, LifecycleIn(
        household_id=home, device_id=sensor, item_type="warranty", title=f"{ESP_NAME} warranty",
        expiry_date=str(NOW.date())), NOW)  # fmt: skip
    seen(conn, home, (IP, PRINTER, {"service_hints": "Telnet"}),
         ("192.0.2.21", ESP, {"service_hints": "Telnet", "mdns_hints": f"HomeKit · {ESP_NAME}"}))  # fmt: skip
    conn.execute("UPDATE devices SET status = 'offline'")
    for device, name, mac in ((printer, PRINTER_NAME, PRINTER), (sensor, ESP_NAME, MAC)):
        services.record_event(conn, home, "ip_changed", f"{name} moved from 192.0.2.77 to {IP}",
                              iso(NOW), device_id=device, mac_address=mac, hostname=name)  # fmt: skip
    gate = add_household(conn, name="Second Home", subnet="192.0.2.0/24")
    seen(conn, gate, (IP, PRINTER, {"hostname": PRINTER_NAME, "vendor_hint": f"{PRINTER_NAME} page"}),
         ("192.0.2.21", ESP, {"hostname": ESP_NAME, "vendor_hint": "Status at 192.0.2.88"}))  # fmt: skip
    for row in conn.execute("SELECT id FROM discovered_devices").fetchall():
        services.act_on_discovered(conn, row["id"], "quarantine", NOW)
    return {"home": home, "gate": gate, "printer": printer, "sensor": sensor}


def test_a_viewer_cannot_read_a_mac_from_a_name(conn, named_after_macs):
    full = state(conn)
    assert PRINTER_NAME in str(full) and ESP_NAME in str(full)  # the owner sees the real names
    viewer = state(conn, read_only=True)
    assert_no_mac_can_be_read(json.dumps(viewer, ensure_ascii=False))
    assert [d["name"] for d in viewer["devices"]] == ["BRN[mac]", "ESP_[mac]"]
    assert [d["mac_address"] for d in viewer["devices"]] == ["30:05:5c:••:••:••", "00:00:5e:••:••:••"]
    gate = {x["ip_address"]: (x["hostname"], x["vendor_hint"]) for x in viewer["discovered"]}
    assert gate == {IP: ("BRN[mac]", "Brother · BRN[mac] page"),
                    "192.0.2.21": ("ESP_[mac]", "Espressif · Status at [ip]")}  # fmt: skip
    assert "192.0.2.88" not in json.dumps(viewer)  # a page title loses its address ...
    summaries = {e["summary"] for e in viewer["events"]}  # ... and an event keeps it, as before
    assert {f"BRN[mac] moved from 192.0.2.77 to {IP}", f"ESP_[mac] moved from 192.0.2.77 to {IP}",
            f"New device joined: BRN[mac] ({IP}).", "New device joined: ESP_[mac] (192.0.2.21).",
            "Flagged as suspicious: ESP_[mac] (24:0a:c4:••:••:••)."} <= summaries  # fmt: skip
    assert {e["hostname"] for e in viewer["events"]} == {"BRN[mac]", "ESP_[mac]"}
    assert {e["device_name"] for e in viewer["events"]} == {"BRN[mac]", "ESP_[mac]", None}
    titles = {a["title"] for a in viewer["attention"]}
    assert {"Telnet is open on BRN[mac]", "Telnet is open on ESP_[mac]", "BRN[mac] is offline",
            "ESP_[mac] warranty"} <= titles  # fmt: skip
    assert any(a["detail"].startswith("Unencrypted Telnet (port 23) is open on BRN[mac].")
               for a in viewer["attention"])  # fmt: skip


def test_debug_snapshots_do_not_spell_out_a_mac_in_a_name(conn, named_after_macs):
    ids = named_after_macs
    printer, sensor = (services.build_device_debug_snapshot(conn, ids[key], NOW)["markdown"]
                       for key in ("printer", "sensor"))  # fmt: skip
    homes = [services.build_household_debug_snapshot(conn, ids[key], NOW)["markdown"]
             for key in ("home", "gate")]  # fmt: skip
    for text in (printer, sensor, *homes):
        assert_no_mac_can_be_read(text)
        assert "[mac]" in text
    assert "# Home Pulse debug snapshot: BRN[mac]\n" in printer and "- Name: BRN[mac]\n" in printer
    assert "Connected to: BRN[mac]" in sensor and "mDNS HomeKit · ESP_[mac]" in sensor
    assert "| ESP_[mac] | " in homes[0] and f"BRN[mac] moved from 192.0.2.77 to {IP}" in homes[0]


@pytest.mark.parametrize("name", ["ESP_ABCDEF", "esp-ab-cd-ef", "Lamp ab:cd:ef", "x240ac4abcdefx",
                                  "240AC4-ABCDEF", "24:0A:C4:AB:CD:EF", "24-0a-c4_ab-cd-ef"])  # fmt: skip
def test_a_name_loses_its_mac_however_it_is_written(conn, home, name):
    device = add_device(conn, home, name=name, mac_address=ESP)
    assert_no_mac_can_be_read(json.dumps(state(conn, read_only=True)))
    assert_no_mac_can_be_read(services.build_device_debug_snapshot(conn, device, NOW)["markdown"])


def test_a_name_is_still_safe_after_the_mac_was_replaced(conn, home):
    """The history still shows the old MAC's first half, and the name its second half."""
    device = add_device(conn, home, name=ESP_NAME, mac_address=ESP)
    services.record_event(conn, home, "offline", f"{ESP_NAME} went offline.", iso(NOW),
                          device_id=device, mac_address=ESP)  # fmt: skip
    row = services.get_row(conn, "devices", device)
    services.save_device(conn, services.device_input(row, {"mac_address": MAC}), NOW, device)
    assert state(conn, read_only=True)["devices"][0]["name"] == "ESP_[mac]"
    for text in (services.build_device_debug_snapshot(conn, device, NOW)["markdown"],
                 services.build_household_debug_snapshot(conn, home, NOW)["markdown"]):  # fmt: skip
        assert_no_mac_can_be_read(text)


def test_ordinary_names_and_addresses_stay_as_they_are(conn, home):
    device = add_device(conn, home, name="Café TV 2026-12-22 (10.10.10.10)", mac_address=ESP)
    services.record_event(conn, home, "ip_changed", "Café TV moved from 10.10.10.10 to 10.10.10.11",
                          iso(NOW), device_id=device, mac_address=ESP)  # fmt: skip
    viewer = state(conn, read_only=True)
    assert viewer["devices"][0]["name"] == "Café TV 2026-12-22 (10.10.10.10)"
    assert viewer["events"][0]["summary"] == "Café TV moved from 10.10.10.10 to 10.10.10.11"


@pytest.mark.parametrize(
    ("mac", "check_type", "target", "shown"),
    [
        (PRINTER, "ping", "BRN30055C123456.local", "BRN[mac].local"),
        (ESP, "ping", "ESP-ABCDEF.local", "ESP-[mac].local"),
        (ESP, "tcp", "ESP-ABCDEF.local:8883", "ESP-[mac].local:8883"),
        (ESP, "http", "http://24-0a-c4-ab-cd-ef.local", "http://24:0a:c4:••:••:••.local"),
        (ESP, "http", "http://ESP-ABCDEF.local:8080/status?key=1", "http://ESP-[mac].local:8080"),
        # an address, its port and a date-like name are not a MAC address: they stay exact
        (ESP, "tcp", "10.10.10.10:8080", "10.10.10.10:8080"),
        (ESP, "ping", "192.0.2.88", "192.0.2.88"),
        (ESP, "http", "http://192.0.2.88:8080/status", "http://192.0.2.88:8080"),  # never a path
        (ESP, "ping", "cam-20261222-101112.local", "cam-20261222-101112.local"),
    ],
)  # fmt: skip
@pytest.mark.parametrize("known_as", ["main", "second", "old"])
def test_a_check_target_loses_only_the_devices_own_mac(conn, home, mac, check_type, target, shown,
                                                       known_as):  # fmt: skip
    device = add_device(conn, home, name="Box", mac_address=mac if known_as == "main" else MAC,
                        check_type=check_type, check_target=target)  # fmt: skip
    if known_as == "second":
        services.add_identity(conn, device, IdentityIn(mac_address=mac), NOW)
    elif known_as == "old":
        services.record_event(conn, home, "offline", "Box went offline.", iso(NOW),
                              device_id=device, mac_address=mac)  # fmt: skip
    assert state(conn)["devices"][0]["check_target"] == target  # the owner sees it as saved
    assert state(conn, read_only=True)["devices"][0]["check_target"] == shown
    text = services.build_device_debug_snapshot(conn, device, NOW)["markdown"]
    assert f"- Health check: {check_type} {shown}\n" in text


def test_a_viewer_sees_file_names_without_the_devices_mac(conn, home, tmp_path):
    sensor = add_device(conn, home, name="Sensor", mac_address=ESP)
    printer = add_device(conn, home, name="Printer", mac_address=PRINTER)
    warranty = services.save_lifecycle(conn, LifecycleIn(
        household_id=home, device_id=printer, item_type="warranty", title="Printer warranty",
        expiry_date="2027-06-01"), NOW)  # fmt: skip
    files = [("Config_ESP_ABCDEF.dmp", "Config_ESP_[mac].dmp", sensor, None),
             ("backup-20261222-101112.zip", "backup-20261222-101112.zip", sensor, None),
             # on the renewal only: the device is the renewal's
             ("BRN30055C123456 bill.pdf", "BRN[mac] bill.pdf", None, warranty)]  # fmt: skip
    for name, _, device, item in files:
        services.store_attachment(
            conn, tmp_path / "uploads", io.BytesIO(b"synthetic"), household_id=home,
            device_id=device, lifecycle_item_id=item, kind="other", original_filename=name,
            content_type=None, now=NOW,
        )  # fmt: skip

    def names(rows):
        return {file["original_filename"] for file in rows}

    assert names(state(conn)["attachments"]) == {name for name, *_ in files}
    viewer = state(conn, read_only=True)
    assert names(viewer["attachments"]) == {shown for _, shown, *_ in files}
    assert names(viewer["devices"][1]["attachments"]) == {files[0][1], files[1][1]}
    assert names(viewer["renewals"][0]["attachments"]) == {files[2][1]}
    assert_no_mac_can_be_read(json.dumps(viewer).replace("101112", ""))


def test_a_device_that_said_nothing_gets_dashes(conn, tracked):
    text = services.build_device_debug_snapshot(conn, tracked, NOW)["markdown"]
    assert ("- Says about itself: web page — · mDNS — · UPnP — · TLS certificate — · "
            "open services —") in text  # fmt: skip


# ------------------------------------------------------------------------------ UI


@pytest.fixture
def shown(conn, home):
    """A camera with Telnet open and every kind of evidence, an unknown module with Telnet at the
    gate, and a flagged one."""
    conn.execute("UPDATE households SET last_seen_at = ?", (iso(NOW),))
    camera = add_device(conn, home, name="Gate Camera", ip_address=IP, mac_address=TP_LINK,
                        admin_url="http://192.0.2.20/", security_level="ok")  # fmt: skip
    quiet = add_device(conn, home, name="Quiet Box", mac_address=MAC)
    seen(conn, home, (IP, TP_LINK, {
        "service_hints": "RTSP, Telnet", "vendor_hint": "TP-Link · <b>Cam</b>",
        "mdns_hints": f"{CAST}; AirPlay"}),
        ("192.0.2.30", MXCHIP, {"service_hints": "Telnet", "vendor_hint": "Shanghai MXCHIP · Setup",
                                "mdns_hints": "HomeKit · Lamp 9"}),
        ("192.0.2.31", "88:a6:8d:00:00:03", {"service_hints": "Telnet"}))  # fmt: skip
    conn.execute("UPDATE discovered_devices SET state = 'quarantined' WHERE ip_address = '192.0.2.31'")
    return camera, quiet


def test_telnet_shows_everywhere_it_should(conn, shown, tmp_path):
    camera, quiet = shown
    page = render_everything(tmp_path, state(conn))
    overview, security = page["tabs"]["overview"], page["tabs"]["security"]
    assert "Telnet is open on Gate Camera" in overview  # the brief and Needs attention
    assert "Unencrypted Telnet (port 23) is open on Gate Camera." in overview
    assert "1 device has unencrypted Telnet open" in overview
    assert page["tabs"]["devices"].count("Telnet open</span>") == 1
    assert "Telnet (port 23) is open. Anyone on the network" in security
    assert security.count("Telnet open</span>") == 2  # the waiting and the flagged one
    drawers = run_ui(tmp_path, state(conn), f"print([drawer({camera}, 'overview'), drawer({quiet}, 'overview')])")
    assert "Telnet (port 23) is open</div>" in drawers[0] and "Open settings" in drawers[0]
    assert "Telnet" not in drawers[1] and "What it says about itself" not in drawers[1]
    conn.execute("UPDATE devices SET service_hints = 'RTSP'")
    conn.execute("UPDATE discovered_devices SET service_hints = NULL")
    calm = render_everything(tmp_path, state(conn))
    assert "Telnet" not in "".join([*calm["tabs"].values(), *calm["drawer"]]).replace(
        "open Telnet, firmware", "")  # only the Shield Score's own explanation names it


def test_the_inspector_shows_the_evidence_escaped(conn, shown, tmp_path):
    drawer = run_ui(tmp_path, state(conn), f"print(drawer({shown[0]}, 'overview'))")
    assert "What it says about itself" in drawer
    assert "TP-Link" in drawer and "BRAVIA VU2 (Google Cast), AirPlay" in drawer
    assert "RTSP, Telnet" in drawer
    assert "&lt;b&gt;Cam&lt;/b&gt;" in drawer and "<b>Cam</b>" not in drawer


def test_vendors_and_origin_lists_each_maker_once(conn, shown, tmp_path):
    security = render_everything(tmp_path, state(conn))["tabs"]["security"]
    panel = security[security.index("Vendors &amp; origin"):]
    panel = panel[:panel.index("panel-foot") + 200]
    assert "2 makers" in panel
    assert panel.index("Shanghai MXCHIP") < panel.index("TP-Link")  # the most common first
    assert "China · Wi-Fi module maker — product brand may differ" in panel
    assert "2 devices" in panel and "1 device has no known maker" in panel
    gate = security[:security.index("Vendors &amp; origin")]
    assert gate.count("Maker: Shanghai MXCHIP · China · Wi-Fi module maker — product brand may differ") == 2
    assert "88:a6:8d:00:00:01 · Setup" in gate  # the maker is not said twice in the clues
    assert "Announces: Lamp 9 (HomeKit)" in gate


def test_a_home_with_no_known_maker_says_so(conn, home, tmp_path):
    security = render_everything(tmp_path, state(conn))["tabs"]["security"]
    assert "0 makers" in security and "No maker is known yet." in security


def test_many_makers_fold_away(conn, home, tmp_path):
    prefixes = {}
    for prefix, vendor in oui.OUI_VENDORS.items():
        if len(prefix) == 8:
            prefixes.setdefault(vendor, prefix)
    for n, prefix in enumerate(list(prefixes.values())[:9]):
        add_device(conn, home, name=f"Box {n}", mac_address=f"{prefix}:00:00:0{n}")
    security = render_everything(tmp_path, state(conn))["tabs"]["security"]
    assert "9 makers" in security and "4 more makers" in security


def test_a_viewer_sees_the_warning_and_the_makers_but_no_controls(conn, shown, tmp_path):
    page = render_everything(tmp_path, state(conn, read_only=True))
    everything = "".join([*page["tabs"].values(), *page["drawer"]])
    assert "Telnet is open on Gate Camera" in everything and "Vendors &amp; origin" in everything
    assert "Telnet (port 23) is open</div>" in everything
    assert "Open settings" not in everything and "http://192.0.2.20/" not in everything
    assert not actions_in(everything) & WRITE_ACTIONS
    for mac in (TP_LINK, MXCHIP, MAC):
        assert mac not in everything, mac
