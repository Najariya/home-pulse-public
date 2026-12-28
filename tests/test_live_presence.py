"""Dynamic live presence (#36): is a device there now and how do we know, MAC addresses that are
never bound without Naveen, the probe that says which machine it is, and old private addresses that
stop nagging at the gate. Synthetic data only: made-up MACs on a made-up LAN.

"Finding n" is a finding of the first review of this change (PR #37)."""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from home_pulse import dashboard, db, guardian, probe, services
from home_pulse.app import Settings
from home_pulse.db import iso
from home_pulse.models import (
    DiscoveredLinkIn,
    ProbeDnsSummary,
    ProbeNeighbour,
    ProbeReport,
    ProbeResult,
)

from .conftest import NOW, add_device, add_household
from .test_probe import FakeHub
from .test_read_only import actions_in, make_client, run_ui
from .test_traffic_dns import AdGuard, lookup

STATIC = Path(__file__).parents[1] / "src/home_pulse/static"
LAN = "192.168.50.0/24"
TV_IP, OTHER_IP, OLD_IP, NEW_IP = (f"192.168.50.{n}" for n in (20, 21, 62, 54))
MAC, MAC_2, PROBE_MAC = "00:11:22:33:44:20", "00:11:22:33:44:21", "00:11:22:33:44:54"
PRIVATE, PRIVATE_2 = "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:02"
PRESENCE = ("presence_state", "presence_source", "presence_label")


@pytest.fixture
def home(conn) -> int:
    return add_household(conn, subnet=LAN)


def ingest(conn, home, results=(), seen=(), *, at=NOW, dns=None, host=None):
    """One probe report. ``results``: (device, status[, ms]); ``seen``: (ip, mac)."""
    house = services.get_row(conn, "households", home)
    return services.ingest_report(conn, house, ProbeReport(
        probe_version="test", dns=dns, probe_host=host,
        results=[ProbeResult(device_id=r[0], status=r[1], latency_ms=r[2] if r[2:] else None)
                 for r in results],
        discovered=[ProbeNeighbour(ip_address=ip, mac_address=mac) for ip, mac in seen],
    ), at)  # fmt: skip


def passive(conn, home, name="TV", ip=TV_IP, **fields) -> int:
    return add_device(conn, home, name=name, role_mode="passive", check_type="none",
                      check_target=None, ip_address=ip, **fields)  # fmt: skip


def pinged(conn, home, name="TV", ip=TV_IP, **fields) -> int:
    return add_device(conn, home, name=name, **{"ip_address": ip, "check_target": ip, **fields})


def device(conn, device_id) -> dict:
    return dict(services.get_row(conn, "devices", device_id))


def last_seen(conn, device_id, **ago) -> None:
    conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?",
                 (iso(NOW - timedelta(**ago)), device_id))  # fmt: skip


def presence(conn, device_id, at=NOW, **options) -> tuple[str, str, str]:
    (view,) = [v for v in services.device_views(conn, at, **options) if v["id"] == device_id]
    return tuple(view[key] for key in PRESENCE)


def lookups(ip=TV_IP, hours_ago=None, asked=None) -> ProbeDnsSummary:
    """A day of DNS lookups by one device. ``asked``: when the last one was (probe v0.7.2);
    ``hours_ago``: the hour an older probe counted it in. Neither: a probe that just started."""
    hourly = [0] * 24
    if hours_ago is not None:
        hourly[23 - hours_ago] = 40
    return ProbeDnsSummary.model_validate({
        "protection_enabled": True, "total_queries_24h": 40, "blocked_queries_24h": 0,
        "malware_blocked_24h": 0, "hourly_queries": hourly, "hourly_blocked": [0] * 24,
        "hourly_malware": [0] * 24,
        "clients": [{"client_ip": ip, "queries_24h": 40, "hourly": hourly,
                     "last_query_at": asked if asked is None or isinstance(asked, str)
                     else iso(asked)}],
    })  # fmt: skip


def dns_row(conn, ip=TV_IP) -> dict:
    return dict(conn.execute("SELECT * FROM dns_device_stats WHERE client_ip = ?", (ip,)).fetchone())


def build(conn, at=NOW, **options) -> dict:
    return dashboard.build_state(conn, at, mode="live", version="t", **options)


def waiting(conn) -> dict[str, tuple[str, int | None]]:
    return {r["mac_address"] or r["ip_address"]: (r["state"], r["promoted_device_id"])
            for r in conn.execute("SELECT * FROM discovered_devices")}  # fmt: skip


# ---------------------------------------------------------------- presence


@pytest.mark.parametrize(("ago", "role", "expected"), [
    ({"minutes": 0}, "passive", ("online", "arp", "Active on LAN")),
    ({"minutes": 15}, "passive", ("online", "arp", "Active on LAN")),
    ({"minutes": 16}, "passive", ("asleep", "arp", "Asleep")),
    ({"hours": 24}, "passive", ("asleep", "arp", "Asleep")),
    ({"hours": 24, "minutes": 1}, "passive", ("offline", "none", "Away")),
    ({"hours": 24, "minutes": 1}, "always_on", ("offline", "none", "Offline")),
    (None, "passive", ("unknown", "none", "Not seen yet")),
])  # fmt: skip
def test_a_device_without_a_check_goes_by_when_it_was_last_seen(conn, home, ago, role, expected):
    tv = add_device(conn, home, name="TV", role_mode=role, check_type="none", check_target=None,
                    ip_address=TV_IP)  # fmt: skip
    ingest(conn, home)  # the probe is live
    if ago is not None:
        last_seen(conn, tv, **ago)
    assert presence(conn, tv) == expected
    assert device(conn, tv)["status"] == "unknown"  # the stored status still says only what a check did


def test_a_sighting_in_the_arp_table_shows_at_once(conn, home):
    tv = passive(conn, home, mac_address=MAC)
    ingest(conn, home, seen=[(TV_IP, MAC)])
    assert presence(conn, tv) == ("online", "arp", "Active on LAN")


def test_dns_lookups_show_a_device_the_arp_table_misses(conn, home):
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(asked=NOW))
    assert presence(conn, tv) == ("online", "dns", "Active via DNS")
    for passed, expected in (({"minutes": 20}, ("online", "dns", "Active via DNS")),
                             ({"minutes": 21}, ("asleep", "dns", "Asleep")),
                             ({"hours": 24}, ("asleep", "dns", "Asleep"))):  # fmt: skip
        later = NOW + timedelta(**passed)
        ingest(conn, home, at=later)
        assert presence(conn, tv, later) == expected


@pytest.mark.parametrize(("asked", "expected"), [
    ({"minutes": 2}, ("online", "dns", "Active via DNS")),
    ({"minutes": 20}, ("online", "dns", "Active via DNS")),
    ({"minutes": 21}, ("asleep", "dns", "Asleep")),
    ({"minutes": 45}, ("asleep", "dns", "Asleep")),  # in this same hour, but not just now
    ({"hours": 24}, ("asleep", "dns", "Asleep")),
    ({"hours": 24, "seconds": 1}, ("unknown", "none", "Not seen yet")),
])  # fmt: skip
def test_the_lookup_itself_says_how_long_ago_not_its_hour(conn, home, asked, expected):
    """Finding 7: at ten to the hour, "sometime this hour" could be 49 minutes ago."""
    at = NOW.replace(minute=50)
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(hours_ago=0, asked=at - timedelta(**asked)), at=at)
    assert presence(conn, tv, at) == expected


def test_a_probe_that_just_started_does_not_wake_a_phone_that_left(conn, home):
    """Finding 1: after a restart a phone is only in AdGuard's list of the whole day. That says
    neither that it is here nor that it was here lately."""
    phone = passive(conn, home, name="Phone")
    ingest(conn, home, dns=lookups(hours_ago=0, asked=NOW - timedelta(minutes=2)))
    assert presence(conn, phone)[0] == "online"
    at = NOW + timedelta(minutes=5)
    ingest(conn, home, dns=lookups(), at=at)
    row = dns_row(conn)
    assert (row["device_id"], row["queries_24h"], row["last_query_at"]) == (phone, 40, None)
    assert presence(conn, phone, at) == ("unknown", "none", "Not seen yet")
    last_seen(conn, phone, hours=3)
    assert presence(conn, phone, at) == ("asleep", "arp", "Asleep")  # by the ARP table alone


@pytest.mark.parametrize(("hours_ago", "minute", "state"), [
    (0, 5, "online"),  # it asked in the last five minutes, whenever that was
    (0, 20, "online"),
    (0, 21, "asleep"),  # it may have been 21 minutes ago
    (0, 50, "asleep"),
    (1, 5, "asleep"),  # between 5 and 65 minutes ago: not enough to say it is here
    (20, 5, "asleep"),  # a phone that left this morning is still in the day's summary
])  # fmt: skip
def test_an_older_probe_knows_the_hour_only_so_the_hub_claims_no_more(conn, home, hours_ago, minute,
                                                                       state):  # fmt: skip
    at = NOW.replace(minute=minute)
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(hours_ago=hours_ago), at=at)
    assert dns_row(conn)["last_query_at"] is None
    assert presence(conn, tv, at)[:2] == (state, "dns")


def test_an_older_probe_that_stopped_reading_adguard_keeps_nobody_active(conn, home):
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(hours_ago=0), at=NOW.replace(minute=5))
    later = NOW.replace(minute=30)
    ingest(conn, home, at=later)
    assert presence(conn, tv, later) == ("asleep", "dns", "Asleep")


@pytest.mark.parametrize("asked", ["yesterday", "", "2026-12-16", "2026-12-16T06:00:00", "x" * 50,
                                   "2026-12-16T06:00:00+05:30", "2026-13-40T99:00:00Z", 7, ["now"],
                                   None])  # fmt: skip
def test_a_time_that_is_no_time_is_unknown_and_costs_nothing_else(conn, home, asked):
    tv = passive(conn, home)
    summary = lookups().model_dump()
    summary["clients"][0]["last_query_at"] = asked
    report = ProbeReport.model_validate({"dns": summary})
    assert report.dns.clients[0].last_query_at is None
    ingest(conn, home, dns=report.dns)
    assert dns_row(conn)["queries_24h"] == 40 and presence(conn, tv)[0] == "unknown"


def test_a_probe_whose_clock_is_ahead_keeps_nobody_active_for_longer(conn, home):
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(asked=NOW + timedelta(hours=9)))
    assert dns_row(conn)["last_query_at"] == iso(NOW)
    later = NOW + timedelta(minutes=21)
    ingest(conn, home, at=later)
    assert presence(conn, tv, later)[0] == "asleep"


def test_the_probe_sends_when_a_device_last_asked_only_if_it_saw_it():
    log = [lookup(TV_IP, "a.example", ago=timedelta(minutes=9)),
           lookup(TV_IP, "ads.example", "FilteredBlackList", ago=timedelta(minutes=4, seconds=30)),
           lookup(TV_IP, "b.example", ago=timedelta(hours=5))]  # fmt: skip
    found = AdGuard(log, top_clients=[{TV_IP: 90}, {OTHER_IP: 700}]).read()
    asked = {one["client_ip"]: one["last_query_at"] for one in found["clients"]}
    assert asked == {TV_IP: "2026-12-16T05:55:30Z", OTHER_IP: None}
    gone = next(one for one in found["clients"] if one["client_ip"] == OTHER_IP)
    assert gone["queries_24h"] == 700 and gone["hourly"] == [0] * 24


def v10_database(path) -> dict:
    """A database as schema v10 left it, with lookups in it. Returns the row of the lookups."""
    old = db.connect(path)
    for version, script in enumerate(db.MIGRATIONS[:10], start=1):
        old.executescript(f"BEGIN;\n{script}\nPRAGMA user_version = {version};\nCOMMIT;")
    stamp = iso(NOW)
    old.executescript(f"""
        INSERT INTO households (id, name, last_seen_at, created_at, updated_at)
            VALUES (1, 'Home', '{stamp}', '{stamp}', '{stamp}');
        INSERT INTO devices (id, household_id, name, role_mode, check_type, ip_address, created_at,
            updated_at) VALUES (5, 1, 'TV', 'passive', 'none', '{TV_IP}', '{stamp}', '{stamp}');
        INSERT INTO dns_device_stats (id, household_id, client_ip, mac_address, device_id,
            queries_24h, blocked_24h, malware_24h, top_domains_json, hourly_json, updated_at)
            VALUES (3, 1, '{TV_IP}', '{MAC}', 5, 40, 2, 1,
                    '[{{"domain": "a.example", "count": 4}}]',
                    '{json.dumps([0] * 23 + [40])}', '{stamp}');
    """)
    row = dns_row(old)
    old.close()
    return row


def test_upgrade_from_v10_keeps_stored_lookups_and_makes_up_no_time(tmp_path):
    before = v10_database(tmp_path / "v10.db")
    conn = db.open_db(tmp_path / "v10.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) == 13
    assert dns_row(conn) == {**before, "last_query_at": None}
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert presence(conn, 5) == ("online", "dns", "Active via DNS")  # by its hour, as before
    ingest(conn, 1, dns=lookups(asked=NOW - timedelta(minutes=30)))
    assert dns_row(conn)["id"] == 3 and presence(conn, 5)[0] == "asleep"
    assert db.migrate(conn) == 13  # running again changes nothing
    conn.close()


def test_a_failed_v11_upgrade_leaves_the_v10_database_untouched(tmp_path, monkeypatch):
    before = v10_database(tmp_path / "v10.db")
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:10], db.MIGRATIONS[10] + "\nSELECT nope;"])
    conn = db.connect(tmp_path / "v10.db")
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 10
    assert dns_row(conn) == before
    conn.close()


def test_the_freshest_of_the_two_is_named_and_arp_comes_first(conn, home):
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(asked=NOW - timedelta(hours=3)))
    last_seen(conn, tv, hours=10)
    assert presence(conn, tv) == ("asleep", "dns", "Asleep")
    last_seen(conn, tv, minutes=40)
    assert presence(conn, tv) == ("asleep", "arp", "Asleep")
    last_seen(conn, tv, minutes=1)
    assert presence(conn, tv) == ("online", "arp", "Active on LAN")


def test_no_address_and_a_silent_probe_are_unknown(conn, home):
    fridge = passive(conn, home, name="Fridge", ip=None)
    router = pinged(conn, home, name="Router")
    assert presence(conn, router) == ("unknown", "none", "No probe yet")
    ingest(conn, home, results=[(router, "online", 3.2)])
    assert presence(conn, fridge) == ("unknown", "none", "Unmanaged (no IP)")
    silent = NOW + timedelta(hours=2)
    for one in (fridge, router):
        assert presence(conn, one, silent) == ("unknown", "none", "Probe offline")


def test_a_devices_own_check_has_the_first_word(conn, home):
    router = pinged(conn, home, name="Router", mac_address=MAC)
    ingest(conn, home, results=[(router, "online", 3.4)])
    assert presence(conn, router) == ("online", "ping", "Online · 3 ms")
    ingest(conn, home, results=[(router, "degraded", 912.0)])
    assert presence(conn, router) == ("online", "ping", "Online · 912 ms")
    for minute in (1, 2, 3):  # down, though the ARP table and DNS still name it
        at = NOW + timedelta(minutes=minute)
        ingest(conn, home, results=[(router, "offline")], seen=[(TV_IP, MAC)],
               dns=lookups(asked=at), at=at)  # fmt: skip
    assert presence(conn, router, at) == ("offline", "ping", "Offline")
    assert [i.kind for i in services.load_attention(conn, at)] == ["device_offline"]


def test_a_check_that_could_not_run_falls_back_to_what_was_seen(conn, home):
    router = pinged(conn, home, name="Router")
    ingest(conn, home, results=[(router, "online")])
    assert presence(conn, router) == ("online", "ping", "Online")  # no speed: none is made up
    ingest(conn, home, results=[(router, "unknown")], at=NOW + timedelta(minutes=1))
    assert presence(conn, router, NOW + timedelta(minutes=1)) == ("online", "arp", "Active on LAN")


# ---------------------------------------------------------------- the family view


def test_the_family_view_never_learns_presence_from_dns(conn, home):
    tv = passive(conn, home)
    ingest(conn, home, dns=lookups(hours_ago=0, asked=NOW))
    owner, viewer = build(conn)["devices"][0], build(conn, read_only=True)["devices"][0]
    assert [owner[key] for key in PRESENCE] == ["online", "dns", "Active via DNS"]
    assert [viewer[key] for key in PRESENCE] == ["unknown", "none", "Not seen yet"]
    last_seen(conn, tv, hours=30)  # away by ARP, though DNS says otherwise
    assert [build(conn, read_only=True)["devices"][0][key] for key in PRESENCE] == [
        "offline", "none", "Away"]  # fmt: skip
    assert presence(conn, tv, include_dns=False) == ("offline", "none", "Away")


def test_a_dns_presence_that_slips_through_is_dropped_for_viewers(conn, home):
    """The second lock on the same door: the scrubber itself lets no DNS presence out."""
    passive(conn, home)
    ingest(conn, home, dns=lookups(asked=NOW))
    scrubbed = dashboard._for_viewer(build(conn), [], {})["devices"][0]
    assert [scrubbed[key] for key in PRESENCE] == ["unknown", "none", "Unknown"]


def test_the_family_server_sends_no_dns_presence(tmp_path):
    conn = db.open_db(Settings(data_dir=tmp_path).db_path)
    home = add_household(conn, subnet=LAN)
    passive(conn, home)
    asked = NOW - timedelta(minutes=7)
    ingest(conn, home, dns=lookups(hours_ago=0, asked=asked))
    conn.commit()
    conn.close()
    with make_client(tmp_path, read_only=True) as family, make_client(tmp_path) as owner:
        said = family.get("/api/ui/state")
        assert said.status_code == 200 and said.json()["read_only"] is True
        (tv,) = said.json()["devices"]
        assert [tv[key] for key in PRESENCE] == ["unknown", "none", "Not seen yet"]
        assert "Active via DNS" not in said.text
        assert "last_query_at" not in said.text and iso(asked) not in said.text
        assert "Active via DNS" in owner.get("/api/ui/state").text


# ---------------------------------------------------------------- only Naveen binds a MAC


@pytest.mark.parametrize("answer", ["online", "degraded", "offline", "unknown", None])
@pytest.mark.parametrize("seen", [
    [(TV_IP, MAC)],  # even one maker's MAC, there and nowhere else, may be a new lease
    [(TV_IP, PRIVATE)],
    [(TV_IP, MAC), (OTHER_IP, MAC)],
    [(TV_IP, MAC), (TV_IP, MAC_2)],
    [(TV_IP, "01:11:22:33:44:20")],
    [(TV_IP, None)],
], ids=["exclusive", "randomised", "extender-at-two-addresses", "two-macs-at-the-address",
        "multicast", "no-mac"])  # fmt: skip
def test_an_ip_only_device_never_learns_a_mac_by_itself(conn, home, answer, seen):
    """Findings 2, 5 and 6: a sighting is not Naveen's word, whatever the device's check said."""
    tv = pinged(conn, home)
    box = add_device(conn, home, name="Set-top box", check_type="tcp", ip_address=OTHER_IP,
                     check_target=f"{OTHER_IP}:80")  # fmt: skip
    for minute in range(3):
        ingest(conn, home, results=[(tv, answer), (box, answer)] if answer else [], seen=seen,
               at=NOW + timedelta(minutes=minute))  # fmt: skip
    for one in (tv, box):
        assert device(conn, one)["mac_address"] is None and not services.device_macs(conn, one)


@pytest.mark.parametrize("how", ["promote", "link"])
def test_a_mac_is_bound_when_naveen_says_so(conn, home, how):
    ingest(conn, home, seen=[(TV_IP, MAC)])  # first a stranger at the gate
    tv = pinged(conn, home)  # then added by hand, with only its address
    ingest(conn, home, results=[(tv, "online")], seen=[(TV_IP, MAC)], at=NOW + timedelta(minutes=1))
    assert device(conn, tv)["mac_address"] is None and waiting(conn) == {MAC: ("pending", None)}
    [found] = conn.execute("SELECT id FROM discovered_devices").fetchone()
    if how == "promote":
        assert services.act_on_discovered(conn, found, "promote", NOW) == tv
    else:
        services.link_discovered(conn, found, DiscoveredLinkIn(device_id=tv), NOW)
    assert device(conn, tv)["mac_address"] == MAC and waiting(conn) == {MAC: ("promoted", tv)}


@pytest.mark.parametrize("decided", [None, "guest", "quarantine", "ignore"])
def test_a_stranger_who_takes_the_address_is_not_mistaken_for_the_device(conn, home, decided):
    """#10 again: it waited at the gate from another address, or Naveen has said what it is."""
    ingest(conn, home, seen=[(TV_IP if decided else OTHER_IP, MAC)])
    if decided:
        found = conn.execute("SELECT id FROM discovered_devices").fetchone()["id"]
        services.act_on_discovered(conn, found, decided, NOW)
    tv = pinged(conn, home)
    ingest(conn, home, results=[(tv, "online")], seen=[(TV_IP, MAC)])
    assert device(conn, tv)["mac_address"] is None
    assert waiting(conn)[MAC][0] != "promoted"


# ---------------------------------------------------------------- the probe's own machine

IFCONFIG = f"""\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 00:11:22:33:44:50
\tinet 192.168.50.99 netmask 0xffffff00 broadcast 192.168.50.255
\tmedia: autoselect (none)
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.64.0.7 --> 100.64.0.7 netmask 0xffffffff
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\toptions=6460<TSO4,TSO6,CHANNEL_IO>
\tether {PRIVATE}
\tinet6 fe80::1%en1 prefixlen 64 secured scopeid 0xb
\tinet {NEW_IP} netmask 0xffffff00 broadcast 192.168.50.255
\tmedia: autoselect
\tstatus: active
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
\tether 02:aa:bb:00:00:64
\tinet 10.211.55.2 netmask 0xffffff00 broadcast 10.211.55.255
\tstatus: active
"""
PORTS = f"""
Hardware Port: Ethernet
Device: en0
Ethernet Address: 00:11:22:33:44:50

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: {PROBE_MAC}

VLAN Configurations
===================
"""


def commands(ifconfig=IFCONFIG, ports=PORTS):
    """Stands in for the two commands; an exception given as an answer is raised."""
    def run(argv, **options):
        assert isinstance(argv, list) and not options.get("shell") and options["timeout"] <= 2
        answer = {"/sbin/ifconfig": ifconfig, "/usr/sbin/networksetup": ports}[argv[0]]
        if isinstance(answer, Exception):
            raise answer
        return subprocess.CompletedProcess(argv, 0 if answer else 1, stdout=answer)
    return run


@pytest.fixture
def named(monkeypatch):
    monkeypatch.setattr(probe.socket, "gethostname", lambda: "studio-mini.local")


def test_the_probe_knows_its_address_and_the_mac_its_maker_gave_it(named):
    assert probe.detect_probe_host(LAN, run=commands()) == {
        "ip_address": NEW_IP, "mac_address": PROBE_MAC, "active_mac": PRIVATE,
        "hostname": "studio-mini.local"}  # fmt: skip
    # Without a subnet: a real network port before a virtual machine's bridge.
    assert probe.detect_probe_host(None, run=commands())["ip_address"] == NEW_IP
    assert probe.detect_probe_host("192.168.77.0/24", run=commands()) is None
    assert probe.detect_probe_host("100.64.0.0/10", run=commands()) is None  # not a home network


def test_the_mac_in_use_is_sent_only_when_it_is_another_one(named):
    plain = commands(IFCONFIG.replace(PRIVATE, PROBE_MAC.upper()))
    found = probe.detect_probe_host(LAN, run=plain)
    assert (found["mac_address"], found["active_mac"]) == (PROBE_MAC, None)


def test_a_cable_and_wifi_at_once_give_a_steady_answer(named):
    both = IFCONFIG.replace("\tmedia: autoselect (none)\n\tstatus: inactive", "\tstatus: active")
    swapped = "".join(reversed(re.split(r"(?m)^(?=\w+: flags)", both)))
    for text in (both, swapped):
        assert probe.detect_probe_host(LAN, run=commands(text))["ip_address"] == "192.168.50.99"


@pytest.mark.parametrize("broken", [None, "", "nonsense", FileNotFoundError("no such command"),
                                    subprocess.TimeoutExpired("x", 2)])  # fmt: skip
def test_a_machine_that_cannot_tell_says_less_and_never_fails(named, broken):
    assert probe.detect_probe_host(LAN, run=commands(ifconfig=broken)) is None
    found = probe.detect_probe_host(LAN, run=commands(ports=broken))
    assert (found["ip_address"], found["mac_address"]) == (NEW_IP, PRIVATE)  # the one in use
    assert found["active_mac"] is None


@pytest.fixture
def cycle(monkeypatch, named):
    monkeypatch.setattr(probe, "_memory", probe._Memory())

    def run(command):
        monkeypatch.setattr(subprocess, "run", command)
        hub = FakeHub(LAN)
        probe.run_cycle(hub, use_arp=False)
        return hub.reports[0]
    return run


def test_every_report_says_which_machine_it_comes_from(cycle, capsys):
    assert cycle(commands())["probe_host"] == {
        "ip_address": NEW_IP, "mac_address": PROBE_MAC, "active_mac": PRIVATE,
        "hostname": "studio-mini.local"}  # fmt: skip
    assert "probe_host" not in cycle(commands(ifconfig=""))
    report = cycle(commands(ifconfig=RuntimeError("private detail")))
    assert report["probe_version"] == "0.7.5" and "probe_host" not in report  # still sent
    assert "private detail" not in capsys.readouterr().err


@pytest.mark.parametrize("host", [
    "me", 7, [], {}, {"ip_address": "not-an-ip"}, {"ip_address": "203.0.113.9"},
    {"ip_address": "100.64.0.7"}, {"ip_address": "fd00::1"}, {"ip_address": None},
    {"ip_address": NEW_IP, "mac_address": "zz:zz"}, {"ip_address": NEW_IP, "hostname": "x" * 121},
    {"ip_address": NEW_IP, "active_mac": "zz:zz"}, {"ip_address": NEW_IP, "active_mac": 7},
])  # fmt: skip
def test_a_malformed_probe_host_is_dropped_and_the_report_still_counts(conn, home, host):
    router = pinged(conn, home, name="Router")
    report = ProbeReport.model_validate({
        "probe_version": "0.7.2", "probe_host": host,
        "results": [{"device_id": router, "status": "online"}]})  # fmt: skip
    assert report.probe_host is None
    house = services.get_row(conn, "households", home)
    assert services.ingest_report(conn, house, report, NOW)["accepted"] == 1


HOST = {"ip_address": NEW_IP, "mac_address": PROBE_MAC.upper(), "hostname": "studio-mini.local"}
HIDDEN = {**HOST, "active_mac": PRIVATE.upper()}  # with Private Wi-Fi Address switched on


def probe_mac_mini(conn, home, name="Studio Mac mini (Probe)", **fields) -> int:
    return pinged(conn, home, name=name, ip=OLD_IP, category="computer", **fields)


def events(conn, kind) -> list[str]:
    return [r["summary"] for r in conn.execute(
        "SELECT summary FROM network_events WHERE event_type = ? ORDER BY id", (kind,))]  # fmt: skip


def test_the_moved_probe_mac_mini_heals_in_one_report(conn, home):
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, seen=[(NEW_IP, PROBE_MAC)])  # it waits at its own gate, at .54
    for minute in (1, 2, 3):
        ingest(conn, home, results=[(mini, "offline")], at=NOW + timedelta(minutes=minute))
    assert device(conn, mini)["status"] == "offline"
    at = NOW + timedelta(minutes=4)
    ingest(conn, home, results=[(mini, "offline")], seen=[(NEW_IP, PROBE_MAC)], host=HOST, at=at,
           dns=lookups(NEW_IP, asked=at))  # fmt: skip
    healed = device(conn, mini)
    assert (healed["ip_address"], healed["check_target"]) == (NEW_IP, NEW_IP)
    assert (healed["status"], healed["consecutive_failures"]) == ("online", 0)
    assert (healed["mac_address"], healed["last_seen_at"]) == (PROBE_MAC, iso(at))
    assert waiting(conn) == {PROBE_MAC: ("promoted", mini)}
    assert events(conn, "ip_changed") == [
        f"Studio Mac mini (Probe) moved from {OLD_IP} to {NEW_IP} "
        "(the probe on it reported its new address)"]  # fmt: skip
    assert events(conn, "online") == ["Studio Mac mini (Probe) is back online."]
    (dns,) = conn.execute("SELECT device_id FROM dns_device_stats").fetchall()
    assert dns["device_id"] == mini
    assert presence(conn, mini, at) == ("online", "ping", "Online")
    ingest(conn, home, results=[(mini, "online", 0.3)], host=HOST, at=at + timedelta(minutes=1))
    assert len(events(conn, "ip_changed")) == 1  # settled: said once


def test_the_gate_row_goes_even_when_the_arp_table_leaves_the_probe_out(conn, home):
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, seen=[(NEW_IP, PROBE_MAC)])
    ingest(conn, home, host=HOST)
    assert waiting(conn) == {PROBE_MAC: ("promoted", mini)}


def test_the_move_can_be_undone_and_stays_undone(conn, home):
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, host=HOST)
    services.undo_ip_move(conn, mini, NOW)
    ingest(conn, home, host=HOST, at=NOW + timedelta(minutes=1))
    assert (device(conn, mini)["ip_address"], device(conn, mini)["check_target"]) == (OLD_IP, OLD_IP)


@pytest.mark.parametrize(("fields", "found"), [
    ({"name": "Anything", "mac_address": PROBE_MAC}, True),  # by MAC
    ({"name": "The Probe", "mac_address": PROBE_MAC, "category": "other"}, False),
    ({"name": "Anything", "ip_address": NEW_IP}, True),  # a computer at its address
    ({"name": "Office Hub"}, False),  # "hub" alone is not a probe fallback
    ({"name": "PROBE-2"}, True),
    ({"name": "Unprobed"}, False),  # whole word only
    ({"name": "Shubham's MacBook"}, False),  # finding 3: no probe, only letters that look like one
    ({"name": "Hubble"}, False),
    ({"name": "Office Hub", "category": "router"}, False),
    ({"name": "Anything"}, False),
    ({"name": "Anything", "ip_address": NEW_IP, "category": "tv"}, False),
    ({"name": "Anything", "ip_address": NEW_IP, "mac_address": MAC}, False),  # another machine
    ({"name": "The Probe", "mac_address": MAC}, False),
    ({"name": "The Probe", "mac_address": PROBE_MAC, "role_mode": "manual"}, False),
])  # fmt: skip
def test_which_device_the_probe_is(conn, home, fields, found):
    values = {"ip_address": OLD_IP, "check_target": OLD_IP, "category": "computer", **fields}
    one = add_device(conn, home, **values)
    ingest(conn, home, host=HOST)
    after = device(conn, one)
    assert (after["last_seen_at"] is not None) is found
    assert after["ip_address"] == (NEW_IP if found else values["ip_address"])


def test_two_possible_probes_are_left_alone(conn, home):
    both = [probe_mac_mini(conn, home, name=name) for name in ("Probe one", "Probe two")]
    ingest(conn, home, seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    assert all(device(conn, one)["mac_address"] is None for one in both)
    assert waiting(conn) == {PROBE_MAC: ("pending", None)}


def test_the_probe_takes_no_address_that_is_not_free_or_not_in_the_home(conn, home):
    mini = probe_mac_mini(conn, home, mac_address=PROBE_MAC)
    tv = pinged(conn, home, ip=NEW_IP)  # it answers there now, but only the probe has that MAC
    ingest(conn, home, results=[(tv, "online")], seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    assert (device(conn, mini)["ip_address"], device(conn, mini)["status"]) == (OLD_IP, "online")
    assert device(conn, tv)["mac_address"] is None
    services.set_archived(conn, tv, True, NOW)
    ingest(conn, home, host={**HOST, "ip_address": "10.0.0.9"})  # a VPN, not this home
    assert device(conn, mini)["ip_address"] == OLD_IP
    conn.execute("UPDATE devices SET ip_address = '100.64.0.7' WHERE id = ?", (mini,))
    ingest(conn, home, host=HOST)  # saved by its Tailscale address on purpose
    assert device(conn, mini)["ip_address"] == "100.64.0.7"


def test_an_unidentified_probe_never_lends_its_mac_to_another_device(conn, home):
    tv = pinged(conn, home, ip=NEW_IP)  # an IP-only TV whose old address the probe has now
    ingest(conn, home, results=[(tv, "online")], seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    assert device(conn, tv)["mac_address"] is None


def test_a_device_that_answers_where_it_is_saved_is_never_moved(conn, home):
    """Finding 3: whatever it is called, and also when it has the probe's own MAC."""
    hub = probe_mac_mini(conn, home, name="Office Probe")
    ingest(conn, home, results=[(hub, "online")], host=HOST)
    after = device(conn, hub)
    assert (after["ip_address"], after["check_target"], after["mac_address"]) == (OLD_IP, OLD_IP, None)
    services.bind_mac(conn, home, hub, PROBE_MAC, NOW, label="Wi-Fi")  # its other connection
    ingest(conn, home, results=[(hub, "online")], host=HIDDEN, at=NOW + timedelta(minutes=1))
    assert (device(conn, hub)["ip_address"], device(conn, hub)["check_target"]) == (OLD_IP, OLD_IP)
    assert events(conn, "ip_changed") == [] and waiting(conn) == {}


def test_one_that_answers_elsewhere_or_has_another_mac_is_not_a_second_candidate(conn, home):
    studio = pinged(conn, home, name="Studio Probe", category="computer")
    pinged(conn, home, name="Old probe", ip=OTHER_IP, category="computer", mac_address=MAC)
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, results=[(studio, "online"), (mini, "offline")], host=HOST)
    assert (device(conn, mini)["ip_address"], device(conn, mini)["mac_address"]) == (NEW_IP, PROBE_MAC)
    assert device(conn, studio)["mac_address"] is None


@pytest.mark.parametrize("stored", ["main", "second", "untidy"])
def test_a_mac_on_an_archived_device_is_not_taken_over_silently(conn, home, stored):
    """Finding 3: active or archived, a MAC on record is only ever handed over by Naveen."""
    old = probe_mac_mini(conn, home, name="Retired Mac", mac_address=PROBE_MAC)
    if stored == "second":
        conn.execute("UPDATE devices SET mac_address = ? WHERE id = ?", (MAC, old))
    elif stored == "untidy":
        conn.execute("DELETE FROM device_identities")
        conn.execute("UPDATE devices SET mac_address = ? WHERE id = ?",
                     (f" {PROBE_MAC.upper().replace(':', '-')} ", old))  # fmt: skip
    services.set_archived(conn, old, True, NOW)
    owners = [tuple(r) for r in conn.execute("SELECT device_id, mac_address FROM device_identities")]
    ingest(conn, home, seen=[(NEW_IP, PROBE_MAC)])
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, results=[(mini, "offline")], seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    after = device(conn, mini)
    assert (after["ip_address"], after["status"], after["mac_address"]) == (NEW_IP, "online", None)
    assert [tuple(r) for r in conn.execute(
        "SELECT device_id, mac_address FROM device_identities")] == owners  # fmt: skip
    assert waiting(conn) == {PROBE_MAC: ("pending", None)}  # Naveen can still link it there
    assert events(conn, "approved") == []


def test_the_probe_behind_a_private_address_is_no_stranger(conn, home):
    """Finding 4: its own ARP table shows the made-up MAC, and AdGuard its address."""
    mini = pinged(conn, home, name="Studio Mac mini", ip=NEW_IP, category="computer",
                  mac_address=PROBE_MAC)  # fmt: skip
    for minute in range(2):
        at = NOW + timedelta(minutes=minute)
        said = ingest(conn, home, results=[(mini, "online")], seen=[(NEW_IP, PRIVATE)], host=HIDDEN,
                      dns=lookups(NEW_IP, asked=at), at=at)  # fmt: skip
        assert said["queued"] == 0 and waiting(conn) == {}
        row = dns_row(conn, NEW_IP)
        assert (row["device_id"], row["discovered_id"]) == (mini, None)
    later = NOW + timedelta(minutes=2)
    ingest(conn, home, seen=[(NEW_IP, PRIVATE)], host=HIDDEN, at=later)  # no summary this time
    assert dns_row(conn, NEW_IP)["device_id"] == mini
    assert [m["mac_address"] for m in services.device_macs(conn, mini)] == [PROBE_MAC]
    assert device(conn, mini)["mac_address"] == PROBE_MAC
    assert PRIVATE not in json.dumps([dict(r) for r in conn.execute("SELECT * FROM device_identities")])
    assert events(conn, "joined") == events(conn, "ip_changed") == []


@pytest.mark.parametrize("arp", [True, False], ids=["in-the-arp-table", "left-out-of-it"])
def test_the_gate_lets_go_of_the_probes_private_address(conn, home, arp):
    """Finding 4: it waits there since before the probe could say who it is."""
    ingest(conn, home, seen=[(NEW_IP, PRIVATE), (OTHER_IP, PRIVATE_2)], dns=lookups(NEW_IP, asked=NOW))
    assert dns_row(conn, NEW_IP)["discovered_id"] is not None  # looked like a stranger's lookups
    mini = probe_mac_mini(conn, home)
    for minute in (1, 2, 3):
        at = NOW + timedelta(minutes=minute)
        ingest(conn, home, results=[(mini, "offline")], at=at, host=HIDDEN if minute == 3 else None,
               seen=[(NEW_IP, PRIVATE)] if arp else [], dns=lookups(NEW_IP, asked=at))  # fmt: skip
    after = device(conn, mini)
    assert (after["ip_address"], after["status"], after["mac_address"]) == (NEW_IP, "online", PROBE_MAC)
    assert waiting(conn) == {PRIVATE: ("promoted", mini), PRIVATE_2: ("pending", None)}
    row = dns_row(conn, NEW_IP)
    assert (row["device_id"], row["discovered_id"]) == (mini, None)
    assert [m["mac_address"] for m in services.device_macs(conn, mini)] == [PROBE_MAC]
    services.relink_dns(conn, home)  # an edit somewhere, with no probe to ask
    assert dns_row(conn, NEW_IP)["device_id"] == mini


def test_the_probes_private_address_vouches_for_nobody_else(conn, home):
    """A TV saved at the address the probe has now is not seen because the probe is."""
    mini = passive(conn, home, name="Mac mini", ip=OLD_IP, category="computer", mac_address=PROBE_MAC)
    tv = passive(conn, home, ip=NEW_IP)
    ingest(conn, home, seen=[(NEW_IP, PRIVATE)], host=HIDDEN, dns=lookups(NEW_IP, asked=NOW))
    assert device(conn, tv)["last_seen_at"] is None and presence(conn, tv)[0] == "unknown"
    assert device(conn, mini)["last_seen_at"] == iso(NOW)
    assert device(conn, mini)["ip_address"] == OLD_IP  # the TV's address is not taken
    assert dns_row(conn, NEW_IP)["device_id"] == mini and waiting(conn) == {}


def test_lookups_from_the_probes_address_are_the_probes(conn, home):
    """Finding 4: also when somebody else had that address before, and the ARP table says nothing
    about the probe itself."""
    ingest(conn, home, seen=[(NEW_IP, MAC_2)], dns=lookups(NEW_IP, asked=NOW))  # a visitor
    assert dns_row(conn, NEW_IP)["discovered_id"] is not None
    mini = pinged(conn, home, name="Mac mini", ip=OLD_IP, category="computer", mac_address=PROBE_MAC)
    for minute, dns in ((1, lookups(NEW_IP, asked=NOW)), (2, None)):  # and without a new summary
        ingest(conn, home, host=HIDDEN, dns=dns, at=NOW + timedelta(minutes=minute))
        row = dns_row(conn, NEW_IP)
        assert (row["device_id"], row["discovered_id"]) == (mini, None)
    assert waiting(conn) == {MAC_2: ("pending", None)}  # the visitor still waits for an answer


def test_lookups_under_the_probes_private_mac_are_the_probes(conn, home):
    """Finding 4: from the address it had before, and with the maker's MAC still in the ARP table."""
    ingest(conn, home, seen=[(OLD_IP, PRIVATE)], dns=lookups(OLD_IP, asked=NOW))
    conn.execute("DELETE FROM discovered_devices")
    mini = pinged(conn, home, name="Mac mini", ip=NEW_IP, category="computer", mac_address=PROBE_MAC)
    ingest(conn, home, host=HIDDEN)
    assert dns_row(conn, OLD_IP)["device_id"] == mini
    ingest(conn, home, seen=[(NEW_IP, PRIVATE), (NEW_IP, PROBE_MAC)], host=HIDDEN,
           dns=lookups(NEW_IP, asked=NOW))  # fmt: skip
    row = dns_row(conn, NEW_IP)
    assert (row["device_id"], row["mac_address"]) == (mini, PROBE_MAC)  # two of its own: no dispute


def test_a_private_address_naveen_gave_to_a_device_stays_with_it(conn, home):
    phone = passive(conn, home, name="Phone", ip=OTHER_IP, mac_address=PRIVATE)
    mini = pinged(conn, home, name="Mac mini", ip=NEW_IP, category="computer", mac_address=PROBE_MAC)
    ingest(conn, home, seen=[(OTHER_IP, PRIVATE)], host=HIDDEN, dns=lookups(OTHER_IP, asked=NOW))
    assert device(conn, phone)["last_seen_at"] == iso(NOW)
    assert dns_row(conn, OTHER_IP)["device_id"] == phone
    assert device(conn, phone)["mac_address"] == PRIVATE
    assert [m["mac_address"] for m in services.device_macs(conn, mini)] == [PROBE_MAC]


def test_a_probe_checked_by_hostname_or_tailscale_still_heals_its_saved_ip(conn, home):
    """Opus r2 R1: answering via hostname or Tailscale IP is not proof the saved LAN IP is fresh."""
    mini = probe_mac_mini(conn, home, check_type="ping", check_target="mini.example")
    ingest(conn, home, results=[(mini, "online")], seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    moved = device(conn, mini)
    assert moved["ip_address"] == NEW_IP
    assert moved["mac_address"] == PROBE_MAC
    assert waiting(conn) == {}

    h2 = services.add_household(
        conn, name="TailscaleCheck", subnet="192.168.50.0/24",
    ) if hasattr(services, "add_household") else conn.execute(
        "INSERT INTO households (name, subnet_cidr, created_at, updated_at) "
        "VALUES ('TailscaleCheck', '192.168.50.0/24', ?, ?)", (iso(NOW), iso(NOW)),
    ).lastrowid
    mini2 = probe_mac_mini(conn, h2, check_type="ping", check_target="100.64.0.7")
    ingest(conn, h2, results=[(mini2, "online")], seen=[(NEW_IP, PROBE_MAC)], host=HOST)
    assert device(conn, mini2)["ip_address"] == NEW_IP
    assert device(conn, mini2)["mac_address"] == PROBE_MAC


def test_probe_name_fallback_skips_when_another_device_holds_probes_ip(conn, home):
    """Opus r2 R2: an offline 'Old probe' never steals the probe's report when another device holds its IP."""
    real = pinged(conn, home, name="Main Mac mini", ip=NEW_IP, category="computer",
                  mac_address="00:11:22:33:44:99")
    old_probe = pinged(conn, home, name="Old probe", ip=OLD_IP, category="computer")
    conn.execute("UPDATE devices SET status = 'offline' WHERE id = ?", (old_probe,))
    ingest(conn, home, host=HOST)
    assert device(conn, old_probe)["status"] == "offline"
    assert device(conn, old_probe)["mac_address"] is None
    assert device(conn, real)["ip_address"] == NEW_IP


def test_online_hub_via_tailscale_does_not_block_or_hijack_probe_healing(conn, home):
    """Opus r3: a separate 'hub' computer answering by Tailscale stays untouched and never blocks
    the real 'probe' computer from healing."""
    hub = pinged(conn, home, name="Mac Studio (Hub)", ip="192.168.50.141", category="computer",
                 check_target="100.64.0.7")
    probe_dev = probe_mac_mini(conn, home, name="Studio Mac mini (Probe)")
    ingest(conn, home, results=[(hub, "online"), (probe_dev, "offline")], host=HOST)
    assert device(conn, probe_dev)["ip_address"] == NEW_IP
    assert device(conn, probe_dev)["mac_address"] == PROBE_MAC
    assert device(conn, hub)["ip_address"] == "192.168.50.141"
    assert device(conn, hub)["mac_address"] is None

    # Same online hub, but the moved probe is named only "Mac mini" -> hub must NOT be hijacked.
    h2 = conn.execute(
        "INSERT INTO households (name, subnet_cidr, created_at, updated_at) "
        "VALUES ('HubOnlyGuard', '192.168.50.0/24', ?, ?)", (iso(NOW), iso(NOW)),
    ).lastrowid
    hub2 = pinged(conn, h2, name="Mac Studio (Hub)", ip="192.168.50.141", category="computer",
                  check_target="100.64.0.7")
    unnamed = probe_mac_mini(conn, h2, name="Mac mini")
    ingest(conn, h2, results=[(hub2, "online"), (unnamed, "offline")], host=HOST)
    assert device(conn, hub2)["ip_address"] == "192.168.50.141"
    assert device(conn, hub2)["mac_address"] is None


def test_hub_missing_a_ping_is_never_hijacked_by_moved_probe(conn, home):
    """Opus r4: a 'hub' checked via Tailscale that misses one ping while a moved 'Mac mini' probe
    reports stays untouched and never steals the probe's MAC or flips falsely online."""
    hub = pinged(conn, home, name="Mac Studio (Hub)", ip="192.168.50.141", category="computer",
                 check_target="100.64.0.7")
    unnamed = probe_mac_mini(conn, home, name="Mac mini")
    for minute in (0, 1):
        ingest(conn, home, results=[(hub, "online"), (unnamed, "offline")], host=HOST,
               at=NOW + timedelta(minutes=minute))
        assert device(conn, hub)["ip_address"] == "192.168.50.141"
        assert device(conn, hub)["mac_address"] is None
    ingest(conn, home, results=[(hub, "offline"), (unnamed, "offline")], host=HOST,
           at=NOW + timedelta(minutes=2))
    after_hub = device(conn, hub)
    assert after_hub["ip_address"] == "192.168.50.141"
    assert after_hub["mac_address"] is None
    assert after_hub["status"] == "online"
    assert after_hub["consecutive_failures"] == 1
    assert after_hub["last_seen_at"] == iso(NOW + timedelta(minutes=1))


def test_a_private_probe_mac_is_never_learned(conn, home):
    mini = probe_mac_mini(conn, home)
    ingest(conn, home, seen=[(NEW_IP, PRIVATE)])  # its own made-up address, at its own gate
    ingest(conn, home, seen=[(NEW_IP, PRIVATE)], host={**HOST, "mac_address": PRIVATE})
    assert (device(conn, mini)["ip_address"], device(conn, mini)["mac_address"]) == (NEW_IP, None)
    assert waiting(conn) == {PRIVATE: ("pending", None)}


SERVICES = pytest.mark.parametrize(("check", "target"), [
    ("http", "http://{}:8080/"), ("tcp", "{}:22")])  # fmt: skip


@SERVICES
def test_a_service_that_is_down_on_the_probes_machine_stays_down(conn, home, check, target):
    """Finding 8: the machine is up, or it could not report; the page being watched on it is not."""
    mini = probe_mac_mini(conn, home, check_type=check, check_target=target.format(NEW_IP),
                          mac_address=PROBE_MAC)  # fmt: skip
    ingest(conn, home, results=[(mini, "online")])
    conn.execute("UPDATE devices SET ip_address = ? WHERE id = ?", (NEW_IP, mini))
    for minute in (1, 2, 3):
        at = NOW + timedelta(minutes=minute)
        ingest(conn, home, results=[(mini, "offline")], host=HOST, at=at)
        assert device(conn, mini)["last_seen_at"] == iso(NOW)
        assert device(conn, mini)["status"] == ("offline" if minute == 3 else "online")
    assert presence(conn, mini, at) == ("offline", check, "Offline")
    assert events(conn, "online") == [] and len(events(conn, "offline")) == 1
    at += timedelta(minutes=1)
    ingest(conn, home, results=[(mini, "unknown")], host=HOST, at=at)  # the check could not run
    assert device(conn, mini)["status"] == "unknown" and device(conn, mini)["last_seen_at"] == iso(at)


@SERVICES
def test_a_service_on_the_moved_probe_is_unknown_until_it_answers_there(conn, home, check, target):
    """Finding 8: the machine moved, so the check asks a new address. No answer from there yet."""
    mini = probe_mac_mini(conn, home, check_type=check, check_target=target.format(OLD_IP))
    for minute in range(3):
        ingest(conn, home, results=[(mini, "offline")], at=NOW + timedelta(minutes=minute))
    assert device(conn, mini)["status"] == "offline"
    at = NOW + timedelta(minutes=3)
    ingest(conn, home, results=[(mini, "offline")], host=HOST, at=at)
    moved = device(conn, mini)
    assert (moved["ip_address"], moved["check_target"]) == (NEW_IP, target.format(NEW_IP))
    assert (moved["status"], moved["consecutive_failures"], moved["latency_ms"]) == ("unknown", 0, None)
    assert presence(conn, mini, at) == ("online", "arp", "Active on LAN")  # the machine, not the page
    assert events(conn, "online") == []
    at += timedelta(minutes=1)
    ingest(conn, home, results=[(mini, "offline")], host=HOST, at=at)
    assert (device(conn, mini)["status"], device(conn, mini)["consecutive_failures"]) == ("unknown", 1)
    at += timedelta(minutes=1)
    ingest(conn, home, results=[(mini, "online", 9)], host=HOST, at=at)
    assert device(conn, mini)["status"] == "online"


def test_a_check_by_name_that_failed_keeps_its_answer_when_the_probe_moves(conn, home):
    mini = probe_mac_mini(conn, home, check_type="http", check_target="http://mini.example:8080/")
    for minute in range(4):
        ingest(conn, home, results=[(mini, "offline")], at=NOW + timedelta(minutes=minute),
               host=HOST if minute == 3 else None)  # fmt: skip
    after = device(conn, mini)
    assert (after["ip_address"], after["check_target"]) == (NEW_IP, "http://mini.example:8080/")
    assert (after["status"], after["last_seen_at"]) == ("offline", None)


def test_a_probe_machine_without_a_check_is_up_only_while_it_reports(conn, home):
    mini = passive(conn, home, name="Probe", ip=OLD_IP, category="computer")
    ingest(conn, home, host=HOST)
    assert device(conn, mini)["status"] == "online"
    assert presence(conn, mini) == ("online", "arp", "Active on LAN")
    later = NOW + timedelta(hours=1)
    ingest(conn, home, at=later)  # the probe runs somewhere else now
    assert device(conn, mini)["status"] == "unknown"
    assert presence(conn, mini, later) == ("asleep", "arp", "Asleep")


def test_a_waiting_row_without_a_mac_goes_by_address_and_name(conn, home):
    mini = probe_mac_mini(conn, home, name="Mac mini", mac_address=PROBE_MAC)
    for ip, name in ((NEW_IP, "Studio-Mini.local"), (OTHER_IP, "studio-mini.local")):
        conn.execute("INSERT INTO discovered_devices (household_id, ip_address, hostname, "
                     "first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
                     (home, ip, name, iso(NOW), iso(NOW)))  # fmt: skip
    ingest(conn, home, host=HOST)
    assert waiting(conn) == {NEW_IP: ("promoted", mini), OTHER_IP: ("pending", None)}


# ---------------------------------------------------------------- old private addresses


def stranger(conn, home, mac, *, action="guest", state="pending", ip=TV_IP, **ago) -> int:
    at = iso(NOW - timedelta(**ago))
    return conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, state, "
        "deduced_action, deduced_label, deduced_category, deduced_source, first_seen_at, "
        "last_seen_at) VALUES (?, ?, ?, ?, ?, 'Phone or tablet', 'other', 'heuristic', ?, ?)",
        (home, ip, mac, state, action, at, at)).lastrowid  # fmt: skip


@pytest.mark.parametrize(("mac", "fields", "quiet"), [
    (PRIVATE, {"hours": 25}, True),
    (PRIVATE, {"hours": 25, "action": None}, True),
    (PRIVATE, {"hours": 24}, False),
    (PRIVATE, {"minutes": 5}, False),
    (PRIVATE, {"hours": 25, "action": "quarantine"}, False),
    (PRIVATE, {"hours": 25, "state": "quarantined"}, False),
    (PRIVATE, {"hours": 25, "state": "guest"}, False),
    (MAC, {"days": 30}, False),
    (None, {"days": 30}, False),
])  # fmt: skip
def test_only_old_unflagged_private_addresses_go_quiet(conn, home, mac, fields, quiet):
    found = stranger(conn, home, mac, **fields)
    row = services.get_row(conn, "discovered_devices", found)
    assert services.is_quiet_discovered(row, NOW) is quiet
    assert [x["is_quiet"] for x in build(conn)["discovered"]] == [quiet]
    loud = int(row["state"] == "pending" and not quiet)
    assert sum(i.count for i in services.load_attention(conn, NOW)
               if i.kind == "discovered_pending") == loud  # fmt: skip


@pytest.fixture
def gate(conn, home) -> dict[str, int]:
    """Two addresses a phone has left behind, and three that still want a look."""
    ingest(conn, home)
    return {
        "old": stranger(conn, home, PRIVATE, hours=30),
        "older": stranger(conn, home, PRIVATE_2, hours=60),
        "visitor": stranger(conn, home, "02:aa:bb:cc:dd:03", hours=2, ip=OTHER_IP),
        "flagged": stranger(conn, home, "02:aa:bb:cc:dd:04", hours=30, action="quarantine"),
        "maker": stranger(conn, home, MAC, hours=300),
    }


def test_every_count_of_waiting_devices_agrees(conn, home, gate):
    before = [tuple(r) for r in conn.execute("SELECT * FROM discovered_devices")]
    for read_only in (False, True):
        state = build(conn, read_only=read_only)
        assert state["summary"]["all"]["pending"] == 3
        assert state["summary"]["households"][str(home)]["pending"] == 3
        assert state["households"][0]["pending_count"] == 3
        (item,) = [i for i in state["attention"] if i["kind"] == "discovered_pending"]
        assert item["count"] == 3 and item["title"].startswith("3 new devices")
        assert len(state["discovered"]) == 5  # quiet, not gone
    snapshot = services.build_household_debug_snapshot(conn, home, NOW)["markdown"]
    assert " 3 waiting in the discovered queue" in snapshot  # finding 9
    context = guardian.build_guardian_context(conn, NOW)
    assert "02:aa:bb" not in json.dumps(context)
    assert json.dumps(context).count("Phone or tablet") >= 1
    assert [tuple(r) for r in conn.execute("SELECT * FROM discovered_devices")] == before


def test_a_quiet_address_that_comes_back_is_loud_again(conn, home, gate):
    ingest(conn, home, seen=[(TV_IP, PRIVATE)])
    assert services.pending_counts(conn, NOW)[home] == 4


# ---------------------------------------------------------------- the page


def quiet_part(security: str) -> tuple[str, str]:
    """The gate without its quiet section, and the section."""
    panel = security[security.index("Unknown device gate"):security.index("Network history")]
    start = panel.index('<details class="quiet-gate"')
    return panel[:start], panel[start:]


def test_the_gate_folds_quiet_addresses_away_with_every_button(conn, home, gate, tmp_path):
    passive(conn, home)  # something to link to
    security = run_ui(tmp_path, build(conn), 'print(main("security"));')
    loud, quiet = quiet_part(security)
    assert "3 waiting" in loud
    assert re.match(r'<details class="quiet-gate" data-keep="quiet-gate"><summary>'
                    r"Auto-quieted rotated phones \(2\)", quiet)  # fmt: skip  # closed
    for name in ("old", "older"):
        buttons = re.findall(rf'data-act="(\w+)" data-id="{gate[name]}"', quiet)
        assert sorted(buttons) == ["guest", "ignore", "promote", "quarantine"]
        assert f'data-action="link-device" data-id="{gate[name]}"' in quiet
        assert f'data-id="{gate[name]}"' not in loud
    assert f'data-action="batch-guest" data-ids="{gate["old"]},{gate["older"]}"' in quiet
    for name in ("visitor", "flagged", "maker"):
        assert f'data-id="{gate[name]}"' in loud and f'data-id="{gate[name]}"' not in quiet


def test_only_quiet_addresses_make_a_calm_page(conn, home, tmp_path):
    ingest(conn, home)
    stranger(conn, home, PRIVATE, hours=30)
    pages = run_ui(tmp_path, build(conn), 'print([main("overview"), main("security")]);')
    assert "to review" not in pages[0] and "Unknown device:" not in pages[0]
    loud, quiet = quiet_part(pages[1])
    assert "0 waiting" in loud and "No unknown devices waiting" in loud and "(1)" in quiet
    viewer = run_ui(tmp_path, build(conn, read_only=True), 'print(main("security"));')
    assert not actions_in(quiet_part(viewer)[1])


CHIPS = """
const chipOf = (d) => { const [, tone, text] = statusChip(d).text.match(/class="sig (\\w+)"[^>]*>(?:<span[^>]*><\\/span>)?([^<]*)</); return [tone, text, lookStatus(d), filterStatus(d)]; };
print(Object.fromEntries(STATE.devices.map((d) => [d.name, chipOf(d)])));
"""
PILLS = """
const under = (status) => filteredDevices({ cat: "all", status }).map((d) => d.name).sort();
print(Object.fromEntries(["online", "offline", "unknown"].map((status) => [status, under(status)])));
"""


def test_the_chip_the_light_and_the_filter_tell_the_same_story(conn, home, tmp_path):
    last_ip = iter(range(100, 200))

    def one(name, *, check="none", role="passive", status="unknown", checked=True, **ago):
        made = add_device(conn, home, name=name, role_mode=role, check_type=check,
                          check_target=TV_IP if check != "none" else None,
                          ip_address=f"192.168.50.{next(last_ip)}")  # fmt: skip
        conn.execute("UPDATE devices SET status = ?, latency_ms = 48, last_checked_at = ? "
                     "WHERE id = ?", (status, iso(NOW) if checked else None, made))  # fmt: skip
        if ago:
            last_seen(conn, made, **ago)

    ingest(conn, home)
    one("on the network", minutes=1)
    one("asleep", hours=3)
    one("away", hours=30)
    one("never seen")
    one("gone", role="always_on", hours=30)
    one("manual", role="manual", minutes=1)
    one("manual, long ago", role="manual", hours=30)
    one("answers", check="ping", role="always_on", status="online", minutes=0)
    one("slow", check="ping", role="always_on", status="degraded", minutes=0)
    one("down", check="ping", role="always_on", status="offline", minutes=5)
    one("napping", check="ping", status="offline", hours=2)
    one("just added", check="ping", role="always_on", checked=False)
    assert run_ui(tmp_path, build(conn), CHIPS) == {
        "on the network": ["ok", "Active on LAN", "online", "online"],
        "asleep": ["muted", "Asleep", "unknown", "unknown"],
        "away": ["muted", "Away", "unknown", "offline"],  # passive: grey, never red
        "never seen": ["muted", "Not seen yet", "unknown", "unknown"],
        "gone": ["err", "Offline", "offline", "offline"],
        "manual": ["muted", "Manual", "unknown", "unknown"],
        "manual, long ago": ["muted", "Manual", "unknown", "unknown"],  # nobody is watching it
        "answers": ["ok", "Online", "online", "online"],
        "slow": ["warn", "Slow to answer", "degraded", "online"],
        "down": ["err", "Offline · 5 min ago", "offline", "offline"],
        "napping": ["muted", "Last seen 2 h ago", "unknown", "offline"],
        "just added": ["muted", "Waiting for first check", "unknown", "unknown"],
    }
    assert run_ui(tmp_path, build(conn), PILLS) == {  # finding 9: one that is gone is offline
        "online": ["answers", "on the network", "slow"],
        "offline": ["away", "down", "gone", "napping"],
        "unknown": ["asleep", "just added", "manual", "manual, long ago", "never seen"],
    }
    silent = run_ui(tmp_path, build(conn, NOW + timedelta(hours=2)), CHIPS)
    assert {tuple(look[2:] + look[:2]) for name, look in silent.items() if "manual" not in name} == {
        ("unknown", "unknown", "muted", "Probe offline")}  # fmt: skip


def test_presence_shows_on_cards_rows_and_in_the_inspector(conn, home, tmp_path):
    tv = passive(conn, home, mac_address=MAC)
    ingest(conn, home, seen=[(TV_IP, MAC)])
    pages = run_ui(tmp_path, build(conn), f"""
const rows = main("devices");
ui.view = "cards";
print([rows, main("devices"), drawer({tv}, "overview")]);
""")
    assert all("Active on LAN" in page for page in pages)


def test_the_page_keeps_its_strict_policy():
    source, styles = (STATIC / "app.js").read_text(), (STATIC / "styles.css").read_text()
    assert not re.search(r"""\sstyle\s*=\s*["'`$]""", source) and ".style." not in source
    assert "<script" not in source and "<style" not in source and "setProperty" not in source
    assert not re.search(r"\son[a-z]+\s*=\s*[\"'`]", source)
    assert not re.search("[\U0001f300-\U0001faff☀-➿️]", source + styles)
    assert not re.search(r"url\(|@import|https?://", styles)
    assert ".quiet-gate" in styles
    subprocess.run(["node", "--check", str(STATIC / "app.js")], check=True, timeout=30)  # noqa: S607
