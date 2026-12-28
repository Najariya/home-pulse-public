"""DNS traffic from AdGuard Home (#32): schema v9, the probe's collector (v0.7), the hub's rules,
what the Guardian learns, the owner-only route and the Traffic tab.

Everything here is synthetic: made-up answers from a pretend AdGuard Home, private or
documentation addresses, reserved names, and the public names of makers' clouds."""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from home_pulse import cli, dashboard, db, demo, guardian, models, probe, services
from home_pulse.ai_config import Endpoint
from home_pulse.backup_bundle import create_backup_bundle, verify_backup_bundle
from home_pulse.models import ActionCaseIn, ProbeDnsDomain, ProbeDnsSummary, ProbeReport

from .conftest import NOW, add_device, add_household
from .test_ai_config import ok, send
from .test_app import bearer
from .test_dashboard_pulse import click_ui
from .test_db import v8_database
from .test_probe import FakeHub
from .test_read_only import (
    FAMILY,
    OWNER,
    UI,
    actions_in,
    assert_read_only_refusal,
    make_client,
    render_everything,
    run_ui,
    who,
)

REAL_CLIENT = httpx.Client  # some tests hand the probe a pretend one
URL = "http://127.0.0.1:3000"
PASSWORD = "synthetic-adguard-pass-4242"  # noqa: S105
SUBNET = "192.168.50.0/24"
TV, CAM, PHONE = "192.168.50.20", "192.168.50.21", "192.168.50.22"
AT_HOME = Endpoint("profile", "Studio", "http://test-studio:8000/v1", "m", None, "a")
DEEPSEEK = Endpoint("profile", "DeepSeek", "https://api.deepseek.com/v1", "m", "sk-synthetic-1", "d")
STATIC = Path(__file__).parents[1] / "src/home_pulse/static"
MXCHIP = "88:a6:8d:00:00:0"  # a module maker's public prefix, the rest made up
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


@pytest.fixture(autouse=True)
def fresh_probe_memory(monkeypatch):
    monkeypatch.setattr(probe, "_memory", probe._Memory())


@pytest.fixture
def home(conn) -> int:
    return add_household(conn)


# ---------------------------------------------------------------- schema v9


def dump(conn) -> dict[str, list[tuple]]:
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                         "AND name NOT LIKE 'sqlite_%'")]  # fmt: skip
    return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")] for t in tables}  # noqa: S608


def test_upgrade_to_v9_keeps_every_row_and_adds_the_dns_tables(tmp_path, capsys):
    data = tmp_path / "var"
    data.mkdir()
    old = v8_database(data / "home-pulse.db")
    old.execute("DELETE FROM attachments WHERE action_case_id IS NULL")
    [stored] = [r[0] for r in old.execute("SELECT stored_filename FROM attachments")]
    old.execute("UPDATE attachments SET size_bytes = 9")
    old.commit()
    before = dump(old)
    old.close()
    assert before["devices"] and before["action_cases"] and before["case_events"]
    (data / "uploads").mkdir()
    (data / "uploads" / stored).write_bytes(b"synthetic")

    conn = db.open_db(data / "home-pulse.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) == 13
    after = dump(conn)
    assert after.pop("dns_snapshots") == after.pop("dns_device_stats") == []
    assert after.pop("dns_domains") == after.pop("dns_recent_queries") == []
    assert after.pop("dns_daily_stats") == []
    assert after.pop("dns_custom_rules") == after.pop("probe_commands") == []
    assert after == before
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

    def links(table):
        return {(r["from"], r["table"], r["on_delete"])
                for r in conn.execute(f"PRAGMA foreign_key_list({table})")}  # fmt: skip

    assert links("dns_snapshots") == {("household_id", "households", "CASCADE")}
    assert links("dns_device_stats") == {
        ("household_id", "households", "CASCADE"), ("device_id", "devices", "SET NULL"),
        ("discovered_id", "discovered_devices", "SET NULL")}  # fmt: skip
    indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"idx_dns_device_household", "idx_dns_device_device"} <= indexes
    services.ingest_dns_summary(conn, 1, summary(asker(TV)), NOW)
    conn.commit()
    conn.close()

    assert cli.main(["doctor", "--data-dir", str(data)]) == 0
    assert "Schema version: v13 (this build expects v13)" in capsys.readouterr().out
    bundle = create_backup_bundle(data / "home-pulse.db", data / "uploads", tmp_path / "bundle")
    verify_backup_bundle(bundle)
    copy = sqlite3.connect(bundle / "home-pulse.db")
    assert copy.execute("SELECT client_ip FROM dns_device_stats").fetchall() == [(TV,)]
    copy.close()


def test_a_failed_v9_upgrade_leaves_the_v8_database_untouched(tmp_path, monkeypatch):
    v8_database(tmp_path / "v8.db").close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:8], db.MIGRATIONS[8] + "\nSELECT nope;"])
    conn = db.connect(tmp_path / "v8.db")
    before = dump(conn)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 8
    assert dump(conn) == before
    conn.close()


def test_the_database_itself_guards_dns_rows(conn, home):
    row = "INSERT INTO dns_device_stats (household_id, client_ip, updated_at{}) VALUES (1, ?, 'x'{})"
    conn.execute(row.format("", ""), (TV,))
    for column, value in (("queries_24h", "-1"), ("blocked_24h", "-1"), ("malware_24h", "-1"),
                          ("anomaly_kind", "'made_up'"), ("household_id", "99")):  # fmt: skip
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(f"UPDATE dns_device_stats SET {column} = {value}")  # noqa: S608
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(row.format("", ""), (TV,))  # one row per address in a home


# ---------------------------------------------------------------- the probe: where it may ask


@pytest.mark.parametrize(("given", "used"), [
    ("http://127.0.0.1:3000", "http://127.0.0.1:3000"), ("http://localhost", "http://localhost"),
    ("http://127.0.0.1:3000/", "http://127.0.0.1:3000"), ("https://[::1]:8443", "https://[::1]:8443"),
    (" HTTP://LOCALHOST:80 ", "http://localhost:80"),
])  # fmt: skip
def test_adguard_is_asked_on_this_machine(given, used):
    assert probe.validate_adguard_url(given) == used


@pytest.mark.parametrize("url", [
    "http://192.168.11.5:3000", "http://10.0.0.2", "http://100.64.0.7:3000", "http://203.0.113.9",
    "http://mini.tailnet.ts.net:3000", "http://adguard.example", "http://localhost.evil.example",
    "http://127.0.0.1.evil.example", "http://127.0.0.2:3000", "http://0.0.0.0:3000", "http://[::]:3000",
    "http://[::ffff:127.0.0.1]:3000", "http://2130706433:3000", "http://[fe80::1]:3000",
    f"http://admin:{PASSWORD}@127.0.0.1:3000", f"http://{PASSWORD}@localhost", "http://@127.0.0.1",
    f"http://127.0.0.1:3000/?p={PASSWORD}", "http://127.0.0.1:3000?", f"http://127.0.0.1/#{PASSWORD}",
    "http://127.0.0.1:3000#", "http://127.0.0.1\\@evil.example", "http://127.0.0.1\n.evil.example",
    "http://127.0.0.1:3000/control", "http://127.0.0.1:99999", "ftp://127.0.0.1", "file:///etc/passwd",
    "127.0.0.1:3000", "", None,
])  # fmt: skip
def test_adguard_anywhere_else_is_refused_without_repeating_the_address(url):
    with pytest.raises(ValueError) as refused:
        probe.validate_adguard_url(url)
    assert PASSWORD not in str(refused.value)


# ---------------------------------------------------------------- the probe: reading AdGuard


def lookup(who_asked, name, reason="NotFilteredNotFound", *, ago=timedelta(minutes=1), now=NOW) -> dict:
    return {"client": who_asked, "question": {"name": name, "type": "A", "class": "IN"},
            "reason": reason, "time": (now - ago).isoformat(), "client_info": {"name": "x"}}  # fmt: skip


class AdGuard:
    """A pretend AdGuard Home. ``answers`` by path is JSON, raw bytes, a status or an error."""

    def __init__(self, log=(), **stats) -> None:
        self.answers = {
            "/control/status": {"protection_enabled": True, "running": True, "version": "v0.0.0"},
            "/control/stats": {"time_units": "hours", **stats},
            "/control/querylog": {"data": list(log), "oldest": ""},
        }
        self.seen: list[httpx.Request] = []
        self.client = self.connect()

    def connect(self, **options) -> httpx.Client:
        return REAL_CLIENT(transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        answer = self.answers[request.url.path]
        answer = answer(request) if callable(answer) else answer
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, headers={"Location": "http://evil.example/"})
        if isinstance(answer, bytes):
            return httpx.Response(200, content=answer)
        return httpx.Response(200, json=answer)

    def read(self, *login, now=NOW, **options) -> dict:
        found = probe.collect_adguard_summary(URL, *login, now=now, client=self.client, **options)
        ProbeDnsSummary.model_validate(found)  # what the hub will say
        return found


def test_the_summary_puts_adguards_counters_and_its_log_together():
    hours = [0] * 20 + [100, 200, 300, 400]
    adguard = AdGuard(
        [lookup(TV, "Stream.Example."), lookup(TV, "stream.example"),
         lookup(TV, "ads.example", "FilteredBlackList", ago=timedelta(hours=2)),
         lookup(PHONE, "login.bad.example", "FilteredSafeBrowsing", ago=timedelta(hours=5))],
        num_dns_queries=1000, num_blocked_filtering=50, num_replaced_safebrowsing=4,
        num_replaced_parental=2, num_replaced_safesearch=1, avg_processing_time=0.0123,
        dns_queries=hours, blocked_filtering=[0] * 23 + [50],
        replaced_safebrowsing=[0] * 18 + [4] + [0] * 5, replaced_parental=[0] * 23 + [2],
        top_clients=[{TV: 700}, {PHONE: 1}, {CAM: 40}, {"127.0.0.1": 9}],
    )  # fmt: skip
    found = adguard.read()
    assert (found["provider"], found["protection_enabled"]) == ("adguard_home", True)
    assert found["total_queries_24h"] == 1000 and found["malware_blocked_24h"] == 4
    assert found["blocked_queries_24h"] == 57  # filter lists, bad sites, adult sites, safe search
    assert found["avg_processing_ms"] == 12.3  # AdGuard says seconds
    assert found["hourly_queries"][-4:] == [100, 200, 300, 400]
    assert found["hourly_blocked"][18] == 4 and found["hourly_blocked"][23] == 52
    assert found["hourly_malware"][18] == 4 and sum(found["hourly_malware"]) == 4
    rows = {row["client_ip"]: row for row in found["clients"]}
    assert set(rows) == {TV, PHONE, CAM}
    assert found["clients"][0]["client_ip"] == PHONE  # a bad site first, however quiet the device
    tv = rows[TV]
    assert (tv["queries_24h"], tv["blocked_24h"], tv["malware_24h"]) == (700, 1, 0)
    assert tv["top_domains"] == [
        {"domain": "stream.example", "count": 2, "blocked": 0, "category": "normal"},
        {"domain": "ads.example", "count": 1, "blocked": 1, "category": "tracker"}]  # fmt: skip
    assert tv["hourly"][23] == 0 and tv["hourly"][22] == 2  # at 06:00 sharp a minute ago was hour 5
    assert tv["hourly"][21] + tv["hourly"][20] == 1
    assert (rows[PHONE]["malware_24h"], rows[PHONE]["blocked_24h"]) == (1, 1)
    assert rows[PHONE]["top_domains"][0]["category"] == "malware"
    assert rows[CAM]["queries_24h"] == 40 and rows[CAM]["top_domains"] == []


@pytest.mark.parametrize(("reason", "verdict"), [
    ("NotFilteredNotFound", "normal"), ("NotFilteredWhiteList", "normal"), ("Rewrite", "normal"),
    ("FilteredInvalid", "normal"), (None, "normal"), (7, "normal"),
    ("FilteredSafeBrowsing", "malware"), ("FilteredMalware", "malware"), ("phishing", "malware"),
    ("FilteredBlackList", "tracker"), ("FilteredBlockedService", "tracker"),
    ("FilteredParental", "tracker"), ("FilteredSafeSearch", "tracker"),
])  # fmt: skip
def test_block_reasons(reason, verdict):
    assert probe.dns_verdict(reason) == verdict


def test_only_private_addresses_of_the_home_are_devices():
    asked = [TV, "10.1.2.3", "172.16.0.9", "fd00::5", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.251",  # noqa: S104
             "203.0.113.5", "100.64.0.8", "169.254.1.1", "fe80::1", "2001:db8::1", "ff02::fb",
             "tv.local", "", None, 5]  # fmt: skip
    found = AdGuard([lookup(address, "a.example") for address in asked],
                    top_clients=[{"127.0.0.1": 50}, {"203.0.113.5": 50}]).read()  # fmt: skip
    assert {row["client_ip"] for row in found["clients"]} == {TV, "10.1.2.3", "172.16.0.9", "fd00::5"}


def test_names_are_tidied_and_anything_that_is_not_a_public_name_is_left_out():
    names = ["A.Example.", "a.example", "20.50.168.192.in-addr.arpa", "tv.local", "router.lan", "nas",
             "192.168.50.1", "https://a.example/page?q=1", "a.example/page", "a b.example", "a\n.example",
             "x" * 119 + ".example", "", None, 7, "-bad.example"]  # fmt: skip
    [row] = AdGuard([lookup(TV, name) for name in names]).read()["clients"]
    assert row["top_domains"] == [{"domain": "a.example", "count": 2, "blocked": 0, "category": "normal"}]
    assert row["queries_24h"] == len(names)  # they still count as lookups


def test_at_most_twelve_names_and_a_bad_one_always_among_them():
    log = [lookup(TV, f"n{n}.example") for n in range(30) for _ in range(3)]
    log.append(lookup(TV, "rare.bad.example", "FilteredSafeBrowsing"))
    [row] = AdGuard(log).read()["clients"]
    assert len(row["top_domains"]) == 12
    assert row["top_domains"][0] == {"domain": "rare.bad.example", "count": 1, "blocked": 1,
                                     "category": "malware"}  # fmt: skip


def test_devices_of_the_home_come_first_when_there_are_too_many():
    log = [lookup(f"10.0.{n // 250}.{n % 250 + 1}", "a.example") for n in range(300) for _ in range(2)]
    found = AdGuard([*log, lookup(TV, "a.example")]).read(subnet=SUBNET)
    assert len(found["clients"]) == 256 and found["clients"][0]["client_ip"] == TV


@pytest.mark.parametrize(("stats", "total", "last_hour"), [
    ({}, 1, 0),  # nothing but the log to go by
    ({"num_dns_queries": 90}, 90, 0),
    ({"dns_queries": [5, 6]}, 11, 6),  # just installed: two hours so far
    ({"dns_queries": [1] * 24 + [2] * 24, "num_dns_queries": 72, "top_clients": [{TV: 72}]}, 48, 2),
    ({"time_units": "days", "dns_queries": [900] * 30, "num_dns_queries": 27000}, 1, 0),
    ({"num_dns_queries": "many", "dns_queries": {"a": 1}, "avg_processing_time": "fast"}, 1, 0),
    ({"num_dns_queries": -5, "dns_queries": [None, "x", -3, True, 1e12], "top_clients": [7, {TV: "x"}]}, 1, 0),
])  # fmt: skip
def test_statistics_of_any_length_or_shape(stats, total, last_hour):
    found = AdGuard([lookup(TV, "a.example")], **stats).read()
    assert found["total_queries_24h"] == total and found["hourly_queries"][23] == last_hour
    assert found["clients"][0]["queries_24h"] == 1  # a count over several days is not a day's


@pytest.mark.parametrize(("stated", "ms"), [(0.0004, 0.4), (0.34, 340), (0, 0), (45.5, 45.5), (-1, None),
                                            (None, None), ("1", None), (True, None)])  # fmt: skip
def test_processing_time_in_milliseconds(stated, ms):
    assert AdGuard(avg_processing_time=stated).read()["avg_processing_ms"] == ms


def test_hours_are_whole_utc_hours_ending_with_the_present_one():
    now = datetime(2026, 12, 16, 6, 40, tzinfo=UTC)
    log = [lookup(TV, "a.example", ago=ago, now=now) for ago in (
        timedelta(minutes=5), timedelta(minutes=41), timedelta(hours=23), timedelta(hours=23, minutes=30),
        timedelta(hours=24), timedelta(days=3), timedelta(hours=-3))]  # fmt: skip
    log += [{**log[0], "time": bad} for bad in ("yesterday", None, 5, "", "9999-99-99T00:00:00Z")]
    log.append({**log[0], "time": "2026-12-16T12:05:00.123456789+05:30"})  # AdGuard's own precision
    [row] = AdGuard(log).read(now=now)["clients"]
    # 23 and 23.5 hours ago are both in the oldest hour, 07:00 yesterday; 24 hours ago is too old
    assert row["hourly"] == [2] + [0] * 21 + [1, 2] and row["queries_24h"] == 5


def test_a_running_probe_remembers_the_day_the_log_page_cannot_hold():
    """The log hands over only its newest page. A bad site from the morning must not vanish from
    the summary by noon, and no lookup may count twice."""
    seen: list = []
    first = [lookup(TV, "morning.bad.example", "FilteredSafeBrowsing", ago=timedelta(minutes=1))]
    AdGuard(first).read(seen=seen)
    later = NOW + timedelta(hours=2)
    page = [lookup(TV, "a.example", ago=timedelta(minutes=1), now=later)]
    [row] = AdGuard(page).read(now=later, seen=seen)["clients"]
    assert (row["queries_24h"], row["malware_24h"]) == (2, 1)
    [row] = AdGuard(page).read(now=later, seen=seen)["clients"]  # the same page again
    assert row["queries_24h"] == 2 and sum(row["hourly"]) == 2
    [row] = AdGuard(page).read(now=later + timedelta(hours=22), seen=seen)["clients"]
    assert (row["queries_24h"], row["malware_24h"]) == (1, 0) and len(seen) == 1  # a day later: gone


def test_a_log_page_that_is_too_big_is_asked_for_shorter():
    def page(request):
        big = request.url.params["limit"] == "1000"
        return b"[" + b" " * probe.ADGUARD_MAX_BYTES if big else {"data": [lookup(TV, "a.example")]}

    adguard = AdGuard()
    adguard.answers["/control/querylog"] = page
    assert adguard.read()["clients"][0]["queries_24h"] == 1
    assert [r.url.params.get("limit") for r in adguard.seen if r.url.path == "/control/querylog"] == ["1000", "250"]


def test_the_login_goes_only_to_adguard_and_only_when_there_is_one():
    adguard = AdGuard()
    adguard.read()
    adguard.read("admin", None)
    assert all("authorization" not in request.headers for request in adguard.seen)
    adguard.seen.clear()
    found = adguard.read("admin", PASSWORD)
    sent = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    assert [r.headers["authorization"] for r in adguard.seen] == [sent] * 6
    assert {r.url.host for r in adguard.seen} == {"127.0.0.1"}
    assert PASSWORD not in json.dumps(found) and "admin" not in json.dumps(found)


BROKEN = [401, 403, 500, 302, httpx.ConnectError(f"refused {PASSWORD}"), httpx.ReadTimeout("slow"),
          b"<html>login</html>", b"[1, 2]", b"\xff\xfe", b"", b"[" * 100_000,
          b" " * (2 * 1024 * 1024 + 1)]  # fmt: skip


@pytest.mark.parametrize("path", ["/control/status", "/control/stats", "/control/querylog"])
@pytest.mark.parametrize("answer", BROKEN, ids=range(len(BROKEN)))
def test_a_broken_adguard_never_costs_the_heartbeat(monkeypatch, capsys, path, answer):
    adguard = AdGuard()
    adguard.answers[path] = answer
    monkeypatch.setattr(probe.httpx, "Client", adguard.connect)
    monkeypatch.setattr(probe, "run_check", lambda kind, target: probe.CheckResult("online", 1.0))
    hub = FakeHub(SUBNET)
    hub.get = lambda url: httpx.Response(200, request=httpx.Request("GET", url), json={
        "household": {"subnet_cidr": SUBNET},
        "targets": [{"device_id": 1, "check_type": "ping", "check_target": TV}]})  # fmt: skip
    assert probe.run_cycle(hub, use_arp=False, adguard_url=URL, adguard_user="admin",
                           adguard_pass=PASSWORD) == {"checked": 1, "discovered": 0}  # fmt: skip
    [report] = hub.reports
    assert report["results"][0]["status"] == "online" and "dns" not in report
    said = "".join(capsys.readouterr())
    assert "AdGuard DNS summary failed" in said and "health checks are still sent" in said
    assert PASSWORD not in said and "Basic " not in said
    assert "evil.example" not in {r.url.host for r in adguard.seen}  # no redirect followed


def test_the_cycle_sends_a_summary_now_and_then_every_interval(monkeypatch, capsys):
    adguard = AdGuard([lookup(TV, "a.example", ago=timedelta(0), now=datetime.now(UTC))])
    monkeypatch.setattr(probe.httpx, "Client", adguard.connect)
    hub, options = FakeHub(SUBNET), {"use_arp": False, "adguard_url": URL, "adguard_user": "admin",
                                     "adguard_pass": PASSWORD, "adguard_interval": 300}  # fmt: skip
    probe.run_cycle(hub, **options)
    probe.run_cycle(hub, **options)
    probe._memory.last_adguard -= 301
    probe.run_cycle(hub, **options)
    assert ["dns" in report for report in hub.reports] == [True, False, True]
    assert hub.reports[2]["dns"]["clients"][0]["queries_24h"] == 1  # the same lookup, counted once
    assert ProbeReport.model_validate(hub.reports[0]).dns is not None
    assert PASSWORD not in json.dumps(hub.reports) + "".join(capsys.readouterr())
    probe.run_cycle(FakeHub(SUBNET), use_arp=False)
    assert len(adguard.seen) == 12  # and never without --adguard-url


def test_a_summary_that_would_make_the_report_too_big_stays_behind(monkeypatch, capsys):
    monkeypatch.setattr(probe, "collect_adguard_summary", lambda *a, **kw: {"pad": "x" * 900_000})
    hub = FakeHub(SUBNET)
    probe.run_cycle(hub, use_arp=False, adguard_url=URL)
    assert "dns" not in hub.reports[0] and "too big to send" in capsys.readouterr().err


def test_the_real_client_ignores_proxies_and_redirects(monkeypatch):
    options = {}

    def made(**given):
        options.update(given)
        return AdGuard().connect()

    monkeypatch.setattr(probe.httpx, "Client", made)
    probe.collect_adguard_summary(URL)
    assert options == {"trust_env": False, "follow_redirects": False}


def test_probe_flags_and_their_environment(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(probe, "run_probe", lambda *a, **kw: calls.append(kw) or 0)
    monkeypatch.setenv("HOME_PULSE_TOKEN", "synthetic-test-token")
    for name in ("URL", "USER", "PASS"):
        monkeypatch.delenv(f"HOME_PULSE_ADGUARD_{name}", raising=False)
    names = ("adguard_url", "adguard_user", "adguard_pass", "adguard_interval")
    base = ["probe", "--hub", "http://127.0.0.1:1", "--once"]

    def run(*flags):
        assert cli.main([*base, *flags]) == 0
        return tuple(calls[-1][name] for name in names)

    assert run() == (None, None, None, 300)  # off unless asked for
    assert run("--adguard-url", URL, "--adguard-user", "me", "--adguard-interval", "5") == (URL, "me", None, 60)
    assert "HOME_PULSE_ADGUARD_PASS is empty" in capsys.readouterr().err
    monkeypatch.setenv("HOME_PULSE_ADGUARD_URL", URL)
    monkeypatch.setenv("HOME_PULSE_ADGUARD_USER", "envuser")
    monkeypatch.setenv("HOME_PULSE_ADGUARD_PASS", PASSWORD)
    assert run() == (URL, "envuser", PASSWORD, 300)
    monkeypatch.setenv("OTHER_PASS", "synthetic-other")
    assert run("--adguard-pass-env", "OTHER_PASS", "--adguard-user", "flag")[1:3] == ("flag", "synthetic-other")
    assert PASSWORD not in "".join(capsys.readouterr())


def test_an_adguard_on_another_machine_stops_the_probe_before_it_starts(monkeypatch, capsys):
    monkeypatch.setenv("HOME_PULSE_TOKEN", "synthetic-test-token")
    monkeypatch.setattr(probe, "run_cycle", lambda *a, **kw: pytest.fail("must not run"))
    url = f"http://admin:{PASSWORD}@192.168.11.5:3000"
    assert cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once", "--adguard-url", url]) == 2
    said = capsys.readouterr()
    assert "error: --adguard-url:" in said.err and PASSWORD not in said.err + said.out


# ---------------------------------------------------------------- what the hub accepts


def asker(ip, queries=100, *domains, hourly=None, blocked=0, malware=0) -> dict:
    """One device in a summary. ``domains``: (name, lookups, kind)."""
    return {"client_ip": ip, "queries_24h": queries, "blocked_24h": blocked, "malware_24h": malware,
            "hourly": hourly or [0] * 24,
            "top_domains": [{"domain": name, "count": count, "category": kind,
                             "blocked": count if kind in ("malware", "tracker") else 0}
                            for name, count, kind in domains]}  # fmt: skip


def summary(*clients, **fields) -> ProbeDnsSummary:
    values = {"protection_enabled": True, "clients": list(clients), "avg_processing_ms": 4.5,
              "total_queries_24h": sum(c["queries_24h"] for c in clients),
              "blocked_queries_24h": sum(c["blocked_24h"] for c in clients),
              "malware_blocked_24h": sum(c["malware_24h"] for c in clients),
              "hourly_queries": [0] * 23 + [9], "hourly_blocked": [0] * 23 + [2],
              "hourly_malware": [0] * 24, **fields}  # fmt: skip
    return ProbeDnsSummary.model_validate(values)


GOOD = summary(asker(TV, 5, ("a.example", 5, "normal"))).model_dump()


@pytest.mark.parametrize("change", [
    {"provider": "pihole"}, {"total_queries_24h": -1}, {"total_queries_24h": 2**70},
    {"protection_enabled": "maybe"}, {"hourly_queries": [1] * 23}, {"hourly_blocked": [-1] * 24},
    {"hourly_malware": None}, {"avg_processing_ms": float("nan")}, {"avg_processing_ms": -1},
    {"clients": "none"}, {"clients": GOOD["clients"] * 257}, {"clients": [{"client_ip": "tv"}]},
    {"clients": [{"client_ip": TV, "hourly": [0] * 25}]},
    {"clients": [{"client_ip": TV, "top_domains": [{"domain": "a.example", "count": 1}] * 13}]},
    *({"clients": [{"client_ip": TV, "top_domains": [{"domain": "a.example", "count": 1, **bad}]}]}
      for bad in ({"count": 0}, {"count": 1_000_001}, {"blocked": 2}, {"blocked": -1}, {"category": "x"},
                  {"domain": "https://a.example/x"}, {"domain": "a.example/x"}, {"domain": "a b"},
                  {"domain": "a.example?q=1"}, {"domain": "<b>"}, {"domain": "x\x00.example"},
                  {"domain": "x" * 121}, {"domain": "192.168.50.1"}, {"domain": ""})),
])  # fmt: skip
def test_a_malformed_summary_is_dropped_and_the_report_still_counts(change):
    with pytest.raises(ValidationError):
        ProbeDnsSummary.model_validate({**GOOD, **change})
    report = ProbeReport.model_validate({"results": [{"device_id": 1, "status": "online"}],
                                         "dns": {**GOOD, **change}})  # fmt: skip
    assert report.dns is None and len(report.results) == 1


@pytest.mark.parametrize("dns", [None, 7, "x", [], {}, True, [GOOD]])
def test_a_summary_that_is_no_summary_is_dropped_too(dns):
    assert ProbeReport.model_validate({"dns": dns}).dns is None
    assert ProbeReport.model_validate({"dns": GOOD}).dns is not None


def test_names_and_addresses_are_kept_in_one_spelling():
    assert ProbeDnsDomain(domain=" Cloud.Example. ", count=3).domain == "cloud.example"
    assert models.ProbeDnsClient(client_ip="FD00:0:0::5").client_ip == "fd00::5"


# ---------------------------------------------------------------- the hub's rules


def rows(conn, **options) -> dict[str, dict]:
    return {c["client_ip"]: c for c in services.traffic_summary(conn, NOW, **options)["clients"]}


def ingest(conn, home, *clients, now=NOW, **fields) -> None:
    services.ingest_dns_summary(conn, home, summary(*clients, **fields), now)


def stranger(conn, home, ip, **fields) -> int:
    row = {"household_id": home, "ip_address": ip, "first_seen_at": db.iso(NOW),
           "last_seen_at": db.iso(NOW), "state": "pending", **fields}  # fmt: skip
    return conn.execute(f"INSERT INTO discovered_devices ({', '.join(row)}) "  # noqa: S608
                        f"VALUES ({', '.join('?' * len(row))})", tuple(row.values())).lastrowid  # fmt: skip


def lamp(conn, home, ip=TV, **fields) -> int:
    return add_device(conn, home, **{"name": "Desk Lamp", "category": "iot", "ip_address": ip,
                                     "role_mode": "passive", "check_type": "none",
                                     "check_target": None, **fields})  # fmt: skip


@pytest.mark.parametrize(("domain", "clue"), [
    ("philips.com", "Philips Smart Air Purifier"), ("eu.api.airmatters.com", "Philips Smart Air Purifier"),
    ("evil-philips.com", None), ("philips.com.evil.example", None), ("notphilips.com", None),
    ("a1.tuyaeu.com", "Tuya smart device"), ("dreame.tech", "Dreame"), ("n-wap.tplinkcloud.com", "TP-Link"),
    ("support.brother.co.jp", "Brother"), ("www.cpplusworld.com", "CP Plus / Dahua CCTV"),
    ("bravia.sony.net", "Sony"), ("api.io.mi.com", "Xiaomi"), ("semi.com", None), ("gateway.icloud.com", "Apple"),
    ("google.com", None), ("fonts.gstatic.com", None), ("x.googleapis.com", None), ("com", None),
])  # fmt: skip
def test_vendor_clues_match_whole_names_only(domain, clue):
    assert services.vendor_of_domain(domain) == clue


@pytest.mark.parametrize(("domain", "said", "category"), [
    ("philips.com", "malware", "malware"), ("philips.com", "tracker", "tracker"),
    ("philips.com", "normal", "vendor_cloud"), ("evil-philips.com", "vendor_cloud", "normal"),
    ("www.easy4ipcloud.com", "normal", "p2p"), ("easy4ipcloud.com.evil.example", "p2p", "normal"),
    ("p2p.camera.example", "normal", "p2p"), ("eu.dahuap2p.example", "normal", "p2p"),
    ("cpplus.example", "normal", "p2p"), ("m.tutk.com", "normal", "p2p"), ("nottutk.com", "p2p", "normal"),
    ("notp2p.example", "normal", "normal"), ("a.example", "normal", "normal"),
])  # fmt: skip
def test_domain_categories(domain, said, category):
    assert services.domain_category(domain, said) == category


def test_an_address_leads_to_the_device_that_has_it(conn, home):
    away = add_household(conn, "Away", subnet="198.51.100.0/24")
    tv = lamp(conn, home, name="Hall TV", category="tv")
    lamp(conn, away, CAM, name="Someone else's")
    old = lamp(conn, home, PHONE, name="Archived")
    services.set_archived(conn, old, True, NOW)
    waiting = stranger(conn, home, CAM, hostname="new-cam")
    ingest(conn, home, asker(TV), asker(CAM), asker(PHONE))
    found = rows(conn)
    assert (found[TV]["device_id"], found[TV]["display_name"], found[TV]["device_category"]) == (tv, "Hall TV", "tv")
    assert (found[CAM]["device_id"], found[CAM]["discovered_id"]) == (None, waiting)
    assert found[CAM]["display_name"] == "new-cam"
    assert found[PHONE]["device_id"] is None and found[PHONE]["display_name"] == PHONE
    assert set(found[TV]) >= {
        "client_ip", "household_id", "household_name", "device_id", "device_name", "device_category",
        "discovered_id", "display_name", "queries_24h", "blocked_24h", "malware_24h", "top_domains",
        "hourly", "anomaly_kind", "anomaly_summary", "vendor_clue", "updated_at", "is_stale"}  # fmt: skip


def test_links_follow_a_device_that_moves_is_archived_or_deleted(conn, home):
    away = add_household(conn, "Away", subnet="198.51.100.0/24")
    device = lamp(conn, home)
    ingest(conn, home, asker(TV), asker(CAM))

    def linked():
        return {r["client_ip"]: r["device_id"] for r in conn.execute("SELECT * FROM dns_device_stats")}

    def save(**changes):
        row = services.get_row(conn, "devices", device)
        services.save_device(conn, services.device_input(row, changes), NOW, device)

    assert linked() == {TV: device, CAM: None}
    save(ip_address=CAM)
    assert linked() == {TV: None, CAM: device}
    save(name="Reading Lamp")
    assert rows(conn)[CAM]["display_name"] == "Reading Lamp"
    services.set_archived(conn, device, True, NOW)
    assert linked() == {TV: None, CAM: None}
    services.set_archived(conn, device, False, NOW)
    save(household_id=away)  # its old address stays behind
    assert linked() == {TV: None, CAM: None}
    save(household_id=home)
    assert linked()[CAM] == device
    conn.execute("DELETE FROM devices WHERE id = ?", (device,))
    assert linked()[CAM] is None and len(rows(conn)) == 2


def test_approving_or_linking_a_waiting_device_moves_its_lookups_along(conn, home):
    server = lamp(conn, home, "192.168.50.99", name="Server", category="computer")
    first = stranger(conn, home, TV, mac_address=f"{MXCHIP}1", hostname="plug")
    second = stranger(conn, home, CAM, mac_address="00:00:5e:00:53:71")
    ingest(conn, home, asker(TV), asker(CAM))
    device = services.act_on_discovered(conn, first, "promote", NOW)
    assert rows(conn)[TV]["device_id"] == device
    services.link_discovered(conn, second, models.DiscoveredLinkIn(device_id=server), NOW)
    assert rows(conn)[CAM]["device_id"] == server  # its second address, through the gate's record


def test_a_fresh_summary_replaces_the_old_one_and_drops_who_is_gone(conn, home):
    other = add_household(conn, "Away", subnet="198.51.100.0/24")
    ingest(conn, home, asker(TV, 5), asker(CAM, 6))
    ingest(conn, other, asker(TV, 7))
    before = conn.execute("SELECT id FROM dns_device_stats WHERE household_id = ? AND client_ip = ?",
                          (home, TV)).fetchone()[0]  # fmt: skip
    ingest(conn, home, asker(TV, 50), asker(PHONE, 1), now=NOW + timedelta(minutes=5))
    kept = conn.execute("SELECT id, client_ip, queries_24h FROM dns_device_stats WHERE household_id = ? "
                        "ORDER BY id", (home,)).fetchall()  # fmt: skip
    assert [tuple(r) for r in kept][0] == (before, TV, 50) and {r[1] for r in kept} == {TV, PHONE}
    assert conn.execute("SELECT COUNT(*) FROM dns_snapshots").fetchone()[0] == 2
    assert conn.execute("SELECT queries_24h FROM dns_device_stats WHERE household_id = ?",
                        (other,)).fetchall()[0][0] == 7  # fmt: skip
    ingest(conn, home)
    assert len(rows(conn, household_id=home)) == 0


def test_a_blocked_bad_site_beats_every_other_finding(conn, home):
    lamp(conn, home, category="camera")
    ingest(conn, home, asker(TV, 100, ("p2p.cam.example", 50, "normal"), ("www.bad.example", 3, "malware"),
                              hourly=night(100), blocked=3, malware=3))  # fmt: skip
    row = rows(conn)[TV]
    assert row["anomaly_kind"] == "malware_blocked"
    assert row["anomaly_summary"] == "3 lookups of known malware or phishing sites were blocked (bad.example)."


@pytest.mark.parametrize(("category", "kind"), [("camera", "p2p_cloud"), ("nvr", "p2p_cloud"), ("tv", None)])
def test_a_camera_on_a_cloud_relay(conn, home, category, kind):
    lamp(conn, home, category=category, name="Porch Eye", vendor="Dahua")
    ingest(conn, home, asker(TV, 50, ("www.easy4ipcloud.com", 40, "normal")))
    row = rows(conn)[TV]
    assert row["anomaly_kind"] == kind and row["top_domains"][0]["category"] == "p2p"
    assert ("easy4ipcloud.com" in row["anomaly_summary"]) == (kind is not None)


def night(count, hours=(1, 2, 3, 4), now=NOW) -> list[int]:
    """24 hourly counts that end now, with ``count`` lookups spread over these hours in India."""
    last = now.replace(minute=0, second=0, microsecond=0)
    starts = [(last - timedelta(hours=back)).astimezone(services.IST).hour for back in range(23, -1, -1)]
    return [count // len(hours) if hour in hours else 0 for hour in starts]


@pytest.mark.parametrize("minutes", [0, 17, 45, 59, 60 * 7 + 31, 60 * 15 + 5])
def test_night_is_one_to_five_in_india_whatever_the_time_now(minutes):
    now = NOW + timedelta(minutes=minutes)
    assert services.night_queries(night(80, now=now), now) == 80
    assert services.night_queries(night(80, hours=(0, 5), now=now), now) == 0
    assert services.night_queries([1] * 24, now) == 4


def test_night_hours_by_hand():
    """At 11:30 in India the 24 hours began at 12:30 yesterday: 01:30, 02:30, 03:30 and 04:30 are
    the hours 13 to 16."""
    hourly = [0] * 24
    hourly[13:17] = [1, 2, 4, 8]
    assert services.night_queries(hourly, NOW) == 15 and sum(hourly) == 15
    assert services.night_queries([0] * 12 + [9] + [0] * 4 + [9] + [0] * 6, NOW) == 0


@pytest.mark.parametrize(("category", "queries", "at_night", "flagged"), [
    ("iot", 100, 40, True), ("camera", 60, 40, True), ("appliance", 100, 100, True), ("other", 100, 60, True),
    ("iot", 100, 36, False), ("iot", 59, 56, False), ("computer", 100, 100, False), ("tv", 100, 100, False),
])  # fmt: skip
def test_a_busy_night(conn, home, category, queries, at_night, flagged):
    lamp(conn, home, category=category)
    hourly = night(at_night)
    hourly[23] = queries - at_night
    ingest(conn, home, asker(TV, queries, hourly=hourly))
    row = rows(conn)[TV]
    assert (row["anomaly_kind"] == "night_burst") is flagged
    assert not flagged or f"{at_night} of its {queries} lookups" in row["anomaly_summary"]


def test_a_probe_restarted_at_night_does_not_make_every_gadget_restless(conn, home):
    """Its log then holds only night hours, while AdGuard counted a whole day."""
    lamp(conn, home)
    ingest(conn, home, asker(TV, 500, hourly=night(80)))
    assert rows(conn)[TV]["anomaly_kind"] is None


CLUE = ("eu.airmatters.com", 20, "normal")


@pytest.mark.parametrize(("fields", "flagged"), [
    ({"name": "Smart device"}, True),  # says only what kind of thing it is
    ({"name": f"Device {TV}"}, True),
    ({"name": "Bedroom Thing", "mac_address": f"{MXCHIP}1"}, True),  # a maker of parts
    ({"name": "Bedroom Thing", "vendor": "Espressif"}, True),
    ({"name": "Bedroom Thing"}, False),  # somebody named it
    ({"name": "Philips Purifier", "mac_address": f"{MXCHIP}1"}, False),  # it already goes by that
    ({"name": "Smart device", "vendor": "Philips"}, False),
])  # fmt: skip
def test_a_clue_to_a_device_nobody_identified(conn, home, fields, flagged):
    lamp(conn, home, **fields)
    ingest(conn, home, asker(TV, 30, CLUE))
    row = rows(conn)[TV]
    assert row["vendor_clue"] == "Philips Smart Air Purifier"
    assert (row["anomaly_kind"] == "mystery_iot_clue") is flagged
    assert not flagged or "eu.airmatters.com" in row["anomaly_summary"]


def test_a_clue_goes_away_once_the_device_has_its_name(conn, home):
    device = lamp(conn, home, name="Smart device")
    ingest(conn, home, asker(TV, 30, CLUE))
    assert rows(conn)[TV]["anomaly_kind"] == "mystery_iot_clue"
    row = services.get_row(conn, "devices", device)
    services.save_device(conn, services.device_input(row, {"name": "Philips Air Purifier"}), NOW, device)
    assert rows(conn)[TV]["anomaly_kind"] is None


@pytest.mark.parametrize(("state", "flagged"), [(None, True), ("pending", True), ("quarantined", True),
                                                ("guest", False), ("ignored", False)])  # fmt: skip
def test_a_clue_about_a_device_that_is_not_tracked(conn, home, state, flagged):
    """Once the owner decided that it is a guest or not worth following, it is left alone."""
    if state:
        stranger(conn, home, TV, state=state)
    ingest(conn, home, asker(TV, 30, CLUE))
    assert (rows(conn)[TV]["anomaly_kind"] == "mystery_iot_clue") is flagged


def test_two_makers_level_are_no_clue_and_nor_is_google_or_a_bad_site(conn, home):
    ingest(conn, home, asker(TV, 30, ("a.philips.com", 5, "normal"), ("b.sony.com", 5, "normal")),
           asker(CAM, 30, ("google.com", 50, "normal"), ("evil-philips.com", 9, "normal")),
           asker(PHONE, 30, ("a.philips.com", 5, "normal"), ("b.sony.com", 6, "normal")))  # fmt: skip
    assert {ip: row["vendor_clue"] for ip, row in rows(conn).items()} == {TV: None, CAM: None, PHONE: "Sony"}


def test_the_summary_counts_sorts_and_scopes(conn, home):
    away = add_household(conn, "Away", subnet="198.51.100.0/24")
    lamp(conn, home, CAM, name="Porch Eye", category="camera")
    ingest(conn, home, asker(TV, 10, CLUE), asker(CAM, 20, ("p2p.cam.example", 9, "normal")),
           asker(PHONE, 5, ("bad.example", 1, "malware"), blocked=1, malware=1),
           asker("192.168.50.30", 900), asker("192.168.50.31", 950))  # fmt: skip
    found = services.traffic_summary(conn, NOW)
    assert set(found) == {"households", "totals", "hourly_24h", "clients", "effectiveness"}
    assert [c["anomaly_kind"] for c in found["clients"]] == ["malware_blocked", "p2p_cloud", "mystery_iot_clue", None, None]
    assert [c["queries_24h"] for c in found["clients"]][3:] == [950, 900]
    assert found["totals"] == {"queries_24h": 1885, "blocked_24h": 1, "malware_24h": 1, "needs_review": 3,
                               "connected_homes": 1, "total_homes": 2}  # fmt: skip
    assert found["hourly_24h"] == {"queries": [0] * 23 + [9], "blocked": [0] * 23 + [2], "malware": [0] * 24}
    assert [(h["name"], h["connected"], h["reported_at"]) for h in found["households"]] == [
        ("Away", False, None), ("Test Home", True, db.iso(NOW))]  # fmt: skip
    ingest(conn, away, asker(TV, 100))
    assert services.traffic_summary(conn, NOW)["hourly_24h"]["queries"][23] == 18
    only = services.traffic_summary(conn, NOW, household_id=away)
    assert only["totals"]["queries_24h"] == 100 and only["totals"]["total_homes"] == 1
    assert {c["household_id"] for c in only["clients"]} == {away}


def test_an_old_summary_is_said_to_be_old_and_then_left_out(conn, home):
    ingest(conn, home, asker(TV, 10))

    def after(**delta):
        found = services.traffic_summary(conn, NOW + timedelta(**delta))
        return found, found["totals"]["connected_homes"], [c["is_stale"] for c in found["clients"]]

    assert after(minutes=20)[1:] == (1, [False]) and after(minutes=21)[1:] == (0, [True])
    found, *_ = after(hours=3)
    assert found["hourly_24h"]["queries"] == [0] * 20 + [9, 0, 0, 0]  # unknown hours stay empty
    assert found["households"][0]["is_stale"] and found["totals"]["queries_24h"] == 10
    found, connected, stale = after(hours=25)
    assert (connected, stale, found["totals"]["queries_24h"]) == (0, [], 0)
    assert found["households"][0]["reported_at"] == db.iso(NOW)  # when it was last heard of stays


def test_deleting_a_home_takes_its_dns_rows_along(conn, home):
    ingest(conn, home, asker(TV))
    conn.execute("DELETE FROM hardening_checks")
    conn.execute("DELETE FROM households WHERE id = ?", (home,))
    assert conn.execute("SELECT (SELECT COUNT(*) FROM dns_snapshots) + "
                        "(SELECT COUNT(*) FROM dns_device_stats)").fetchone()[0] == 0  # fmt: skip


# ---------------------------------------------------------------- cases and the Guardian


def test_a_dns_case_opens_once_with_its_steps(conn, home):
    device = lamp(conn, home, name="Porch Eye", category="camera")
    data = ActionCaseIn(household_id=home, device_id=device, issue_key=f"dns:{device}:p2p_cloud",
                        title="Camera uses a cloud relay: Porch Eye", kind="dns_anomaly")  # fmt: skip
    case = services.open_or_get_case(conn, data, NOW)
    assert len(case["playbook"]) == 5 and "Porch Eye" in case["playbook"][0]["detail"]
    assert services.open_or_get_case(conn, data, NOW)["id"] == case["id"]


def told(conn, to, case_id) -> str:
    [asked] = guardian.prepare_finding_analysis(conn, NOW, [to], case_id, "What is this?").asked
    return asked.messages[1]["content"]


@pytest.fixture
def busy(conn, home) -> dict[str, int]:
    """A camera on a relay, a phone with one blocked bad site and private browsing, and a gadget
    nobody identified."""
    cam = lamp(conn, home, CAM, name="Porch Eye", category="camera", mac_address="00:00:5e:00:53:21")
    ingest(
        conn, home,
        asker(CAM, 90, ("p2p.cam.example", 9, "normal"), ("00005e005321.iot.example", 5, "normal"),
               ("0-00-5e-00-53-21.p2p.example", 4, "normal")),
        asker(PHONE, 70, ("private-clinic.example", 40, "normal"), ("bad.example", 1, "malware"),
               ("tracker.shop.example", 6, "tracker"), blocked=7, malware=1),
        asker(TV, 30, CLUE, ("quiet-hobby.example", 8, "normal")),
        asker("192.168.50.77", 20, ("private-news.example", 20, "normal")),
    )  # fmt: skip
    return {"cam": cam}


@pytest.mark.parametrize("to", [AT_HOME, DEEPSEEK])
def test_a_model_gets_the_findings_and_never_anybodys_browsing(conn, home, busy, to):
    brief = guardian.prepare_brief(conn, NOW, [to]).asked[0].messages[1]["content"]
    [asked] = guardian.prepare_answer(conn, NOW, [to], "What does Porch Eye do?")
    texts = brief + asked.messages[-1]["content"]
    for finding in ("bad.example", "p2p.cam.example", "airmatters.com", "Philips Smart Air Purifier"):
        assert finding in brief
    assert "eu.airmatters.com" not in brief  # parent domain only (Fable finding 2)
    for private in ("private-clinic", "quiet-hobby", "private-news", "tracker.shop", "192.168.50.77",
                    "005321", "00-53-21"):  # fmt: skip
        assert private not in texts
    assert bool(IPV4.search(texts)) is (to is AT_HOME)


@pytest.mark.parametrize("to", [AT_HOME, DEEPSEEK])
def test_a_case_tells_the_model_what_its_device_looked_up(conn, home, busy, to):
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, device_id=busy["cam"], issue_key=f"dns:{busy['cam']}:p2p_cloud",
        title="Relay", summary=rows(conn)[CAM]["anomaly_summary"], kind="dns_anomaly"), NOW)  # fmt: skip
    text = told(conn, to, case["id"])
    assert '"dns_last_24_hours"' in text and "p2p.cam.example" in text and "005321" not in text
    unknown = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, issue_key=f"dns:{PHONE}:malware_blocked", title=f"Bad site: {PHONE}",
        summary=rows(conn)[PHONE]["anomaly_summary"], kind="dns_anomaly"), NOW)  # fmt: skip
    text = told(conn, to, unknown["id"])
    assert "bad.example" in text and "private-clinic" not in text  # also without a known device
    assert bool(IPV4.search(text)) is (to is AT_HOME)


def test_the_brief_without_a_model_names_the_dns_findings(conn, home, busy):
    def brief(now=NOW):
        items = guardian.build_rules_brief(guardian.build_guardian_context(conn, now), now)["items"]
        return {item["title"]: item["severity"] for item in items}

    found = brief()
    assert found[f"A known bad site was blocked on {PHONE}"] == "high"
    assert found["Porch Eye uses a cloud relay"] == "low"
    assert found[f"A clue to what {TV} is"] == "low"
    old = brief(NOW + timedelta(hours=2))
    assert old[f"A known bad site was blocked on {PHONE}"] == "medium"  # not known to be recent


def test_without_adguard_the_model_is_told_nothing_was_counted(conn, home):
    said = guardian.build_guardian_context(conn, NOW)["dns_traffic"]
    assert said == {"homes_with_a_dns_filter": 0, "worth_a_look": {"count": 0, "list": []}}


# ---------------------------------------------------------------- the web app


def report(client, token, **fields):
    return client.post("/api/probe/report", json={"probe_version": "0.7.0", "results": [], **fields},
                       headers=bearer(token))  # fmt: skip


@pytest.fixture
def hub(client, app_conn):
    house = add_household(app_conn)
    token = services.rotate_probe_token(app_conn, house, NOW)
    app_conn.commit()
    return client, app_conn, house, token


def test_a_report_with_a_broken_summary_still_records_health(hub):
    app, conn, house, token = hub
    device = add_device(conn, house)
    conn.commit()
    results = [{"device_id": device, "status": "online", "latency_ms": 2.0}]
    for dns in ({"clients": "?"}, {**GOOD, "total_queries_24h": 2**70}, 5):
        answer = report(app, token, results=results, dns=dns)
        assert answer.json() == {"accepted": 1, "rejected": 0, "queued": 0}
    assert services.get_row(conn, "devices", device)["status"] == "online"
    assert conn.execute("SELECT COUNT(*) FROM dns_snapshots").fetchone()[0] == 0
    assert report(app, token, results=results, dns=GOOD).json()["accepted"] == 1
    assert conn.execute("SELECT total_queries_24h FROM dns_snapshots").fetchone()[0] == 5


def test_a_device_first_seen_in_the_same_report_is_linked(hub):
    app, conn, house, token = hub
    seen = {"ip_address": "192.0.2.50", "mac_address": f"{MXCHIP}5", "hostname": "purifier"}
    report(app, token, discovered=[seen], dns=summary(asker("192.0.2.50", 30, CLUE)).model_dump())
    [row] = ok(send(app, "GET", "/api/ui/traffic"))["clients"]
    assert row["discovered_id"] and row["queries_24h"] == 30


def test_the_traffic_route_answers_the_owner_only_from_the_page_itself(hub):
    app, conn, house, token = hub
    report(app, token, dns=GOOD)
    answer = send(app, "GET", "/api/ui/traffic")
    assert answer.headers["cache-control"] == "no-store"
    body = ok(answer)
    assert body["ok"] is True and body["totals"]["queries_24h"] == 5
    assert ok(send(app, "GET", f"/api/ui/traffic?household_id={house}"))["totals"]["total_homes"] == 1
    assert send(app, "GET", "/api/ui/traffic?household_id=999").status_code == 404
    for bad in ("0", "x", str(2**63)):
        assert send(app, "GET", f"/api/ui/traffic?household_id={bad}").status_code == 422
    for headers in ({}, {"X-Requested-With": "home-pulse", "Sec-Fetch-Site": "cross-site"},
                    {"X-Requested-With": "home-pulse", "Origin": "https://evil.example"},
                    {"Sec-Fetch-Site": "same-origin"}):  # fmt: skip
        refused = app.get("/api/ui/traffic", headers=headers)
        assert refused.status_code == 403 and "192.168" not in refused.text


def test_only_a_changed_malware_count_makes_the_brief_out_of_date(hub, monkeypatch):
    app, conn, house, token = hub
    asked = []
    real = guardian.prepare_brief
    monkeypatch.setattr(guardian, "prepare_brief", lambda *a, **kw: asked.append(1) or real(*a, **kw))
    monkeypatch.setattr(guardian, "write_brief", lambda draft, *a: {**guardian.rules_only(draft), "source": "llm"})
    ok(send(app, "POST", "/api/ui/ai/profiles", {"name": "S", "base_url": "http://test-studio:8000/v1",
                                                 "model": "m", "set_active": True}))  # fmt: skip

    def kept() -> bool:
        return ok(send(app, "GET", "/api/ui/guardian/brief"))["source"] == "llm"

    bad = summary(asker(PHONE, 5, ("bad.example", 1, "malware"), blocked=1, malware=1)).model_dump()
    worse = summary(asker(PHONE, 9, ("bad.example", 4, "malware"), blocked=4, malware=4)).model_dump()
    for dns, still in ((None, True), (GOOD, True), (GOOD, True), (bad, False), (bad, True), (worse, True),
                       (None, True), (GOOD, False)):  # fmt: skip
        ok(send(app, "POST", "/api/ui/guardian/brief", {}))
        assert kept()
        report(app, token, dns=dns)
        assert kept() is still


# ---------------------------------------------------------------- the family view


def mentions_dns(state: dict) -> bool:
    """``mdns_hints`` is something else: the names devices call out on the local network."""
    return bool(re.search(r"\bdns|adguard|bad\.example|airmatters|client_ip", json.dumps(state), re.I))


def test_a_viewer_gets_nothing_about_dns_from_the_server(tmp_path):
    with make_client(tmp_path / "var", admin_logins=(OWNER,)) as app:
        conn = db.connect(tmp_path / "var" / "home-pulse.db")
        house = add_household(conn)
        lamp(conn, house, CAM, name="Porch Eye", category="camera")
        ingest(conn, house, asker(PHONE, 9, ("bad.example", 1, "malware"), blocked=1, malware=1), asker(TV, 9, CLUE))
        services.open_or_get_case(conn, ActionCaseIn(
            household_id=house, issue_key=f"dns:{PHONE}:malware_blocked", kind="dns_anomaly",
            title=f"Known bad site blocked: {PHONE}", summary="It was bad.example."), NOW)  # fmt: skip
        conn.commit()
        conn.close()
        family, owner = who(FAMILY), who(OWNER)
        for path in ("/api/ui/traffic", f"/api/ui/traffic?household_id={house}", "/api/ui/traffic/x", "/traffic"):
            assert_read_only_refusal(app.get(path, headers=UI | family), path)
        assert app.get("/api/ui/traffic", headers=UI | owner).status_code == 200
        assert app.get("/traffic", headers=owner).status_code == 200  # the owner can reload the tab
        seen, own = (app.get("/api/ui/state", headers=login).json() for login in (family, owner))
    assert seen["traffic"] is None and own["traffic"]["totals"]["needs_review"] == 2
    assert not [key for key in seen["vocab"] if key.startswith("dns")]
    assert {"dns_anomaly_kinds", "dns_domain_categories"} <= set(own["vocab"])
    # The security checklist has always had a line about malware-blocking DNS, for everyone.
    assert not mentions_dns({**seen, "hardening": []}) and mentions_dns(own)


def test_a_read_only_hub_refuses_the_route_to_everyone(tmp_path):
    db.open_db(tmp_path / "home-pulse.db").close()
    with make_client(tmp_path, read_only=True) as app:
        assert_read_only_refusal(app.get("/api/ui/traffic", headers=UI), "/api/ui/traffic")
        assert app.get("/api/ui/state").json()["traffic"] is None


# ---------------------------------------------------------------- the page


@pytest.fixture
def shown(conn, tmp_path) -> dict:
    demo.seed(conn, tmp_path / "uploads", NOW)
    return dashboard.build_state(conn, NOW, mode="demo", version="t")


DNS_ACTIONS = {"case-dns", "dns-client", "dns-filter", "dns-show"}


def test_the_owner_sees_the_traffic_tab(shown, tmp_path):
    page = render_everything(tmp_path, shown)
    tab, drawers = page["tabs"]["traffic"], "".join(page["drawer"])
    assert 'data-tab="updates"' in page["top"] and 'data-tab="traffic"' in tab
    for words in ("DNS Lookups (24h)", "Blocked (24h)", "Needs Review", "AdGuard Coverage", "1 / 2",
                  "homes · 1.1.1.2 fallback", "24-Hour DNS Activity", "Blue: Allowed",
                  "Amber: Blocked ads/trackers", "Red: Blocked malware/anomaly", "All Devices",
                  "Blocked Threats", "Mystery IoT Clue", "Device DNS Inspector", "login-check.phishing.example",
                  "Blocked malware", "Fix / Reply (Action Case)", "Without one: Parents Home."):  # fmt: skip
        assert words in tab, words
    assert DNS_ACTIONS - {"dns-show"} <= actions_in(tab)
    assert "DNS traffic (24h)" in drawers and "View in AdGuard DNS" in drawers and "p2p.kestrel.example" in drawers
    assert tab.count("<rect") > 48 and "style=" not in tab + drawers
    assert not re.search(r'(?:height|y|width)="-|NaN|undefined|null', tab + drawers)


def test_a_viewer_has_no_trace_of_it(conn, shown, tmp_path):
    family = dashboard.build_state(conn, NOW, mode="demo", version="t", read_only=True)
    page = render_everything(tmp_path, family)  # asks for every tab, the owner's too
    text = "".join([page["top"], *page["tabs"].values(), *page["drawer"]])
    assert 'data-tab="traffic"' not in text and not actions_in(text) & DNS_ACTIONS
    assert "AdGuard" not in text and "DNS traffic" not in text and "phishing.example" not in text
    assert page["tabs"]["traffic"] == page["tabs"]["overview"]  # the address leads to the Overview


def test_a_home_without_adguard_gets_calm_instructions(conn, home, tmp_path):
    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    text = run_ui(tmp_path, state, 'print(main("traffic"));')
    assert "AdGuard Home has not reported yet" in text and "Primary DNS: the Mac mini" in text
    assert "1.1.1.2" in text and "--adguard-url" in text
    assert "err" not in re.findall(r'class="([^"]*)"', text) and "<svg class=\"dns-bars" not in text


def test_filters_the_inspector_and_the_night_in_red(shown, tmp_path):
    out = run_ui(tmp_path, shown, """
const views = {};
for (const show of ["all", "review", "threats", "mystery"]) { ui.traffic = { show, client: null }; views[show] = main("traffic"); }
ui.traffic = { show: "all", client: dnsKey(D().traffic.clients.find((c) => c.anomaly_kind === "night_burst")) };
const burst = main("traffic");
ui.home = String(D().households.find((h) => h.name === "Parents Home").id); ui.traffic = { show: "all", client: null };
print({ views, burst, parents: main("traffic") });""")  # fmt: skip
    count = {show: text.count("<tr class") for show, text in out["views"].items()}
    assert count == {"all": 8, "review": 4, "threats": 1, "mystery": 1}
    inspector = out["burst"][out["burst"].index('id="dnsInspector"'):]
    assert inspector.count('<rect class="dns-malware"') == 4 and "Between 1 and 5 at night" in inspector
    assert "has not reported yet" in out["parents"] and "phishing" not in out["parents"].replace("malware and phishing", "")


def test_the_page_and_the_hub_agree_on_the_night(tmp_path, shown):
    for minutes in (0, 29, 31, 60 * 9 + 45):
        now = NOW + timedelta(minutes=minutes)
        nights = run_ui(tmp_path, shown, f'print(hoursUntil("{db.iso(now)}").map((h) => isNight(h) ? 1 : 0));')
        assert services.night_queries(nights, now) == sum(nights) == 4


def test_reused_ip_credits_lookups_by_mac_not_wrong_device(conn):
    """PR #33 r1 finding 1: a visitor's phone at a tracked phone's old IP never frames it."""
    home = add_household(conn, subnet=SUBNET)
    iphone = add_device(conn, home, name="Naveen iPhone", category="other",
                        ip_address=PHONE, mac_address="02:aa:bb:cc:dd:01")
    report = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:99"},
            {"ip_address": "192.168.50.60", "mac_address": "02:aa:bb:cc:dd:01"},
        ],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 505, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [
                {"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                 "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1, "category": "malware"}]},
                {"client_ip": "192.168.50.60", "queries_24h": 500, "blocked_24h": 0, "malware_24h": 0,
                 "top_domains": [{"domain": "icloud.com", "count": 500, "blocked": 0, "category": "normal"}]},
            ],
        },
    })
    services.ingest_report(conn, services.get_row(conn, "households", home), report, NOW)
    by_ip = {c["client_ip"]: c for c in services.traffic_summary(conn, NOW)["clients"]}
    assert by_ip[PHONE]["device_id"] is None
    assert by_ip[PHONE]["anomaly_kind"] == "malware_blocked"
    assert by_ip["192.168.50.60"]["device_id"] == iphone


def test_dns_case_keys_do_not_collide_across_homes_or_reused_ips(shown, tmp_path):
    """PR #33 r1 finding 2."""
    k1 = run_ui(tmp_path, shown, """
print(dnsFinding({household_id: 1, device_id: null, discovered_id: null, client_ip: "192.168.50.9", anomaly_kind: "malware_blocked", display_name: "A", anomaly_summary: ""}).issue_key);""")
    k2 = run_ui(tmp_path, shown, """
print(dnsFinding({household_id: 2, device_id: null, discovered_id: null, client_ip: "192.168.50.9", anomaly_kind: "malware_blocked", display_name: "B", anomaly_summary: ""}).issue_key);""")
    k3 = run_ui(tmp_path, shown, """
print(dnsFinding({household_id: 1, device_id: null, discovered_id: 12, client_ip: "192.168.50.9", anomaly_kind: "malware_blocked", display_name: "C", anomaly_summary: ""}).issue_key);""")
    assert k1 == "dns:1:192.168.50.9:malware_blocked"
    assert k2 == "dns:2:192.168.50.9:malware_blocked"
    assert k3 == "dns:1:d12:malware_blocked"
    assert len({k1, k2, k3}) == 3
    assert guardian._DNS_CASE_RE.fullmatch(k1)[1] == "192.168.50.9"
    assert guardian._DNS_CASE_RE.fullmatch(k2)[1] == "192.168.50.9"


def test_stale_dns_rows_are_deleted_after_adguard_stops_reporting(conn, home):
    """PR #33 r1 finding 3."""
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 10, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": PHONE, "queries_24h": 10, "blocked_24h": 0, "malware_24h": 0,
                     "top_domains": [{"domain": "private-clinic.example", "count": 10, "blocked": 0}]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    assert conn.execute("SELECT COUNT(*) FROM dns_device_stats").fetchone()[0] == 1
    later = NOW + services.DNS_FORGOTTEN_AFTER + timedelta(minutes=1)
    services.ingest_report(conn, services.get_row(conn, "households", home), ProbeReport(probe_version="0.7.0"), later)
    assert conn.execute("SELECT COUNT(*) FROM dns_device_stats").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM dns_snapshots").fetchone()[0] == 1


@pytest.mark.parametrize("bad_url", [
    "http://127.0.0.1:s3cret",
    "http://admin:s3cret\u2100@127.0.0.1:3000",
    "http://admin:s3cret\uff1a123@127.0.0.1:3000",
])
def test_validate_adguard_url_never_echoes_secret_in_error(bad_url):
    """PR #33 r1 finding 4."""
    with pytest.raises(ValueError) as exc:
        probe.validate_adguard_url(bad_url)
    assert "s3cret" not in str(exc.value) and "admin" not in str(exc.value)


def test_named_computer_with_intel_wifi_is_not_flagged_as_mystery(conn, home):
    """PR #33 r1 finding 5."""
    pc = add_device(conn, home, name="ThinkPad X1", category="computer",
                    vendor="Lenovo", ip_address="192.168.50.30", mac_address="00:1b:77:11:22:33")
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 5000, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": "192.168.50.30", "queries_24h": 5000, "blocked_24h": 0, "malware_24h": 0,
                     "top_domains": [{"domain": "www.apple.com", "count": 1, "blocked": 0}]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    [row] = [c for c in services.traffic_summary(conn, NOW)["clients"] if c["device_id"] == pc]
    assert row["anomaly_kind"] is None


def test_cpplusworld_website_is_vendor_cloud_not_p2p_relay():
    """PR #33 r1 finding 6 + r2 finding 4."""
    assert services.domain_category("www.cpplusworld.com", "normal") == "vendor_cloud"
    assert services.domain_category("cpplusworld.com", "normal") == "vendor_cloud"
    assert services.domain_category("p2p.cpplusworld.com", "normal") == "p2p"
    assert services.domain_category("dahuap2p.cpplusworld.com", "normal") == "p2p"
    assert services.domain_category("easy4ipcloud.com", "normal") == "p2p"


def test_devices_behind_wifi_extender_sharing_one_mac_keep_their_own_ip_links(conn, home):
    """PR #33 r2 finding 1: a shared extender MAC in one report falls back to IP linking."""
    extender = add_device(conn, home, name="Hallway Extender", category="router",
                          ip_address="192.168.50.10", mac_address="02:ee:ee:00:00:01")
    purifier = add_device(conn, home, name="Living Purifier", category="appliance",
                          ip_address="192.168.50.11")
    report = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.10", "mac_address": "02:ee:ee:00:00:01"},
            {"ip_address": "192.168.50.11", "mac_address": "02:ee:ee:00:00:01"},
            {"ip_address": PHONE, "mac_address": "02:ee:ee:00:00:01"},
        ],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 15, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [
                {"client_ip": "192.168.50.11", "queries_24h": 10, "blocked_24h": 0, "malware_24h": 0,
                 "top_domains": [{"domain": "airmatters.com", "count": 10, "blocked": 0}]},
                {"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                 "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1, "category": "malware"}]},
            ],
        },
    })
    services.ingest_report(conn, services.get_row(conn, "households", home), report, NOW)
    by_ip = {c["client_ip"]: c for c in services.traffic_summary(conn, NOW)["clients"]}
    assert by_ip["192.168.50.11"]["device_id"] == purifier
    assert by_ip[PHONE]["device_id"] is None
    assert by_ip[PHONE]["anomaly_kind"] == "malware_blocked"
    assert all(c["device_id"] != extender for c in by_ip.values())


def test_named_laptop_with_blank_vendor_and_intel_wifi_is_not_mystery(conn, home):
    """PR #33 r2 finding 3."""
    pc = add_device(conn, home, name="ThinkPad X1", category="computer",
                    ip_address="192.168.50.31", mac_address="00:1b:77:11:22:44")
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 5000, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": "192.168.50.31", "queries_24h": 5000, "blocked_24h": 0, "malware_24h": 0,
                     "top_domains": [{"domain": "www.apple.com", "count": 1, "blocked": 0}]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    [row] = [c for c in services.traffic_summary(conn, NOW)["clients"] if c["device_id"] == pc]
    assert row["anomaly_kind"] is None


@pytest.mark.parametrize("action", ["guest", "ignore", "promote"])
def test_finding_analyzer_keeps_dns_evidence_after_gate_action(conn, action):
    """PR #33 r2 finding 2."""
    home = add_household(conn, subnet=SUBNET)
    services.ingest_report(conn, services.get_row(conn, "households", home), ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:55"}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 20, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 20, "blocked_24h": 1, "malware_24h": 1,
                         "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1, "category": "malware"}]}],
        },
    }), NOW)
    disc_id = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = ?", (PHONE,)).fetchone()[0]
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, discovered_id=disc_id, kind="dns_anomaly",
        issue_key=f"dns:{home}:d{disc_id}:malware_blocked", title="Bad site",
    ), NOW)
    services.act_on_discovered(conn, disc_id, action, NOW)
    draft = guardian.prepare_finding_analysis(conn, NOW, [AT_HOME], case["id"], "Checking this.")
    sent = draft.asked[0].messages[-1]["content"]
    assert "bad.example" in sent


def test_stale_remembered_mac_is_cleared_for_extender_and_reused_ip(conn):
    """Fable finding 1: both 2-report sequences clear stale MAC and link by IP cleanly."""
    # Sequence A: extender shares MAC across reports
    h1 = add_household(conn, name="Ext Home", subnet=SUBNET)
    add_device(conn, h1, name="Hallway Extender", category="router",
               ip_address="192.168.50.10", mac_address="02:ee:ee:00:00:01")
    purifier = add_device(conn, h1, name="Living Purifier", category="appliance",
                          ip_address="192.168.50.11")
    r1 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.11", "mac_address": "02:ee:ee:00:00:01"}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": "192.168.50.11", "queries_24h": 5, "blocked_24h": 1,
                         "malware_24h": 1,
                         "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                          "category": "malware"}]}],
        },
    })
    r2 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.10", "mac_address": "02:ee:ee:00:00:01"},
            {"ip_address": "192.168.50.11", "mac_address": "02:ee:ee:00:00:01"},
        ],
    })
    services.ingest_report(conn, services.get_row(conn, "households", h1), r1, NOW)
    services.ingest_report(conn, services.get_row(conn, "households", h1), r2, NOW)
    [ext_row] = services.traffic_summary(conn, NOW, household_id=h1)["clients"]
    assert ext_row["device_id"] == purifier

    # Sequence B: iPhone moves to .60 while guest takes .22
    h2 = add_household(conn, name="Move Home", subnet=SUBNET)
    add_device(conn, h2, name="Naveen iPhone", category="other",
               ip_address=PHONE, mac_address="02:aa:bb:cc:dd:01")
    d1 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:01"}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 5, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 0, "malware_24h": 0}],
        },
    })
    d2 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.60", "mac_address": "02:aa:bb:cc:dd:01"},
            {"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:99"},
        ],
    })
    d3 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:aa:bb:cc:dd:01"}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 1, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 1, "blocked_24h": 1, "malware_24h": 1,
                         "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                          "category": "malware"}]}],
        },
    })
    house = services.get_row(conn, "households", h2)
    services.ingest_report(conn, house, d1, NOW)
    services.ingest_report(conn, house, d2, NOW)
    services.ingest_report(conn, house, d3, NOW)
    [guest_row] = services.traffic_summary(conn, NOW, household_id=h2)["clients"]
    assert guest_row["device_id"] is None and guest_row["anomaly_kind"] == "malware_blocked"


def test_cloud_llm_only_sees_parent_vendor_domain_not_subdomain(conn, home):
    """Fable finding 2: careers.sony.com / jobs.apple.com never leave for DeepSeek."""
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 20, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": PHONE, "queries_24h": 20, "blocked_24h": 0, "malware_24h": 0,
                     "top_domains": [
                         {"domain": "careers.sony.com", "count": 12, "blocked": 0},
                         {"domain": "jobs.apple.com", "count": 8, "blocked": 0},
                     ]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    context = json.dumps(guardian.build_guardian_context(conn, NOW, include_private_ips=False))
    assert "careers.sony.com" not in context and "jobs.apple.com" not in context
    assert "sony.com" in context and "apple.com" in context


def test_approving_or_linking_moves_discovered_dns_case_key(conn):
    """Fable finding 3: dns:h:d<N>:kind moves to dns:h:<dev_id>:kind without splitting."""
    home = add_household(conn, subnet=SUBNET)
    services.ingest_report(conn, services.get_row(conn, "households", home), ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:77"}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                         "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                          "category": "malware"}]}],
        },
    }), NOW)
    disc_id = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = ?", (PHONE,)).fetchone()[0]
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, discovered_id=disc_id, kind="dns_anomaly",
        issue_key=f"dns:{home}:d{disc_id}:malware_blocked", title="Bad site",
    ), NOW)
    dev_id = services.promote_discovered(conn, disc_id, NOW)
    moved = services.get_action_case(conn, case["id"])
    assert moved["device_id"] == dev_id
    assert moved["issue_key"] == f"dns:{home}:{dev_id}:malware_blocked"


def test_auto_followed_sleeping_tv_keeps_its_dns_link_without_false_mystery(conn):
    """Fable r2 finding 1."""
    home = add_household(conn, name="TV Home", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:55:44:33:22:11"}],
    }), NOW)
    disc_id = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = ?", (PHONE,)).fetchone()[0]
    tv = services.promote_discovered(conn, disc_id, NOW, name="Sony TV", category="tv")
    # Simulate auto-follow moving the saved address to .60 while the old gate row still says .22
    conn.execute("UPDATE devices SET ip_address = '192.168.50.60' WHERE id = ?", (tv,))
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 10, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": "192.168.50.60", "queries_24h": 10, "blocked_24h": 0,
                     "malware_24h": 0,
                     "top_domains": [{"domain": "bravia.sony.com", "count": 10, "blocked": 0}]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    [row] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert row["device_id"] == tv and row["anomaly_kind"] is None


@pytest.mark.parametrize("via_queue", [False, True])
def test_two_report_reused_ip_never_blames_tracked_device(conn, via_queue):
    """Fable r2 finding 2 (true 2-report sequence, both hand-added & queue-approved)."""
    home = add_household(conn, name=f"TwoRep-{via_queue}", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    mac = "02:aa:bb:cc:dd:01"
    if via_queue:
        services.ingest_report(conn, house, ProbeReport.model_validate({
            "probe_version": "0.7.0",
            "discovered": [{"ip_address": PHONE, "mac_address": mac}],
        }), NOW)
        disc_id = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = ?", (PHONE,)).fetchone()[0]
        services.promote_discovered(conn, disc_id, NOW, name="Naveen iPhone", category="other")
    else:
        add_device(conn, home, name="Naveen iPhone", category="other", ip_address=PHONE, mac_address=mac)
    r1 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": mac}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 5, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 0, "malware_24h": 0}],
        },
    })
    r2 = ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": mac}],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 1, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": PHONE, "queries_24h": 1, "blocked_24h": 1, "malware_24h": 1,
                         "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                          "category": "malware"}]}],
        },
    })
    services.ingest_report(conn, house, r1, NOW)
    services.ingest_report(conn, house, r2, NOW)
    [row] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert row["device_id"] is None and row["anomaly_kind"] == "malware_blocked"
    # Report 3 (empty ARP, and a lamp edit between reports) must stay unlinked (Fable r3 #1).
    r3 = ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [],
        "dns": r2.dns.model_dump(),
    })
    services.ingest_report(conn, house, r3, NOW)
    [row3] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert row3["device_id"] is None and row3["anomaly_kind"] == "malware_blocked"
    lamp_id = add_device(conn, home, name="Lamp", category="iot", ip_address="192.168.50.90")
    services.save_device(
        conn, services.device_input(services.get_row(conn, "devices", lamp_id), {"name": "Lamp 2"}),
        NOW, lamp_id,
    )
    [row4] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert row4["device_id"] is None and row4["anomaly_kind"] == "malware_blocked"


def test_stale_mac_cleared_on_visitor_extender_and_single_arp_proxy(conn):
    """Fable r2 finding 3 (a, b, c)."""
    # (a) Visitor seen at .22 without DNS, then empty-ARP DNS report
    h1 = add_household(conn, name="Vis Home", subnet=SUBNET)
    house1 = services.get_row(conn, "households", h1)
    add_device(conn, h1, name="Naveen iPhone", category="other",
               ip_address=PHONE, mac_address="02:aa:bb:cc:dd:01")
    services.ingest_report(conn, house1, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:01"}],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 5, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 0, "malware_24h": 0}]},
    }), NOW)
    services.ingest_report(conn, house1, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:99"}],
    }), NOW)
    services.ingest_report(conn, house1, ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 1, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 1, "blocked_24h": 1, "malware_24h": 1,
                             "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                              "category": "malware"}]}]},
    }), NOW)
    [r_a] = services.traffic_summary(conn, NOW, household_id=h1)["clients"]
    assert r_a["device_id"] is None

    # (b) Extender MAC at .10 & .22 after iPhone leaves .22, then empty ARP on R3 (Fable r3 #1C)
    hb = add_household(conn, name="ExtB Home", subnet=SUBNET)
    house_b = services.get_row(conn, "households", hb)
    add_device(conn, hb, name="Hallway Extender", category="router",
               ip_address="192.168.50.10", mac_address="02:ee:ee:00:00:01")
    add_device(conn, hb, name="Naveen iPhone", category="other",
               ip_address=PHONE, mac_address="02:aa:bb:cc:dd:01")
    services.ingest_report(conn, house_b, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:aa:bb:cc:dd:01"}],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 5, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 0, "malware_24h": 0}]},
    }), NOW)
    services.ingest_report(conn, house_b, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.10", "mac_address": "02:ee:ee:00:00:01"},
            {"ip_address": PHONE, "mac_address": "02:ee:ee:00:00:01"},
        ],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 1, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 1, "blocked_24h": 1,
                             "malware_24h": 1,
                             "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                              "category": "malware"}]}]},
    }), NOW)
    services.ingest_report(conn, house_b, ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [],
    }), NOW)
    [r_b] = services.traffic_summary(conn, NOW, household_id=hb)["clients"]
    assert r_b["device_id"] is None and r_b["anomaly_kind"] == "malware_blocked"

    # (c) Extender saved as 'other' at .10 + IP-only purifier at .11, then extender MAC alone at
    # .11 on R2 must NOT steal the purifier back to the extender (Fable r3 #2).
    h2 = add_household(conn, name="Ext Proxy Home", subnet=SUBNET)
    house2 = services.get_row(conn, "households", h2)
    add_device(conn, h2, name="Hallway Extender", category="other",
               ip_address="192.168.50.10", mac_address="02:ee:ee:00:00:01")
    purifier = add_device(conn, h2, name="Living Purifier", category="appliance",
                          ip_address="192.168.50.11")
    services.ingest_report(conn, house2, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.10", "mac_address": "02:ee:ee:00:00:01"},
            {"ip_address": "192.168.50.11", "mac_address": "02:ee:ee:00:00:01"},
        ],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 1, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": "192.168.50.11", "queries_24h": 1, "blocked_24h": 1,
                             "malware_24h": 1,
                             "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                              "category": "malware"}]}]},
    }), NOW)
    services.ingest_report(conn, house2, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.11", "mac_address": "02:ee:ee:00:00:01"}],
    }), NOW)
    [r_c] = services.traffic_summary(conn, NOW, household_id=h2)["clients"]
    assert r_c["device_id"] == purifier


def test_finding_analyzer_and_why_never_leak_vendor_subdomain_or_pair_wrong_maker(conn, home):
    """Fable r2 findings 4 & 5."""
    dns = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 22, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": PHONE, "queries_24h": 22, "blocked_24h": 0, "malware_24h": 0,
                     "top_domains": [
                         {"domain": "jobs.apple.com", "count": 10, "blocked": 0},
                         {"domain": "a.sony.com", "count": 6, "blocked": 0},
                         {"domain": "b.sony.com", "count": 6, "blocked": 0},
                     ]}],
    })
    services.ingest_dns_summary(conn, home, dns, NOW)
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, kind="dns_anomaly",
        issue_key=f"dns:{home}:{PHONE}:mystery_iot_clue",
        title="Mystery", summary="It asks for careers.sony.com, which points to Sony.",
    ), NOW)
    draft = guardian.prepare_finding_analysis(conn, NOW, [DEEPSEEK], case["id"], "What is this?")
    sent = draft.asked[0].messages[-1]["content"]
    assert "careers.sony.com" not in sent and "jobs.apple.com" not in sent
    assert "a.sony.com" not in sent and "b.sony.com" not in sent
    assert "It asks for sony.com, which points to Sony." in sent


def test_hand_add_and_add_identity_move_discovered_dns_case(conn):
    """Fable r2 finding 6."""
    home = add_household(conn, name="MoveCase", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:11:22:33:44:55"}],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                             "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                              "category": "malware"}]}]},
    }), NOW)
    disc_id = conn.execute("SELECT id FROM discovered_devices WHERE ip_address = ?", (PHONE,)).fetchone()[0]
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=home, discovered_id=disc_id, kind="dns_anomaly",
        issue_key=f"dns:{home}:d{disc_id}:malware_blocked", title="Bad site",
    ), NOW)
    dev_id = add_device(conn, home, name="Phone", category="other",
                        ip_address=PHONE, mac_address="02:11:22:33:44:55")
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:11:22:33:44:55"}],
    }), NOW)
    moved = services.get_action_case(conn, case["id"])
    assert moved["device_id"] == dev_id
    assert moved["issue_key"] == f"dns:{home}:{dev_id}:malware_blocked"

    # Also exercise add_identity directly (Fable r3 #4)
    h2 = add_household(conn, name="IdentCase", subnet=SUBNET)
    house2 = services.get_row(conn, "households", h2)
    services.ingest_report(conn, house2, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:11:22:33:44:66"}],
        "dns": {"provider": "adguard_home", "protection_enabled": True,
                "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
                "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
                "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                             "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                              "category": "malware"}]}]},
    }), NOW)
    disc2 = conn.execute(
        "SELECT id FROM discovered_devices WHERE household_id = ? AND ip_address = ?", (h2, PHONE)
    ).fetchone()[0]
    case2 = services.open_or_get_case(conn, ActionCaseIn(
        household_id=h2, discovered_id=disc2, kind="dns_anomaly",
        issue_key=f"dns:{h2}:d{disc2}:malware_blocked", title="Bad site 2",
    ), NOW)
    laptop = add_device(conn, h2, name="Laptop", category="computer",
                        ip_address="192.168.50.80", mac_address="02:11:22:33:44:00")
    services.add_identity(
        conn, laptop, models.IdentityIn(mac_address="02:11:22:33:44:66", interface_label="Wi-Fi"),
        NOW,
    )
    moved2 = services.get_action_case(conn, case2["id"])
    assert moved2["device_id"] == laptop
    assert moved2["issue_key"] == f"dns:{h2}:{laptop}:malware_blocked"


def test_stale_visitor_gate_row_does_not_steal_sleeping_auto_followed_tv(conn):
    """Fable r3 finding 3: real factory-MAC auto-follow beats a stale visitor gate row."""
    home = add_household(conn, name="StaleGate", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    tv = add_device(conn, home, name="Sony TV", category="tv",
                    ip_address="192.168.50.22", mac_address="00:55:44:33:22:11")
    # Old visitor waiting at .60 from yesterday
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:99:88:77:66:55"}],
    }), NOW - timedelta(hours=12))
    # TV shows up at .60 with its factory MAC for FOLLOW_AFTER reports -> real auto-follow
    for step in range(services.FOLLOW_AFTER):
        services.ingest_report(conn, house, ProbeReport.model_validate({
            "probe_version": "0.7.0",
            "discovered": [{"ip_address": "192.168.50.60", "mac_address": "00:55:44:33:22:11"}],
        }), NOW + timedelta(minutes=step))
    assert services.get_row(conn, "devices", tv)["ip_address"] == "192.168.50.60"
    # First DNS summary arrives while TV is asleep (empty ARP)
    later = NOW + timedelta(minutes=services.FOLLOW_AFTER + 5)
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 10, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": "192.168.50.60", "queries_24h": 10, "blocked_24h": 0,
                         "malware_24h": 0,
                         "top_domains": [{"domain": "bravia.sony.com", "count": 10, "blocked": 0}]}],
        },
    }), later)
    [row] = services.traffic_summary(conn, later, household_id=home)["clients"]
    assert row["device_id"] == tv and row["anomaly_kind"] is None


def test_dhcp_churn_still_credits_real_tracked_device_mac(conn):
    """Fable r4 N1: non-router tracked MAC alone at another device's saved IP is DHCP churn."""
    malware_dns = lambda ip: {  # noqa: E731
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": ip, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                     "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                      "category": "malware"}]}],
    }

    # (a) TV (MAC, saved .22) leases IP-only Purifier's .60 -> credited to TV, never Purifier
    h1 = add_household(conn, name="ChurnA", subnet=SUBNET)
    house1 = services.get_row(conn, "households", h1)
    tv = add_device(conn, h1, name="TV", category="tv",
                    ip_address="192.168.50.22", mac_address="02:55:44:33:22:11")
    add_device(conn, h1, name="Purifier", category="appliance", ip_address="192.168.50.60")
    services.ingest_report(conn, house1, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:55:44:33:22:11"}],
        "dns": malware_dns("192.168.50.60"),
    }), NOW)
    [r1] = services.traffic_summary(conn, NOW, household_id=h1)["clients"]
    assert r1["device_id"] == tv and r1["anomaly_kind"] == "malware_blocked"
    services.ingest_report(conn, house1, ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [], "dns": malware_dns("192.168.50.60"),
    }), NOW + timedelta(minutes=5))
    [r2] = services.traffic_summary(conn, NOW + timedelta(minutes=5), household_id=h1)["clients"]
    assert r2["device_id"] == tv and r2["anomaly_kind"] == "malware_blocked"

    # (b) Phone (.22) and Pad (.23) swap leases -> each MAC gets its own traffic
    h2 = add_household(conn, name="ChurnB", subnet=SUBNET)
    house2 = services.get_row(conn, "households", h2)
    phone = add_device(conn, h2, name="Phone", category="other",
                       ip_address="192.168.50.22", mac_address="02:aa:00:00:00:01")
    pad = add_device(conn, h2, name="Pad", category="other",
                     ip_address="192.168.50.23", mac_address="02:aa:00:00:00:02")
    services.ingest_report(conn, house2, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.22", "mac_address": "02:aa:00:00:00:02"},
            {"ip_address": "192.168.50.23", "mac_address": "02:aa:00:00:00:01"},
        ],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 10, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [
                {"client_ip": "192.168.50.22", "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                 "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                  "category": "malware"}]},
                {"client_ip": "192.168.50.23", "queries_24h": 5, "blocked_24h": 0,
                 "malware_24h": 0},
            ],
        },
    }), NOW)
    by_ip = {c["client_ip"]: c for c in services.traffic_summary(conn, NOW, household_id=h2)["clients"]}
    assert by_ip["192.168.50.22"]["device_id"] == pad
    assert by_ip["192.168.50.23"]["device_id"] == phone

    # (c) After Repro A (.22 marked '' on MAC-bearing iPhone), tracked iPad takes .22
    h3 = add_household(conn, name="ChurnC", subnet=SUBNET)
    house3 = services.get_row(conn, "households", h3)
    add_device(conn, h3, name="iPhone", category="other",
               ip_address=PHONE, mac_address="02:bb:00:00:00:01")
    ipad = add_device(conn, h3, name="iPad", category="other",
                      ip_address="192.168.50.23", mac_address="02:bb:00:00:00:02")
    services.ingest_report(conn, house3, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:bb:00:00:00:01"}],
        "dns": malware_dns(PHONE),
    }), NOW)
    services.ingest_report(conn, house3, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:bb:00:00:00:01"}],
        "dns": malware_dns(PHONE),
    }), NOW + timedelta(minutes=1))
    [disputed] = services.traffic_summary(conn, NOW + timedelta(minutes=1), household_id=h3)["clients"]
    assert disputed["device_id"] is None
    services.ingest_report(conn, house3, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": PHONE, "mac_address": "02:bb:00:00:00:02"}],
        "dns": malware_dns(PHONE),
    }), NOW + timedelta(minutes=2))
    [reclaimed] = services.traffic_summary(conn, NOW + timedelta(minutes=2), household_id=h3)["clients"]
    assert reclaimed["device_id"] == ipad
    # iPad sleeps while iPhone is still at .60 (Fable r5 #1): .22 keeps iPad's MAC & link.
    services.ingest_report(conn, house3, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:bb:00:00:00:01"}],
        "dns": malware_dns(PHONE),
    }), NOW + timedelta(minutes=3))
    [asleep] = services.traffic_summary(conn, NOW + timedelta(minutes=3), household_id=h3)["clients"]
    assert asleep["device_id"] == ipad
    services.ingest_report(conn, house3, ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [], "dns": malware_dns(PHONE),
    }), NOW + timedelta(minutes=4))
    [still_ipad] = services.traffic_summary(conn, NOW + timedelta(minutes=4), household_id=h3)["clients"]
    assert still_ipad["device_id"] == ipad

    # Visitor variant (Fable r5 #1): visitor at .22 keeps its discovered_id when it sleeps.
    h4 = add_household(conn, name="ChurnD", subnet=SUBNET)
    house4 = services.get_row(conn, "households", h4)
    add_device(conn, h4, name="iPhone", category="other",
               ip_address=PHONE, mac_address="02:bb:00:00:00:11")
    services.ingest_report(conn, house4, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": PHONE, "mac_address": "02:ee:00:00:00:99"},
            {"ip_address": "192.168.50.60", "mac_address": "02:bb:00:00:00:11"},
        ],
        "dns": malware_dns(PHONE),
    }), NOW)
    [vis_awake] = services.traffic_summary(conn, NOW, household_id=h4)["clients"]
    assert vis_awake["discovered_id"] is not None and vis_awake["device_id"] is None
    services.ingest_report(conn, house4, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:bb:00:00:00:11"}],
        "dns": malware_dns(PHONE),
    }), NOW + timedelta(minutes=1))
    [vis_asleep] = services.traffic_summary(conn, NOW + timedelta(minutes=1), household_id=h4)["clients"]
    assert vis_asleep["discovered_id"] == vis_awake["discovered_id"]
    assert vis_asleep["device_id"] is None


def test_moved_device_marks_new_dns_row_disputed_without_prior_mac(conn):
    """Fable r4 N2: brand-new DNS row at a moved device's old IP starts disputed ('')."""
    home = add_household(conn, name="NewDisputed", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    add_device(conn, home, name="iPhone", category="other",
               ip_address=PHONE, mac_address="02:cc:00:00:00:01")
    # R1: iPhone is already at .60; malware DNS at .22 (absent from ARP, no prior DNS row)
    malware = {
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 5, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
        "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [{"client_ip": PHONE, "queries_24h": 5, "blocked_24h": 1, "malware_24h": 1,
                     "top_domains": [{"domain": "bad.example", "count": 1, "blocked": 1,
                                      "category": "malware"}]}],
    }
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [{"ip_address": "192.168.50.60", "mac_address": "02:cc:00:00:00:01"}],
        "dns": malware,
    }), NOW)
    [r1] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert r1["device_id"] is None and r1["anomaly_kind"] == "malware_blocked"
    # R2: empty ARP -> must stay unlinked
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0", "discovered": [], "dns": malware,
    }), NOW + timedelta(minutes=5))
    [r2] = services.traffic_summary(conn, NOW + timedelta(minutes=5), household_id=home)["clients"]
    assert r2["device_id"] is None and r2["anomaly_kind"] == "malware_blocked"


def test_dual_mac_same_device_at_own_ip_stays_linked(conn):
    """Fable r4 N3: two MACs belonging to the same device at its own IP stay linked."""
    home = add_household(conn, name="DualMac", subnet=SUBNET)
    house = services.get_row(conn, "households", home)
    laptop = add_device(conn, home, name="Laptop", category="computer",
                        ip_address="192.168.50.30", mac_address="02:dd:00:00:00:01")
    services.add_identity(
        conn, laptop, models.IdentityIn(mac_address="02:dd:00:00:00:02", interface_label="Wi-Fi"),
        NOW,
    )
    services.ingest_report(conn, house, ProbeReport.model_validate({
        "probe_version": "0.7.0",
        "discovered": [
            {"ip_address": "192.168.50.30", "mac_address": "02:dd:00:00:00:01"},
            {"ip_address": "192.168.50.30", "mac_address": "02:dd:00:00:00:02"},
        ],
        "dns": {
            "provider": "adguard_home", "protection_enabled": True,
            "total_queries_24h": 5, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
            "hourly_queries": [0] * 24, "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
            "clients": [{"client_ip": "192.168.50.30", "queries_24h": 5, "blocked_24h": 0,
                         "malware_24h": 0}],
        },
    }), NOW)
    [row] = services.traffic_summary(conn, NOW, household_id=home)["clients"]
    assert row["device_id"] == laptop


def test_a_case_from_the_tab_the_panel_and_the_brief_is_the_same_one(conn, shown, tmp_path):
    [phone] = [c for c in shown["traffic"]["clients"] if c["anomaly_kind"] == "malware_blocked"]
    brief = guardian.build_rules_brief(guardian.build_guardian_context(conn, NOW), NOW)
    [item] = [item for item in brief["items"] if "known bad site" in item["title"]]
    direct, from_brief = run_ui(tmp_path, shown, f"""
print([dnsFinding(D().traffic.clients[0]), briefFinding({json.dumps(item)})]);""")
    assert direct == from_brief
    expected_who = f"d{phone['discovered_id']}" if phone["discovered_id"] is not None else phone["client_ip"]
    assert direct["issue_key"] == f"dns:{phone['household_id']}:{expected_who}:malware_blocked"
    assert (direct["kind"], direct["severity"], direct["source"]) == ("dns_anomaly", "high", "probe")
    case = services.open_or_get_case(conn, ActionCaseIn.model_validate(direct), NOW)
    assert case["discovered_id"] == phone["discovered_id"] and len(case["playbook"]) == 5
    state = dashboard.build_state(conn, NOW, mode="demo", version="t")
    assert "Open case" in run_ui(tmp_path, state, 'print(main("traffic"));')


def test_pressing_the_button_opens_the_case(shown, tmp_path):
    [cam] = [c for c in shown["traffic"]["clients"] if c["anomaly_kind"] == "p2p_cloud"]
    sent = click_ui(tmp_path, shown, f"""
const button = {{ dataset: {{ key: "{cam['household_id']}|{cam['client_ip']}" }}, disabled: false }};
ACTIONS["case-dns"](button); await settle(); await settle();
print(sent);""")
    assert sent[0] == "POST /api/ui/cases"


def test_hostile_names_are_only_text(conn, home, tmp_path):
    stranger(conn, home, TV, hostname='"><img src=x onerror=alert(1)>')
    ingest(conn, home, asker(TV, 30, CLUE))
    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    text = run_ui(tmp_path, state, 'print(main("traffic"));')
    assert "<img" not in text and "&lt;img" in text


def test_the_page_keeps_its_strict_policy():
    source = (STATIC / "app.js").read_text()
    styles = (STATIC / "styles.css").read_text()
    assert not re.search(r"""\sstyle\s*=\s*["'`$]""", source) and ".style." not in source
    assert "<script" not in source and "<style" not in source and "setProperty" not in source
    assert not re.search("[\U0001f300-\U0001faff\u2600-\u27bf\ufe0f]", source + styles)
    assert not re.search(r"url\(|@import", styles)
    subprocess.run(["node", "--check", str(STATIC / "app.js")], check=True, timeout=30)  # noqa: S607


# ---------------------------------------------------------------- the demo


def test_the_demo_shows_one_of_each_and_stays_fresh(conn, tmp_path):
    demo.seed(conn, tmp_path, NOW)
    found = services.traffic_summary(conn, NOW)
    assert {c["anomaly_kind"] for c in found["clients"]} == {*models.DNS_ANOMALY_KINDS, None}
    assert (found["totals"]["connected_homes"], found["totals"]["total_homes"]) == (1, 2)
    names = {one["domain"] for c in found["clients"] for one in c["top_domains"]}
    assert all(name.endswith(".example") for name in names - {"eu.airmatters.com"})
    for minutes in range(1, 40):
        demo.tick(conn, NOW + timedelta(minutes=minutes))
    later = services.traffic_summary(conn, NOW + timedelta(minutes=40))
    assert later["totals"]["connected_homes"] == 1
    assert later["households"][0]["health"]["version"] == "v1.0.3"


# ------------------------------------------------ protection & lists health (#34)


def test_sanitize_upstream_strips_doh_secrets_and_comments():
    assert probe._sanitize_upstream("1.1.1.2") == "1.1.1.2"
    assert probe._sanitize_upstream("tls://1.1.1.2:853") == "tls://1.1.1.2:853"
    assert (
        probe._sanitize_upstream("https://user:secret@dns.nextdns.io/abc123?token=xyz#frag")
        == "https://dns.nextdns.io"
    )
    # Account-ID subdomains masked (Opus r1 #5, r2 N3)
    assert probe._sanitize_upstream("tls://abc123.dns.nextdns.io") == "tls://dns.nextdns.io"
    assert probe._sanitize_upstream("https://id1.dns1.nextdns.io/x") == "https://dns1.nextdns.io"
    assert probe._sanitize_upstream("tls://id2.dns2.nextdns.io") == "tls://dns2.nextdns.io"
    assert probe._sanitize_upstream("quic://dev1234.d.adguard-dns.com") == "quic://d.adguard-dns.com"
    assert probe._sanitize_upstream("tls://myid.dns.controld.com") == "tls://dns.controld.com"
    assert probe._sanitize_upstream("tls://abc.cloudflare-gateway.com") == "tls://cloudflare-gateway.com"
    assert probe._sanitize_upstream("https://user:12/34@host/x") is None
    # Malformed URLs/brackets and empty-after-masking hosts return None (Opus r1 #1, r2 N6)
    for bad in ("https://[2606:4700::1111/dns-query", "[::1", "a]b", "https://[zz]/x",
                "https://./x", ".", "# comment", "[/corp.local/]10.0.0.1", "sdns://AgcAAAAAAAAA"):
        assert probe._sanitize_upstream(bad) is None


def test_collect_adguard_summary_includes_health_and_survives_optional_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/control/status":
            return httpx.Response(200, json={
                "version": "v1.0.3", "protection_enabled": True, "running": True,
            })
        if path == "/control/stats":
            return httpx.Response(200, json={
                "time_units": "hours", "num_dns_queries": 12,
                "num_blocked_filtering": 0, "num_replaced_safebrowsing": 1,
                "avg_processing_time": 0.045, "dns_queries": [0] * 23 + [12],
                "blocked_filtering": [0] * 24, "replaced_safebrowsing": [0] * 23 + [1],
                "replaced_parental": [0] * 24, "top_clients": [{"192.168.50.22": 12}],
            })
        if path == "/control/querylog":
            return httpx.Response(200, json={"data": []})
        if path == "/control/safebrowsing/status":
            return httpx.Response(200, json={"enabled": True})
        if path == "/control/filtering/status":
            return httpx.Response(200, json={
                "enabled": True, "interval": 24,
                "filters": [
                    {"enabled": True, "rules_count": 50000, "last_updated": "2026-12-25T10:00:00+05:30"},
                    {"enabled": True, "rules_count": 20000, "last_updated": "2026-12-25T05:00:00Z"},
                    {"enabled": True, "rules_count": 100, "last_updated": "0001-01-01T00:00:00Z"},
                    {"enabled": True, "rules_count": 50, "last_updated": "junk-date"},
                    {"enabled": False, "rules_count": 99999, "last_updated": "2026-12-24T00:00:00Z"},
                ],
            })
        if path == "/control/dns_info":
            return httpx.Response(200, json={
                "ratelimit": 0,
                "upstream_dns": [
                    "1.1.1.2",
                    "https://[2606:4700::1111/dns-query",
                    "tls://abc123.dns.nextdns.io",
                    "https://user:pw@dns.example.org/secret-path?k=1",
                    "# comment",
                    "1.1.1.2",
                ],
            })
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = probe.collect_adguard_summary(
            "http://127.0.0.1:3000", "admin", "pw", SUBNET, now=NOW, client=client,
        )
    health = out["health"]
    assert health["version"] == "v1.0.3"
    assert health["safebrowsing_enabled"] is True
    assert health["filtering_enabled"] is True
    assert health["filter_lists_count"] == 4
    assert health["filter_rules_count"] == 70150
    assert health["filter_refresh_hours"] == 24
    # 10:00+05:30 == 04:30Z, which is older than 05:00Z (Opus r1 #6); year-1 and junk ignored.
    assert health["lists_last_updated"] == "2026-12-25T04:30:00Z"
    assert health["upstream_dns"] == ["1.1.1.2", "tls://dns.nextdns.io", "https://dns.example.org"]
    assert health["ratelimit"] == 0
    assert "secret-path" not in str(health) and "abc123" not in str(health)

    # Best-effort resilience: missing optional endpoints keep counts as None (Opus r1 #2).
    def minimal_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/control/status", "/control/stats", "/control/querylog"):
            return handler(request)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(minimal_handler)) as client:
        out_min = probe.collect_adguard_summary(
            "http://127.0.0.1:3000", "admin", "pw", SUBNET, now=NOW, client=client,
        )
    assert out_min["total_queries_24h"] == 12
    assert out_min["health"]["version"] == "v1.0.3"
    assert out_min["health"]["safebrowsing_enabled"] is None
    assert out_min["health"]["filter_lists_count"] is None
    assert out_min["health"]["filter_rules_count"] is None
    assert out_min["health"]["upstream_dns"] == []


    # N2: rules_count supports >1M total (hub DnsCount cap is 1_000_000_000) & N5: missing filters key stays None.
    h_big = probe._adguard_health(
        {"version": "v1.0.3"}, {"enabled": True},
        {"enabled": True, "filters": [
            {"enabled": True, "rules_count": 900_000},
            {"enabled": True, "rules_count": 700_000},
        ]}, None,
    )
    assert h_big["filter_lists_count"] == 2 and h_big["filter_rules_count"] == 1_600_000
    h_nokey = probe._adguard_health({"version": "v1.0.3"}, {"enabled": True}, {"enabled": True}, None)
    assert h_nokey["filter_lists_count"] is None and h_nokey["filter_rules_count"] is None


def test_optional_metadata_respects_deadline_budget(monkeypatch):
    """Opus r1 #4: once deadline expires, remaining optional endpoints are skipped."""
    calls: list[str] = []
    clock = [100.0]
    monkeypatch.setattr(probe.time, "monotonic", lambda: clock[0])

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/control/status":
            return httpx.Response(200, json={"version": "v1.0.3", "protection_enabled": True})
        if request.url.path == "/control/stats":
            return httpx.Response(200, json={"time_units": "hours", "num_dns_queries": 1})
        if request.url.path == "/control/querylog":
            return httpx.Response(200, json={"data": []})
        if request.url.path == "/control/safebrowsing/status":
            clock[0] += probe.ADGUARD_BUDGET + 1.0  # exhaust budget on first optional call
            raise httpx.ReadTimeout("slow")
        raise AssertionError(f"should not have called {request.url.path} past deadline")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = probe.collect_adguard_summary(
            "http://127.0.0.1:3000", None, None, SUBNET, now=NOW, client=client,
        )
    assert out["total_queries_24h"] == 1
    assert "/control/filtering/status" not in calls and "/control/dns_info" not in calls


def test_bad_health_keeps_core_dns_summary_and_ui_honesty(conn, home, tmp_path):
    """Opus r1 #2, #3, #7, #8, #9: malformed health drops only health; UI never fakes facts."""
    # Bad health (e.g. out-of-range rules count) drops health, keeps core DNS summary (#8).
    parsed = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 15, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 23 + [15], "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "health": {"filter_rules_count": -5},
    })
    assert parsed.total_queries_24h == 15 and parsed.health is None

    # Missing optional endpoints -> "not reported", never "Monitoring only" or "0 ad/tracker lists" (#2).
    services.ingest_dns_summary(conn, home, ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 15, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 23 + [15], "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [asker(TV, 15)],
        "health": {"version": "v1.0.3"},
    }), NOW)
    html_missing = run_ui(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"),
                          'print(main("traffic"));')
    assert "Protection details not reported" in html_missing
    assert "Filter lists not reported" in html_missing
    assert "Monitoring only" not in html_missing and "0 ad/tracker lists" not in html_missing

    # filtering_enabled=False with 3 configured lists & interval=0 -> "Filter lists off · auto-refresh off" (#3, #7).
    services.ingest_dns_summary(conn, home, ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 15, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 23 + [15], "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [asker(TV, 15)],
        "health": {"version": "v1.0.3", "safebrowsing_enabled": False, "filtering_enabled": False,
                   "filter_lists_count": 3, "filter_rules_count": 90000, "filter_refresh_hours": 0},
    }), NOW)
    html_off = run_ui(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"),
                      'print(main("traffic"));')
    assert "Filter lists off" in html_off and "auto-refresh off" in html_off
    assert "3 filter lists active" not in html_off

    # N1: safebrowsing=None with filtering=True & 0 lists -> "Protection details not reported" (never "Monitoring only").
    services.ingest_dns_summary(conn, home, ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 15, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 23 + [15], "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [asker(TV, 15)],
        "health": {"version": "v1.0.3", "safebrowsing_enabled": None, "filtering_enabled": True,
                   "filter_lists_count": 0, "filter_rules_count": 0, "filter_refresh_hours": 24,
                   "lists_last_updated": "not-a-date"},
    }), NOW)
    html_sb_none = run_ui(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"),
                          'print(main("traffic"));')
    assert "Protection details not reported" in html_sb_none
    assert "Monitoring only" not in html_sb_none and "NaN" not in html_sb_none

    # Stale home mutes an otherwise green (Browsing Security on) chip (Opus r1 #9, r2 N4).
    services.ingest_dns_summary(conn, home, ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 15, "blocked_queries_24h": 0, "malware_blocked_24h": 0,
        "hourly_queries": [0] * 23 + [15], "hourly_blocked": [0] * 24, "hourly_malware": [0] * 24,
        "clients": [asker(TV, 15)],
        "health": {"version": "v1.0.3", "safebrowsing_enabled": True, "filtering_enabled": True,
                   "filter_lists_count": 0, "filter_rules_count": 0, "filter_refresh_hours": 24},
    }), NOW)
    html_fresh = run_ui(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"),
                        'print(main("traffic"));')
    assert 'class="sig ok"' in html_fresh
    stale_now = NOW + timedelta(minutes=30)
    html_stale = run_ui(tmp_path, dashboard.build_state(conn, stale_now, mode="live", version="t"),
                        'print(main("traffic"));')
    assert 'class="sig muted"' in html_stale and 'class="sig ok"' not in html_stale


def test_v9_to_v10_upgrade_preserves_existing_dns_snapshot(tmp_path):
    """Opus r1 #10: upgrading a v9 database with stored DNS rows keeps them intact."""
    path = tmp_path / "v9.db"
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    for idx, sql in enumerate(db.MIGRATIONS[:9], start=1):
        conn.executescript(sql)
        conn.execute(f"PRAGMA user_version = {idx}")
    conn.execute(
        "INSERT INTO households (name, created_at, updated_at) VALUES ('Home', ?, ?)",
        (db.iso(NOW), db.iso(NOW)),
    )
    conn.execute(
        "INSERT INTO dns_snapshots (household_id, provider, protection_enabled, total_queries_24h, "
        "blocked_queries_24h, malware_blocked_24h, reported_at) VALUES (1, 'adguard_home', 1, 99, 2, 1, ?)",
        (db.iso(NOW),),
    )
    conn.commit()
    conn.close()

    upgraded = db.open_db(path)
    assert upgraded.execute("PRAGMA user_version").fetchone()[0] == 13
    row = upgraded.execute("SELECT total_queries_24h, health_json FROM dns_snapshots WHERE household_id = 1").fetchone()
    assert row["total_queries_24h"] == 99 and row["health_json"] is None
    assert upgraded.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    upgraded.close()


def test_traffic_health_persists_renders_and_stays_hidden_in_read_only(conn, home, tmp_path):
    # Backward compatibility: v0.7.0 summary without health ingests with health=None.
    ingest(conn, home, asker(TV, 10))
    snap0 = services.traffic_summary(conn, NOW, household_id=home)["households"][0]
    assert snap0["health"] is None

    # v0.7.1 summary with health persists and renders cleanly (with HTML escaping).
    summary = ProbeDnsSummary.model_validate({
        "provider": "adguard_home", "protection_enabled": True,
        "total_queries_24h": 40, "blocked_queries_24h": 1, "malware_blocked_24h": 1,
        "avg_processing_ms": 59.1,
        "hourly_queries": [0] * 23 + [40], "hourly_blocked": [0] * 23 + [1],
        "hourly_malware": [0] * 23 + [1],
        "clients": [asker(TV, 40)],
        "health": {
            "version": "v1.0.3", "safebrowsing_enabled": True, "filtering_enabled": True,
            "filter_lists_count": 0, "filter_rules_count": 0, "filter_refresh_hours": 24,
            "upstream_dns": ["1.1.1.2", "1.0.0.2"], "ratelimit": 0,
        },
    })
    services.ingest_dns_summary(conn, home, summary, NOW)
    snap1 = services.traffic_summary(conn, NOW, household_id=home)["households"][0]
    assert snap1["health"]["version"] == "v1.0.3"
    assert snap1["health"]["upstream_dns"] == ["1.1.1.2", "1.0.0.2"]

    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    rendered = run_ui(tmp_path, state, 'print(main("traffic"));')
    assert "AdGuard Home v1.0.3" in rendered
    assert "Level 1 · Browsing Security on" in rendered
    assert "0 ad/tracker lists · 24h auto-refresh" in rendered
    assert "Upstream 1.1.1.2, 1.0.0.2" in rendered

    # Read-only viewer never sees traffic or health metadata.
    ro_state = dashboard.build_state(conn, NOW, mode="live", version="t", read_only=True)
    assert ro_state["traffic"] is None
