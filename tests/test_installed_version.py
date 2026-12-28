"""Probe v0.3: each device's installed version, read without credentials, and how the hub
records it. Everything here is synthetic: documentation and private test addresses only."""

from __future__ import annotations

import dataclasses
import inspect
import subprocess
import threading
import time
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError

from home_pulse import probe, services
from home_pulse.db import iso
from home_pulse.models import FirmwareIn, ProbeReport, ProbeResult

from .conftest import NOW, add_device, add_household


@pytest.fixture(autouse=True)
def fresh_probe_memory(monkeypatch):
    """Each test starts like a newly started probe: nothing looked up or cached."""
    monkeypatch.setattr(probe, "_memory", probe._Memory())


def completed(argv, stdout="", returncode=0):
    return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr="")


def test_probe_version_is_bumped_for_installed_versions():
    # installed versions arrived in probe 0.3; later versions keep them
    assert tuple(int(part) for part in probe.PROBE_VERSION.split(".")) >= (0, 3, 0)


def test_run_check_keeps_its_shape():
    """Installed versions ride along in the report; the check itself is unchanged."""
    assert list(inspect.signature(probe.run_check).parameters) == ["check_type", "target"]
    assert [f.name for f in dataclasses.fields(probe.CheckResult)] == [
        "status", "latency_ms", "detail",
    ]  # fmt: skip


# --------------------------------------------------------------- this machine


def test_local_os_version_runs_sw_vers_once_with_a_fixed_argv(monkeypatch):
    monkeypatch.setattr(probe.sys, "platform", "darwin")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return completed(argv, " 26.3.1\n")

    assert probe.detect_local_os_version(run=fake_run) == "26.3.1"
    assert probe.detect_local_os_version(run=fake_run) == "26.3.1"
    ((argv, kwargs),) = calls  # looked up once for the life of the probe
    assert argv == ["/usr/bin/sw_vers", "-productVersion"]
    assert kwargs.get("shell", False) is False and kwargs["timeout"] == 2


def test_local_os_version_is_none_off_macos(monkeypatch):
    monkeypatch.setattr(probe.sys, "platform", "linux")

    def explode(*args, **kwargs):
        raise AssertionError("sw_vers must not run off macOS")

    assert probe.detect_local_os_version(run=explode) is None


def _missing(argv, **kwargs):
    raise FileNotFoundError(argv[0])


def _slow(argv, **kwargs):
    raise subprocess.TimeoutExpired(argv, 2)


@pytest.mark.parametrize(
    "run",
    [
        _missing,
        _slow,
        lambda argv, **kw: completed(argv, "26.3.1\n", returncode=1),
        lambda argv, **kw: completed(argv, "   \n"),
        lambda argv, **kw: completed(argv, "\x00\x07\n"),
    ],
)
def test_local_os_version_failures_are_unknown(monkeypatch, run):
    monkeypatch.setattr(probe.sys, "platform", "darwin")
    assert probe.detect_local_os_version(run=run) is None


IFCONFIG = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xe
\tinet 192.168.50.10 netmask 0xffffff00 broadcast 192.168.50.255
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.64.0.7 --> 100.64.0.7 netmask 0xffffffff
eth0      Link encap:Ethernet
          inet addr:10.0.0.5  Bcast:10.0.0.255  Mask:255.255.255.0
garbage inet 999.1.1.1 ; $(reboot)
"""


def test_local_host_ips_reads_ifconfig_with_a_fixed_argv(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return completed(argv, IFCONFIG)

    assert probe.local_host_ips(run=fake_run) == {
        "127.0.0.1", "192.168.50.10", "100.64.0.7", "10.0.0.5",
    }  # fmt: skip
    probe.local_host_ips(run=fake_run)  # remembered for a few minutes
    ((argv, kwargs),) = calls
    assert argv == ["/sbin/ifconfig"]
    assert kwargs.get("shell", False) is False and kwargs["timeout"] > 0


def test_local_host_ips_without_ifconfig_is_just_loopback():
    assert probe.local_host_ips(run=_missing) == {"127.0.0.1"}


@pytest.mark.parametrize(
    ("check_type", "target", "host"),
    [
        ("ping", "192.168.50.1", "192.168.50.1"),
        ("tcp", "192.168.50.1:443", "192.168.50.1"),
        ("tcp", "[2001:db8::1]:443", "2001:db8::1"),
        ("http", "http://192.168.50.1:8080/status", "192.168.50.1"),
        ("http", "https://Router.LAN/", "router.lan"),
        ("ping", "-c 5 192.168.50.1", None),
        ("dns", "192.168.50.1", None),
    ],
)
def test_target_host(check_type, target, host):
    assert probe.target_host(check_type, target) == host


# ------------------------------------------------------------ Linksys JNAP

JNAP_REPLY = {
    "result": "OK",
    "output": {"manufacturer": "Linksys", "modelNumber": "EA7500", "firmwareVersion": "3.0.1.208681"},
}


def jnap(reply, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        if isinstance(reply, Exception):
            raise reply
        return reply

    return httpx.MockTransport(handler)


def test_jnap_reads_the_firmware_version_without_credentials():
    seen = []
    transport = jnap(httpx.Response(200, json=JNAP_REPLY), seen)
    assert probe.probe_linksys_jnap_version("192.168.50.1", transport=transport) == "3.0.1.208681"
    (request,) = seen
    assert request.method == "POST" and str(request.url) == "http://192.168.50.1/JNAP/"
    assert request.headers["X-JNAP-Action"] == "http://linksys.com/jnap/core/GetDeviceInfo"
    assert request.content == b"{}"
    lowered = {key.lower() for key in request.headers}
    assert not lowered & {"authorization", "cookie", "x-jnap-authorization"}


@pytest.mark.parametrize(
    "ip",
    ["203.0.113.8", "127.0.0.1", "100.64.0.1", "169.254.1.1", "2001:db8::1", "fd00::1",
     "router.lan", "192.168.50.1; id", "", "192.168.50.1:80"],
)  # fmt: skip
def test_jnap_only_ever_talks_to_private_rfc1918_addresses(ip):
    transport = jnap(AssertionError("no request may leave for a non-RFC 1918 address"))
    assert probe.probe_linksys_jnap_version(ip, transport=transport) is None


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(401, json=JNAP_REPLY),
        httpx.Response(302, headers={"Location": "http://192.168.50.1/login"}),
        httpx.Response(200, content=b"<html><title>Router</title></html>"),
        httpx.Response(200, json=[1, 2, 3]),
        httpx.Response(200, json={"result": "_ErrorUnauthorized"}),
        httpx.Response(200, json={"result": "OK", "output": {"firmwareVersion": 3}}),
        httpx.Response(200, json={"result": "OK", "output": {"firmwareVersion": " "}}),
        httpx.Response(200, json={"result": "OK", "output": {"firmwareVersion": "9" * 121}}),
        httpx.Response(200, json={**JNAP_REPLY, "padding": "x" * 20000}),  # over 16 KB
        httpx.ConnectError("no route"),
        httpx.ReadTimeout("slow"),
    ],
)
def test_jnap_anything_but_a_clean_linksys_answer_is_none(reply):
    assert probe.probe_linksys_jnap_version("192.168.50.1", transport=jnap(reply)) is None


def test_jnap_version_is_plain_text():
    reply = {"result": "OK", "output": {"firmwareVersion": " 1.0\x00.4\n"}}
    assert probe.probe_linksys_jnap_version(
        "192.168.50.1", transport=jnap(httpx.Response(200, json=reply))
    ) == "1.0.4"


def test_jnap_client_ignores_proxies_and_never_follows_redirects(monkeypatch):
    made = []
    real_client = httpx.Client

    class Recording(real_client):
        def __init__(self, **kwargs):
            made.append(dict(kwargs))
            kwargs["transport"] = jnap(httpx.Response(200, json=JNAP_REPLY))
            super().__init__(**kwargs)

    monkeypatch.setattr(probe.httpx, "Client", Recording)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    assert probe.probe_linksys_jnap_version("10.1.2.3") == "3.0.1.208681"
    (kwargs,) = made
    assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False


# ------------------------------------------------- per-device version cache

TARGETS = [
    {"device_id": 1, "check_type": "ping", "check_target": "192.168.50.1"},  # Linksys, online
    {"device_id": 2, "check_type": "http", "check_target": "http://192.168.50.10:8790/"},  # here
    {"device_id": 3, "check_type": "ping", "check_target": "192.168.50.20"},  # offline
    {"device_id": 4, "check_type": "ping", "check_target": "nas.lan"},  # a name, never resolved
    {"device_id": 5, "check_type": "ping", "check_target": "198.51.100.7"},  # public
    {"device_id": 6, "check_type": "tcp", "check_target": "192.168.50.30:554"},  # degraded camera
    {"device_id": 7, "check_type": "ping", "check_target": "localhost"},  # here, by name
]
RESULTS = [
    {"device_id": 1, "status": "online"},
    {"device_id": 2, "status": "online"},
    {"device_id": 3, "status": "offline"},
    {"device_id": 4, "status": "online"},
    {"device_id": 5, "status": "online"},
    {"device_id": 6, "status": "degraded"},
    {"device_id": 7, "status": "unknown"},
]


@pytest.fixture
def lan(monkeypatch):
    """This probe runs on 192.168.50.10; only 192.168.50.1 speaks JNAP. Records each ask."""
    asked = []
    monkeypatch.setattr(probe, "local_host_ips", lambda: {"127.0.0.1", "192.168.50.10"})
    monkeypatch.setattr(probe, "detect_local_os_version", lambda: "26.3.1")

    def fake_jnap(ip):
        asked.append(ip)
        return "3.0.1.208681" if ip == "192.168.50.1" else None

    monkeypatch.setattr(probe, "probe_linksys_jnap_version", fake_jnap)
    return asked


def test_installed_versions_come_from_this_machine_or_answering_private_devices(lan):
    assert probe.installed_versions(TARGETS, RESULTS) == {1: "3.0.1.208681", 2: "macOS 26.3.1",
                                                         7: "macOS 26.3.1"}  # fmt: skip
    assert sorted(lan) == ["192.168.50.1", "192.168.50.30"]  # offline, named, public: never


def test_lookups_are_cached_for_six_hours_including_misses(lan):
    probe.installed_versions(TARGETS, RESULTS)
    assert probe.installed_versions(TARGETS, RESULTS)[1] == "3.0.1.208681"
    assert sorted(lan) == ["192.168.50.1", "192.168.50.30"]  # the miss is remembered too
    assert probe.VERSION_TTL == 6 * 60 * 60
    with probe._memory.lock:
        for key, (expires, version) in list(probe._memory.versions.items()):
            probe._memory.versions[key] = (expires - probe.VERSION_TTL - 1, version)
    probe.installed_versions(TARGETS, RESULTS)
    assert len(lan) == 4  # six hours later both are asked again


def test_cache_stays_bounded(lan, monkeypatch):
    monkeypatch.setattr(probe, "VERSION_CACHE_MAX", 3)
    many = [{"device_id": n, "check_type": "ping", "check_target": f"10.0.0.{n}"}
            for n in range(1, 9)]  # fmt: skip
    probe.installed_versions(many, [{"device_id": n, "status": "online"} for n in range(1, 9)])
    assert len(probe._memory.versions) <= 3


def test_slow_lookup_never_holds_up_the_cycle_and_is_used_next_time(monkeypatch):
    monkeypatch.setattr(probe, "local_host_ips", lambda: {"127.0.0.1"})
    monkeypatch.setattr(probe, "VERSION_BUDGET", 0.05)
    release = threading.Event()

    def slow(ip):
        release.wait(2)
        return "1.0.4"

    monkeypatch.setattr(probe, "probe_linksys_jnap_version", slow)
    targets, results = TARGETS[:1], RESULTS[:1]
    started = time.monotonic()
    assert probe.installed_versions(targets, results) == {}
    assert time.monotonic() - started < 1
    release.set()
    deadline = time.monotonic() + 2
    while not probe._memory.versions and time.monotonic() < deadline:
        time.sleep(0.01)
    assert probe.installed_versions(targets, results) == {1: "1.0.4"}


class VersionHub:
    """Stands in for the hub: two ping targets, keeps the posted reports."""

    def __init__(self):
        self.reports = []

    def get(self, url):
        plan = {"household": {"subnet_cidr": "192.168.50.0/24"}, "targets": TARGETS[:1] + TARGETS[2:3]}
        return httpx.Response(200, json=plan, request=httpx.Request("GET", url))

    def post(self, url, json):
        self.reports.append(json)
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


def test_cycle_reports_installed_versions_next_to_check_results(lan, monkeypatch):
    def fake_check(check_type, target):
        if target == "192.168.50.1":
            return probe.CheckResult("online", 2.0)
        return probe.CheckResult("offline", detail="no ping reply")

    monkeypatch.setattr(probe, "run_check", fake_check)
    hub = VersionHub()
    probe.run_cycle(hub, use_arp=False)
    (report,) = hub.reports
    assert report["probe_version"] == probe.PROBE_VERSION
    assert report["results"] == [
        {"device_id": 1, "status": "online", "latency_ms": 2.0, "detail": None,
         "installed_version": "3.0.1.208681"},
        {"device_id": 3, "status": "offline", "latency_ms": None, "detail": "no ping reply"},
    ]  # fmt: skip
    ProbeReport.model_validate(report)  # and the hub accepts it


# ------------------------------------------------------------- hub side


def test_probe_result_installed_version_is_short_plain_text():
    assert ProbeResult(device_id=1, status="online").installed_version is None
    assert ProbeResult(device_id=1, status="online",
                       installed_version=" 1.0\x00.4\n").installed_version == "1.0.4"  # fmt: skip
    assert ProbeResult(device_id=1, status="online",
                       installed_version="\x00\x07").installed_version is None  # fmt: skip
    with pytest.raises(ValidationError):
        ProbeResult(device_id=1, status="online", installed_version="9" * 121)


def household(conn, household_id):
    return conn.execute("SELECT * FROM households WHERE id = ?", (household_id,)).fetchone()


def firmware(conn, device_id):
    return conn.execute(
        "SELECT * FROM firmware_records WHERE device_id = ?", (device_id,)
    ).fetchone()


def ingest(conn, home, device_id, version, now=NOW):
    report = ProbeReport(probe_version="0.3.0", results=[
        ProbeResult(device_id=device_id, status="online", installed_version=version),
    ])  # fmt: skip
    return services.ingest_report(conn, household(conn, home), report, now)


@pytest.fixture
def router(conn):
    home = add_household(conn)
    return home, add_device(conn, home)


def test_first_installed_version_starts_a_tracked_record_of_unknown_status(conn, router):
    home, device = router
    ingest(conn, home, device, "3.0.1")
    record = firmware(conn, device)
    assert (record["tier"], record["current_version"], record["latest_version"],
            record["update_status"], record["last_verified_at"]) == (
        "tracked", "3.0.1", None, "unknown", None,
    )  # fmt: skip


def firmware_items(conn):
    return [item.kind for item in services.load_attention(conn, NOW)
            if item.kind.startswith("firmware")]  # fmt: skip


def test_a_found_version_alone_never_asks_for_a_firmware_check(conn, router):
    home, device = router
    ingest(conn, home, device, "3.0.1")
    assert services.firmware_state(firmware(conn, device), NOW) == "unknown"
    assert firmware_items(conn) == []
    (view,) = [v for v in services.device_views(conn, NOW) if v["id"] == device]
    assert view["firmware_state"] == "unknown"
    markdown = services.build_household_debug_snapshot(conn, home, NOW)["markdown"]
    assert "3.0.1 → ? (Unknown)" in markdown
    services.save_firmware(conn, device, FirmwareIn(
        tier="tracked", current_version="3.0.1", release_url="https://www.tp-link.com/in/x",
    ))  # fmt: skip
    assert services.firmware_state(firmware(conn, device), NOW) == "check_due"
    assert firmware_items(conn) == ["firmware_check_due"]
    markdown = services.build_household_debug_snapshot(conn, home, NOW)["markdown"]
    assert "3.0.1 → ? (Check due)" in markdown


@pytest.mark.parametrize(
    ("installed", "status"),
    [
        ("3.0.2", "up_to_date"),  # caught up with the known latest
        ("3.0.1", "update_available"),  # moved, but still behind
    ],
)
def test_changed_version_is_compared_with_the_known_latest(conn, router, installed, status):
    home, device = router
    services.save_firmware(conn, device, FirmwareIn(tier="tracked", current_version="3.0.0",
                                                    latest_version="3.0.2"))  # fmt: skip
    ingest(conn, home, device, installed)
    record = firmware(conn, device)
    assert (record["current_version"], record["latest_version"]) == (installed, "3.0.2")
    assert record["update_status"] == status
    # reading the device is neither Naveen's word nor a check of the vendor
    assert record["last_verified_at"] is None and record["last_checked_at"] is None
    assert record["tier"] == "tracked"


def test_without_a_known_latest_only_the_installed_version_changes(conn, router):
    home, device = router
    services.verify_firmware(conn, device, NOW - timedelta(days=10))
    ingest(conn, home, device, "3.0.1")
    record = firmware(conn, device)
    assert record["current_version"] == "3.0.1" and record["latest_version"] is None
    assert record["update_status"] == "up_to_date"  # never forced either way
    assert record["last_verified_at"] == iso(NOW - timedelta(days=10))


def test_same_installed_version_changes_nothing(conn, router):
    home, device = router
    services.save_firmware(conn, device, FirmwareIn(tier="auto", current_version="3.0.2",
                                                    latest_version="3.0.2"))  # fmt: skip
    services.verify_firmware(conn, device, NOW - timedelta(days=3))
    ingest(conn, home, device, "3.0.2")
    record = firmware(conn, device)
    assert record["last_verified_at"] == iso(NOW - timedelta(days=3)) and record["tier"] == "auto"


def test_versions_for_devices_outside_the_household_are_dropped(conn, router):
    home, _ = router
    other_home = add_household(conn, name="Other Home", subnet="198.51.100.0/24")
    stranger = add_device(conn, other_home, name="Other Router", check_target="198.51.100.1")
    ingest(conn, home, stranger, "6.6.6")
    assert firmware(conn, stranger) is None


def test_report_without_installed_versions_leaves_firmware_alone(conn, router):
    home, device = router
    report = ProbeReport(probe_version="0.2.0",
                         results=[ProbeResult(device_id=device, status="online")])  # fmt: skip
    services.ingest_report(conn, household(conn, home), report, NOW)
    assert firmware(conn, device) is None
