from __future__ import annotations

import errno
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from home_pulse import oui, probe

REAL_OPEN_TCP_PORTS = probe.open_tcp_ports  # the fixture below swaps it out for every test
REAL_TELNET_IS_OFF = probe.telnet_is_off
REAL_DISCOVER_MDNS = probe.discover_mdns

ARP_OUTPUT = """\
? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
? (192.0.2.44) at 00:00:5e:00:53:2c on en0 ifscope [ethernet]
? (192.0.2.60) at (incomplete) on en0 ifscope [ethernet]
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (198.51.100.7) at 00:00:5e:00:53:99 on en1 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
garbage line; $(reboot)
"""


@pytest.mark.parametrize(
    ("check_type", "target"),
    [
        ("ping", "192.0.2.1"),
        ("ping", "router.example.lan"),
        ("ping", "2001:db8::1"),
        ("tcp", "192.0.2.20:554"),
        ("tcp", "[2001:db8::1]:443"),
        ("http", "http://192.0.2.1/"),
        ("http", "https://nvr.example.lan:8443/login"),
    ],
)
def test_valid_targets_pass(check_type, target):
    assert probe.validate_target(check_type, target) == target


@pytest.mark.parametrize(
    ("check_type", "target"),
    [
        ("ping", "-c 5 192.0.2.1"),
        ("ping", "-f"),
        ("ping", "192.0.2.1; rm -rf /"),
        ("ping", "$(reboot)"),
        ("ping", "192.0.2.1 192.0.2.2"),
        ("ping", "host`id`"),
        ("ping", ""),
        ("ping", "a" * 400),
        ("tcp", "192.0.2.1"),
        ("tcp", "192.0.2.1:0"),
        ("tcp", "192.0.2.1:99999"),
        ("tcp", "192.0.2.1:22; id"),
        ("http", "javascript:alert(1)"),
        ("http", "file:///etc/passwd"),
        ("http", "http://user:pass@192.0.2.1/"),
        ("http", "http://bad host/"),
        ("dns", "192.0.2.1"),
    ],
)
def test_dangerous_or_malformed_targets_are_rejected(check_type, target):
    with pytest.raises(ValueError):
        probe.validate_target(check_type, target)


def test_invalid_target_never_reaches_a_subprocess(monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("subprocess must not run for an invalid target")

    monkeypatch.setattr(subprocess, "run", explode)
    result = probe.run_check("ping", "-c 5 192.0.2.1")
    assert result.status == "unknown"
    assert "invalid target" in result.detail


def test_ping_uses_an_argv_list_and_no_shell(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="64 bytes: icmp_seq=0 time=1.25 ms\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = probe.run_check("ping", "192.0.2.1")
    assert (result.status, result.latency_ms) == ("online", 1.25)
    argv, kwargs = calls[0]
    assert isinstance(argv, list) and argv[0] == "ping" and argv[-1] == "192.0.2.1"
    assert not kwargs.get("shell")


def test_ping_failure_is_offline_and_missing_ping_is_unknown(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 2, stdout="")
    )
    assert probe.run_check("ping", "192.0.2.1").status == "offline"

    def missing(argv, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert probe.run_check("ping", "192.0.2.1").status == "unknown"


def test_answer_only_on_retry_is_degraded(monkeypatch):
    replies = iter([2, 0])

    def flaky(argv, **kwargs):
        return subprocess.CompletedProcess(argv, next(replies), stdout="time=9.0 ms")

    monkeypatch.setattr(subprocess, "run", flaky)
    result = probe.run_check("ping", "192.0.2.1")
    assert result.status == "degraded"


def test_tcp_check_against_a_local_listener():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        assert probe.run_check("tcp", f"127.0.0.1:{port}").status == "online"
    assert probe.run_check("tcp", f"127.0.0.1:{port}").status == "offline"


def test_parse_arp_keeps_only_real_neighbours_in_the_subnet():
    found = probe.parse_arp(ARP_OUTPUT, "192.0.2.0/24")
    assert found == [
        {"ip_address": "192.0.2.1", "mac_address": "00:00:5e:00:53:01"},
        {"ip_address": "192.0.2.44", "mac_address": "00:00:5e:00:53:2c"},
    ]
    everywhere = {entry["ip_address"] for entry in probe.parse_arp(ARP_OUTPUT)}
    assert everywhere == {"192.0.2.1", "192.0.2.44", "198.51.100.7"}


def test_parse_arp_keeps_every_address_of_a_mac():
    """#7: macOS keeps a stale ARP entry for about 20 minutes, so one MAC can be listed at its
    old and its new address. Both are reported, in table order; only exact repeats are dropped."""
    table = """\
? (192.0.2.140) at 0:0:5e:0:53:8c on en0 ifscope [ethernet]
? (192.0.2.9) at 0:0:5e:0:53:9 on en0 ifscope [ethernet]
? (192.0.2.141) at 0:0:5e:0:53:8c on en0 ifscope [ethernet]
? (192.0.2.140) at 00:00:5E:00:53:8C on en1 ifscope [ethernet]
? (192.0.2.9) at 0:0:5e:0:53:a on en1 ifscope [ethernet]
"""
    assert [(n["ip_address"], n["mac_address"]) for n in probe.parse_arp(table, "192.0.2.0/24")] == [
        ("192.0.2.140", "00:00:5e:00:53:8c"),  # the live address is not masked by the stale one
        ("192.0.2.9", "00:00:5e:00:53:09"),
        ("192.0.2.141", "00:00:5e:00:53:8c"),
        ("192.0.2.9", "00:00:5e:00:53:0a"),  # two MACs at one address are two sightings
    ]


def test_arp_scan_runs_fixed_argv_without_shell(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(argv=argv, shell=kwargs.get("shell"))
        return subprocess.CompletedProcess(argv, 0, stdout=ARP_OUTPUT)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert len(probe.arp_scan("192.0.2.0/24")) == 2
    assert seen == {"argv": ["arp", "-an"], "shell": None}


def test_normalize_mac():
    assert probe.normalize_mac("0:0:5E:0:53:A") == "00:00:5e:00:53:0a"
    assert probe.normalize_mac("00-00-5e-00-53-0a") == "00:00:5e:00:53:0a"
    with pytest.raises(ValueError):
        probe.normalize_mac("not-a-mac")


def test_probe_rejects_a_non_http_hub(capsys):
    assert probe.run_probe("ftp://hub", "token", once=True, interval=60, use_arp=False) == 2


# ------------------------------------------------- v0.2: smarter LAN discovery

HOME_ARP = """\
? (192.168.50.1) at d4:d6:df:0:0:1 on en0 ifscope [ethernet]
? (192.168.50.20) at 14:7:8:0:0:3 on en0 ifscope [ethernet]
? (192.168.50.30) at da:a1:19:0:0:7 on en0 ifscope [ethernet]
? (192.168.50.40) at (incomplete) on en0 ifscope [ethernet]
"""


@pytest.fixture(autouse=True)
def fresh_probe_memory(monkeypatch):
    """Each test starts like a newly started probe: nothing warned, swept or cached."""
    monkeypatch.setattr(probe, "_memory", probe._Memory())


@pytest.fixture(autouse=True)
def no_port_checks(monkeypatch):
    """No test touches a real LAN: service-port checks find nothing unless a test says so."""
    scanned: list = []
    monkeypatch.setattr(probe, "open_tcp_ports",
                        lambda ip, ports, timeout: scanned.append(ip) or set())  # fmt: skip
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, services: False)
    monkeypatch.setattr(probe, "discover_mdns", lambda subnet: {})
    monkeypatch.setattr(probe, "discover_ssdp", lambda subnet, leave_alone=(): {})
    monkeypatch.setattr(probe, "peer_certificate", lambda ip, port: None)
    return scanned


def test_probe_version_is_bumped():
    assert probe.PROBE_VERSION == "0.7.5"


def test_arp_scan_reads_an_arp_file_instead_of_running_arp(tmp_path, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("arp must not run when an ARP file is given")

    monkeypatch.setattr(subprocess, "run", explode)
    arp_file = tmp_path / "arp.txt"
    arp_file.write_text(HOME_ARP)
    found = probe.arp_scan("192.168.50.0/24", arp_file=arp_file)
    assert [n["ip_address"] for n in found] == ["192.168.50.1", "192.168.50.20", "192.168.50.30"]
    assert probe.arp_scan("192.168.50.0/24", arp_file=str(arp_file)) == found


def test_missing_arp_file_gives_no_neighbours_and_warns_once(tmp_path, capsys):
    missing = tmp_path / "nope.txt"
    assert probe.arp_scan("192.168.50.0/24", arp_file=missing) == []
    assert probe.arp_scan("192.168.50.0/24", arp_file=missing) == []
    err = capsys.readouterr().err
    assert err.count("arp-file") == 1 and str(missing) in err


def age(path, seconds):
    """Set a file's modification time to ``seconds`` ago (negative: in the future)."""
    stamp = time.time() - seconds
    os.utime(path, (stamp, stamp))


@pytest.mark.parametrize("seconds_old", [0, 170, -30, -170])  # fresh, nearly due, clock skew
def test_fresh_arp_file_is_read(tmp_path, seconds_old):
    arp_file = tmp_path / "arp.txt"
    arp_file.write_text(HOME_ARP)
    age(arp_file, seconds_old)
    assert len(probe.arp_scan("192.168.50.0/24", arp_file=arp_file)) == 3


def test_stale_arp_file_is_ignored_with_one_warning(tmp_path, capsys):
    """Review r1 P2-2: if the job writing the file stops, an old snapshot must not keep
    marking devices "seen just now"."""
    arp_file = tmp_path / "arp.txt"
    arp_file.write_text(HOME_ARP)
    age(arp_file, 600)
    assert probe.arp_scan("192.168.50.0/24", arp_file=arp_file) == []  # default limit: 180 s
    assert probe.arp_scan("192.168.50.0/24", arp_file=arp_file, max_age_sec=180) == []
    err = capsys.readouterr().err
    assert err.count("is stale") == 1 and str(arp_file) in err
    assert len(probe.arp_scan("192.168.50.0/24", arp_file=arp_file, max_age_sec=900)) == 3
    # once fresh again it is read, and a later stall is reported again
    age(arp_file, 0)
    assert len(probe.arp_scan("192.168.50.0/24", arp_file=arp_file)) == 3
    age(arp_file, 600)
    assert probe.arp_scan("192.168.50.0/24", arp_file=arp_file) == []
    assert capsys.readouterr().err.count("is stale") == 1


@pytest.mark.parametrize("seconds_ahead", [600, 3600 * 24])
def test_arp_file_dated_in_the_future_is_ignored_with_one_warning(tmp_path, capsys, seconds_ahead):
    """#4: after the clock jumps back, a file stamped far in the future must not count as
    fresh until the clock catches up."""
    arp_file = tmp_path / "arp.txt"
    arp_file.write_text(HOME_ARP)
    age(arp_file, -seconds_ahead)
    assert probe.arp_scan("192.168.50.0/24", arp_file=arp_file) == []
    assert probe.arp_scan("192.168.50.0/24", arp_file=arp_file, max_age_sec=180) == []
    err = capsys.readouterr().err
    assert err.count("in the future") == 1 and str(arp_file) in err
    age(arp_file, 0)
    assert len(probe.arp_scan("192.168.50.0/24", arp_file=arp_file)) == 3


def test_enrichment_budget_comment_matches_what_happens():
    """#4: slow lookups are not retried next cycle; they finish and save their result."""
    source = open(probe.__file__, encoding="utf-8").read()
    assert "slower lookups are retried next cycle" not in source
    line = next(text for text in source.splitlines() if text.startswith("ENRICH_BUDGET"))
    assert "cache" in line


def test_run_probe_allows_the_arp_file_three_cycles_of_age(monkeypatch):
    limits = []

    def fake_cycle(client, use_arp, **kwargs):
        limits.append(kwargs["arp_max_age_sec"])
        return {"checked": 0, "discovered": 0}

    monkeypatch.setattr(probe, "run_cycle", fake_cycle)
    for interval in (60, 300):
        assert probe.run_probe("http://127.0.0.1:1", "t", once=True, interval=interval,
                               use_arp=True, arp_file="arp.txt") == 0  # fmt: skip
    assert limits == [180, 900]


def test_arp_scan_falls_back_to_the_full_arp_path(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs.get("shell")))
        if argv[0] == "arp":
            raise FileNotFoundError
        return subprocess.CompletedProcess(argv, 0, stdout=HOME_ARP)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert len(probe.arp_scan("192.168.50.0/24")) == 3
    assert calls == [(["arp", "-an"], None), (["/usr/sbin/arp", "-an"], None)]


def test_arp_scan_without_any_arp_tool_is_empty(monkeypatch):
    def missing(argv, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert probe.arp_scan("192.168.50.0/24") == []


@pytest.mark.parametrize(
    "subnet", ["192.168.50.0/24", "192.168.1.7/24", "10.0.0.0/22", "172.16.5.0/24", "10.9.9.0/30"]
)
def test_sweep_allows_small_private_home_networks(subnet):
    network = probe.validate_sweep_subnet(subnet)
    assert network.version == 4 and network.num_addresses <= 1024


@pytest.mark.parametrize(
    "subnet",
    [
        "8.8.8.0/24",  # public
        "192.0.2.0/24",  # documentation range: "private" to Python, but not RFC 1918
        "100.64.0.0/24",  # carrier-grade NAT / Tailscale
        "169.254.0.0/24",  # link-local
        "127.0.0.0/24",  # loopback
        "224.0.0.0/24",  # multicast
        "172.32.0.0/24",  # just outside 172.16/12
        "fd00::/64",  # IPv6, even private
        "10.0.0.0/21",  # 2048 addresses: larger than /22
        "10.0.0.0/8",
        "not a subnet",
        "",
    ],
)
def test_sweep_refuses_anything_but_small_rfc1918_networks(subnet):
    with pytest.raises(ValueError):
        probe.validate_sweep_subnet(subnet)


def test_sweep_nudges_every_host_in_paced_batches_then_settles():
    sent, sleeps = [], []
    count = probe.sweep_subnet("192.168.50.0/24", nudge=sent.append, sleep=sleeps.append)
    assert count == 254 and len(sent) == 254
    assert sent[0] == "192.168.50.1" and sent[-1] == "192.168.50.254"  # no network/broadcast
    assert len(sleeps) >= 254 // probe.SWEEP_BATCH  # paced between batches
    assert sleeps[-1] == probe.SWEEP_SETTLE and all(s < 0.1 for s in sleeps[:-1])


def test_sweep_survives_unreachable_hosts():
    def flaky(ip):
        if ip.endswith(".3"):
            raise OSError("host is down")

    assert probe.sweep_subnet("192.168.50.0/29", nudge=flaky, sleep=lambda s: None) == 5


def test_refused_sweep_sends_nothing_and_warns_once(capsys):
    sent = []
    for _ in range(2):
        assert probe.sweep_subnet("8.8.8.0/24", nudge=sent.append, sleep=lambda s: None) == 0
    assert sent == []
    assert capsys.readouterr().err.count("sweep") == 1


def test_default_nudge_is_one_unprivileged_udp_byte_to_the_discard_port(monkeypatch):
    sockets = []

    class FakeSocket:
        def __init__(self, family, kind, *rest):
            self.family, self.kind, self.sent, self.closed = family, kind, [], False
            sockets.append(self)

        def setblocking(self, flag):
            self.blocking = flag

        def sendto(self, payload, address):
            self.sent.append((payload, address))

        def close(self):
            self.closed = True

    monkeypatch.setattr(probe.socket, "socket", FakeSocket)
    assert probe.sweep_subnet("192.168.50.0/30", sleep=lambda s: None) == 2
    (sock,) = sockets
    assert (sock.family, sock.kind) == (socket.AF_INET, socket.SOCK_DGRAM)  # no raw socket, no root
    assert sock.sent == [(b"\x00", ("192.168.50.1", 9)), (b"\x00", ("192.168.50.2", 9))]
    assert sock.blocking is False and sock.closed


def test_sweep_without_a_socket_warns_and_carries_on(monkeypatch, capsys):
    def no_socket(*args):
        raise OSError("too many open files")

    monkeypatch.setattr(probe.socket, "socket", no_socket)
    assert probe.sweep_subnet("192.168.50.0/30", sleep=lambda s: None) == 0
    assert "sweep" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("router.lan.", "router.lan"),
        ("  Living\x07Room-TV.local. ", "LivingRoom-TV.local"),
        ("192.168.50.9", None),
        ("", None),
        (".", None),
        ("a" * 300, "a" * 253),
    ],
)
def test_clean_hostname(raw, clean):
    assert probe.clean_hostname(raw) == clean


def test_reverse_name_uses_the_system_resolver_and_hides_failures(monkeypatch):
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("nvr.lan.", [], [ip]))
    assert probe.reverse_name("192.168.50.20") == "nvr.lan"

    def fail(ip):
        raise socket.herror("unknown host")

    monkeypatch.setattr(socket, "gethostbyaddr", fail)
    assert probe.reverse_name("192.168.50.20") is None


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("  Archer\n\tC6  ", "Archer C6"),
        ("<b>NVR</b> &amp; Cameras", "NVR & Cameras"),
        ("Web\x00Viewer\x1b", "Web Viewer"),
        ("&lt;script&gt;alert(1)&lt;/script&gt;Login", "alert(1) Login"),
        ("word " * 40, " ".join(["word"] * 16)),  # whole words only, at most 80 characters
        ("a" * 40 + " " + "b" * 39 + " c", "a" * 40 + " " + "b" * 39),  # exactly 80 fits
        ("a" * 40 + " " + "b" * 40, "a" * 40),
        ("x" * 80, "x" * 80),
        ("x" * 81, None),  # one endless word: part of it could be part of an address
        ("   ", None),
        (", -- |", None),  # nothing readable
        (None, None),
    ],
)
def test_clean_banner(raw, clean):
    assert probe.clean_banner(raw) == clean


class _Page(BaseHTTPRequestHandler):
    seen_headers: list = []
    status = 200
    body = b"<html><head><title> Archer\nC6 </title></head></html>"
    server_header = "lighttpd"

    def do_GET(self):  # noqa: N802 - the stdlib handler's name
        type(self).seen_headers.append(dict(self.headers))
        self.send_response(self.status)  # sends the Server header from version_string()
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(self.body)

    def version_string(self):
        return self.server_header

    def log_message(self, *args):
        pass


@pytest.fixture
def web_page():
    """A tiny local web page standing in for a router's admin page."""
    _Page.seen_headers = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_http_banner_reads_the_page_title_without_credentials(web_page, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # must be ignored: LAN only
    assert probe.http_banner("127.0.0.1", port=web_page) == "Archer C6"
    (headers,) = _Page.seen_headers
    lowered = {k.lower() for k in headers}
    assert not lowered & {"authorization", "cookie", "proxy-authorization"}
    assert headers["User-Agent"] == f"home-pulse-probe/{probe.PROBE_VERSION}"


def test_http_banner_falls_back_to_the_server_header(web_page, monkeypatch):
    monkeypatch.setattr(_Page, "body", b"<html>no title here</html>")
    monkeypatch.setattr(_Page, "server_header", "Boa/0.94.14rc21")
    assert probe.http_banner("127.0.0.1", port=web_page) == "Boa/0.94.14rc21"


@pytest.mark.parametrize(
    ("status", "title", "server", "expected"),
    [
        (200, "Archer C6", "lighttpd", "Archer C6"),
        (302, "302 Found", "lighttpd/1.4", "lighttpd/1.4"),
        (401, "401 Unauthorized", "", None),
        (404, "Not Found", "Boa/0.94.14rc21", "Boa/0.94.14rc21"),
        (500, "Internal Server Error", "", None),
    ],
)
def test_http_banner_trusts_the_title_only_on_a_successful_page(
    web_page, monkeypatch, status, title, server, expected
):
    """Review r1 P3-2: a redirect or error page's title ("302 Found", "401 Unauthorized")
    says nothing about the device; only its Server header might."""
    monkeypatch.setattr(_Page, "status", status)
    monkeypatch.setattr(_Page, "body", f"<html><title>{title}</title></html>".encode())
    monkeypatch.setattr(_Page, "server_header", server)
    assert probe.http_banner("127.0.0.1", port=web_page) == expected


def test_http_banner_reads_at_most_4_kb(web_page, monkeypatch):
    monkeypatch.setattr(_Page, "body", b"<html>" + b"a" * 8000 + b"<title>Too far</title>")
    monkeypatch.setattr(_Page, "server_header", "")
    assert probe.http_banner("127.0.0.1", port=web_page) is None


def test_http_banner_is_none_when_nothing_listens():
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        port = spare.getsockname()[1]
    started = time.monotonic()
    assert probe.http_banner("127.0.0.1", port=port) is None
    assert time.monotonic() - started < 2


def neighbours():
    return probe.parse_arp(HOME_ARP, "192.168.50.0/24")


def test_enrich_adds_hostnames_and_composed_vendor_hints(monkeypatch):
    monkeypatch.setattr(probe, "reverse_name", lambda ip: {"192.168.50.1": "deco.lan",
                                                           "192.168.50.30": "phone"}.get(ip))  # fmt: skip
    banners = []

    def banner(ip):
        banners.append(ip)
        return {"192.168.50.1": "Deco M5"}.get(ip)

    monkeypatch.setattr(probe, "http_banner", banner)
    found = {n["ip_address"]: n for n in probe.enrich_neighbours(neighbours(), "192.168.50.0/24")}
    assert found["192.168.50.1"] == {
        "ip_address": "192.168.50.1", "mac_address": "d4:d6:df:00:00:01",
        "hostname": "deco.lan", "vendor_hint": "TP-Link · Deco M5",
    }  # fmt: skip
    assert found["192.168.50.20"]["vendor_hint"] == "CP Plus"
    assert "hostname" not in found["192.168.50.20"]
    phone = found["192.168.50.30"]
    assert (phone["hostname"], phone["vendor_hint"]) == ("phone", oui.RANDOMISED_HINT)
    assert sorted(banners) == ["192.168.50.1", "192.168.50.20"]  # never pokes a phone's web port


def test_enrich_touches_the_network_only_for_private_ips_inside_the_household(monkeypatch):
    touched = []
    monkeypatch.setattr(probe, "reverse_name", lambda ip: touched.append(ip))
    monkeypatch.setattr(probe, "http_banner", lambda ip: touched.append(ip))
    outside = [
        {"ip_address": "192.0.2.5", "mac_address": "d4:d6:df:00:00:01"},  # not RFC 1918
        {"ip_address": "192.168.99.5", "mac_address": "d4:d6:df:00:00:02"},  # another LAN
    ]
    enriched = probe.enrich_neighbours(outside, "192.168.50.0/24")
    assert touched == []
    assert [n["vendor_hint"] for n in enriched] == ["TP-Link", "TP-Link"]  # offline lookup only
    assert probe.enrich_neighbours(outside[1:], None)[0]["vendor_hint"] == "TP-Link"
    assert touched == []


def test_enrich_caches_each_address_for_fifteen_minutes(monkeypatch):
    calls = []
    monkeypatch.setattr(probe, "reverse_name", lambda ip: calls.append(ip) or "deco.lan")
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    one = [neighbours()[0]]
    probe.enrich_neighbours(one, "192.168.50.0/24")
    again = probe.enrich_neighbours(one, "192.168.50.0/24")
    assert calls == ["192.168.50.1"] and again[0]["hostname"] == "deco.lan"
    assert probe.ENRICH_TTL == 15 * 60
    for key, (_expires, *rest) in list(probe._memory.hints.items()):
        probe._memory.hints[key] = (time.monotonic() - 1, *rest)  # 15 minutes later
    probe.enrich_neighbours(one, "192.168.50.0/24")
    assert calls == ["192.168.50.1", "192.168.50.1"]


def test_slow_lookup_is_cached_even_after_the_cycle_budget_ran_out(monkeypatch):
    """Review r1 P3-1: a lookup that outlives the cycle's 5 s budget is remembered when it
    finishes, not thrown away and started again every cycle."""
    release, calls = threading.Event(), []

    def slow(ip):
        calls.append(ip)
        release.wait(5)
        return "slow.lan"

    monkeypatch.setattr(probe, "reverse_name", slow)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "ENRICH_BUDGET", 0.05)
    one = [neighbours()[0]]
    assert "hostname" not in probe.enrich_neighbours(one, "192.168.50.0/24")[0]  # budget ran out
    probe.enrich_neighbours(one, "192.168.50.0/24")  # still running: not started a second time
    release.set()
    deadline = time.monotonic() + 3
    while not probe._memory.hints and time.monotonic() < deadline:
        time.sleep(0.01)
    assert probe.enrich_neighbours(one, "192.168.50.0/24")[0]["hostname"] == "slow.lan"
    assert calls == ["192.168.50.1"]


def test_enrich_runs_lookups_with_bounded_concurrency(monkeypatch):
    lock, active, peak = threading.Lock(), [0], [0]

    def slow(ip):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.02)
        with lock:
            active[0] -= 1

    monkeypatch.setattr(probe, "reverse_name", slow)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    many = [{"ip_address": f"192.168.50.{i}", "mac_address": f"d4:d6:df:00:01:{i:02x}"}
            for i in range(1, 41)]  # fmt: skip
    assert len(probe.enrich_neighbours(many, "192.168.50.0/24")) == 40
    assert 1 < peak[0] <= probe.ENRICH_WORKERS


class FakeHub:
    """Stands in for the hub's two probe endpoints."""

    def __init__(self, subnet="192.168.50.0/24"):
        self.subnet, self.reports = subnet, []

    def get(self, url):
        plan = {"household": {"subnet_cidr": self.subnet}, "targets": []}
        return httpx.Response(200, json=plan, request=httpx.Request("GET", url))

    def post(self, url, json):
        self.reports.append(json)
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


@pytest.fixture
def quiet_lan(monkeypatch):
    """No real network: records sweeps, serves the synthetic ARP table, no lookups."""
    sweeps = []
    monkeypatch.setattr(probe, "sweep_subnet", lambda subnet: sweeps.append(subnet) or 254)
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout=HOME_ARP))  # fmt: skip
    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    return sweeps


def test_cycle_sweeps_first_then_only_every_sweep_interval(quiet_lan):
    hub = FakeHub()
    assert probe.run_cycle(hub, use_arp=True) == {"checked": 0, "discovered": 3}
    probe.run_cycle(hub, use_arp=True)
    assert quiet_lan == ["192.168.50.0/24"]  # cycle 1 only
    probe._memory.last_sweep -= 301  # five minutes later
    probe.run_cycle(hub, use_arp=True, sweep_interval=300)
    assert quiet_lan == ["192.168.50.0/24"] * 2
    report = hub.reports[-1]
    assert report["probe_version"] == "0.7.5"
    assert report["discovered"][0]["vendor_hint"] == "TP-Link"


def test_cycle_skips_the_sweep_when_asked_or_without_arp_or_subnet(quiet_lan):
    probe.run_cycle(FakeHub(), use_arp=True, use_sweep=False)
    probe.run_cycle(FakeHub(), use_arp=False)
    probe.run_cycle(FakeHub(subnet=None), use_arp=True)
    assert quiet_lan == []


def test_cycle_without_enrichment_sends_plain_arp_neighbours(quiet_lan):
    hub = FakeHub()
    probe.run_cycle(hub, use_arp=True, enrich=False)
    assert all(set(n) == {"ip_address", "mac_address"} for n in hub.reports[0]["discovered"])


def test_cycle_uses_the_arp_file(quiet_lan, tmp_path, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("arp must not run when an ARP file is given")

    monkeypatch.setattr(subprocess, "run", explode)
    arp_file = tmp_path / "arp.txt"
    arp_file.write_text(HOME_ARP.splitlines()[0])
    assert probe.run_cycle(FakeHub(), use_arp=True, arp_file=arp_file)["discovered"] == 1
    age(arp_file, 400)
    assert probe.run_cycle(FakeHub(), use_arp=True, arp_file=arp_file,
                           arp_max_age_sec=300)["discovered"] == 0  # fmt: skip


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_empty_arp_on_macos_explains_the_arp_file_once(quiet_lan, monkeypatch, capsys, platform):
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout=""))  # fmt: skip
    monkeypatch.setattr(sys, "platform", platform)
    probe.run_cycle(FakeHub(), use_arp=True)
    probe.run_cycle(FakeHub(), use_arp=True)
    err = capsys.readouterr().err
    assert err.count("--arp-file") == (1 if platform == "darwin" else 0)


def test_no_macos_note_when_an_arp_file_is_used(quiet_lan, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "darwin")
    empty = tmp_path / "arp.txt"
    empty.write_text("")
    probe.run_cycle(FakeHub(), use_arp=True, arp_file=empty)
    assert "Local Network" not in capsys.readouterr().err


def test_probe_never_uses_a_shell():
    source = open(probe.__file__, encoding="utf-8").read()
    assert "shell=True" not in source and "os.system" not in source


# ---------------------------------------------------- v0.4: service-port hints


def test_service_ports_are_the_agreed_safe_list():
    assert probe.SERVICE_PORTS == (
        (554, "RTSP"), (62078, "iOS/iPadOS"), (8008, "Google Cast"), (8009, "Google Cast"),
        (7000, "AirPlay"), (631, "Printer"), (5000, "NAS/Web"), (22, "SSH"), (445, "SMB"),
        (23, "Telnet"),
    )  # fmt: skip
    assert probe.SERVICE_TIMEOUT == 0.25


@pytest.mark.parametrize(
    ("open_ports", "expected"),
    [
        (set(), None),
        ({554}, "RTSP"),
        ({8008, 8009}, "Google Cast"),  # one label, even when both Cast ports answer
        ({8009, 7000, 5000}, "Google Cast, AirPlay, NAS/Web"),  # in the agreed order
        ({22, 445, 62078, 631}, "iOS/iPadOS, Printer, SSH, SMB"),
        ({554, 62078, 8008, 8009, 7000, 631, 5000, 22, 445},
         "RTSP, iOS/iPadOS, Google Cast, AirPlay, Printer, NAS/Web, SSH, SMB"),
        ({80, 443, 9999}, None),  # ports outside the list are never reported
    ],
)
def test_service_hints_name_each_open_service_once(monkeypatch, open_ports, expected):
    asked = []

    def scan(ip, ports, timeout):
        asked.append((ip, tuple(ports), timeout))
        return set(open_ports)

    monkeypatch.setattr(probe, "open_tcp_ports", scan)
    assert probe.probe_service_hints("192.168.50.20") == expected
    ((ip, ports, timeout),) = asked
    assert ip == "192.168.50.20" and timeout == 0.25
    assert set(ports) == {port for port, _ in probe.SERVICE_PORTS}


@pytest.mark.parametrize(
    "ip", ["192.0.2.5", "8.8.8.8", "100.64.0.7", "127.0.0.1", "169.254.1.1", "fd00::1",
           "224.0.0.251", "not-an-ip", "", "192.168.50.20; reboot"],
)  # fmt: skip
def test_service_hints_touch_only_private_rfc1918_ipv4(no_port_checks, ip):
    assert probe.probe_service_hints(ip) is None
    assert no_port_checks == []


def test_service_hints_are_capped_at_160_characters(monkeypatch):
    monkeypatch.setattr(probe, "SERVICE_PORTS", tuple((n, f"Label{n:03d}-" + "x" * 20)
                                                       for n in range(1, 20)))  # fmt: skip
    monkeypatch.setattr(probe, "open_tcp_ports", lambda ip, ports, timeout: set(ports))
    text = probe.probe_service_hints("10.0.0.5")
    assert text and len(text) <= 160 and not text.endswith((",", " "))


def test_open_tcp_ports_finds_listeners_at_once_within_the_timeout():
    """The real scanner: every port is tried at the same time, so even ports that never
    answer cost one timeout in total, not one each."""
    listening = [socket.socket() for _ in range(2)]
    try:
        for sock in listening:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
        open_ports = [sock.getsockname()[1] for sock in listening]
        with socket.socket() as spare:
            spare.bind(("127.0.0.1", 0))
            closed = spare.getsockname()[1]
        started = time.monotonic()
        found = REAL_OPEN_TCP_PORTS("127.0.0.1", [*open_ports, closed], 0.25)
        assert found == set(open_ports)
        assert time.monotonic() - started < 1.0
    finally:
        for sock in listening:
            sock.close()


def test_enrich_adds_service_hints_but_never_scans_a_phone(monkeypatch):
    scanned = []
    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "probe_service_hints",
                        lambda ip: scanned.append(ip) or {"192.168.50.20": "RTSP"}.get(ip))  # fmt: skip
    found = {n["ip_address"]: n for n in probe.enrich_neighbours(neighbours(), "192.168.50.0/24")}
    assert found["192.168.50.20"]["service_hints"] == "RTSP"
    assert "service_hints" not in found["192.168.50.1"]  # nothing open: nothing sent
    assert "service_hints" not in found["192.168.50.30"]
    assert sorted(scanned) == ["192.168.50.1", "192.168.50.20"]  # the randomised phone is skipped


def test_service_hints_are_cached_with_the_other_lookups(monkeypatch):
    calls = []
    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "probe_service_hints", lambda ip: calls.append(ip) or "SSH")
    one = [neighbours()[0]]
    assert probe.enrich_neighbours(one, "192.168.50.0/24")[0]["service_hints"] == "SSH"
    assert probe.enrich_neighbours(one, "192.168.50.0/24")[0]["service_hints"] == "SSH"
    assert calls == ["192.168.50.1"]  # once per 15 minutes


def test_cycle_report_carries_service_hints(quiet_lan, monkeypatch):
    monkeypatch.setattr(probe, "probe_service_hints",
                        lambda ip: "Google Cast" if ip == "192.168.50.1" else None)  # fmt: skip
    hub = FakeHub()
    probe.run_cycle(hub, use_arp=True)
    sent = {n["ip_address"]: n for n in hub.reports[0]["discovered"]}
    assert sent["192.168.50.1"]["service_hints"] == "Google Cast"


# ---------------------------------------- #7: discovery never costs a heartbeat


class CheckedHub(FakeHub):
    """A hub with one device to check, so a report must always carry its result."""

    def get(self, url):
        plan = {"household": {"subnet_cidr": self.subnet},
                "targets": [{"device_id": 7, "check_type": "ping", "check_target": "192.0.2.1"}]}  # fmt: skip
        return httpx.Response(200, json=plan, request=httpx.Request("GET", url))


def broken(*args, **kwargs):
    raise RuntimeError("synthetic failure at 192.168.50.20")


@pytest.mark.parametrize(
    ("step", "neighbours_sent"),
    [("sweep_subnet", 3), ("arp_scan", 0), ("enrich_neighbours", 3), ("installed_versions", 3),
     ("discover_mdns", 3)],
)
def test_a_broken_discovery_step_still_sends_the_health_checks(
    quiet_lan, monkeypatch, capsys, step, neighbours_sent
):
    monkeypatch.setattr(probe, "run_check", lambda *a: probe.CheckResult("online", 2.0))
    monkeypatch.setattr(probe, step, broken)
    hub = CheckedHub()
    for _ in range(2):
        assert probe.run_cycle(hub) == {"checked": 1, "discovered": neighbours_sent}
    assert [r["results"] for r in hub.reports] == [
        [{"device_id": 7, "status": "online", "latency_ms": 2.0, "detail": None}]
    ] * 2
    # a failed lookup still sends the plain neighbours it was given
    assert len(hub.reports[0]["discovered"]) == neighbours_sent
    err = capsys.readouterr().err
    assert err.count("RuntimeError") == 1 and "health checks are still sent" in err
    assert "192.168.50.20" not in err and "ARP table came back empty" not in err


def test_a_step_that_recovers_and_breaks_again_warns_again(quiet_lan, monkeypatch, capsys):
    working = probe.arp_scan
    for scan in (broken, working, broken):
        monkeypatch.setattr(probe, "arp_scan", scan)
        probe.run_cycle(FakeHub())
    assert capsys.readouterr().err.count("RuntimeError") == 2


def test_an_arp_command_that_may_not_run_does_not_stop_the_probe(quiet_lan, monkeypatch, capsys):
    def denied(argv, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(subprocess, "run", denied)
    monkeypatch.setattr(probe, "installed_versions", lambda targets, results: {})
    hub = FakeHub()
    assert probe.run_cycle(hub) == {"checked": 0, "discovered": 0}
    assert len(hub.reports) == 1 and "PermissionError" in capsys.readouterr().err


def test_one_failing_lookup_warns_and_leaves_the_other_neighbours_alone(monkeypatch, capsys):
    monkeypatch.setattr(probe, "reverse_name", lambda ip: "deco.lan")
    monkeypatch.setattr(probe, "http_banner",
                        lambda ip: broken() if ip == "192.168.50.20" else None)  # fmt: skip
    found = {n["ip_address"]: n for n in probe.enrich_neighbours(neighbours(), "192.168.50.0/24")}
    assert found["192.168.50.1"]["hostname"] == "deco.lan"
    assert found["192.168.50.20"]["vendor_hint"] == "CP Plus"
    assert capsys.readouterr().err.count("RuntimeError") == 1


# ------------------------------------- #7: "blocked" is not the same as "closed"


class ScanSocket:
    """A TCP socket whose connection attempt ends with a chosen error number."""

    at_once = 0  # what connect_ex answers
    later = 0  # what SO_ERROR says once the attempt has finished

    def __init__(self, *args):
        self._pipe = os.pipe()  # its write end is ready at once, like a finished attempt

    def fileno(self):
        return self._pipe[1]

    def setblocking(self, flag):
        pass

    def connect_ex(self, address):
        return self.at_once

    def getsockopt(self, level, option):
        return self.later

    def close(self):
        for end in self._pipe:
            os.close(end)


@pytest.fixture
def scan_socket(monkeypatch):
    monkeypatch.setattr(probe.socket, "socket", ScanSocket)
    return ScanSocket


@pytest.mark.parametrize("code", [errno.EPERM, errno.EACCES])
@pytest.mark.parametrize("when", ["at_once", "later"])
def test_a_blocked_port_check_warns_once_per_process(scan_socket, monkeypatch, capsys, code, when):
    if when == "later":
        monkeypatch.setattr(scan_socket, "at_once", errno.EINPROGRESS)
    monkeypatch.setattr(scan_socket, when, code)
    for ip in ("192.168.50.20", "192.168.50.21"):
        assert REAL_OPEN_TCP_PORTS(ip, [22, 554], 0.25) == set()
    err = capsys.readouterr().err
    assert err.count("warning:") == 1
    assert "blocked" in err and "Local Network" in err and "192.168.50" not in err


@pytest.mark.parametrize("code", [errno.ECONNREFUSED, errno.ETIMEDOUT, errno.EHOSTUNREACH])
def test_closed_or_silent_ports_are_normal_and_not_warned_about(scan_socket, monkeypatch, capsys, code):
    monkeypatch.setattr(scan_socket, "at_once", code)
    assert REAL_OPEN_TCP_PORTS("192.168.50.20", [22, 554], 0.25) == set()
    monkeypatch.setattr(scan_socket, "at_once", errno.EINPROGRESS)
    monkeypatch.setattr(scan_socket, "later", code)
    assert REAL_OPEN_TCP_PORTS("192.168.50.20", [22, 554], 0.25) == set()
    assert capsys.readouterr().err == ""


def test_a_refused_socket_counts_as_blocked_but_running_out_of_them_does_not(monkeypatch, capsys):
    def refuse(code):
        def no_socket(*args):
            raise OSError(code, os.strerror(code))
        return no_socket

    monkeypatch.setattr(probe.socket, "socket", refuse(errno.EMFILE))
    assert REAL_OPEN_TCP_PORTS("192.168.50.20", [22], 0.25) == set()
    assert capsys.readouterr().err == ""
    monkeypatch.setattr(probe.socket, "socket", refuse(errno.EPERM))
    assert REAL_OPEN_TCP_PORTS("192.168.50.20", [22], 0.25) == set()
    assert "blocked" in capsys.readouterr().err


def test_lookup_threads_warn_only_once_between_them(capsys):
    """The port checks run in several threads at once, so "once" has to hold across them."""
    class SlowSet(set):
        def __contains__(self, key):
            found = super().__contains__(key)
            time.sleep(0.005)  # long enough for every other thread to look as well
            return found

    probe._memory.warned = SlowSet()
    start = threading.Barrier(16)

    def warn():
        start.wait(5)
        probe._warn_once("same", "warning: same")

    threads = [threading.Thread(target=warn) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert capsys.readouterr().err.count("warning: same") == 1


# ------------------------- #7 review r1: text that cannot be sent never stops a report


def test_lone_surrogates_are_stripped_from_what_devices_say():
    """Half of a UTF-16 pair is valid in a JSON answer (``"\\ud800"``) but not in UTF-8."""
    assert probe.clean_hostname("living\ud800room\udfff.lan") == "livingroom.lan"
    assert probe.clean_hostname("\ud800") is None
    assert probe._plain_version("1.0\udc00.4") == "1.0.4"
    assert probe._plain_version("\ud800") is None
    assert probe.clean_banner("Archer\ud800C6") == "Archer C6"
    assert probe.clean_hostname("caf\u00e9-\U0001f4fa") == "caf\u00e9-\U0001f4fa"  # real characters stay


def test_a_router_answering_with_half_a_character_gives_a_clean_version():
    body = b'{"result": "OK", "output": {"firmwareVersion": "3.0.1\\ud800"}}'
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))
    assert probe.probe_linksys_jnap_version("192.168.50.1", transport=transport) == "3.0.1"


@pytest.mark.parametrize("junk", ["bad\ud800", float("nan"), {"a", "set"}])
def test_extras_that_cannot_be_encoded_are_left_out_of_the_report(quiet_lan, monkeypatch, capsys, junk):
    """Through a real HTTP client, whose encoder is what used to raise and end the probe."""
    sent = []

    def hub(request):
        if request.method == "GET":
            return httpx.Response(200, json={
                "household": {"subnet_cidr": "192.168.50.0/24"},
                "targets": [{"device_id": n, "check_type": "ping", "check_target": "192.0.2.1"}
                            for n in (7, 8)]})  # fmt: skip
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={})

    monkeypatch.setattr(probe, "run_check", lambda *a: probe.CheckResult("online", 2.0))
    monkeypatch.setattr(probe, "installed_versions", lambda targets, results: {7: junk, 8: "1.2"})
    monkeypatch.setattr(probe, "enrich_neighbours", lambda found, subnet: [
        {**found[0], "hostname": junk}, {**found[1], "hostname": "nvr.lan"}])  # fmt: skip
    with httpx.Client(base_url="http://hub.example", transport=httpx.MockTransport(hub)) as client:
        for _ in range(2):
            assert probe.run_cycle(client) == {"checked": 2, "discovered": 1}
    healthy = {"status": "online", "latency_ms": 2.0, "detail": None}
    assert sent[0]["results"] == [{"device_id": 7, **healthy},
                                  {"device_id": 8, **healthy, "installed_version": "1.2"}]  # fmt: skip
    assert [n["hostname"] for n in sent[0]["discovered"]] == ["nvr.lan"]
    assert capsys.readouterr().err.count("could not be sent") == 1


# ------------------------------------------------- v0.5: one same-device redirect


DEVICE = "192.168.50.20"


def pages(monkeypatch, routes, asked=None):
    """``http_banner`` for DEVICE with canned pages: path -> (status, headers, body)."""
    asked = [] if asked is None else asked
    monkeypatch.setattr(probe.socket, "create_connection", lambda *a, **kw: socket.socket())

    def answer(request):
        asked.append(request)
        status, headers, body = routes[request.url.raw_path.decode()]
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    return probe.http_banner(DEVICE, transport=httpx.MockTransport(answer))


STATUS_PAGE = (200, {"Server": "debut/1.20"}, b"<title>Brother DCP-L2540DW series</title>")


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_banner_follows_one_redirect_on_the_same_device(monkeypatch, status):
    asked = []
    title = pages(monkeypatch, {"/": (status, {"Location": "/general/status.html"}, b""),
                                "/general/status.html": STATUS_PAGE}, asked)  # fmt: skip
    assert title == "Brother DCP-L2540DW series"
    assert [str(r.url) for r in asked] == [f"http://{DEVICE}/",
                                           f"http://{DEVICE}/general/status.html"]  # fmt: skip


@pytest.mark.parametrize(
    "location", ["status.html?lang=en", f"http://{DEVICE}/status.html?lang=en",
                 f"http://{DEVICE}:80/status.html?lang=en", f"//{DEVICE}/status.html?lang=en"],
)  # fmt: skip
def test_banner_follows_every_spelling_of_the_same_device(monkeypatch, location):
    routes = {"/": (302, {"Location": location}, b""), "/status.html?lang=en": STATUS_PAGE}
    assert pages(monkeypatch, routes) == "Brother DCP-L2540DW series"


def test_banner_stops_after_one_redirect(monkeypatch):
    asked = []
    title = pages(monkeypatch, {"/": (302, {"Location": "/a", "Server": "GoAhead"}, b""),
                                "/a": (302, {"Location": "/b"}, b"<title>302 Found</title>"),
                                "/b": STATUS_PAGE}, asked)  # fmt: skip
    assert [r.url.path for r in asked] == ["/", "/a"]
    assert title == "GoAhead"  # what the first answer said about its server still counts


@pytest.mark.parametrize(
    "location",
    [
        "//evil.example/", "http://evil.example/", "http://192.168.50.21/",  # another host
        f"http://{DEVICE}.evil.example/", f"http://{DEVICE}@evil.example/",
        f"http://{DEVICE}\\@evil.example/", f"http:\\\\evil.example\\{DEVICE}",
        f"http://{DEVICE}:8080/", f"http://{DEVICE}:0/", f"http://{DEVICE}:99999/",  # another port
        f"https://{DEVICE}/", f"ftp://{DEVICE}/", "javascript:alert(1)", "file:///etc/passwd",
        f"http://admin:admin@{DEVICE}/", f"http://@{DEVICE}/",  # a user name or password
        "http://8.8.8.8/", "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
        "http://localhost/", "http://router.lan/", "http://[::1]/", "http://[::1",
        "http://3232248340/", "http://0xc0a83214/", "http://192.168.050.020/",  # odd spellings
        "", "/\r\nX-Injected: 1", "/caf\u00e9", "/" + "a" * 2000,
    ],
)  # fmt: skip
def test_banner_never_follows_a_redirect_off_the_device(monkeypatch, location):
    assert probe.same_host_redirect(DEVICE, 80, location) is None
    asked = []
    if location.isascii() and location.isprintable() and location:  # what a header can hold
        routes = {"/": (302, {"Location": location, "Server": "mini_httpd"}, b"<title>302</title>")}
        # httpx refuses a few of these by itself, and then the Server header is not read either
        assert pages(monkeypatch, routes, asked) in ("mini_httpd", None)
        assert [str(r.url) for r in asked] == [f"http://{DEVICE}/"]


def test_banner_only_follows_from_a_private_address():
    for ip in ("127.0.0.1", "8.8.8.8", "169.254.1.1", "100.64.0.7", "router.lan", "fd00::1"):
        assert probe.same_host_redirect(ip, 80, "/status.html") is None, ip


def test_redirected_page_is_cleaned_capped_and_sent_no_cookie(monkeypatch):
    asked = []
    page = b"<title>Arc\x07her\x1b[31m\n<b>C6</b></title>" + b"x" * 100_000
    routes = {"/": (302, {"Location": "/login", "Set-Cookie": "sid=abc"}, b""),
              "/login": (200, {}, page)}  # fmt: skip
    title = pages(monkeypatch, routes, asked)
    assert title == "Arc her [31m C6" and not probe._CONTROL_RE.search(title)
    lowered = {k.lower() for k in asked[1].headers}
    assert not lowered & {"cookie", "authorization", "referer"}
    late = b" " * probe.BANNER_MAX_BYTES + b"<title>Too late</title>"
    assert pages(monkeypatch, routes | {"/login": (200, {}, late)}) is None


def test_a_redirect_that_breaks_keeps_the_first_answers_server(monkeypatch):
    monkeypatch.setattr(probe.socket, "create_connection", lambda *a, **kw: socket.socket())

    def answer(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/x", "Server": "Boa/0.94"})
        raise httpx.ReadTimeout("synthetic")

    assert probe.http_banner(DEVICE, transport=httpx.MockTransport(answer)) == "Boa/0.94"


# ------------------------------------------------------------- v0.5: Telnet


class _Connects:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_telnet_is_reported_with_the_other_services(monkeypatch):
    monkeypatch.setattr(probe, "open_tcp_ports", lambda ip, ports, timeout: {22, 23})
    assert probe.probe_service_hints(DEVICE) == "SSH, Telnet"
    assert probe.SERVICE_PORTS[-1] == (23, probe.TELNET)


@pytest.mark.parametrize(
    ("services", "connect", "off"),
    [
        ("SSH, Telnet", ConnectionRefusedError(), False),  # it was open a moment ago
        ("SSH", ConnectionRefusedError(), True),  # the device itself says no
        ("SSH", TimeoutError(), False),  # another port answered, but this packet may be lost
        ("SSH", OSError(errno.ECONNRESET, "reset"), False),
        ("SSH", "open", False),  # missed by the quick port check, open after all
        (None, ConnectionRefusedError(), True),
        (None, TimeoutError(), False),  # silence proves nothing: it may be asleep
        (None, PermissionError(errno.EPERM, "blocked here"), False),
        (None, OSError(errno.EHOSTUNREACH, "no route"), False),
        (None, "open", False),
    ],
)
def test_telnet_counts_as_off_only_on_proof(monkeypatch, services, connect, off):
    asked = []

    def create_connection(address, timeout):
        asked.append((address, timeout))
        if isinstance(connect, Exception):
            raise connect
        return _Connects()

    monkeypatch.setattr(probe.socket, "create_connection", create_connection)
    assert REAL_TELNET_IS_OFF(DEVICE, services) is off
    known_open = "Telnet" in (services or "")
    assert asked == ([] if known_open else [((DEVICE, 23), probe.SERVICE_TIMEOUT)])


@pytest.mark.parametrize("ip", ["127.0.0.1", "8.8.8.8", "169.254.1.1", "224.0.0.251", "nas.lan"])
def test_telnet_check_touches_only_private_addresses(monkeypatch, ip):
    monkeypatch.setattr(probe.socket, "create_connection", broken)
    assert REAL_TELNET_IS_OFF(ip, None) is False


@pytest.mark.parametrize(("answer", "closed"), [(TimeoutError(), False), (ConnectionRefusedError(), True)])
def test_a_lost_packet_to_port_23_never_reports_telnet_closed(monkeypatch, answer, closed):
    """SSH answers in the same check in which port 23 stays silent: the warning must stay."""

    def create_connection(address, timeout):
        assert address == (DEVICE, 23)
        raise answer

    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "open_tcp_ports", lambda ip, ports, timeout: {22})
    monkeypatch.setattr(probe, "telnet_is_off", REAL_TELNET_IS_OFF)
    monkeypatch.setattr(probe.socket, "create_connection", create_connection)
    only = [n for n in neighbours() if n["ip_address"] == DEVICE]
    [found] = probe.enrich_neighbours(only, "192.168.50.0/24")
    assert found["service_hints"] == "SSH"
    assert found.get("telnet_closed", False) is closed


def test_neighbours_carry_telnet_proof_but_a_phone_is_never_asked(monkeypatch):
    asked = []
    monkeypatch.setattr(probe, "reverse_name", lambda ip: None)
    monkeypatch.setattr(probe, "http_banner", lambda ip: None)
    monkeypatch.setattr(probe, "telnet_is_off", lambda ip, s: asked.append(ip) or ip == DEVICE)
    found = {n["ip_address"]: n for n in probe.enrich_neighbours(neighbours(), "192.168.50.0/24")}
    assert found[DEVICE]["telnet_closed"] is True
    assert "telnet_closed" not in found["192.168.50.1"]
    assert sorted(asked) == ["192.168.50.1", DEVICE]  # not the randomised phone at .30


# ------------------------------------------------- v0.5: names announced over mDNS


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p for p in name.encode().split(b".") if p) + b"\0"


def record(owner: bytes, kind: int, data: bytes, ttl: int = 120, group: int = 0x8001) -> bytes:
    return owner + struct.pack("!HHIH", kind, group, ttl, len(data)) + data


def txt(**values: str) -> bytes:
    items = [f"{key}={value}".encode() for key, value in values.items()]
    return b"".join(bytes([len(item)]) + item for item in items)


def packet(*records: bytes, flags: int = 0x8400, count: int | None = None) -> bytes:
    return struct.pack("!6H", 0, flags, 0, len(records) if count is None else count, 0, 0) + b"".join(records)


def announce(service: str, instance: str, ip: str, *, host: str = "device.local", **values) -> bytes:
    """The answer a device gives: PTR, then SRV, TXT and A for the instance."""
    owner = instance + "." + service
    return packet(
        record(dns_name(service), 12, dns_name(owner)),
        record(dns_name(owner), 33, struct.pack("!3H", 0, 0, 8009) + dns_name(host)),
        record(dns_name(owner), 16, txt(**values)),
        record(dns_name(host), 1, socket.inet_aton(ip)),
    )


CAST, IPP = "_googlecast._tcp.local", "_ipp._tcp.local"


@pytest.mark.parametrize(
    ("service", "values", "expected"),
    [
        (CAST, {"id": "abc", "md": "BRAVIA VU2", "fn": "Living Room TV"}, "Google Cast · BRAVIA VU2"),
        (CAST, {"fn": "Living Room TV"}, "Google Cast · Living Room TV"),
        (CAST, {"FN": "Den", "MD": "Chromecast"}, "Google Cast · Chromecast"),  # any letter case
        (IPP, {"ty": "Brother DCP-L2540DW series"}, "IPP Printer · Brother DCP-L2540DW series"),
        ("_ipps._tcp.local", {"ty": "HP Smart Tank 580"}, "IPP Printer · HP Smart Tank 580"),
        ("_printer._tcp.local", {"ty": "LPD Box"}, "Printer · LPD Box"),
        ("_airplay._tcp.local", {"model": "AppleTV11,1"}, "AirPlay · AppleTV11,1"),
        ("_hap._tcp.local", {"md": "BSB002"}, "HomeKit · BSB002"),
        # RAOP: "md" lists metadata types, "am" is the model, and the name holds a MAC address
        ("_raop._tcp.local", {"md": "0,1,2", "am": "AudioAccessory5,1"}, "AirPlay · AudioAccessory5,1"),
        ("_raop._tcp.local", {"md": "0,1,2"}, "AirPlay"),
        (CAST, {}, "Google Cast"),
        (CAST, {"md": "\x07TV\x1b[1m; Pro\u00b7Max\n<b>9</b>"}, "Google Cast · TV [1m Pro Max 9"),
        (CAST, {"md": "\u202e?!"}, "Google Cast"),  # nothing readable: only the kind
        ("_ssh._tcp.local", {"ty": "Nope"}, None),  # a kind nobody asked for
    ],
)  # fmt: skip
def test_mdns_names_the_kind_and_model(service, values, expected):
    answer = announce(service, "00005E005301@Living Room", DEVICE, **values)
    assert probe.mdns_hints([answer], DEVICE) == expected


def test_mdns_reads_compression_pointers():
    """As real responders send it: every name after the first points back into the packet."""
    service = dns_name(CAST)
    head = 12  # where the first record's owner name starts
    ptr_data = b"\x02TV" + struct.pack("!H", 0xC000 | head)
    first = record(service, 12, ptr_data)
    instance = struct.pack("!H", 0xC000 | head + len(service) + 10)
    local = struct.pack("!H", 0xC000 | head + len(service) - 7)  # the "local" label
    srv_data = struct.pack("!3H", 0, 0, 8009) + b"\x04host" + local
    second = record(instance, 33, srv_data)
    host = struct.pack("!H", 0xC000 | head + len(first) + len(instance) + 10 + 6)
    answer = packet(first, second, record(instance, 16, txt(md="BRAVIA VU2")),
                    record(host, 1, socket.inet_aton(DEVICE)))  # fmt: skip
    assert probe.mdns_hints([answer], DEVICE) == "Google Cast · BRAVIA VU2"


def test_mdns_answers_may_come_in_several_packets_and_kinds():
    split = [
        packet(record(dns_name(f"tv.{CAST}"), 16, txt(md="BRAVIA VU2"))),
        packet(record(dns_name("tv.local"), 1, socket.inet_aton(DEVICE))),
        packet(record(dns_name(f"tv.{CAST}"), 33, struct.pack("!3H", 0, 0, 1) + dns_name("tv.local"))),
        announce("_airplay._tcp.local", "tv", DEVICE, model="BRAVIA VU2"),
        announce("_ipp._tcp.local", "p", DEVICE, ty="Deskjet"),
        announce("_printer._tcp.local", "p", DEVICE, ty="Deskjet"),  # the same printer again
    ]
    expected = "Google Cast · BRAVIA VU2; AirPlay · BRAVIA VU2; IPP Printer · Deskjet"
    assert probe.mdns_hints(split, DEVICE) == probe.mdns_hints(split * 2, DEVICE) == expected


@pytest.mark.parametrize("claimed", ["8.8.8.8", "127.0.0.1", "169.254.1.1", "192.168.50.21"])
def test_mdns_believes_a_device_only_about_itself(claimed):
    """A public address, or another device's, in the A record: the answer is not about it."""
    assert probe.mdns_hints([announce(CAST, "tv", claimed, md="Fake")], DEVICE) is None


def test_mdns_ignores_questions_goodbyes_and_other_record_classes():
    answer = announce(CAST, "tv", DEVICE, md="TV")
    assert probe.mdns_hints([answer[:2] + b"\0\0" + answer[4:]], DEVICE) is None  # a question
    a_record = record(dns_name("device.local"), 1, socket.inet_aton(DEVICE))
    for other in (record(dns_name("device.local"), 1, socket.inet_aton(DEVICE), ttl=0),
                  record(dns_name("device.local"), 1, socket.inet_aton(DEVICE), group=3)):  # fmt: skip
        assert probe.mdns_hints([answer.replace(a_record, other)], DEVICE) is None


LOOPS = [
    b"\xc0\x0c",  # points at itself
    b"\xc0\x0e\xc0\x0c",  # two pointers at each other
    b"\x01a\xc0\x0c",  # a label, then back to its own start, for ever
    b"\xff\xff",  # points past the end
    b"\x40abc",  # a reserved label type
    b"\x3fshort",  # a label longer than the packet
    b"\x01a" * 200,  # never ends
    b"\xc0",  # half a pointer
    b"",
]


@pytest.mark.parametrize("name", LOOPS)
def test_mdns_refuses_broken_names_without_looping(name):
    started = time.monotonic()
    for body in (name, record(name, 1, b"\1\2\3\4"), record(dns_name("a.local"), 33, b"\0" * 6 + name)):
        bad = packet(body, count=5)
        assert probe._dns_records(bad) is not None and probe.mdns_hints([bad], DEVICE) is None
        # a good answer beside it still counts
        good = announce(CAST, "tv", DEVICE, md="TV")
        assert probe.mdns_hints([bad, good], DEVICE) == "Google Cast · TV"
    assert time.monotonic() - started < 1


def test_mdns_survives_every_truncation_and_any_noise():
    answer = announce(CAST, "tv", DEVICE, md="BRAVIA VU2", fn="Living Room TV")
    for end in range(len(answer)):
        assert probe.mdns_hints([answer[:end]], DEVICE) is None
    noise = random.Random(21)  # noqa: S311 - repeatable noise, not a secret
    for _ in range(3000):
        broken_packet = bytearray(answer)
        for _ in range(noise.randint(1, 8)):
            broken_packet[noise.randrange(len(broken_packet))] = noise.randrange(256)
        found = probe.mdns_hints([bytes(broken_packet)], DEVICE)
        assert found is None or (len(found) <= 160 and not probe._CONTROL_RE.search(found))
        probe.mdns_hints([noise.randbytes(noise.randint(0, 600))], DEVICE)


def test_mdns_reads_a_bounded_number_of_records():
    filler = record(b"\0", 1, b"\1\2\3\4")
    flood = packet(*[filler] * 500)
    assert len(probe._dns_records(flood)) == probe.MDNS_MAX_RECORDS
    assert probe._dns_records(b"\0\0\x84\0" + b"\0" * 9000) == []  # larger than mDNS allows


@pytest.mark.parametrize(
    ("stored", "fresh", "merged"),
    [
        (None, None, None),
        ("Google Cast · BRAVIA VU2", None, "Google Cast · BRAVIA VU2"),
        (None, "AirPlay", "AirPlay"),
        ("AirPlay", "AirPlay · AppleTV11,1", "AirPlay · AppleTV11,1"),  # now with its model
        ("AirPlay · AppleTV11,1", "AirPlay", "AirPlay · AppleTV11,1"),
        ("Google Cast · A", "Google Cast · B", "Google Cast · A"),  # one bridge, many names: steady
        ("AirPlay", "Google Cast · X", "Google Cast · X; AirPlay"),  # always in the same order
        ("Printer · P", "IPP Printer · P", "IPP Printer · P"),
        ("New Kind · N", "AirPlay", "AirPlay; New Kind · N"),
        ("Google Cast · " + "g" * 80, "AirPlay · " + "a" * 80, "Google Cast · " + "g" * 80),
    ],
)
def test_merging_mdns_hints_never_forgets_and_keeps_whole_entries(stored, fresh, merged):
    assert probe.merge_mdns_hints(stored, fresh) == merged


class FakeMdnsSocket:
    """Stands in for the UDP socket: hands out canned (packet, sender) pairs, then silence."""

    def __init__(self, replies=(), error=None):
        self.replies, self.error = list(replies), error
        self.sent, self.options, self.closed = [], [], False

    def __call__(self, family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_DGRAM)  # no raw socket, no root
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False

    def setsockopt(self, *option):
        self.options.append(option)

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendto(self, data, address):
        if self.error:
            raise self.error
        self.sent.append((data, address))

    def recvfrom(self, size):
        assert size == probe.MDNS_PACKET_BYTES and 0 < self.timeout <= probe.MDNS_WINDOW
        if self.replies:
            data, sender = self.replies.pop(0)
            return data, (sender, 5353)
        time.sleep(self.timeout)
        raise TimeoutError


@pytest.fixture
def mdns_socket(monkeypatch):
    def use(*args, local=("127.0.0.1", "192.168.50.5"), **kwargs):
        fake = FakeMdnsSocket(*args, **kwargs)
        monkeypatch.setattr(probe.socket, "socket", fake)
        monkeypatch.setattr(probe, "local_host_ips", lambda: set(local))
        return fake

    return use


def test_discover_mdns_asks_the_home_lan_and_believes_only_senders_inside_it(mdns_socket, monkeypatch):
    monkeypatch.setattr(probe, "MDNS_ASK_AGAIN", 0.05)
    fake = mdns_socket([
        (announce(CAST, "tv", DEVICE, md="BRAVIA VU2"), DEVICE),
        (announce(CAST, "tv", "192.168.50.99", md="Fake"), "192.168.50.66"),  # about another one
        (announce(CAST, "tv", "8.8.8.8", md="Outside"), "8.8.8.8"),
        (announce(IPP, "p", "192.168.99.4", ty="Other LAN"), "192.168.99.4"),
        (b"\xff" * 40, "192.168.50.77"),
    ])  # fmt: skip
    started = time.monotonic()
    assert REAL_DISCOVER_MDNS("192.168.50.0/24", window=0.15) == {DEVICE: "Google Cast · BRAVIA VU2"}
    assert time.monotonic() - started < 1
    assert fake.closed and {address for _, address in fake.sent} == {("224.0.0.251", 5353)}
    names = [probe._dns_name(data, 12)[0] for data, _ in fake.sent]
    assert names == [service for service, _, _ in probe.MDNS_SERVICES] * 2  # asked twice: UDP
    assert all(data.endswith(struct.pack("!2H", 12, 1)) for data, _ in fake.sent)  # PTR, class IN
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("192.168.50.5")) in fake.options


def test_discover_mdns_listens_for_a_bounded_time_and_number_of_packets(mdns_socket, monkeypatch):
    assert probe.MDNS_WINDOW <= 1.5
    monkeypatch.setattr(probe, "MDNS_MAX_PACKETS", 3)
    fake = mdns_socket([(b"junk", DEVICE)] * 50)
    assert REAL_DISCOVER_MDNS("192.168.50.0/24") == {}
    assert len(fake.replies) == 47
    monkeypatch.setattr(probe, "MDNS_MAX_BYTES", 10)
    fake = mdns_socket([(b"x" * 11, DEVICE)] * 50)
    assert REAL_DISCOVER_MDNS("192.168.50.0/24") == {} and len(fake.replies) == 49


@pytest.mark.parametrize("subnet", [None, "", "junk", "8.8.8.0/24", "0.0.0.0/0", "fd00::/64",
                                    "169.254.0.0/16", "100.64.0.0/10"])  # fmt: skip
def test_discover_mdns_stays_off_anything_but_a_private_home_subnet(mdns_socket, subnet):
    fake = mdns_socket()
    assert REAL_DISCOVER_MDNS(subnet) == {} and fake.sent == []


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_blocked_multicast_gives_one_note_and_nothing_else(mdns_socket, monkeypatch, capsys, platform):
    monkeypatch.setattr(probe.sys, "platform", platform)
    mdns_socket(error=OSError(errno.EHOSTUNREACH, "No route to host"))
    for _ in range(2):
        assert REAL_DISCOVER_MDNS("192.168.50.0/24") == {}
    err = capsys.readouterr().err
    assert err.count("mDNS names skipped (No route to host") == 1
    assert ("Privacy & Security > Local Network" in err) is (platform == "darwin")


def test_discover_mdns_over_a_real_socket(monkeypatch):
    """The real send, receive and time limit, against a stand-in device on this machine."""
    network = ipaddress.ip_network("127.0.0.0/8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
        device.bind(("127.0.0.1", 0))
        device.settimeout(5)
        monkeypatch.setattr(probe, "MDNS_ADDRESS", device.getsockname())
        monkeypatch.setattr(probe, "_RFC1918", (network,))
        asked = []

        def answer():
            data, sender = device.recvfrom(9000)
            asked.append(probe._dns_name(data, 12)[0])
            device.sendto(b"\xc0\x0c junk", sender)
            device.sendto(announce(CAST, "tv", "127.0.0.1", md="BRAVIA VU2"), sender)

        thread = threading.Thread(target=answer)
        thread.start()
        started = time.monotonic()
        found = REAL_DISCOVER_MDNS(str(network), window=0.4)
        took = time.monotonic() - started
        thread.join()
    assert found == {"127.0.0.1": "Google Cast · BRAVIA VU2"} and took < 1.5
    assert asked == [probe.MDNS_SERVICES[0][0]]


def test_cycle_reports_mdns_names_once_per_interval(quiet_lan, monkeypatch):
    asked = []
    monkeypatch.setattr(probe, "discover_mdns", lambda subnet: asked.append(subnet) or
                        {DEVICE: "Google Cast · BRAVIA VU2", "192.168.50.200": "AirPlay"})  # fmt: skip
    hub = FakeHub()
    probe.run_cycle(hub)
    probe.run_cycle(hub)
    first, second = ({n["ip_address"]: n for n in r["discovered"]} for r in hub.reports)
    assert first[DEVICE]["mdns_hints"] == "Google Cast · BRAVIA VU2"
    assert [ip for ip, n in first.items() if "mdns_hints" in n] == [DEVICE]  # neighbours only
    assert "192.168.50.200" not in first  # an answer alone does not make a neighbour
    # sent in the round it was heard, never replayed onto whoever has the address later
    assert not any("mdns_hints" in n for n in second.values())
    assert asked == [hub.subnet]
    probe._memory.last_mdns -= probe.MDNS_INTERVAL + 1
    probe.run_cycle(hub)
    assert len(asked) == 2
    probe.run_cycle(FakeHub(), use_arp=False)
    assert len(asked) == 2
