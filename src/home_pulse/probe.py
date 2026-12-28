"""Site probe: runs inside one household LAN and reports to the hub over an outbound connection.

Each cycle it asks the hub which devices to check, runs ping / TCP / HTTP checks, optionally
reads the local ARP table (the list of neighbours this machine has seen on the LAN), and posts
one report. Nothing listens for inbound connections.

LAN discovery (v0.2): every few minutes a gentle sweep sends one UDP byte to each address of a
small private home subnet, so quiet devices answer the kernel's ARP question and show up in the
ARP table. Each neighbour then gets an offline vendor name from its MAC prefix, its reverse-DNS
name, and the title of its own web page on port 80 (when it has one), cached for 15 minutes.

Installed versions (v0.3): a device that is this machine reports its macOS version (from
``sw_vers``, sent as ``macOS 26.3.1`` since v0.5.1); an answering device at a private RFC 1918
address is asked once, without credentials, whether it is a Linksys router that tells its
firmware version (JNAP GetDeviceInfo). Each answer, a miss included, is remembered for six
hours, and lookups run under a small time budget so they never hold up the minute-by-minute
health checks.

Service hints (v0.4): each neighbour at a private RFC 1918 address inside the household
subnet (never a phone with a private, randomised MAC) is checked once per 15 minutes for a
short list of well-known TCP ports (RTSP cameras, the iPhone sync port, Google Cast, AirPlay,
printers, NAS dashboards, SSH, Windows file sharing). Each check only opens and closes a
connection: nothing is sent, nothing is logged in to. The hub turns the answers into a best
guess at what each unknown device is.

Self-announced names (v0.5): every five minutes one mDNS question (the "who offers printing,
casting or AirPlay here?" that phones ask all day) goes to the LAN's multicast address, and the
probe listens for at most 1.5 seconds. Answers give a kind and model such as ``Google Cast ·
BRAVIA VU2``. Telnet (port 23) joined the service ports, so the hub can warn about it, and the
page-title lookup may follow one redirect, only to another path of the very same address and
port.

More passive clues (v0.6): every 15 minutes one UPnP search (SSDP, how TVs and routers are
found) goes out the same way, and the probe reads the short description page of each device that
answers: plain HTTP, only from the address that answered, never for a phone with a private MAC.
A device with an HTTPS page of its own is asked for its certificate, which often names the
product; no page is requested and nothing is logged in to. The mDNS question also covers file
sharing and Apple's model names. Answers become ``ssdp_hints`` (``Maker · Sony; Model · BRAVIA
VU2``) and ``tls_hints`` (``router.example, nas.example``).

DNS summary (v0.7, off unless asked for): when AdGuard Home (a DNS filter: the home's own
phone book for the internet, which can refuse bad names) runs on this same machine, the probe
reads its counters every five minutes and sends a 24-hour summary per device: how many names it
looked up, how many were blocked, at most a dozen of the names, and (v0.7.2) when it last looked
one up, though never which name that was. AdGuard is only ever asked at this machine's own loopback
address, and its password stays here: it is never printed and never sent to the hub.

Who the probe is (v0.7.2): each report names the machine it comes from, by its address on the home
network, the MAC address its maker gave that network port, the one it shows the network instead
when Private Wi-Fi Address is on, and its host name. The hub then recognises the probe's own
computer after the router hands it another address. macOS only.

Safety: targets are validated before use, external commands run from fixed argv lists (never
through a shell), the sweep and lookups touch only private RFC 1918 addresses (the sweep and
name lookups only inside the household subnet), and nothing needs root.

Discovery is extra, the heartbeat is not: when a sweep, ARP read or lookup breaks, the probe
prints one warning and still sends every health-check result.
"""

from __future__ import annotations

import errno
import html
import http.client
import ipaddress
import json
import os
import re
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

import httpx

from . import oui
from .oui import normalize_mac  # also imported from here by models and older callers

PROBE_VERSION = "0.7.5"
CHECK_TYPES = ("ping", "tcp", "http")
MAX_TARGET_LENGTH = 300

ARP_COMMANDS = ("arp", "/usr/sbin/arp")  # PATH first; launchd jobs often have a bare PATH
ARP_FILE_MAX_BYTES = 1_000_000
ARP_FILE_MAX_AGE = 180.0  # seconds; an older file means the job writing it has stopped
SWEEP_MAX_ADDRESSES = 1024  # a /22 at most
SWEEP_PORT = 9  # the "discard" port: nothing is expected to answer, only ARP matters
SWEEP_BATCH = 32
SWEEP_PAUSE = 0.02  # seconds between batches
SWEEP_SETTLE = 0.4  # seconds for ARP replies to land before the table is read
ENRICH_TTL = 15 * 60
ENRICH_WORKERS = 8
ENRICH_BUDGET = 5.0  # seconds per cycle; slow lookups finish and save their result to cache
BANNER_CONNECT_TIMEOUT = 0.35
BANNER_HTTP_TIMEOUT = 0.8
BANNER_MAX_BYTES = 4096
BANNER_MAX_CHARS = 80
REDIRECT_CODES = (301, 302, 303, 307, 308)
REDIRECT_MAX_CHARS = 1024  # a longer Location header is not a page worth following
# Well-known service ports and what an answer on each suggests, in the order they are reported.
SERVICE_PORTS: tuple[tuple[int, str], ...] = (
    (554, "RTSP"), (62078, "iOS/iPadOS"), (8008, "Google Cast"), (8009, "Google Cast"),
    (7000, "AirPlay"), (631, "Printer"), (5000, "NAS/Web"), (22, "SSH"), (445, "SMB"),
    (23, "Telnet"),
)  # fmt: skip
TELNET = "Telnet"  # the one label that is a warning: a login that travels unencrypted
SERVICE_TIMEOUT = 0.25  # seconds for all ports of one address together
SERVICE_HINTS_MAX = 160
MDNS_ADDRESS = ("224.0.0.251", 5353)  # link-local multicast: routers never pass it on
# Service type, what to call it, and which TXT keys name the model (best first). A name people
# gave the device ("fn") counts only when it states no model. RAOP is AirPlay's audio half; its
# instance names hold a MAC address and its "md" is not a model, so neither is ever read.
MDNS_SERVICES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("_googlecast._tcp.local", "Google Cast", ("md", "fn")),
    ("_airplay._tcp.local", "AirPlay", ("model", "am")),
    ("_raop._tcp.local", "AirPlay", ("am", "model")),
    ("_hap._tcp.local", "HomeKit", ("md",)),
    ("_ipp._tcp.local", "IPP Printer", ("ty",)),
    ("_ipps._tcp.local", "IPP Printer", ("ty",)),
    ("_printer._tcp.local", "Printer", ("ty",)),
    ("_smb._tcp.local", "SMB", ()),
    ("_device-info._tcp.local", "Device info", ("model",)),
    ("_companion-link._tcp.local", "Apple Companion", ("rpmd",)),
)
# Apple gear states its model in a record of this kind that has a text part only. It belongs to
# whoever offers another service under the same name.
MDNS_DEVICE_INFO = "_device-info._tcp.local"
MDNS_MODEL_ONLY = ("Device info", "Apple Companion")  # these say a model, not a service
MDNS_HINTS_MAX = 160
MDNS_INTERVAL = 5 * 60  # seconds between questions; the hub remembers the answers
MDNS_WINDOW = 1.5  # seconds to listen, in total
MDNS_ASK_AGAIN = 0.5  # UDP gets lost: the same questions go out once more after this
MDNS_MAX_PACKETS = 256
MDNS_PACKET_BYTES = 9000  # the most an mDNS message may be (RFC 6762)
MDNS_MAX_BYTES = 512 * 1024  # of answers in one round
MDNS_MAX_RECORDS = 256  # per packet
MDNS_MAX_JUMPS = 16  # compression pointers in one name
SSDP_ADDRESS = ("239.255.255.250", 1900)
SSDP_SEARCH = (
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
    b"MX: 1\r\nST: upnp:rootdevice\r\n\r\n"
)
SSDP_INTERVAL = 15 * 60  # it reads pages from devices, so no more often than other lookups
SSDP_WINDOW = 1.5  # seconds to listen, in total
SSDP_MAX_PACKETS = 256
SSDP_PACKET_BYTES = 2048
SSDP_MAX_BYTES = 128 * 1024  # of answers in one round
SSDP_PAGES_PER_DEVICE = 2  # a TV may describe itself and its media player apart
SSDP_MAX_PAGES = 64  # per round
SSDP_PAGE_TIMEOUT = 1.5  # seconds for one description page, from connecting to its last byte
SSDP_PAGE_MAX_BYTES = 64 * 1024
SSDP_BUDGET = 3.0  # seconds for all description pages of one round
SSDP_HINTS_MAX = 160
# What a description page may tell, what to call it, and how much of it to keep.
SSDP_FIELDS = (("manufacturer", "Maker", 40), ("modelName", "Model", 44),
               ("friendlyName", "Name", 44))  # fmt: skip
SSDP_SERVER_MAX = 60
TLS_PORTS = (443, 8443)
TLS_CONNECT_TIMEOUT = 0.25
TLS_TIMEOUT = 1.0  # seconds for one certificate, connecting included
TLS_CERT_MAX_BYTES = 32 * 1024
TLS_HINTS_MAX = 160
# Names a certificate carries when nobody gave it one.
TLS_EMPTY_NAMES = frozenset({"localhost", "localhost.localdomain", "localdomain", "local",
                             "default", "unknown", "none", "example.com",
                             "www.example.com"})  # fmt: skip
_RFC1918 = tuple(
    ipaddress.IPv4Network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_ULA = ipaddress.IPv6Network("fc00::/7")  # private IPv6, the counterpart of the three above
ADGUARD_HOSTS = ("127.0.0.1", "localhost", "::1")  # this machine only, never another one
ADGUARD_INTERVAL = 5 * 60  # seconds between readings; --adguard-interval
ADGUARD_TIMEOUT = 3.0
ADGUARD_BUDGET = 6.0  # seconds for one whole reading
ADGUARD_MAX_BYTES = 2 * 1024 * 1024  # per answer
ADGUARD_LOG_PAGES = (1000, 250)  # lookups to ask for; the shorter page when the long one is too big
DNS_HOURS = 24
DNS_LOG_MAX = 200_000  # lookups remembered; a very busy home makes about 50,000 a day
DNS_CLIENTS_MAX = 256
DNS_DOMAINS_MAX = 12  # per device
DNS_HOUSEHOLD_DOMAINS_MAX = 1500  # complete household domain ledger (v0.7.4)
DNS_RECENT_QUERIES_MAX = 150  # newest-first live activity feed (v0.7.4)
DNS_DOMAIN_CHARS = 120
DNS_COUNT_MAX = 1_000_000  # the most the hub takes for one name
REPORT_MAX_BYTES = 900_000  # the hub refuses a whole report over 1 MB, heartbeat included
SW_VERS_ARGV = ("/usr/bin/sw_vers", "-productVersion")
IFCONFIG_ARGV = ("/sbin/ifconfig",)
HARDWARE_PORTS_ARGV = ("/usr/sbin/networksetup", "-listallhardwareports")
PROBE_HOST_TIMEOUT = 2  # seconds for each of the two commands that say who this machine is
PROBE_HOST_NAME_MAX = 120
LOCAL_IPS_TTL = 5 * 60  # interfaces change rarely; a DHCP renewal is picked up within minutes
VERSION_TTL = 6 * 60 * 60  # firmware changes rarely; a miss is remembered just as long
VERSION_WORKERS = 4
VERSION_BUDGET = 3.0  # seconds per cycle; slower lookups land in the cache for the next one
VERSION_CACHE_MAX = 1024
VERSION_MAX_CHARS = 120
JNAP_ACTION = "http://linksys.com/jnap/core/GetDeviceInfo"
JNAP_TIMEOUT = 1.5
JNAP_MAX_BYTES = 16384
MACOS_ARP_NOTE = (
    "note: the ARP table came back empty. On macOS, Local Network privacy can hide LAN "
    "neighbours from programs that lack Local Network access (common for an ad-hoc-signed "
    "Python started by launchd or over SSH). Have a trusted job write `/usr/sbin/arp -an` to a "
    "file every minute and pass it with --arp-file PATH (or HOME_PULSE_ARP_FILE)."
)
BLOCKED_ERRNOS = (errno.EPERM, errno.EACCES)  # this machine said no; the device never got asked
PORTS_BLOCKED_NOTE = (
    "warning: this machine blocked the probe's service-port checks (permission denied), so open "
    "services are unknown, not absent. On macOS, allow the program that runs the probe under "
    "System Settings > Privacy & Security > Local Network; elsewhere, check the local firewall."
)

_HOST_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$){_HOST_LABEL}(\.{_HOST_LABEL})*$")
# Control characters, and lone surrogates (half of a UTF-16 pair), which UTF-8 cannot carry.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_TAG_RE = re.compile(r"<[^>]*>")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_ARP_LINE_RE = re.compile(r"\((?P<ip>[0-9.]+)\) at (?P<mac>[0-9A-Fa-f:]+)")
_PING_TIME_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms")
_INET_RE = re.compile(r"\binet (?:addr:)?(\d{1,3}(?:\.\d{1,3}){3})\b")
_INTERFACE_RE = re.compile(r"^(?P<name>[A-Za-z][\w.-]*): (?P<rest>.*(?:\n[ \t].*)*)", re.MULTILINE)
_ETHER_RE = re.compile(r"^\s*ether ([0-9A-Fa-f:]+)", re.MULTILINE)
_HARDWARE_PORT_RE = re.compile(r"^Device: (\S+)\nEthernet Address: ([0-9A-Fa-f:]+)", re.MULTILINE)


class Lookup(NamedTuple):
    """One line of AdGuard's query log, without anything the summary does not need."""

    at: float  # Unix time
    client: str
    domain: str | None  # None: not a name worth showing
    verdict: str  # "malware", "tracker" (blocked for another reason) or "normal"
    reason: str = ""
    elapsed_ms: float | None = None


@dataclass
class _Memory:
    """What one running probe remembers between cycles."""

    warned: set[str] = field(default_factory=set)
    last_sweep: float | None = None  # time.monotonic() of the last sweep
    last_mdns: float | None = None  # time.monotonic() of the last mDNS question
    last_ssdp: float | None = None  # time.monotonic() of the last UPnP search
    last_adguard: float | None = None  # time.monotonic() of the last AdGuard reading
    dns_log: list[Lookup] = field(default_factory=list)  # the last 24 hours, oldest first
    # (ip, mac) -> (expires at, hostname, web-page banner, service hints, Telnet proven off,
    # certificate names); written by lookup threads
    hints: dict[
        tuple[str, str | None],
        tuple[float, str | None, str | None, str | None, bool, str | None],
    ] = field(default_factory=dict)
    looking_up: set[tuple[str, str | None]] = field(default_factory=set)  # still running
    lock: threading.Lock = field(default_factory=threading.Lock)
    # This machine's macOS version, looked up once: None until then, then (answer,).
    os_version: tuple[str | None] | None = None
    local_ips: tuple[float, frozenset[str]] | None = None  # (expires at, addresses)
    # (device id, address) -> (expires at, installed version or None for "not readable")
    versions: dict[tuple[int, str], tuple[float, str | None]] = field(default_factory=dict)
    versions_pending: set[tuple[int, str]] = field(default_factory=set)  # still running


_memory = _Memory()


def _warn_once(key: str, message: str) -> None:
    """Print a message the first time only. Lookup threads warn too, so it takes the lock
    (never call this while holding it)."""
    with _memory.lock:
        if key in _memory.warned:
            return
        _memory.warned.add(key)
    print(message, file=sys.stderr)


def _warn_failed(step: str, error: Exception) -> None:
    """Names the kind of error only: its text can hold a device's name or address."""
    _warn_once(f"failed:{step}", f"warning: {step} failed ({type(error).__name__}); health "
                                 "checks are still sent.")  # fmt: skip


@dataclass
class CheckResult:
    status: str  # online | offline | degraded | unknown
    latency_ms: float | None = None
    detail: str | None = None


# ---------------------------------------------------------------- validation


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def valid_host(value: str) -> bool:
    """True for an IP address or a plain DNS hostname. Rejects anything that could be read as
    a command-line option (leading dash) or that carries spaces or shell characters."""
    return is_ip(value) or bool(_HOSTNAME_RE.match(value))


def split_host_port(target: str) -> tuple[str, int]:
    if target.startswith("["):  # [ipv6]:port
        host, _, port_text = target[1:].partition("]:")
    else:
        host, _, port_text = target.rpartition(":")
    if not host or not port_text.isascii() or not port_text.isdigit():
        raise ValueError("TCP target must be host:port, for example 192.168.1.1:443")
    port = int(port_text)
    if not valid_host(host) or not 1 <= port <= 65535:
        raise ValueError("TCP target must be host:port, for example 192.168.1.1:443")
    return host, port


def validate_target(check_type: str, target: str) -> str:
    """Return the cleaned target or raise ValueError. Used by the hub (on save) and by the
    probe (before every check), so a bad target never reaches ping or a socket."""
    target = (target or "").strip()
    if not target or len(target) > MAX_TARGET_LENGTH:
        raise ValueError("Check target is missing or too long")
    if check_type == "ping":
        if not valid_host(target):
            raise ValueError("Ping target must be an IP address or hostname")
    elif check_type == "tcp":
        split_host_port(target)
    elif check_type == "http":
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("HTTP target must start with http:// or https://")
        if parts.username or parts.password:
            raise ValueError("HTTP target must not contain a username or password")
        if not valid_host(parts.hostname):
            raise ValueError("HTTP target has an invalid host")
        _ = parts.port  # raises ValueError for a bad port
    else:
        raise ValueError(f"Unknown check type: {check_type}")
    return target


# -------------------------------------------------------------------- checks


def check_ping(host: str, timeout: float = 2.0) -> CheckResult:
    if ":" in host and sys.platform == "darwin":
        argv = ["ping6", "-n", "-c", "1", host]
    elif sys.platform == "darwin":
        argv = ["ping", "-n", "-c", "1", "-W", str(int(timeout * 1000)), host]  # milliseconds
    else:
        argv = ["ping", "-n", "-c", "1", "-W", str(max(1, int(timeout))), host]  # seconds
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, validated host, no shell
            argv, capture_output=True, text=True, timeout=timeout + 2, check=False
        )
    except FileNotFoundError:
        return CheckResult("unknown", detail="ping command not available on this probe")
    except subprocess.TimeoutExpired:
        return CheckResult("offline", detail="ping timed out")
    if done.returncode != 0:
        return CheckResult("offline", detail="no ping reply")
    match = _PING_TIME_RE.search(done.stdout)
    return CheckResult("online", latency_ms=float(match.group(1)) if match else None)


def check_tcp(target: str, timeout: float = 3.0) -> CheckResult:
    host, port = split_host_port(target)
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as error:
        return CheckResult("offline", detail=f"tcp connect failed: {error}"[:200])
    return CheckResult("online", latency_ms=round((time.perf_counter() - started) * 1000, 1))


def check_http(url: str, timeout: float = 5.0) -> CheckResult:
    started = time.perf_counter()
    try:
        # verify=False: home routers and NVRs use self-signed certificates. This is a
        # reachability check only; no credentials or data are sent.
        response = httpx.get(url, timeout=timeout, follow_redirects=False, verify=False)  # noqa: S501
    except httpx.HTTPError as error:
        return CheckResult("offline", detail=f"http failed: {type(error).__name__}")
    latency = round((time.perf_counter() - started) * 1000, 1)
    if response.status_code >= 500:
        return CheckResult("degraded", latency, f"HTTP {response.status_code}")
    return CheckResult("online", latency, f"HTTP {response.status_code}")


def run_check(check_type: str, target: str) -> CheckResult:
    """Validate, then check. One retry: a device that answers only on the second try is
    reported as degraded (reachable but flaky) rather than offline."""
    try:
        target = validate_target(check_type, target)
    except ValueError as error:
        return CheckResult("unknown", detail=f"invalid target: {error}"[:200])
    check = {"ping": check_ping, "tcp": check_tcp, "http": check_http}[check_type]
    result = check(target)
    if result.status == "offline":
        retry = check(target)
        if retry.status == "online":
            return CheckResult("degraded", retry.latency_ms, "answered only on retry")
        return retry
    return result


# ----------------------------------------------------------------------- ARP


def parse_arp(output: str, subnet_cidr: str | None = None) -> list[dict[str, str]]:
    """Parse ``arp -an`` output into neighbours: every (IP, MAC) pair once, in table order.
    macOS keeps stale entries for about 20 minutes, so a MAC can be listed at an old and a new
    address; the table does not say which is live, so both are kept. Skips incomplete, broadcast
    and multicast entries, and anything outside the household subnet when one is given."""
    network = ipaddress.ip_network(subnet_cidr, strict=False) if subnet_cidr else None
    neighbours: dict[tuple[str, str], dict[str, str]] = {}
    for line in output.splitlines():
        match = _ARP_LINE_RE.search(line)
        if not match:
            continue  # "(incomplete)" entries have no MAC and do not match
        try:
            address = ipaddress.ip_address(match["ip"])
            mac = normalize_mac(match["mac"])
        except ValueError:
            continue
        if address.is_multicast or address.is_loopback or address.is_unspecified:
            continue
        if mac == "ff:ff:ff:ff:ff:ff" or int(mac[:2], 16) & 1:  # broadcast / multicast MAC
            continue
        if network is not None and (address not in network or address == network.broadcast_address):
            continue
        neighbours[str(address), mac] = {"ip_address": str(address), "mac_address": mac}
    return list(neighbours.values())


def arp_scan(subnet_cidr: str | None = None, arp_file: str | Path | None = None,
             max_age_sec: float = ARP_FILE_MAX_AGE) -> list[dict[str, str]]:  # fmt: skip
    """Neighbours from the ARP table: read from ``arp_file`` when given (text in the format of
    ``arp -an``), otherwise from running ``arp -an``. A file last written more than
    ``max_age_sec`` ago is ignored, so an old snapshot never makes devices look seen now."""
    if arp_file is not None:
        stale_key = f"arp-file-stale:{arp_file}"
        future_key = f"arp-file-future:{arp_file}"
        try:
            age = time.time() - os.stat(arp_file).st_mtime
            if -age > max_age_sec:  # the clock went back: the file is no proof of "now"
                _warn_once(future_key,
                           f"warning: --arp-file {arp_file} is dated {-age:.0f} s in the future "
                           f"(limit {max_age_sec:.0f} s); check this machine's clock. No LAN "
                           "neighbours will be reported until the file is fresh.")  # fmt: skip
                return []
            if age > max_age_sec:
                _warn_once(stale_key,
                           f"warning: --arp-file {arp_file} is stale (last written {age:.0f} s "
                           f"ago, limit {max_age_sec:.0f} s); no LAN neighbours will be "
                           "reported until the job that writes it runs again.")  # fmt: skip
                return []
            with open(arp_file, encoding="utf-8", errors="replace") as handle:
                text = handle.read(ARP_FILE_MAX_BYTES)
        except OSError as error:
            _warn_once(f"arp-file:{arp_file}",
                       f"warning: cannot read --arp-file {arp_file} ({error.strerror or error}); "
                       "no LAN neighbours will be reported until it can be read.")  # fmt: skip
            return []
        _memory.warned.discard(stale_key)  # fresh again: a later stall is reported again
        _memory.warned.discard(future_key)
        if text.strip():
            _memory.warned.discard(f"arp-file-empty:{arp_file}")
            return parse_arp(text, subnet_cidr)
        _warn_once(
            f"arp-file-empty:{arp_file}",
            f"warning: --arp-file {arp_file} is empty; falling back to direct arp -an.",
        )
    for command in ARP_COMMANDS:
        try:
            done = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [command, "-an"], capture_output=True, text=True, timeout=10, check=False
            )
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            return []
        return parse_arp(done.stdout, subnet_cidr) if done.returncode == 0 else []
    return []


# --------------------------------------------------------------- LAN sweep


def validate_sweep_subnet(subnet_cidr: str) -> ipaddress.IPv4Network:
    """The subnet, if it is safe to sweep: a private RFC 1918 IPv4 network (inside 10/8,
    172.16/12 or 192.168/16, so never public, carrier-grade NAT, loopback, link-local or
    multicast) of at most 1024 addresses. Raises ValueError otherwise."""
    try:
        network = ipaddress.ip_network(subnet_cidr, strict=False)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{subnet_cidr!r} is not a network") from error
    if network.version != 4 or not any(network.subnet_of(block) for block in _RFC1918):
        raise ValueError(f"{network} is not a private home network (10/8, 172.16/12, 192.168/16)")
    if network.num_addresses > SWEEP_MAX_ADDRESSES:
        raise ValueError(f"{network} is larger than a /22 ({SWEEP_MAX_ADDRESSES} addresses)")
    return network


def sweep_subnet(subnet_cidr: str, *, nudge: Callable[[str], object] | None = None,
                 sleep: Callable[[float], object] = time.sleep) -> int:  # fmt: skip
    """Send one UDP byte to every host address so the kernel asks, over ARP, who has it;
    devices that answer land in the ARP table. Unprivileged (an ordinary UDP socket), paced
    in small batches. Returns how many nudges went out (0 when the subnet is refused)."""
    try:
        network = validate_sweep_subnet(subnet_cidr)
    except ValueError as error:
        _warn_once(f"sweep:{subnet_cidr}", f"note: LAN sweep skipped: {error}.")
        return 0
    sock = None
    if nudge is None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
        except OSError as error:
            _warn_once("sweep-socket", f"note: LAN sweep skipped: no UDP socket ({error}).")
            return 0

        def nudge(ip: str) -> None:
            sock.sendto(b"\x00", (ip, SWEEP_PORT))

    hosts = [str(host) for host in network.hosts()]
    sent = 0
    try:
        for start in range(0, len(hosts), SWEEP_BATCH):
            for ip in hosts[start:start + SWEEP_BATCH]:
                try:
                    nudge(ip)
                except OSError:  # host down, no route, buffer full: the sweep is best effort
                    continue
                sent += 1
            sleep(SWEEP_PAUSE)
    finally:
        if sock is not None:
            sock.close()
    sleep(SWEEP_SETTLE)
    return sent


def _sweep_due(interval: int) -> bool:
    now = time.monotonic()
    if _memory.last_sweep is not None and now - _memory.last_sweep < interval:
        return False
    _memory.last_sweep = now
    return True


# --------------------------------------------------- names and web-page hints


def clean_hostname(value: str | None) -> str | None:
    """A reverse-DNS name fit to show: no control characters or trailing dot, not a bare IP
    address, at most 253 characters."""
    text = _CONTROL_RE.sub("", value or "").strip().rstrip(".")
    if not text or is_ip(text):
        return None
    return text[:253]


def reverse_name(ip: str) -> str | None:
    """The neighbour's name from reverse DNS (the router's DHCP names, or mDNS on macOS)."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None
    return clean_hostname(name)


def shorten(text: str, limit: int) -> str:
    """One-line text in at most ``limit`` characters, whole words only. Part of a word could be
    part of a MAC address or a serial number, which nothing later on would know for one, so a
    word that does not fit is left out; when that is the only one, nothing is left."""
    if len(text) <= limit:
        return text
    return text[: limit + 1].rpartition(" ")[0].rstrip(" -")


def clean_banner(text: str | None) -> str | None:
    """Plain one-line text from a page title or header: tags, entities, control characters
    and runs of spaces removed, whole words up to 80 characters."""
    text = _TAG_RE.sub(" ", html.unescape(_TAG_RE.sub(" ", text or "")))
    text = _CONTROL_RE.sub(" ", text).replace("\ufffd", " ")
    text = shorten(" ".join(text.split()), BANNER_MAX_CHARS)
    return text if re.search(r"[^\W_]", text) else None  # at least one letter or digit


def same_host_redirect(ip: str, port: int, location: str) -> str | None:
    """The URL a redirect from ``http://ip:port/`` leads to, or None unless it stays on the
    very same device: plain HTTP, the same private IPv4 address written as an address, the same
    port, and no user name or password. Never another host, a DNS name or a public address.

    The URL is put together from the checked parts, not taken from the header, so nothing in
    the header can be read one way here and another way by the HTTP client."""
    if not is_rfc1918(ip) or not location or len(location) > REDIRECT_MAX_CHARS:
        return None
    if not location.isascii() or not location.isprintable() or "\\" in location:
        return None
    try:
        parts = urlsplit(urljoin(f"http://{ip}:{port}/", location.strip()))
        there = 80 if parts.port is None else parts.port
    except ValueError:
        return None
    if parts.scheme != "http" or "@" in parts.netloc or parts.hostname != ip or there != port:
        return None
    path = parts.path if parts.path.startswith("/") else "/"
    return f"http://{ip}:{port}{path}" + (f"?{parts.query}" if parts.query else "")


def http_banner(ip: str, port: int = 80, *,
                transport: httpx.BaseTransport | None = None) -> str | None:  # fmt: skip
    """The title (or else the Server header) of the device's own web page: plain HTTP, port
    80, no credentials, no proxy, at most 4 KB read. The title counts only on a successful
    (2xx) page; a redirect or error page ("302 Found", "401 Unauthorized") gives the Server
    header alone. One redirect is followed, and only to the same address and port
    (``same_host_redirect``), because many routers and printers answer ``/`` with "see
    /status.html". None on any error or timeout. (``port`` and ``transport`` exist for tests;
    the probe always uses 80.)"""
    try:
        with socket.create_connection((ip, port), timeout=BANNER_CONNECT_TIMEOUT):
            pass
    except OSError:
        return None
    deadline = time.monotonic() + 2 * BANNER_HTTP_TIMEOUT
    headers = {"User-Agent": f"home-pulse-probe/{PROBE_VERSION}", "Accept-Encoding": "identity"}
    body, server, url = b"", "", f"http://{ip}:{port}/"
    try:
        with httpx.Client(timeout=BANNER_HTTP_TIMEOUT, follow_redirects=False, trust_env=False,
                          headers=headers, transport=transport) as client:  # fmt: skip
            for may_follow in (True, False):  # two requests at the very most
                onward = None
                with client.stream("GET", url) as response:
                    found = response.headers.get("server", "")
                    if response.status_code in REDIRECT_CODES and may_follow:
                        location = response.headers.get("location", "")
                        onward = same_host_redirect(ip, port, location)
                    elif 200 <= response.status_code < 300:
                        for chunk in response.iter_raw():
                            body += chunk
                            if len(body) >= BANNER_MAX_BYTES or time.monotonic() > deadline:
                                break
                server = found or server
                if onward is None or time.monotonic() > deadline:
                    break
                url = onward
                client.cookies.clear()  # the second request says no more than the first did
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
        body = b""  # whatever the first page said about its server still counts
    match = _TITLE_RE.search(body[:BANNER_MAX_BYTES].decode("utf-8", errors="replace"))
    return (clean_banner(match.group(1)) if match else None) or clean_banner(server)


def _in_household_lan(
    ip: str, network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
) -> bool:
    address = ipaddress.ip_address(ip)
    return (network is not None and address in network
            and any(address in block for block in _RFC1918))  # fmt: skip


def open_tcp_ports(ip: str, ports: Iterable[int], timeout: float) -> set[int]:
    """Which of ``ports`` accept a TCP connection at ``ip``. Every connection starts at once
    (non-blocking), so the whole check takes at most ``timeout`` seconds however many ports
    stay silent. Nothing is sent: each connection is closed as soon as it opens. A refused or
    silent port is a normal answer; one this machine itself blocks is warned about once."""

    def note_error(code: int | None) -> None:
        if code in BLOCKED_ERRNOS:
            _warn_once("ports-blocked", PORTS_BLOCKED_NOTE)

    found: set[int] = set()
    sockets: list[socket.socket] = []
    selector = selectors.DefaultSelector()
    try:
        for port in dict.fromkeys(ports):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sockets.append(sock)
            sock.setblocking(False)
            code = sock.connect_ex((ip, port))
            if code == 0:
                found.add(port)
            elif code in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
                selector.register(sock, selectors.EVENT_WRITE, port)
            else:
                note_error(code)
        deadline = time.monotonic() + timeout
        while selector.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                break
            for key, _ in selector.select(left):
                selector.unregister(key.fileobj)
                code = key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code == 0:
                    found.add(key.data)
                else:
                    note_error(code)
    except OSError as error:  # out of sockets or no route: report what was found so far
        note_error(error.errno)
    finally:
        selector.close()
        for sock in sockets:
            sock.close()
    return found


def probe_service_hints(ip: str, timeout: float = SERVICE_TIMEOUT) -> str | None:
    """``"RTSP, SSH"``: the labels of the well-known service ports open at a private RFC 1918
    address, each once and in SERVICE_PORTS order, at most 160 characters (whole labels
    only). None when nothing answers or the address is not private IPv4."""
    if not is_rfc1918(ip):
        return None
    ports = SERVICE_PORTS
    answered = open_tcp_ports(ip, [port for port, _ in ports], timeout)
    text = ""
    for label in dict.fromkeys(label for port, label in ports if port in answered):
        joined = f"{text}, {label}" if text else label
        if len(joined) > SERVICE_HINTS_MAX:
            break
        text = joined
    return text or None


def telnet_is_off(ip: str, services: str | None) -> bool:
    """Whether the device itself shows that Telnet is off: it refuses a connection to port 23.
    Silence proves nothing, even while its other ports answer: the device may be asleep or the
    packet lost. ``services`` is what ``probe_service_hints`` just found."""
    if not is_rfc1918(ip) or TELNET in (services or "").split(", "):
        return False
    try:
        with socket.create_connection((ip, 23), timeout=SERVICE_TIMEOUT):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def _look_up(memory: _Memory, key: tuple[str, str | None]) -> None:
    """Runs in a lookup thread and saves its answer the moment it has one, even if the cycle
    that started it has already moved on, so a slow lookup is not wasted and repeated."""
    ip, mac = key
    try:
        private = oui.is_randomized_mac(mac)  # never poke someone's phone
        banner = None if private else http_banner(ip)
        services = None if private else probe_service_hints(ip)
        no_telnet = not private and telnet_is_off(ip, services)
        certificate = None if private else _certificate_hint(ip)
        found = (time.monotonic() + ENRICH_TTL, reverse_name(ip), banner, services, no_telnet,
                 certificate)  # fmt: skip
        with memory.lock:
            memory.hints[key] = found
    except Exception as error:  # noqa: BLE001 - a thread's error would otherwise vanish
        _warn_failed("neighbour lookup", error)
    finally:
        with memory.lock:
            memory.looking_up.discard(key)


def enrich_neighbours(neighbours: list[dict[str, str]],
                      subnet_cidr: str | None) -> list[dict[str, str]]:  # fmt: skip
    """Copies of the neighbours with ``hostname``, ``vendor_hint``, ``service_hints``,
    ``telnet_closed`` and ``tls_hints`` added where known. The vendor comes from the offline OUI
    table; names, web-page titles, open service ports and certificates are looked up only for
    private addresses inside the household subnet, a few at a time, and remembered for 15
    minutes per address."""
    try:
        network = ipaddress.ip_network(subnet_cidr, strict=False) if subnet_cidr else None
    except ValueError:
        network = None
    memory = _memory
    now = time.monotonic()
    with memory.lock:
        for key in [key for key, (expires, *_) in memory.hints.items() if expires <= now]:
            del memory.hints[key]
        todo = {
            (n["ip_address"], n.get("mac_address"))
            for n in neighbours
            if _in_household_lan(n["ip_address"], network)
            and (n["ip_address"], n.get("mac_address")) not in memory.hints
            and (n["ip_address"], n.get("mac_address")) not in memory.looking_up
        }
        memory.looking_up.update(todo)
    if todo:
        pool = ThreadPoolExecutor(max_workers=ENRICH_WORKERS)
        futures = {pool.submit(_look_up, memory, key): key for key in todo}
        wait(futures, timeout=ENRICH_BUDGET)
        pool.shutdown(wait=False, cancel_futures=True)  # started lookups finish on their own
        with memory.lock:
            for future, key in futures.items():
                if future.cancelled():  # never started: free to try again next cycle
                    memory.looking_up.discard(key)
    with memory.lock:
        known = dict(memory.hints)
    enriched = []
    for neighbour in neighbours:
        mac = neighbour.get("mac_address")
        _, hostname, banner, services, no_telnet, certificate = known.get(
            (neighbour["ip_address"], mac), (0.0, None, None, None, False, None))  # fmt: skip
        if oui.is_randomized_mac(mac):
            hint = oui.RANDOMISED_HINT
        else:
            hint = oui.compose_hint(oui.lookup_vendor(mac), banner)
        entry = dict(neighbour)
        if hostname:
            entry["hostname"] = hostname
        if hint:
            entry["vendor_hint"] = hint
        if services:
            entry["service_hints"] = services
        if no_telnet:
            entry["telnet_closed"] = True
        if certificate:
            entry["tls_hints"] = certificate
        enriched.append(entry)
    return enriched


# ------------------------------------------- the name on a device's certificate


class _BadDer(ValueError):
    """A certificate that breaks the rules of its format. Never leaves this section."""


_DER_SEQUENCE, _DER_SET, _DER_OID, _DER_OCTETS = 0x30, 0x31, 0x06, 0x04
_DER_VERSION, _DER_EXTENSIONS, _DER_DNS_NAME = 0xA0, 0xA3, 0x82  # context tags [0], [3], [2]
_DER_TEXT = {0x0C: "utf-8", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii",
             0x1C: "utf-32-be", 0x1E: "utf-16-be"}  # fmt: skip
_OID_COMMON_NAME, _OID_ALT_NAME = b"\x55\x04\x03", b"\x55\x1d\x11"  # 2.5.4.3 and 2.5.29.17


def _der_items(data: bytes, at: int, end: int) -> Iterator[tuple[int, int, int]]:
    """(tag, start, end) of each value side by side in ``data[at:end]``. A value may not reach
    past ``end``, so whatever a length claims, nothing outside is read; each step moves at least
    two bytes on, so it always ends. Raises _BadDer at the first broken one."""
    while at < end:
        if end - at < 2:
            raise _BadDer("value cut off")
        tag, length = data[at], data[at + 1]
        at += 2
        if tag & 0x1F == 0x1F:
            raise _BadDer("tag of several bytes")
        if length & 0x80:
            size = length & 0x7F
            if not 1 <= size <= 4 or size > end - at:  # 0 is "until further notice": not DER
                raise _BadDer("bad length")
            length = int.from_bytes(data[at:at + size], "big")
            at += size
        if length > end - at:
            raise _BadDer("value runs past the end")
        yield tag, at, at + length
        at += length


def _der_inside(data: bytes, item: tuple[int, int, int], tag: int) -> list[tuple[int, int, int]]:
    """The values inside ``item``, which must be of kind ``tag``."""
    if item[0] != tag:
        raise _BadDer("not the expected kind of value")
    return list(_der_items(data, item[1], item[2]))


def _common_names(data: bytes, subject: tuple[int, int, int]) -> Iterator[str]:
    for group in _der_inside(data, subject, _DER_SEQUENCE):
        for pair in _der_inside(data, group, _DER_SET):
            oid, value, *_ = _der_inside(data, pair, _DER_SEQUENCE)
            if data[oid[1]:oid[2]] == _OID_COMMON_NAME and value[0] in _DER_TEXT:
                yield data[value[1]:value[2]].decode(_DER_TEXT[value[0]], errors="replace")


def _alternative_names(data: bytes, extensions: tuple[int, int, int]) -> Iterator[str]:
    [listed] = _der_inside(data, extensions, _DER_EXTENSIONS)
    for extension in _der_inside(data, listed, _DER_SEQUENCE):
        oid, *_, value = _der_inside(data, extension, _DER_SEQUENCE)  # "critical" may sit between
        if data[oid[1]:oid[2]] == _OID_ALT_NAME and value[0] == _DER_OCTETS:
            for names in _der_items(data, value[1], value[2]):
                for tag, start, end in _der_inside(data, names, _DER_SEQUENCE):
                    if tag == _DER_DNS_NAME:
                        yield data[start:end].decode("ascii", errors="replace")


def certificate_names(der: bytes) -> list[str]:
    """The subject's common names, then the DNS names, of an X.509 certificate, as written. It
    walks straight to those two places, a fixed number of levels deep. A certificate that is
    broken, cut off or over 32 KB gives what was read before the break; it never raises."""
    names: list[str] = []
    if not isinstance(der, bytes) or not 0 < len(der) <= TLS_CERT_MAX_BYTES:
        return names
    try:
        certificate = next(_der_items(der, 0, len(der)))
        fields = _der_inside(der, _der_inside(der, certificate, _DER_SEQUENCE)[0], _DER_SEQUENCE)
        if fields and fields[0][0] == _DER_VERSION:  # left out in the oldest certificates
            fields = fields[1:]
        _serial, _algorithm, _issuer, _validity, subject, _key, *rest = fields
        for name in _common_names(der, subject):
            names.append(name)
        for extensions in rest:
            if extensions[0] == _DER_EXTENSIONS:
                for name in _alternative_names(der, extensions):
                    names.append(name)
    except (ValueError, IndexError, StopIteration):  # _BadDer is a ValueError
        pass
    return names


def peer_certificate(ip: str, port: int) -> bytes | None:
    """The certificate a device at a private RFC 1918 address shows on ``port``, unverified: it
    is only read for a name, and nothing is asked or sent after it. Old gear speaks old TLS, so
    that is allowed here. None when nothing answers there within a second."""
    if not is_rfc1918(ip):
        return None
    deadline = time.monotonic() + TLS_TIMEOUT
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, OSError):  # a TLS library without the old ones: modern gear only
        pass
    try:
        with socket.create_connection((ip, port), timeout=TLS_CONNECT_TIMEOUT) as sock:
            sock.settimeout(max(0.01, deadline - time.monotonic()))  # for the whole handshake
            with context.wrap_socket(sock) as secure:
                der = secure.getpeercert(binary_form=True)
    except (OSError, ValueError):  # ssl.SSLError is an OSError
        return None
    return der if der and len(der) <= TLS_CERT_MAX_BYTES else None


def tls_cert_hints(ip: str) -> str | None:
    """``"nas.example, files.example"``: the names on the certificate of a device's own HTTPS
    page (port 443, else 8443), each once, at most 160 characters. Each port gets one connection
    at the most: the one that finds it open also reads the certificate. Addresses and names that
    say nothing (``localhost``) are left out."""
    for port in TLS_PORTS:
        kept: dict[str, str] = {}
        for name in certificate_names(peer_certificate(ip, port) or b""):
            name = " ".join(re.sub("[,;·]", " ", clean_banner(name) or "").split())
            if name and not is_ip(name) and name.lower() not in TLS_EMPTY_NAMES:
                kept.setdefault(name.lower(), name)
        text = ""
        for name in kept.values():
            joined = f"{text}, {name}" if text else name
            if len(joined) <= TLS_HINTS_MAX:
                text = joined
        if text:
            return text
    return None


def _certificate_hint(ip: str) -> str | None:
    """``tls_cert_hints``, but a failure costs only the certificate, not the other lookups."""
    try:
        return tls_cert_hints(ip)
    except Exception as error:  # noqa: BLE001 - an extra; the device's other clues still count
        _warn_failed("certificate check", error)
        return None


# ------------------------------------------- names devices announce over mDNS


class _BadPacket(ValueError):
    """An mDNS packet that breaks the rules of the format. Never leaves this section."""


def _dns_name(packet: bytes, at: int) -> tuple[str, int]:
    """The name at ``at`` in lower case, and the offset right after it. A name is a run of
    length-prefixed labels and may end in a pointer to an earlier one ("compression"). A
    pointer may only lead backwards, only MDNS_MAX_JUMPS are followed and a name is at most
    255 bytes, so a packet whose pointers go in circles is refused, not followed forever."""
    labels: list[bytes] = []
    size, jumps, after = 0, 0, None
    while True:
        if at >= len(packet):
            raise _BadPacket("name runs past the end")
        length = packet[at]
        if length >= 0xC0:
            if at + 1 >= len(packet):
                raise _BadPacket("pointer runs past the end")
            target = (length & 0x3F) << 8 | packet[at + 1]
            after = at + 2 if after is None else after
            jumps += 1
            if target >= at or jumps > MDNS_MAX_JUMPS:
                raise _BadPacket("pointer does not lead back")
            at = target
            continue
        if length > 63:
            raise _BadPacket("reserved label type")
        if length == 0:
            name = b".".join(labels).decode("utf-8", errors="replace").lower()
            return name, at + 1 if after is None else after
        if at + 1 + length > len(packet):
            raise _BadPacket("label runs past the end")
        size += length + 1
        if size > 255:
            raise _BadPacket("name too long")
        labels.append(packet[at + 1:at + 1 + length])
        at += 1 + length


def _dns_records(packet: bytes) -> list[tuple[str, int, int, int]]:
    """(owner name, type, start and end of its data) for each record of an mDNS answer. A
    question, a goodbye (TTL 0) and anything but class IN gives nothing; at the first broken
    record the rest is left alone."""
    records: list[tuple[str, int, int, int]] = []
    if not 12 <= len(packet) <= MDNS_PACKET_BYTES:
        return records
    _, flags, questions, *counts = struct.unpack_from("!6H", packet)
    if not flags & 0x8000:  # someone else's question
        return records
    at = 12
    try:
        for _ in range(min(questions, MDNS_MAX_RECORDS)):
            at = _dns_name(packet, at)[1] + 4
        for _ in range(min(sum(counts), MDNS_MAX_RECORDS)):
            name, at = _dns_name(packet, at)
            kind, group, ttl, length = struct.unpack_from("!HHIH", packet, at)
            start, at = at + 10, at + 10 + length
            if at > len(packet):
                break
            if group & 0x7FFF == 1 and ttl:  # the top bit only says "forget older answers"
                records.append((name, kind, start, at))
    except (_BadPacket, struct.error):
        pass
    return records


def _txt_values(data: bytes) -> dict[str, str]:
    """The ``key=value`` pairs of a TXT record, keys in lower case; the first of a key wins."""
    values: dict[str, str] = {}
    at = 0
    while at < len(data):
        length = data[at]
        entry = data[at + 1:at + 1 + length]
        at += 1 + length
        key, equals, value = entry.partition(b"=")
        if equals and len(entry) == length:
            values.setdefault(key.decode("ascii", errors="replace").lower(),
                              value.decode("utf-8", errors="replace"))  # fmt: skip
    return values


def mdns_entries(text: str | None) -> dict[str, str]:
    """``"Google Cast · BRAVIA VU2; AirPlay"`` as {"Google Cast": "BRAVIA VU2", "AirPlay": ""}.
    SSDP hints are written the same way."""
    entries: dict[str, str] = {}
    for part in (text or "").split(";"):
        label, _, name = (piece.strip() for piece in part.partition(" · "))
        if label and not entries.get(label):
            entries[label] = name
    return entries


def _merged(stored: str | None, fresh: str | None) -> dict[str, str]:
    """Both sets of hints as one. A value already known stays."""
    entries = mdns_entries(stored)
    for label, name in mdns_entries(fresh).items():
        entries[label] = entries.get(label) or name
    return entries


def _entries_text(entries: dict[str, str], order: Iterable[str], limit: int) -> str | None:
    """Entries as text, those in ``order`` first; whole entries only, up to ``limit``."""
    known = dict.fromkeys(order)
    text = ""
    for label in [*(k for k in known if k in entries), *(x for x in entries if x not in known)]:
        entry = f"{label} · {entries[label]}" if entries[label] else label
        joined = f"{text}; {entry}" if text else entry
        if len(joined) <= limit:
            text = joined
    return text or None


def merge_mdns_hints(stored: str | None, fresh: str | None) -> str | None:
    """Both sets of mDNS hints as one, each kind of service once. A model already known stays:
    one round hears only part of what a device offers, and its model does not change. A record
    that only names the model is left out when another entry says the same. Whole entries only,
    at most 160 characters."""
    entries = _merged(stored, fresh)
    if "IPP Printer" in entries:
        entries.pop("Printer", None)  # the same printer, over an older protocol
    for label in reversed(MDNS_MODEL_ONLY):
        if entries.get(label) in [name for other, name in entries.items() if other != label]:
            del entries[label]
    return _entries_text(entries, (label for _, label, _ in MDNS_SERVICES), MDNS_HINTS_MAX)


def mdns_hints(packets: Iterable[bytes], ip: str) -> str | None:
    """What the device at ``ip`` says it is, from the mDNS answers it sent itself: ``"Google
    Cast · BRAVIA VU2"``. An SRV record names the host behind a service and an A record gives
    that host's address; the service counts only when that address is ``ip``, so a device
    speaks for itself and never for another one."""
    hosts: dict[str, set[str]] = {}  # host name -> its addresses
    offers: dict[str, str] = {}  # service instance -> host name
    texts: dict[str, dict[str, str]] = {}
    for packet in packets:
        for name, kind, start, end in _dns_records(packet):
            if kind == 1 and end - start == 4:
                hosts.setdefault(name, set()).add(socket.inet_ntoa(packet[start:end]))
            elif kind == 16:
                texts.setdefault(name, _txt_values(packet[start:end]))
            elif kind == 33 and end - start > 6:
                try:
                    offers[name] = _dns_name(packet, start + 6)[0]  # after three numbers
                except _BadPacket:
                    continue
    own = {instance for instance, host in offers.items() if ip in hosts.get(host, ())}
    for service, _, _ in MDNS_SERVICES:  # its "device info" has no SRV record of its own
        own |= {
            f"{instance.removesuffix(service)}{MDNS_DEVICE_INFO}"
            for instance in own if instance.endswith(f".{service}")
        } & texts.keys()  # fmt: skip
    found: list[str] = []
    for service, label, keys in MDNS_SERVICES:
        # The PTR answer only leads to an instance, whose own name already ends in its service.
        for instance in sorted(own):
            if instance.endswith(f".{service}"):
                text = texts.get(instance, {})
                model = next(filter(None, (clean_banner(text.get(key)) for key in keys)), "")
                model = " ".join(re.sub("[;·]", " ", model).split())
                found.append(f"{label} · {model}" if model else label)
    return merge_mdns_hints(None, "; ".join(found))


def _mdns_question(service: str) -> bytes:
    """One DNS question: which instances (PTR) of this service are here?"""
    name = b"".join(bytes([len(label)]) + label for label in service.encode("ascii").split(b"."))
    return struct.pack("!6H", 0, 0, 1, 0, 0, 0) + name + b"\0" + struct.pack("!2H", 12, 1)


def _ask_lan(subnet_cidr: str | None, address: tuple[str, int], questions: list[bytes], *,
             what: str, window: float, ttl: int, packet_bytes: int, max_packets: int,
             max_bytes: int) -> dict[str, list[bytes]]:  # fmt: skip
    """Send ``questions`` to a multicast ``address`` (twice: UDP gets lost) and listen for at
    most ``window`` seconds. IP address -> the packets it sent back, for senders inside a private
    RFC 1918 home subnet only. Asks from an ordinary UDP port, so each answer comes straight back
    and nothing has to join the multicast group or share a port with the system's own services.
    Keeps a bounded number of packets and bytes. An empty answer, with one note (``what`` was
    skipped), when the network or this machine does not allow it."""
    heard: dict[str, list[bytes]] = {}
    try:
        network = ipaddress.ip_network(subnet_cidr or "", strict=False)
    except ValueError:
        return heard
    if network.version != 4 or not any(network.subnet_of(block) for block in _RFC1918):
        return heard
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
            for local in local_host_ips():
                if ipaddress.IPv4Address(local) in network:  # ask on the home LAN, not a VPN
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                    socket.inet_aton(local))  # fmt: skip
                    break
            started = time.monotonic()
            asks = [started, started + MDNS_ASK_AGAIN]
            packets = size = 0
            while packets < max_packets and size < max_bytes:
                now = time.monotonic()
                if now >= started + window:
                    break
                if asks and now >= asks[0]:
                    asks.pop(0)
                    for question in questions:
                        sock.sendto(question, address)
                sock.settimeout(max(0.01, min([started + window, *asks]) - now))
                try:
                    data, (sender, *_) = sock.recvfrom(packet_bytes)
                except TimeoutError:
                    continue
                packets, size = packets + 1, size + len(data)
                if ipaddress.ip_address(sender) in network:
                    heard.setdefault(sender, []).append(data)
    except OSError as error:
        why = error.strerror or type(error).__name__  # never the message: it can hold an address
        if error.errno == errno.EHOSTUNREACH and sys.platform == "darwin":
            why += ("; on a Mac, check System Settings > Privacy & Security > Local Network for "
                    "the app that runs the probe")  # fmt: skip
        _warn_once(what, f"note: {what} skipped ({why}). Everything else is still checked "
                         "and sent.")  # fmt: skip
    return heard


def discover_mdns(subnet_cidr: str | None, *, window: float = MDNS_WINDOW) -> dict[str, str]:
    """IP address -> what the device there announces about itself over mDNS, for devices inside a
    private home subnet (see ``_ask_lan`` for the limits)."""
    services = dict.fromkeys(service for service, _, _ in MDNS_SERVICES)
    heard = _ask_lan(subnet_cidr, MDNS_ADDRESS, [_mdns_question(name) for name in services],
                     what="mDNS names", window=window, ttl=255, packet_bytes=MDNS_PACKET_BYTES,
                     max_packets=MDNS_MAX_PACKETS, max_bytes=MDNS_MAX_BYTES)  # fmt: skip
    found = {ip: mdns_hints(packets, ip) for ip, packets in heard.items()}
    return {ip: hint for ip, hint in found.items() if hint}


def _mdns_due() -> bool:
    now = time.monotonic()
    if _memory.last_mdns is not None and now - _memory.last_mdns < MDNS_INTERVAL:
        return False
    _memory.last_mdns = now
    return True


# ------------------------------------ what devices say about themselves over UPnP


class _TimedSocket(socket.socket):
    """A TCP connection with one deadline for all of its reads and writes together, so a device
    that sends a byte now and then cannot keep the probe waiting."""

    deadline = 0.0

    def _wait_no_longer(self) -> None:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("out of time")
        self.settimeout(left)

    def recv_into(self, *args) -> int:
        self._wait_no_longer()
        return super().recv_into(*args)

    def sendall(self, *args) -> None:
        self._wait_no_longer()
        super().sendall(*args)


def _ssdp_headers(packet: bytes) -> dict[str, str]:
    """The headers of a "200 OK" answer to a UPnP search, names in lower case, first one wins;
    empty for anything else, such as another device's own search or announcement."""
    text = packet[:SSDP_PACKET_BYTES].decode("utf-8", errors="replace")
    first, *lines = text.splitlines()[:40] or [""]
    if not re.match(r"HTTP/1\.[01] 200\b", first):
        return {}
    headers: dict[str, str] = {}
    for line in lines:
        name, colon, value = line.partition(":")
        if colon:
            headers.setdefault(name.strip().lower(), value.strip())
    return headers


def description_url(ip: str, location: str) -> str | None:
    """Where a device keeps its description page, or None unless that is on the device itself:
    plain HTTP at the very private IPv4 address that answered, written as an address. The other
    rules are those of ``same_host_redirect``; the port is the device's own choice."""
    location = location.strip()
    if not location.lower().startswith("http://"):
        return None
    try:
        port = urlsplit(location).port
    except ValueError:
        return None
    return same_host_redirect(ip, 80 if port is None else port, location)


def read_description(ip: str, url: str) -> bytes | None:
    """One description page, at most 64 KB and 1.5 seconds for all of it. ``url`` is one from
    ``description_url``. A redirect is not followed, no proxy is used and nothing personal is
    sent. None for any error, any answer but 200, and a page that is too large."""
    if description_url(ip, url) != url:
        return None
    parts = urlsplit(url)
    port = 80 if parts.port is None else parts.port
    sock = _TimedSocket(socket.AF_INET, socket.SOCK_STREAM)
    sock.deadline = time.monotonic() + SSDP_PAGE_TIMEOUT
    connection = http.client.HTTPConnection(ip, port)
    connection.sock = sock
    try:
        sock.settimeout(SSDP_PAGE_TIMEOUT)
        sock.connect((ip, port))
        connection.request("GET", parts.path + (f"?{parts.query}" if parts.query else ""),
                           headers={"User-Agent": f"home-pulse-probe/{PROBE_VERSION}",
                                    "Connection": "close"})  # fmt: skip
        response = connection.getresponse()
        if response.status != 200:
            return None
        body = response.read(SSDP_PAGE_MAX_BYTES + 1)
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()
        sock.close()
    return body if len(body) <= SSDP_PAGE_MAX_BYTES else None


def description_entries(page: bytes | None) -> dict[str, str]:
    """{"Maker": "Sony", "Model": "BRAVIA VU2", "Name": "Living Room TV"} from a UPnP description
    page: the first of each, cleaned and shortened, and none that repeats another. Serial numbers
    and device ids on the page are never read.

    A page with a DOCTYPE or an entity is refused before it is parsed: those are how XML is made
    to read files or to explode. It is decoded here first and parsed as text, so that no other
    encoding can carry one past this check."""
    if not page or len(page) > SSDP_PAGE_MAX_BYTES:
        return {}
    text = page.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    if "\0" in text or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        return {}
    try:
        root = ElementTree.fromstring(text)  # noqa: S314 - no DOCTYPE or entity gets this far
    except (ElementTree.ParseError, ValueError, LookupError):
        return {}
    first: dict[str, str] = {}
    for element in root.iter():
        name = element.tag.rpartition("}")[2] if isinstance(element.tag, str) else ""
        if name in ("manufacturer", "modelName", "friendlyName") and name not in first:
            value = clean_banner(element.text)
            if value:
                first[name] = " ".join(re.sub("[;·]", " ", value).split())
    entries: dict[str, str] = {}
    for name, label, limit in SSDP_FIELDS:
        value = shorten(first.get(name, ""), limit)
        if value and value.lower() not in [known.lower() for known in entries.values()]:
            entries[label] = value
    return entries


def merge_ssdp_hints(stored: str | None, fresh: str | None) -> str | None:
    """Both sets of SSDP hints as one: ``"Maker · Sony; Model · BRAVIA VU2"``. What is known
    stays, as with mDNS. The Server header counts only until the device has said what it is.
    Whole entries only, at most 160 characters."""
    entries = _merged(stored, fresh)
    if entries.keys() & {"Model", "Name"}:
        entries.pop("Server", None)
    return _entries_text(entries, [*(label for _, label, _ in SSDP_FIELDS), "Server"],
                         SSDP_HINTS_MAX)  # fmt: skip


def discover_ssdp(subnet_cidr: str | None, *, window: float = SSDP_WINDOW,
                  leave_alone: Container[str] = ()) -> dict[str, str]:  # fmt: skip
    """IP address -> what the device there says about itself over UPnP, for devices inside a
    private home subnet (see ``_ask_lan`` for the limits). Each one's description page is read
    from that same address only, a few at a time; for the addresses in ``leave_alone`` (phones)
    none is, and only the Server header counts."""
    heard = _ask_lan(subnet_cidr, SSDP_ADDRESS, [SSDP_SEARCH], what="UPnP names", window=window,
                     ttl=1, packet_bytes=SSDP_PACKET_BYTES, max_packets=SSDP_MAX_PACKETS,
                     max_bytes=SSDP_MAX_BYTES)  # fmt: skip
    found: dict[str, str | None] = {}
    pages: list[tuple[str, str]] = []
    for ip, packets in heard.items():
        answers = [headers for headers in map(_ssdp_headers, packets) if headers]
        servers = sorted(filter(None, (clean_banner(a.get("server")) for a in answers)))
        if servers:
            server = shorten(" ".join(re.sub("[;·]", " ", servers[0]).split()), SSDP_SERVER_MAX)
            if server:
                found[ip] = f"Server · {server}"
        urls = {description_url(ip, answer.get("location", "")) for answer in answers} - {None}
        if ip not in leave_alone:
            pages += [(ip, url) for url in sorted(urls)[:SSDP_PAGES_PER_DEVICE]]
    if not pages:
        return found
    pool = ThreadPoolExecutor(max_workers=ENRICH_WORKERS)
    reads = [(ip, pool.submit(lambda ip, url: description_entries(read_description(ip, url)),
                              ip, url)) for ip, url in pages[:SSDP_MAX_PAGES]]  # fmt: skip
    done, _ = wait([read for _, read in reads], timeout=SSDP_BUDGET)
    pool.shutdown(wait=False, cancel_futures=True)  # the slow ones are asked again next round
    for ip, read in reads:
        if read in done and read.exception() is None:
            fresh = "; ".join(f"{label} · {value}" for label, value in read.result().items())
            found[ip] = merge_ssdp_hints(found.get(ip), fresh)
    return {ip: hint for ip, hint in found.items() if hint}


def _ssdp_due() -> bool:
    now = time.monotonic()
    if _memory.last_ssdp is not None and now - _memory.last_ssdp < SSDP_INTERVAL:
        return False
    _memory.last_ssdp = now
    return True


# ------------------------------------------------------- AdGuard Home (DNS)


class AdGuardRefusedLogin(Exception):
    """AdGuard answered 401 or 403. Its name is all that gets printed (see ``_warn_failed``)."""


class AdGuardBadAnswer(Exception):
    """An error page, a redirect, or something that is not what AdGuard Home sends."""


class AdGuardAnswerTooBig(AdGuardBadAnswer):
    """More than ``ADGUARD_MAX_BYTES``, or too slow to finish."""


def validate_adguard_url(url: str) -> str:
    """The AdGuard Home address, tidied, or ValueError. Only this machine: the login goes along
    with every request, so it must never leave over a network. The message never repeats the
    address, which may hold a password by mistake."""
    if not isinstance(url, str) or _CONTROL_RE.search(url) or "\\" in url:
        raise ValueError("not a web address")
    if "?" in url or "#" in url:
        raise ValueError("leave out everything from ? or # on")
    try:
        parts = urlsplit(url.strip())
        port = parts.port  # ValueError when it is not a port number
    except ValueError:
        raise ValueError("not a web address") from None
    if parts.scheme not in ("http", "https"):
        raise ValueError("must start with http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("leave the user name and password out of the address")
    if parts.hostname not in ADGUARD_HOSTS:
        raise ValueError("must be on this machine: 127.0.0.1, localhost or [::1]")
    if parts.path not in ("", "/"):
        raise ValueError("leave out the path")
    host = "[::1]" if parts.hostname == "::1" else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def clean_domain(value: object) -> str | None:
    """A looked-up name in one spelling (lowercase, no final dot), or None when it is not a plain
    host name of a length worth keeping."""
    if not isinstance(value, str):
        return None
    name = value.strip().removesuffix(".").lower()
    if len(name) > DNS_DOMAIN_CHARS or not _HOSTNAME_RE.fullmatch(name) or is_ip(name):
        return None
    return name


def _shown_domain(value: object) -> str | None:
    """``clean_domain`` without the names that say nothing about the internet: reverse lookups
    (they spell out an address in this home) and names of the home network itself."""
    name = clean_domain(value)
    if name is None or "." not in name or name.endswith((".arpa", ".local", ".lan", ".home",
                                                                  ".internal")):  # fmt: skip
        return None
    return name


def _dns_client(value: object) -> str | None:
    """A device in this home: a private IPv4 (RFC 1918) or IPv6 (ULA) address, else None. Never
    this machine's loopback, a multicast or a public address."""
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    private = is_rfc1918(value) or (address.version == 6 and address in _ULA)
    return str(address) if private else None


def dns_verdict(reason: object) -> str:
    """AdGuard's reason for one answer, as what it means here. Only its own safe-browsing check
    says malware; a name on any filter list counts as an ordinary block."""
    text = reason.lower() if isinstance(reason, str) else ""
    if text.startswith("notfiltered"):
        return "normal"
    if any(word in text for word in ("safebrowsing", "malware", "phish")):
        return "malware"
    return "tracker" if text.startswith("filtered") and text != "filteredinvalid" else "normal"


_SAFE_ADGUARD_RULE_RE = re.compile(
    r"^(?:@@)?\|\|[a-z0-9](?:[a-z0-9.-]{0,118}[a-z0-9])?\^$"
)


def _adguard_post(
    client: httpx.Client,
    url: str,
    auth: tuple[str, str] | None,
    payload: dict,
    deadline: float,
) -> None:
    """POST JSON to loopback AdGuard Home; never follows redirects or leaks credentials."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AdGuardAnswerTooBig
    response = client.post(
        url,
        json=payload,
        auth=auth,
        follow_redirects=False,
        timeout=min(ADGUARD_TIMEOUT, remaining),
        headers={"Accept-Encoding": "identity"},
    )
    if response.status_code in (401, 403):
        raise AdGuardRefusedLogin
    if response.status_code not in (200, 204):
        raise AdGuardBadAnswer(f"HTTP {response.status_code}")


def execute_adguard_commands(
    commands: list[dict],
    adguard_url: str | None,
    adguard_user: str | None,
    adguard_pass: str | None,
    *,
    client: httpx.Client | None = None,
) -> list[dict]:
    """Execute hub-queued DNS commands against local loopback AdGuard Home (probe v0.7.5).
    Never raises: each command yields an ``applied`` or ``failed`` result dict."""
    if not commands:
        return []
    if not adguard_url:
        return [
            {"id": int(cmd["id"]), "status": "failed",
             "detail": "AdGuard Home is not configured on this probe"}
            for cmd in commands if isinstance(cmd, dict) and isinstance(cmd.get("id"), int)
        ]
    try:
        base = validate_adguard_url(adguard_url)
    except ValueError as error:
        return [
            {"id": int(cmd["id"]), "status": "failed", "detail": str(error)[:160]}
            for cmd in commands if isinstance(cmd, dict) and isinstance(cmd.get("id"), int)
        ]

    auth = (adguard_user, adguard_pass) if adguard_user and adguard_pass else None
    own = client is None
    http = client or httpx.Client(trust_env=False, follow_redirects=False)
    results: list[dict] = []
    try:
        for cmd in commands[:10]:
            if not isinstance(cmd, dict) or not isinstance(cmd.get("id"), int):
                continue
            cid = cmd["id"]
            ctype = str(cmd.get("command_type") or "")
            payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
            deadline = time.monotonic() + ADGUARD_BUDGET
            try:
                if ctype == "dns_pause":
                    mins = payload.get("minutes", 15)
                    mins = max(1, min(120, int(mins))) if isinstance(mins, int) else 15
                    _adguard_post(
                        http, f"{base}/control/protection", auth,
                        {"enabled": False, "duration": mins * 60_000}, deadline,
                    )
                    results.append({"id": cid, "status": "applied", "detail": f"Paused {mins}m"})
                elif ctype == "dns_resume":
                    _adguard_post(
                        http, f"{base}/control/protection", auth, {"enabled": True}, deadline
                    )
                    results.append({"id": cid, "status": "applied", "detail": "Protection resumed"})
                elif ctype == "dns_level":
                    level = 2 if payload.get("level") == 2 else 1
                    interval = 24
                    try:
                        fstat = _adguard_json(
                            http, f"{base}/control/filtering/status", auth, deadline
                        )
                        raw_iv = fstat.get("interval")
                        if isinstance(raw_iv, int) and not isinstance(raw_iv, bool) and raw_iv >= 0:
                            interval = raw_iv
                    except Exception:  # noqa: BLE001, S110 - fall back to default 24h interval
                        interval = 24
                    _adguard_post(
                        http, f"{base}/control/filtering/config", auth,
                        {"enabled": level == 2, "interval": interval}, deadline,
                    )
                    results.append({"id": cid, "status": "applied", "detail": f"Level {level} set"})
                elif ctype == "dns_sync_rules":
                    raw_rules = payload.get("rules")
                    if not isinstance(raw_rules, list) or len(raw_rules) > 500:
                        raise ValueError("Invalid rules list")
                    valid_rules: list[str] = []
                    for rule in raw_rules:
                        if not isinstance(rule, str) or not _SAFE_ADGUARD_RULE_RE.fullmatch(rule):
                            raise ValueError("Rejected invalid rule syntax")
                        valid_rules.append(rule)
                    # Preserve any hand-made AdGuard user_rules outside the Home Pulse section.
                    fstat = _adguard_json(
                        http, f"{base}/control/filtering/status", auth, deadline
                    )
                    existing = fstat.get("user_rules")
                    if existing is not None and not isinstance(existing, list):
                        raise ValueError("Unexpected AdGuard user_rules format")
                    preserved: list[str] = []
                    if isinstance(existing, list):
                        inside = False
                        for line in existing:
                            if not isinstance(line, str):
                                raise ValueError("Unexpected AdGuard user_rules entry")
                            sline = line.strip()
                            if sline == "! home-pulse:start":
                                inside = True
                                continue
                            if sline == "! home-pulse:end":
                                inside = False
                                continue
                            if not inside:
                                preserved.append(line)
                        if inside:
                            raise ValueError("Unclosed home-pulse rules marker in AdGuard")
                    merged = preserved
                    if valid_rules:
                        merged = [
                            *preserved,
                            "! home-pulse:start",
                            *valid_rules,
                            "! home-pulse:end",
                        ]
                    _adguard_post(
                        http, f"{base}/control/filtering/set_rules", auth,
                        {"rules": merged}, deadline,
                    )
                    results.append({
                        "id": cid, "status": "applied",
                        "detail": f"Synced {len(valid_rules)} custom rules",
                    })
                else:
                    results.append({
                        "id": cid, "status": "failed", "detail": f"Unknown command: {ctype[:32]}"
                    })
            except AdGuardRefusedLogin:
                results.append({"id": cid, "status": "failed", "detail": "AdGuard refused login"})
            except Exception as error:  # noqa: BLE001
                results.append({
                    "id": cid, "status": "failed", "detail": type(error).__name__[:80]
                })
    finally:
        if own:
            http.close()
    return results


def _adguard_json(client: httpx.Client, url: str, auth: tuple[str, str] | None,
                  deadline: float) -> dict:  # fmt: skip
    """One answer from AdGuard as a dictionary: no redirect followed, at most 2 MB read."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AdGuardAnswerTooBig
    body = b""
    # Unencoded, so that what is counted is what is read.
    with client.stream("GET", url, auth=auth, follow_redirects=False,
                       timeout=min(ADGUARD_TIMEOUT, remaining),
                       headers={"Accept-Encoding": "identity"}) as response:  # fmt: skip
        if response.status_code in (401, 403):
            raise AdGuardRefusedLogin
        if response.status_code != 200:
            raise AdGuardBadAnswer
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > ADGUARD_MAX_BYTES or time.monotonic() > deadline:
                raise AdGuardAnswerTooBig
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        raise AdGuardBadAnswer from None  # the text of the original could quote the answer
    if not isinstance(answer, dict):
        raise AdGuardBadAnswer
    return answer


def _clean_reason(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = _CONTROL_RE.sub("", value).strip()
    return text[:48]


def _clean_elapsed_ms(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        ms = float(value)
    except (TypeError, ValueError):
        return None
    if not (0.0 <= ms < 60_000.0):
        return None
    return round(ms, 1)


def _lookups(log: dict) -> list[Lookup]:
    """AdGuard's query log, oldest first. A line that cannot be read is left out."""
    found = []
    lines = log.get("data")
    for line in lines if isinstance(lines, list) else []:
        if not isinstance(line, dict) or (client := _dns_client(line.get("client"))) is None:
            continue
        try:
            at = datetime.fromisoformat(line["time"])
            seconds = at.replace(tzinfo=at.tzinfo or UTC).timestamp()
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        question = line.get("question")
        name = _shown_domain(question.get("name")) if isinstance(question, dict) else None
        raw_reason = line.get("reason")
        found.append(Lookup(seconds, sys.intern(client), name and sys.intern(name),
                            dns_verdict(raw_reason), _clean_reason(raw_reason),
                            _clean_elapsed_ms(line.get("elapsedMs"))))  # fmt: skip
    return sorted(found, key=lambda lookup: lookup.at)


def _count(value: object) -> int:
    """A counter from AdGuard; 0 for anything that is not a sensible number."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value < 1e9:
        return 0
    return int(value)


def _hours(value: object) -> list[int] | None:
    """AdGuard's hourly counters, oldest first and the current hour last, as exactly 24."""
    if not isinstance(value, list) or not value:
        return None
    return [0] * (DNS_HOURS - len(value)) + [_count(one) for one in value[-DNS_HOURS:]]


def _joined(how: Callable[[tuple[int, ...]], int], *series: list[int] | None) -> list[int]:
    """Several rows of hourly counters as one, hour by hour."""
    known = [one for one in series if one]
    return [how(hour) for hour in zip(*known, strict=True)] if known else [0] * DNS_HOURS


def _household_domains(lookups: list[Lookup]) -> list[dict]:
    """Complete household-wide domain summary across all remembered lookups (probe v0.7.4).
    Malware and blocked domains always outrank high-volume allowed names so nothing blocked gets
    dropped before DNS_HOUSEHOLD_DOMAINS_MAX."""
    asked: Counter[str] = Counter()
    blocked: Counter[str] = Counter()
    malware: Counter[str] = Counter()
    clients: dict[str, list[str]] = {}
    latest: dict[str, float] = {}
    for one in lookups:
        if not one.domain:
            continue
        asked[one.domain] += 1
        if one.verdict != "normal":
            blocked[one.domain] += 1
        if one.verdict == "malware":
            malware[one.domain] += 1
        seen_by = clients.setdefault(one.domain, [])
        if one.client not in seen_by and len(seen_by) < 16:
            seen_by.append(one.client)
        if one.at > latest.get(one.domain, -1.0):
            latest[one.domain] = one.at
    names = sorted(
        asked,
        key=lambda name: (malware[name] == 0, blocked[name] == 0, -asked[name], name),
    )
    out = []
    for name in names[:DNS_HOUSEHOLD_DOMAINS_MAX]:
        total = min(asked[name], DNS_COUNT_MAX)
        blk = min(blocked[name], total)
        mal = min(malware[name], blk)
        cat = "malware" if mal else "tracker" if blk else "normal"
        out.append({
            "domain": name,
            "count": total,
            "blocked": blk,
            "malware": mal,
            "category": cat,
            "clients": clients[name],
            "last_seen_at": datetime.fromtimestamp(latest[name], UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        })
    return out


def _recent_queries(lookups: list[Lookup]) -> list[dict]:
    """Newest-first ring buffer of lookups with valid domain names (probe v0.7.4)."""
    out = []
    for one in reversed(lookups):
        if not one.domain:
            continue
        cat = "malware" if one.verdict == "malware" else (
            "tracker" if one.verdict != "normal" else "normal"
        )
        entry: dict[str, object] = {
            "asked_at": datetime.fromtimestamp(one.at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "client_ip": one.client,
            "domain": one.domain,
            "category": cat,
        }
        if one.reason:
            entry["reason"] = one.reason
        if one.elapsed_ms is not None:
            entry["elapsed_ms"] = one.elapsed_ms
        out.append(entry)
        if len(out) >= DNS_RECENT_QUERIES_MAX:
            break
    return out


def _top_domains(lookups: list[Lookup]) -> list[dict]:
    """The names a device asked for most. A blocked bad one always makes the list, however rare:
    it is the one worth reading."""
    asked, blocked, malware = Counter(), Counter(), set()
    for one in lookups:
        if one.domain:
            asked[one.domain] += 1
            blocked[one.domain] += one.verdict != "normal"
            if one.verdict == "malware":
                malware.add(one.domain)
    names = sorted(asked, key=lambda name: (name not in malware, -asked[name], name))
    return [{"domain": name, "count": min(asked[name], DNS_COUNT_MAX),
             "blocked": min(blocked[name], DNS_COUNT_MAX),
             "category": "malware" if name in malware else "tracker" if blocked[name]
             else "normal"} for name in names[:DNS_DOMAINS_MAX]]  # fmt: skip


_ACCOUNT_DNS_SUFFIXES = (
    ".dns.nextdns.io",
    ".dns1.nextdns.io",
    ".dns2.nextdns.io",
    ".d.adguard-dns.com",
    ".dns.controld.com",
    ".cloudflare-gateway.com",
)
DNS_RULES_MAX = 1_000_000_000


def _mask_account_host(host: str) -> str:
    lower = host.lower().rstrip(".")
    for suffix in _ACCOUNT_DNS_SUFFIXES:
        if lower.endswith(suffix):
            return suffix.lstrip(".")
    return lower


def _sanitize_upstream(raw: object) -> str | None:
    """Keep only a safe upstream DNS identifier (plain IP/host or scheme://host[:port]),
    stripping userinfo, paths, queries, fragments, and account-ID host labels."""
    if not isinstance(raw, str):
        return None
    text = _CONTROL_RE.sub("", raw).strip()
    if not text or text.startswith("#") or text.startswith("[/"):
        return None
    if "://" in text:
        try:
            parts = urlsplit(text)
            port = parts.port
        except ValueError:
            return None
        scheme = parts.scheme.lower()
        if scheme not in ("https", "tls", "quic", "h3", "tcp", "udp"):
            return None
        if "@" in parts.path or "@" in parts.query or "@" in parts.fragment:
            return None
        host = parts.hostname
        if not host:
            return None
        host = _mask_account_host(host)
        if not host:
            return None
        host_fmt = f"[{host}]" if ":" in host else host
        cleaned = f"{scheme}://{host_fmt}:{port}" if port else f"{scheme}://{host_fmt}"
        return cleaned[:80]
    # Plain IPv4, [IPv6]:port, IPv6, or host[:port]
    if any(ch in text for ch in ("/", "?", "#", "@", " ", "\t")):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        parts = urlsplit(f"udp://{text}")
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    host = _mask_account_host(parts.hostname)
    if not host:
        return None
    host_fmt = f"[{host}]" if ":" in host else host
    cleaned = f"{host_fmt}:{port}" if port else host_fmt
    return cleaned[:80]


def _parse_list_timestamp(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if parsed.year < 2000:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _adguard_health(status: dict, safebrowsing: dict | None, filtering: dict | None,
                    dns_info: dict | None) -> dict:  # fmt: skip
    """Summarize AdGuard Home protection mode, filter-list freshness, and upstream DNS.
    Missing optional endpoints stay ``None`` (never fabricated as 0 or off)."""
    version_raw = status.get("version")
    version = (
        _CONTROL_RE.sub("", version_raw).strip()[:40]
        if isinstance(version_raw, str) and version_raw.strip() else None
    )
    sb_enabled = (
        safebrowsing.get("enabled")
        if isinstance(safebrowsing, dict) and isinstance(safebrowsing.get("enabled"), bool)
        else None
    )
    filt_enabled = (
        filtering.get("enabled")
        if isinstance(filtering, dict) and isinstance(filtering.get("enabled"), bool)
        else None
    )
    lists_count: int | None = None
    rules_count: int | None = None
    oldest_updated: datetime | None = None
    if isinstance(filtering, dict) and "filters" in filtering:
        lists_count = 0
        rules_count = 0
        raw_filters = filtering.get("filters")
        if isinstance(raw_filters, list):
            for entry in raw_filters:
                if not isinstance(entry, dict) or not entry.get("enabled"):
                    continue
                lists_count += 1
                rules_count = min(rules_count + _count(entry.get("rules_count")), DNS_RULES_MAX)
                parsed_lu = _parse_list_timestamp(entry.get("last_updated"))
                if parsed_lu is not None and (
                    oldest_updated is None or parsed_lu < oldest_updated
                ):
                    oldest_updated = parsed_lu
    interval_raw = filtering.get("interval") if isinstance(filtering, dict) else None
    refresh_hours = (
        interval_raw
        if isinstance(interval_raw, int) and not isinstance(interval_raw, bool)
        and 0 <= interval_raw <= 8760
        else None
    )
    upstreams: list[str] = []
    if isinstance(dns_info, dict) and isinstance(dns_info.get("upstream_dns"), list):
        for raw_up in dns_info["upstream_dns"]:
            clean = _sanitize_upstream(raw_up)
            if clean and clean not in upstreams:
                upstreams.append(clean)
            if len(upstreams) >= 4:
                break
    rl_raw = dns_info.get("ratelimit") if isinstance(dns_info, dict) else None
    ratelimit = (
        rl_raw
        if isinstance(rl_raw, int) and not isinstance(rl_raw, bool) and 0 <= rl_raw <= 1_000_000
        else None
    )
    return {
        "version": version,
        "safebrowsing_enabled": sb_enabled,
        "filtering_enabled": filt_enabled,
        "filter_lists_count": lists_count,
        "filter_rules_count": rules_count,
        "filter_refresh_hours": refresh_hours,
        "lists_last_updated": (
            oldest_updated.strftime("%Y-%m-%dT%H:%M:%SZ") if oldest_updated else None
        ),
        "upstream_dns": upstreams,
        "ratelimit": ratelimit,
    }


def collect_adguard_summary(url: str, username: str | None = None, password: str | None = None,
                            subnet: str | None = None, *, now: datetime | None = None,
                            client: httpx.Client | None = None,
                            seen: list[Lookup] | None = None) -> dict:  # fmt: skip
    """The last 24 hours of DNS lookups in this home, as the hub's ``ProbeDnsSummary``.

    Home totals come from AdGuard's own statistics. What each device did comes from its query
    log, which hands over only the newest thousand lookups: an hour or two in a busy home. So a
    running probe passes ``seen``, its own memory of the last 24 hours, which every reading adds
    to; without it (or just after a start) the names and hours cover only that newest page.

    ``subnet`` decides who comes first when there are more devices than fit. Raises when AdGuard
    cannot be read; the caller carries on without a summary."""
    base = validate_adguard_url(url)
    auth = (username, password) if username and password else None
    own = client or httpx.Client(trust_env=False, follow_redirects=False)
    deadline = time.monotonic() + ADGUARD_BUDGET
    safebrowsing: dict | None = None
    filtering: dict | None = None
    dns_info: dict | None = None
    try:
        status = _adguard_json(own, f"{base}/control/status", auth, deadline)
        stats = _adguard_json(own, f"{base}/control/stats", auth, deadline)
        for page in ADGUARD_LOG_PAGES:
            try:
                log = _adguard_json(own, f"{base}/control/querylog?limit={page}", auth, deadline)
                break
            except AdGuardAnswerTooBig:
                if page == ADGUARD_LOG_PAGES[-1]:
                    raise
        # Best-effort metadata: never fail core DNS stats or overrun the time budget.
        for path, slot in (
            ("/control/safebrowsing/status", "sb"),
            ("/control/filtering/status", "filt"),
            ("/control/dns_info", "dns"),
        ):
            if time.monotonic() >= deadline:
                break
            try:
                payload = _adguard_json(own, f"{base}{path}", auth, deadline)
            except Exception:
                payload = None
            if slot == "sb":
                safebrowsing = payload
            elif slot == "filt":
                filtering = payload
            else:
                dns_info = payload
    finally:
        if client is None:
            own.close()
    this_hour = int((now or datetime.now(UTC)).timestamp() // 3600)
    lookups = [] if seen is None else seen
    newest = lookups[-1].at if lookups else float("-inf")
    lookups += [one for one in _lookups(log) if one.at > newest]
    oldest_hour = this_hour - DNS_HOURS + 1
    lookups[:] = [one for one in lookups
                  if oldest_hour <= one.at // 3600 <= this_hour][-DNS_LOG_MAX:]  # fmt: skip
    summary = _dns_summary(status, stats, lookups, this_hour, subnet)
    try:
        summary["health"] = _adguard_health(status, safebrowsing, filtering, dns_info)
    except Exception:
        summary["health"] = None
    return summary


def _dns_summary(status: dict, stats: dict, lookups: list[Lookup], this_hour: int,
                 subnet: str | None) -> dict:  # fmt: skip
    """Put AdGuard's own counters and the remembered lookups together."""
    by_client: dict[str, list[Lookup]] = {}
    for one in lookups:
        by_client.setdefault(one.client, []).append(one)

    def per_hour(some: Iterable[Lookup]) -> list[int]:
        found = [0] * DNS_HOURS
        for one in some:
            found[int(one.at // 3600) - this_hour + DNS_HOURS - 1] += 1
        return found

    stopped = [one for one in lookups if one.verdict != "normal"]
    harmful = [one for one in stopped if one.verdict == "malware"]

    # Kept for longer than a day, AdGuard's counters are per day or cover several days. The hourly
    # ones still end with the last 24 hours; its totals and its list of clients do not.
    by_hour = stats.get("time_units", "hours") == "hours"
    one_day = by_hour and not (isinstance(stats.get("dns_queries"), list)
                               and len(stats["dns_queries"]) > DNS_HOURS)  # fmt: skip

    def counted(hours: tuple[str, ...], totals: tuple[str, ...],
                remembered: list[Lookup]) -> tuple[list[int], int]:  # fmt: skip
        """One kind of lookup, per hour and in all: AdGuard's own count, or what the log shows
        when that is more."""
        stated = _joined(sum, *(_hours(stats.get(key)) for key in hours)) if by_hour else None
        in_all = sum(_count(stats.get(key)) for key in totals) if one_day else 0
        series = _joined(max, stated, per_hour(remembered))
        return series, max(in_all, sum(stated or ()), len(remembered))

    queries, all_queries = counted(("dns_queries",), ("num_dns_queries",), lookups)
    # Bad sites and adult sites are counted apart from the filter lists.
    blocked, all_blocked = counted(
        ("blocked_filtering", "replaced_safebrowsing", "replaced_parental"),
        ("num_blocked_filtering", "num_replaced_safebrowsing", "num_replaced_parental",
         "num_replaced_safesearch"), stopped)  # fmt: skip
    malware, all_malware = counted(("replaced_safebrowsing",), ("num_replaced_safebrowsing",),
                                   harmful)  # fmt: skip

    asked: dict[str, int] = {}
    listed = stats.get("top_clients") if one_day else None
    for entry in listed if isinstance(listed, list) else []:
        for address, count in entry.items() if isinstance(entry, dict) else ():
            if (known := _dns_client(address)) and _count(count):
                asked[known] = _count(count)
    clients = []
    for address in asked.keys() | by_client.keys():
        own = by_client.get(address, [])
        clients.append({
            "client_ip": address,
            "queries_24h": max(asked.get(address, 0), len(own)),
            "blocked_24h": sum(one.verdict != "normal" for one in own),
            "malware_24h": sum(one.verdict == "malware" for one in own),
            "top_domains": _top_domains(own),
            "hourly": per_hour(own),
            # AdGuard's own list of clients covers a whole day and says nothing about when.
            "last_query_at": datetime.fromtimestamp(max(one.at for one in own), UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ") if own else None,
        })  # fmt: skip
    clients.sort(key=lambda one: (not one["malware_24h"], not _in_home(one["client_ip"], subnet),
                                  -one["queries_24h"], one["client_ip"]))  # fmt: skip
    milliseconds = stats.get("avg_processing_time")
    if isinstance(milliseconds, bool) or not isinstance(milliseconds, int | float) \
            or not 0 <= milliseconds < 1e6:  # fmt: skip
        milliseconds = None  # also NaN, which no comparison lets through
    elif milliseconds < 10:  # seconds; no DNS answer takes ten of those, so more is already ms
        milliseconds *= 1000
    return {
        "provider": "adguard_home",
        "protection_enabled": status.get("protection_enabled") is True
        and status.get("running", True) is True,
        "total_queries_24h": max(all_queries, all_blocked),
        "blocked_queries_24h": all_blocked,
        "malware_blocked_24h": all_malware,
        "avg_processing_ms": None if milliseconds is None else round(milliseconds, 2),
        "hourly_queries": queries,
        "hourly_blocked": blocked,
        "hourly_malware": malware,
        "clients": clients[:DNS_CLIENTS_MAX],
        "domains": _household_domains(lookups),
        "recent_queries": _recent_queries(lookups),
    }  # fmt: skip


def _in_home(address: str, subnet: str | None) -> bool:
    try:
        return subnet is None or ipaddress.ip_address(address) in ipaddress.ip_network(
            subnet, strict=False)  # fmt: skip
    except ValueError:
        return False


def _adguard_due(interval: float) -> bool:
    now = time.monotonic()
    if _memory.last_adguard is not None and now - _memory.last_adguard < interval:
        return False
    _memory.last_adguard = now
    return True


# -------------------------------------------------------- installed versions


def is_rfc1918(value: str) -> bool:
    """True only for a plain IPv4 address inside 10/8, 172.16/12 or 192.168/16 (never a name,
    IPv6, loopback, link-local, carrier-grade NAT or a public address)."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4 and any(address in block for block in _RFC1918)


def _plain_version(value: object) -> str | None:
    """A version fit to report: control characters removed, trimmed, at most 120 characters.
    Anything longer is not a version, so it is refused rather than cut."""
    if not isinstance(value, str):
        return None
    text = _CONTROL_RE.sub("", value).strip()
    return text if text and len(text) <= VERSION_MAX_CHARS else None


def detect_local_os_version(run: Callable[..., subprocess.CompletedProcess] = subprocess.run
                            ) -> str | None:  # fmt: skip
    """This Mac's macOS version (``26.3.1``) from ``sw_vers``, looked up once per process
    (``run`` exists for tests). None off macOS or when sw_vers is missing or fails."""
    memory = _memory
    with memory.lock:
        if memory.os_version is not None:
            return memory.os_version[0]
    version = None
    if sys.platform == "darwin":
        try:
            done = run(list(SW_VERS_ARGV), capture_output=True, text=True, timeout=2,
                       check=False)  # fmt: skip
        except (OSError, subprocess.SubprocessError):
            done = None
        if done is not None and done.returncode == 0:
            version = _plain_version(done.stdout)
    with memory.lock:
        memory.os_version = (version,)
    return version


def local_host_ips(run: Callable[..., subprocess.CompletedProcess] = subprocess.run
                   ) -> set[str]:  # fmt: skip
    """This machine's own IPv4 addresses: 127.0.0.1 plus every ``inet`` address ``ifconfig``
    lists, remembered for five minutes. Just loopback when ifconfig is missing or fails."""
    memory = _memory
    now = time.monotonic()
    with memory.lock:
        if memory.local_ips is not None and memory.local_ips[0] > now:
            return set(memory.local_ips[1])
    found = {"127.0.0.1"}
    try:
        done = run(list(IFCONFIG_ARGV), capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        done = None
    if done is not None and done.returncode == 0 and isinstance(done.stdout, str):
        for text in _INET_RE.findall(done.stdout):
            try:
                found.add(str(ipaddress.IPv4Address(text)))
            except ValueError:
                continue
    with memory.lock:
        memory.local_ips = (now + LOCAL_IPS_TTL, frozenset(found))
    return found


def _command_output(argv: tuple[str, ...],
                    run: Callable[..., subprocess.CompletedProcess]) -> str:  # fmt: skip
    """What a fixed command printed, or nothing when it is missing, fails or takes too long."""
    try:
        done = run(list(argv), capture_output=True, text=True, timeout=PROBE_HOST_TIMEOUT,
                   check=False)  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 and isinstance(done.stdout, str) else ""


def _known_mac(text: str | None) -> str | None:
    try:
        return normalize_mac(text) if text else None
    except ValueError:
        return None


def detect_probe_host(subnet: str | None, *,
                      run: Callable[..., subprocess.CompletedProcess] = subprocess.run
                      ) -> dict[str, str | None] | None:  # fmt: skip
    """Who this machine is on the home network: its private address inside ``subnet``, the MAC
    address of that network port and its host name. None when that cannot be told.

    A Mac can show the network a made-up MAC address (Private Wi-Fi Address), which ``ifconfig``
    then prints. ``networksetup`` knows the one the maker gave the port, and that is the
    ``mac_address``. The one in use is ``active_mac``, sent only when it is another one, so the hub
    knows the stranger in the ARP table for this very machine.

    With both a cable and Wi-Fi in the subnet, the lowest port wins (``en0`` before ``en1``), so
    the answer does not change from one report to the next."""
    found: list[tuple[str, str, str]] = []  # interface, address, MAC in use
    for interface in _INTERFACE_RE.finditer(_command_output(IFCONFIG_ARGV, run)):
        rest = interface["rest"]
        ether = _ETHER_RE.search(rest)
        if ether is None or "status: inactive" in rest:  # loopback, a VPN tunnel, no cable
            continue
        address = next((ip for ip in _INET_RE.findall(rest)
                        if is_rfc1918(ip) and _in_home(ip, subnet)), None)  # fmt: skip
        if address:
            found.append((interface["name"], address, ether[1]))
    if not found:
        return None
    ports = dict(_HARDWARE_PORT_RE.findall(_command_output(HARDWARE_PORTS_ARGV, run)))
    name, address, in_use = min(found, key=lambda one: (one[0] not in ports, len(one[0]), one[0]))
    shown = _known_mac(in_use)
    macs = [mac for mac in (_known_mac(ports.get(name)), shown) if mac]
    permanent = next(filter(oui.is_factory_mac, macs), macs[-1] if macs else None)
    hostname = clean_hostname(socket.gethostname())
    return {
        "ip_address": address,
        "mac_address": permanent,
        "active_mac": shown if shown != permanent else None,
        "hostname": hostname if hostname and len(hostname) <= PROBE_HOST_NAME_MAX else None,
    }


def target_host(check_type: str, target: str) -> str | None:
    """The host a check talks to, lower-cased; None for a target that does not validate."""
    try:
        target = validate_target(check_type, target)
    except ValueError:
        return None
    if check_type == "ping":
        host = target
    elif check_type == "tcp":
        host = split_host_port(target)[0]
    else:
        host = urlsplit(target).hostname or ""
    return host.lower().rstrip(".") or None


def probe_linksys_jnap_version(
    ip: str, timeout: float = JNAP_TIMEOUT, *, transport: httpx.BaseTransport | None = None
) -> str | None:
    """The firmware version a Linksys router tells anyone on its LAN (JNAP GetDeviceInfo,
    which needs no login). Only for a private RFC 1918 IPv4 address; plain HTTP on port 80,
    no credentials, no redirects followed, no proxy, at most 16 KB read. None for anything
    else: another kind of device, an error page, a timeout or an odd answer. (``transport``
    exists for tests.)"""
    if not is_rfc1918(ip):
        return None
    headers = {
        "User-Agent": f"home-pulse-probe/{PROBE_VERSION}",
        "Accept-Encoding": "identity",
        "Content-Type": "application/json; charset=UTF-8",
        "X-JNAP-Action": JNAP_ACTION,
    }
    deadline = time.monotonic() + 2 * timeout
    body = b""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                          headers=headers, transport=transport) as client:  # fmt: skip
            with client.stream("POST", f"http://{ip}/JNAP/", content=b"{}") as response:
                if response.status_code != 200:
                    return None
                for chunk in response.iter_bytes():  # identity encoding: the bytes as sent
                    body += chunk
                    if len(body) > JNAP_MAX_BYTES or time.monotonic() > deadline:
                        return None
    except (httpx.HTTPError, OSError, ValueError):
        return None
    try:
        answer = json.loads(body.decode("utf-8"))
    except ValueError:  # includes bad UTF-8 and bad JSON
        return None
    if not isinstance(answer, dict) or answer.get("result") != "OK":
        return None
    output = answer.get("output")
    return _plain_version(output.get("firmwareVersion")) if isinstance(output, dict) else None


def _remember_version(memory: _Memory, key: tuple[int, str], version: str | None) -> None:
    """Store one answer (caller holds the lock). The oldest answers go first past the cap."""
    memory.versions.pop(key, None)  # re-inserted at the end: newest last
    memory.versions[key] = (time.monotonic() + VERSION_TTL, version)
    while len(memory.versions) > VERSION_CACHE_MAX:
        del memory.versions[next(iter(memory.versions))]


def _look_up_version(memory: _Memory, key: tuple[int, str]) -> None:
    """Runs in a lookup thread and saves its answer, even after its cycle moved on."""
    try:
        version = probe_linksys_jnap_version(key[1])
        with memory.lock:
            _remember_version(memory, key, version)
    except Exception as error:  # noqa: BLE001 - a thread's error would otherwise vanish
        _warn_failed("installed-version lookup", error)
    finally:
        with memory.lock:
            memory.versions_pending.discard(key)


def installed_versions(targets: list[dict], results: list[dict]) -> dict[int, str]:
    """Device id -> installed version, for the devices this cycle can tell. ``results[i]``
    is the check answer for ``targets[i]``.

    A target that is this machine gets its macOS version, named as one (``macOS 26.3.1``) so
    the hub knows which product it is. An online or degraded target at a
    private RFC 1918 address is asked over Linksys JNAP; host names are never resolved for
    this. Each JNAP answer, a miss included, is cached per device and address for six hours;
    lookups run a few at a time for at most VERSION_BUDGET seconds, and any still running
    finish in the background for the next cycle."""
    memory = _memory
    now = time.monotonic()
    found: dict[int, str] = {}
    wanted: dict[int, tuple[int, str]] = {}
    for target, result in zip(targets, results, strict=False):
        if target.get("presence_only"):
            continue
        device_id = target.get("device_id")
        if not isinstance(device_id, int) or isinstance(device_id, bool):
            continue
        host = target_host(str(target.get("check_type")), str(target.get("check_target")))
        if host is None:
            continue
        if host in ("localhost", "::1") or host in local_host_ips():
            version = detect_local_os_version()
            if version:
                found[device_id] = f"macOS {version}"
        elif is_rfc1918(host) and result.get("status") in ("online", "degraded"):
            wanted[device_id] = (device_id, host)
    with memory.lock:
        todo = {
            key for key in wanted.values()
            if key not in memory.versions_pending
            and not (key in memory.versions and memory.versions[key][0] > now)
        }  # fmt: skip
        memory.versions_pending.update(todo)
    if todo:
        pool = ThreadPoolExecutor(max_workers=VERSION_WORKERS)
        futures = {pool.submit(_look_up_version, memory, key): key for key in todo}
        wait(futures, timeout=VERSION_BUDGET)
        pool.shutdown(wait=False, cancel_futures=True)  # started lookups finish on their own
        with memory.lock:
            for future, key in futures.items():
                if future.cancelled():  # never started: free to try again next cycle
                    memory.versions_pending.discard(key)
    with memory.lock:
        for device_id, key in wanted.items():
            cached = memory.versions.get(key)
            if cached and cached[1]:  # an older answer still counts while a new one runs
                found[device_id] = cached[1]
    return found


# ---------------------------------------------------------------------- loop


def _attempt[T](step: str, action: Callable[[], T], fallback: T) -> T:
    """Run one optional step. If it breaks, warn and carry on with ``fallback``, so it can never
    cost the household its heartbeat. Once it works again, a later failure is reported again."""
    try:
        done = action()
    except Exception as error:  # noqa: BLE001 - optional extras; never lose the health report
        _warn_failed(step, error)
        return fallback
    _memory.warned.discard(f"failed:{step}")
    return done


def _sendable(value: object) -> bool:
    """Whether the HTTP client can write this as JSON. It raises on a lone surrogate, on NaN and
    on a type JSON does not have, which would lose the whole report."""
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
    except (TypeError, ValueError):
        return False
    return True


def _with_hints(neighbours: list[dict[str, str]], key: str,
                heard: dict[str, str]) -> list[dict[str, str]]:  # fmt: skip
    """The neighbours, each with what was heard from its address under ``key``."""
    return [{**n, key: heard[n["ip_address"]]} if n["ip_address"] in heard else n
            for n in neighbours]  # fmt: skip


_TRANSIENT_HTTP_ERRORS = (
    httpx.TimeoutException,
    httpx.ConnectError,
    httpx.RemoteProtocolError,
)
_CONNECT_ONLY_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
)


def _request_with_retry(
    fn: Callable[[], httpx.Response],
    *,
    retries: int = 2,
    backoff: tuple[float, ...] = (1.5, 3.0),
    sleep: Callable[[float], object] = time.sleep,
    retryable: tuple[type[BaseException], ...] = _TRANSIENT_HTTP_ERRORS,
) -> httpx.Response:
    """Retry transient network/timeout errors (never HTTP 4xx/5xx status responses)."""
    for attempt in range(retries + 1):
        try:
            response = fn()
            response.raise_for_status()
            return response
        except retryable:
            if attempt >= retries:
                raise
            delay = backoff[min(attempt, len(backoff) - 1)]
            if delay > 0:
                sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


def _fit_dns_report(report: dict, dns: dict) -> dict | None:
    """Return a copy of ``dns`` that fits inside REPORT_MAX_BYTES alongside ``report``.
    Trims optional ``recent_queries`` and tail ``domains`` first so core DNS stats survive."""
    if len(json.dumps({**report, "dns": dns})) <= REPORT_MAX_BYTES:
        return dns
    candidate = dict(dns)
    for recent_cap, domain_cap in ((50, 1500), (0, 1000), (0, 500), (0, 200), (0, 0)):
        if "recent_queries" in candidate:
            candidate["recent_queries"] = candidate["recent_queries"][:recent_cap]
        if "domains" in candidate:
            candidate["domains"] = candidate["domains"][:domain_cap]
        if len(json.dumps({**report, "dns": candidate})) <= REPORT_MAX_BYTES:
            return candidate
    return None


def run_cycle(client: httpx.Client, use_arp: bool = True, *, arp_file: str | Path | None = None,
              use_sweep: bool = True, sweep_interval: int = 300, enrich: bool = True,
              arp_max_age_sec: float = ARP_FILE_MAX_AGE, adguard_url: str | None = None,
              adguard_user: str | None = None, adguard_pass: str | None = None,
              adguard_interval: float = ADGUARD_INTERVAL) -> dict[str, int]:  # fmt: skip
    """One round: fetch targets, run checks in parallel, add installed versions where known,
    discover neighbours, read AdGuard Home when asked to, say who this machine is, post the
    report. The LAN sweep runs on the first round and then every ``sweep_interval`` seconds,
    AdGuard likewise."""
    response = _request_with_retry(lambda: client.get("/api/probe/targets"))
    plan = response.json()
    targets = plan.get("targets", [])

    def one(target: dict) -> dict:
        result = run_check(str(target.get("check_type")), str(target.get("check_target")))
        return {"device_id": target.get("device_id"), **asdict(result)}

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, targets))
    versions = _attempt("installed-version check",
                        lambda: installed_versions(targets, results), {})  # fmt: skip
    unsent = 0
    for result in results:
        version = versions.get(result["device_id"])
        if version and _sendable(version):
            result["installed_version"] = version
        elif version:
            unsent += 1
    subnet = (plan.get("household") or {}).get("subnet_cidr")
    discovered: list[dict[str, str]] = []
    if use_arp:
        if use_sweep and subnet and _sweep_due(sweep_interval):
            _attempt("LAN sweep", lambda: sweep_subnet(subnet), 0)
        found = _attempt("ARP scan", lambda: arp_scan(subnet, arp_file, arp_max_age_sec), None)
        if found == [] and arp_file is None and sys.platform == "darwin":
            _warn_once("macos-arp", MACOS_ARP_NOTE)  # it ran and saw nothing; not a failure
        discovered = found or []
        if enrich and discovered:  # when lookups break, the plain neighbours still go out
            discovered = _attempt("neighbour check", lambda: enrich_neighbours(found, subnet),
                                  discovered)  # fmt: skip
            # Sent once, in the round it was heard: an address can change hands.
            if _mdns_due():
                heard = _attempt("mDNS check", lambda: discover_mdns(subnet), {})
                discovered = _with_hints(discovered, "mdns_hints", heard)
            if _ssdp_due():
                phones = {n["ip_address"] for n in discovered
                          if oui.is_randomized_mac(n.get("mac_address"))}  # fmt: skip
                heard = _attempt("UPnP check",
                                 lambda: discover_ssdp(subnet, leave_alone=phones), {})  # fmt: skip
                discovered = _with_hints(discovered, "ssdp_hints", heard)
        clean = [neighbour for neighbour in discovered if _sendable(neighbour)]
        unsent += len(discovered) - len(clean)
        discovered = clean
    commands = plan.get("commands") or []
    command_results: list[dict] = []
    if commands:
        command_results = _attempt(
            "AdGuard DNS commands",
            lambda: execute_adguard_commands(commands, adguard_url, adguard_user, adguard_pass),
            [],
        )
        if any(r.get("status") == "applied" for r in command_results):
            _memory.last_adguard = None
    dns = None
    if adguard_url and _adguard_due(adguard_interval):
        dns = _attempt("AdGuard DNS summary",
                       lambda: collect_adguard_summary(adguard_url, adguard_user, adguard_pass,
                                                       subnet, seen=_memory.dns_log),
                       None)  # fmt: skip
    itself = _attempt("probe identity check",
                      lambda: detect_probe_host(subnet, run=subprocess.run), None)  # fmt: skip
    if unsent:
        _warn_once("unsent", f"warning: {unsent} discovery or version details could not be sent "
                             "and were left out; health checks are still sent.")  # fmt: skip
    report = {"probe_version": PROBE_VERSION, "results": results, "discovered": discovered}
    if command_results and _sendable(command_results):
        report["command_results"] = command_results
    if itself and _sendable(itself):
        report["probe_host"] = itself
    if dns and _sendable(dns):
        fitted = _fit_dns_report(report, dns)
        if fitted is not None:
            report["dns"] = fitted
        else:
            _warn_once("dns-size", "warning: the DNS summary is too big to send and was left "
                                   "out; health checks are still sent.")  # fmt: skip
    _request_with_retry(
        lambda: client.post("/api/probe/report", json=report),
        retryable=_CONNECT_ONLY_ERRORS,
    )
    return {"checked": len(results), "discovered": len(discovered)}


def run_probe(hub: str, token: str, once: bool, interval: int, use_arp: bool, *,
              arp_file: str | Path | None = None, use_sweep: bool = True,
              sweep_interval: int = 300, enrich: bool = True, adguard_url: str | None = None,
              adguard_user: str | None = None, adguard_pass: str | None = None,
              adguard_interval: int = ADGUARD_INTERVAL) -> int:  # fmt: skip
    """Run forever (or once). Returns a process exit code. The AdGuard login is only for the
    AdGuard on this machine: it goes into no message and no report."""
    parts = urlsplit(hub)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        print("error: --hub must be an http:// or https:// URL", file=sys.stderr)
        return 2
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        print(
            "note: the hub address is plain http. Use it only over Tailscale or a network you "
            "trust, because the token travels with every request.",
            file=sys.stderr,
        )
    if adguard_url:
        try:
            adguard_url = validate_adguard_url(adguard_url)
        except ValueError as error:
            print(f"error: --adguard-url: {error}", file=sys.stderr)
            return 2
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": f"home-pulse-probe/{PROBE_VERSION}",
    }
    arp_max_age_sec = max(ARP_FILE_MAX_AGE, 3 * interval)  # three missed cycles: stale
    with httpx.Client(base_url=hub.rstrip("/"), headers=headers, timeout=20) as client:
        while True:
            try:
                summary = run_cycle(client, use_arp, arp_file=arp_file, use_sweep=use_sweep,
                                    sweep_interval=sweep_interval, enrich=enrich,
                                    arp_max_age_sec=arp_max_age_sec, adguard_url=adguard_url,
                                    adguard_user=adguard_user, adguard_pass=adguard_pass,
                                    adguard_interval=adguard_interval)  # fmt: skip
                print(f"ok: {summary['checked']} checks, {summary['discovered']} neighbours sent")
                failed = False
            except httpx.HTTPStatusError as error:
                code = error.response.status_code
                hint = " (token rejected; rotate it on the Households page)" if code == 401 else ""
                print(f"error: hub answered HTTP {code}{hint}", file=sys.stderr)
                failed = True
            except httpx.HTTPError as error:
                print(f"error: cannot reach hub: {type(error).__name__}", file=sys.stderr)
                failed = True
            if once:
                return 1 if failed else 0
            time.sleep(interval)
