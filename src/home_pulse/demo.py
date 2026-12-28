"""Synthetic two-home demo data. Every name, address, MAC and serial here is made up.

MAC addresses come from the range reserved for documentation (``00:00:5e:00:53:xx``,
RFC 7042) or are locally administered (``02:...``, what phones use for privacy); two waiting
gadgets have a maker's public prefix with a made-up rest (``00:00:0x``), so the demo can show
who made them. Serials start with ``DEMO-``, and links point at ``example.com``. The names
devices look up are reserved ones too, but for one maker's cloud that shows how such a name gives
a device away. Nothing in this file describes a real household.
"""

from __future__ import annotations

import io
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import oui, services
from .db import iso, parse_ts
from .models import (
    DeviceIn,
    FirmwareIn,
    HouseholdIn,
    LifecycleIn,
    ProbeDnsSummary,
    ProbeReport,
    ProbeResult,
)

MAIN = "Main Home"
PARENTS = "Parents Home"

# name, category, role_mode, last octet, check_type, status, base latency (ms), vendor, model,
# drawing, upstream device (by name), connection, security level, security note
_MAIN_DEVICES = [
    ("Fibre ONT", "modem_ont", "always_on", 1, "ping", "online", 1.2, "Lumen Optics", "GPON-2",
     "ont", None, "wan", "ok", ""),
    ("Main Router", "router", "always_on", 2, "http", "online", 1.6, "Northwind", "AX6000",
     "router", "Fibre ONT", "wired", "warn",
     "Firmware 1.3.0 fixes a security issue in the admin page; update soon."),
    ("Core Switch", "switch", "always_on", 3, "ping", "online", 0.9, "Northwind", "GS-16",
     "switch", "Main Router", "wired", "ok", ""),
    ("Mesh Node Upstairs", "router", "always_on", 5, "ping", "online", 2.4, "Northwind",
     "Mesh AX3000", "mesh", "Main Router", "wifi", "ok", ""),
    ("Camera Recorder (NVR)", "nvr", "always_on", 20, "tcp", "online", 3.4, "Kestrel", "NVR-8",
     "nvr", "Core Switch", "wired", "warn",
     "Older firmware line. Keep it on the camera network and block its internet access."),
    ("Driveway Camera", "camera", "always_on", 31, "ping", "offline", None, "Kestrel", "Cam 4K",
     "camera_bullet", "Camera Recorder (NVR)", "poe", "ok", ""),
    ("Media Server", "computer", "always_on", 40, "ping", "online", 0.6, "Apple", "Mac mini",
     "mac_mini", "Core Switch", "wired", "ok", ""),
    ("Studio Hub", "computer", "always_on", 10, "ping", "online", 0.4, "Apple", "Mac Studio",
     "mac_studio", "Core Switch", "wired", "ok", ""),
    ("Living Room TV", "tv", "passive", 52, "ping", "offline", None, "Aurora", "OLED 55",
     "tv", "Mesh Node Upstairs", "wifi", "ok", ""),
    ("Robot Vacuum", "iot", "passive", 84, "ping", "online", 5.1, "Tidal", "RoboClean S8",
     "vacuum", "Mesh Node Upstairs", "wifi", "ok", ""),
    ("Washing Machine", "appliance", "manual", None, "none", "unknown", None, "Tidal", "W9",
     "", None, "other", "ok", ""),
    ("Google Cast-enabled device", "tv", "passive", 61, "ping", "online", 6.3, None, None,
     "", "Mesh Node Upstairs", "wifi", "ok", ""),
]  # fmt: skip
_PARENTS_DEVICES = [
    ("Fibre ONT", "modem_ont", "always_on", 1, "ping", "online", 2.1, "Lumen Optics", "GPON-1",
     "ont", None, "wan", "ok", ""),
    ("Home Router", "router", "always_on", 2, "ping", "online", 1.4, "Northwind", "AX1800",
     "router", "Fibre ONT", "wired", "ok", ""),
    ("8-Port Switch", "switch", "manual", None, "none", "unknown", None, "Northwind", "GS-8",
     "switch", "Home Router", "wired", "ok", "Unmanaged switch: no admin page to log in to."),
    ("Door Camera", "camera", "always_on", 30, "ping", "online", 5.2, "Kestrel", "Door Cam",
     "camera_dome", "8-Port Switch", "poe", "ok", ""),
    ("Probe Mac mini", "computer", "always_on", 54, "ping", "online", 0.9, "Apple", "Mac mini",
     "mac_mini", "8-Port Switch", "wired", "ok", ""),
    ("Bedroom TV", "tv", "passive", 50, "ping", "online", 4.0, "Aurora", "LED 43",
     "tv", "Home Router", "wifi", "ok", ""),
    ("Water Purifier", "appliance", "manual", None, "none", "unknown", None, "Clearwell", "RO-7",
     "", None, "other", "ok", ""),
    ("Refrigerator", "appliance", "manual", None, "none", "unknown", None, "Tidal", "F340",
     "", None, "other", "ok", ""),
]  # fmt: skip
# What some devices told the probe about themselves.
_EVIDENCE = {
    "Main Router": {"banner_hints": "Northwind AX6000", "tls_hints": "router.example",
                    "ssdp_hints": "Maker · Northwind; Model · AX6000"},
    "Camera Recorder (NVR)": {"service_hints": "RTSP, Telnet", "banner_hints": "NVR-8 Web Client"},
    "Media Server": {"service_hints": "SSH, SMB"},
    "Living Room TV": {"service_hints": "Google Cast, AirPlay",
                       "mdns_hints": "Google Cast · Aurora OLED 55; AirPlay"},
    # Only a vague name, but it says which model it is: its page suggests a better one.
    "Google Cast-enabled device": {"service_hints": "Google Cast",
                                   "mdns_hints": "Google Cast · BRAVIA VU2"},
}  # fmt: skip
# What endoflife.date would answer: one Mac is on a supported release, the other's has ended.
_MACOS_CYCLES = [
    {"cycle": "15", "latest": "15.1", "eol": False},
    {"cycle": "12", "latest": "12.7.6", "eol": "2024-09-16"},
]
# A short dip in the history, so the 24-hour bars show what a wobble looks like:
# device name -> (offline from, back at), in minutes before "now".
_OUTAGES = {"Mesh Node Upstairs": (490, 460)}


# Lookups by hour of the day in India, from midnight on: a home that sleeps, and a gadget that is
# busiest while it does.
_BY_DAY = (3, 1, 1, 1, 1, 2, 5, 8, 9, 8, 7, 7, 8, 7, 6, 6, 7, 9, 11, 13, 14, 12, 8, 5)
_BY_NIGHT = (4, 21, 24, 22, 19, 5, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3)
# What the DNS filter at the main home counted: last part of the address, lookups in a day, by
# which clock, and (name, looked up, blocked, kind) for the names asked for most.
_DNS_CLIENTS: list[tuple[int, int, tuple[int, ...], tuple[tuple[str, int, int, str], ...]]] = [
    (10, 4200, _BY_DAY, (("sync.files.example", 910, 0, "normal"),
                         ("mail.example", 640, 0, "normal"),
                         ("metrics.ads.example", 210, 210, "tracker"))),
    (52, 2850, _BY_DAY, (("stream.video.example", 1200, 0, "normal"),
                         ("beacon.ads.example", 430, 430, "tracker"),
                         ("updates.aurora.example", 96, 0, "normal"))),
    (87, 1240, _BY_DAY, (("chat.example", 520, 0, "normal"),
                         ("login-check.phishing.example", 3, 3, "malware"))),
    (40, 980, _BY_DAY, (("library.example", 300, 0, "normal"),
                        ("time.example", 96, 0, "normal"))),
    (20, 720, _BY_DAY, (("p2p.kestrel.example", 560, 0, "normal"),
                        ("time.example", 96, 0, "normal"))),
    (84, 640, _BY_NIGHT, (("maps.vacuum.example", 480, 0, "normal"),
                          ("time.example", 96, 0, "normal"))),
    (96, 310, _BY_DAY, (("eu.airmatters.com", 190, 0, "normal"),
                        ("time.example", 96, 0, "normal"))),
    (93, 260, _BY_DAY, (("time.example", 96, 0, "normal"),)),
]  # fmt: skip


def dns_summary(now: datetime) -> ProbeDnsSummary:
    """A made-up day of DNS lookups at the main home, with one of each thing worth a look."""
    this_hour = now.replace(minute=0, second=0)  # whole UTC hours, as AdGuard counts them
    clock = [(this_hour - timedelta(hours=back)).astimezone(services.IST).hour
             for back in range(23, -1, -1)]  # fmt: skip
    clients, blocked = [], [0] * 24
    malware = [0] * 24
    for octet, lookups, curve, names in _DNS_CLIENTS:
        hourly = [lookups * curve[hour] // sum(curve) for hour in clock]
        stopped = sum(name[2] for name in names)
        bad = sum(name[2] for name in names if name[3] == "malware")
        malware[20] += bad
        blocked[20] += bad
        for at, hour in enumerate(clock):
            blocked[at] += (stopped - bad) * curve[hour] // sum(curve)
        silent = next((back for back, count in enumerate(reversed(hourly)) if count), 0)
        asked = min(now, this_hour - timedelta(hours=silent) + timedelta(minutes=50))
        clients.append({
            "client_ip": f"192.168.11.{octet}", "queries_24h": sum(hourly),
            "blocked_24h": stopped, "malware_24h": bad, "hourly": hourly,
            "last_query_at": iso(asked),
            "top_domains": [{"domain": domain, "count": count, "blocked": refused,
                             "category": kind} for domain, count, refused, kind in names],
        })  # fmt: skip
    queries = [sum(hour) for hour in zip(*(client["hourly"] for client in clients), strict=True)]
    agg: dict[str, dict] = {}
    for client in clients:
        for item in client["top_domains"]:
            b = agg.setdefault(item["domain"], {
                "domain": item["domain"], "count": 0, "blocked": 0, "malware": 0,
                "category": item["category"], "clients": [],
                "last_seen_at": client["last_query_at"],
            })
            b["count"] += item["count"]
            b["blocked"] += item["blocked"]
            if item["category"] == "malware":
                b["malware"] += item["blocked"]
                b["category"] = "malware"
            elif b["category"] == "normal" and item["category"] != "normal":
                b["category"] = item["category"]
            if client["client_ip"] not in b["clients"] and len(b["clients"]) < 16:
                b["clients"].append(client["client_ip"])
    # Extra realistic anonymized domains so the scrollable DNS Explorer feels complete in demo.
    extras = [
        ("pagead2.googlesyndication.com", 48, 48, 0, "tracker",
         ["192.168.11.42", "192.168.11.52"], 2),
        ("doubleclick.net", 39, 39, 0, "tracker", ["192.168.11.42", "192.168.11.15"], 4),
        ("smetrics.samsung.com", 31, 31, 0, "tracker", ["192.168.11.52"], 6),
        ("log-ingestion.tiktokv.com", 27, 27, 0, "tracker", ["192.168.11.42"], 9),
        ("app-measurement.com", 22, 22, 0, "tracker", ["192.168.11.42", "192.168.11.52"], 11),
        ("tracking.miui.com", 18, 18, 0, "tracker", ["192.168.11.96"], 15),
        ("ads.linkedin.com", 14, 14, 0, "tracker", ["192.168.11.15"], 21),
        ("events.data.microsoft.com", 12, 12, 0, "tracker", ["192.168.11.15"], 26),
        ("pixel.facebook.com", 11, 11, 0, "tracker", ["192.168.11.42"], 32),
        ("adservice.google.com", 9, 9, 0, "tracker", ["192.168.11.42"], 38),
        ("api.weather.example", 214, 0, 0, "normal", ["192.168.11.42", "192.168.11.15"], 3),
        ("icloud.example", 386, 0, 0, "normal", ["192.168.11.42", "192.168.11.15"], 1),
        ("github.example", 162, 0, 0, "normal", ["192.168.11.15"], 5),
        ("cdn.stream.example", 295, 0, 0, "normal", ["192.168.11.52"], 7),
        ("ntp.pool.example", 180, 0, 0, "normal", ["192.168.11.1", "192.168.11.20"], 12),
        ("bank.portal.example", 44, 0, 0, "normal", ["192.168.11.15"], 18),
        ("docs.cloud.example", 118, 0, 0, "normal", ["192.168.11.15"], 24),
        ("updates.os.example", 92, 0, 0, "normal", ["192.168.11.15", "192.168.11.42"], 34),
        ("news.digest.example", 63, 0, 0, "normal", ["192.168.11.42"], 41),
        ("maps.nav.example", 58, 0, 0, "normal", ["192.168.11.42"], 47),
    ]
    for dom, cnt, blk, mal, cat, ips, mins_ago in extras:
        if dom not in agg:
            agg[dom] = {
                "domain": dom, "count": cnt, "blocked": blk, "malware": mal,
                "category": cat, "clients": ips,
                "last_seen_at": iso(now - timedelta(minutes=mins_ago)),
            }
    recent = [
        {"asked_at": iso(now - timedelta(seconds=12)), "client_ip": "192.168.11.52",
         "domain": "log-ingestion.tiktokv.com", "category": "tracker",
         "reason": "FilteredBlackList", "elapsed_ms": 0.4},
        {"asked_at": iso(now - timedelta(seconds=18)), "client_ip": "192.168.11.15",
         "domain": "icloud.example", "category": "normal",
         "reason": "NotFilteredNotFound", "elapsed_ms": 11.2},
        {"asked_at": iso(now - timedelta(seconds=27)), "client_ip": "192.168.11.42",
         "domain": "doubleclick.net", "category": "tracker",
         "reason": "FilteredBlackList", "elapsed_ms": 0.3},
        {"asked_at": iso(now - timedelta(seconds=39)), "client_ip": "192.168.11.52",
         "domain": "smetrics.samsung.com", "category": "tracker",
         "reason": "FilteredBlackList", "elapsed_ms": 0.5},
        {"asked_at": iso(now - timedelta(seconds=51)), "client_ip": "192.168.11.96",
         "domain": "eu.airmatters.com", "category": "normal",
         "reason": "NotFilteredNotFound", "elapsed_ms": 14.8},
        {"asked_at": iso(now - timedelta(seconds=64)), "client_ip": "192.168.11.20",
         "domain": "p2p.kestrel.example", "category": "normal",
         "reason": "NotFilteredNotFound", "elapsed_ms": 16.1},
        {"asked_at": iso(now - timedelta(seconds=77)), "client_ip": "192.168.11.42",
         "domain": "pagead2.googlesyndication.com", "category": "tracker",
         "reason": "FilteredBlackList", "elapsed_ms": 0.2},
        {"asked_at": iso(now - timedelta(seconds=93)), "client_ip": "192.168.11.15",
         "domain": "github.example", "category": "normal",
         "reason": "NotFilteredNotFound", "elapsed_ms": 9.6},
        {"asked_at": iso(now - timedelta(seconds=115)), "client_ip": "192.168.11.42",
         "domain": "app-measurement.com", "category": "tracker",
         "reason": "FilteredBlackList", "elapsed_ms": 0.4},
        {"asked_at": iso(now - timedelta(seconds=142)), "client_ip": "192.168.11.52",
         "domain": "cdn.stream.example", "category": "normal",
         "reason": "NotFilteredNotFound", "elapsed_ms": 10.3},
    ]
    return ProbeDnsSummary(
        protection_enabled=True, total_queries_24h=sum(queries), blocked_queries_24h=sum(blocked),
        malware_blocked_24h=sum(malware), avg_processing_ms=11.4, hourly_queries=queries,
        hourly_blocked=blocked, hourly_malware=malware, clients=clients,
        domains=list(agg.values()), recent_queries=recent,
        health={
            "version": "v1.0.3",
            "safebrowsing_enabled": True,
            "filtering_enabled": True,
            "filter_lists_count": 1,
            "filter_rules_count": 100900,
            "filter_refresh_hours": 24,
            "lists_last_updated": (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "upstream_dns": ["1.1.1.2", "1.0.0.2"],
            "ratelimit": 0,
        },
    )  # fmt: skip


def reset_files(db_path: Path, uploads_dir: Path) -> None:
    """Remove the previous demo database and demo uploads so every demo start is identical."""
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    if uploads_dir.is_dir():
        for child in uploads_dir.iterdir():
            if child.is_file():
                child.unlink()


def _add_devices(conn: sqlite3.Connection, household_id: int, prefix: str, rows: list[tuple],
                 now: datetime, seen: datetime) -> dict[str, int]:  # fmt: skip
    ids: dict[str, int] = {}
    for index, row in enumerate(rows, start=1):
        (name, category, role, octet, check, status, latency, vendor, model, drawing, upstream,
         link, level, note) = row  # fmt: skip
        ip = f"{prefix}.{octet}" if octet else None
        target = {"ping": ip, "tcp": f"{ip}:554", "http": f"http://{ip}/"}.get(check)
        device_id = services.save_device(conn, DeviceIn(
            household_id=household_id, name=name, category=category, role_mode=role,
            ip_address=ip,
            mac_address=f"00:00:5e:00:53:{household_id * 32 + index:02x}" if ip else None,
            admin_url=f"http://{ip}/" if ip and category not in ("tv", "iot") else None,
            check_type=check, check_target=target, vendor=vendor, model=model,
            serial_number=f"DEMO-{household_id}{index:03d}", hw_icon=drawing,
            parent_device_id=ids.get(upstream) if upstream else None, connection_type=link,
            security_level=level, security_note=note,
        ), now)  # fmt: skip
        ids[name] = device_id
        if name in _EVIDENCE:
            evidence = {**services.NO_EVIDENCE, **_EVIDENCE[name]}
            conn.execute(
                f"UPDATE devices SET {', '.join(f'{key} = ?' for key in evidence)} WHERE id = ?",
                (*evidence.values(), device_id),
            )
            services.refresh_proposal(conn, device_id)
        if check == "none":
            continue
        up = status == "online"
        last_seen = seen if up else seen - timedelta(hours=3)
        conn.execute(
            "UPDATE devices SET status = ?, latency_ms = ?, last_checked_at = ?, last_seen_at = ? "
            "WHERE id = ?",
            (status, latency, iso(seen), iso(last_seen), device_id),
        )
        dip = _OUTAGES.get(name)
        # A day of history, one check every 10 minutes, with a small repeatable wobble.
        for step in range(144):
            moment = seen - timedelta(minutes=10 * step)
            was_up = up or moment < last_seen
            if dip and dip[1] < 10 * step <= dip[0]:
                was_up = False
            conn.execute(
                "INSERT INTO health_checks (device_id, status, latency_ms, detail, checked_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (device_id, "online" if was_up else "offline",
                 round((latency or 4.0) + (step * 7 % 5) * 0.3, 1) if was_up else None,
                 None if was_up else "no ping reply", iso(moment)),
            )  # fmt: skip
    return ids


def seed(conn: sqlite3.Connection, uploads_dir: Path, now: datetime) -> None:
    today = services.today_local(now)

    def day(offset: int) -> str:
        return (today + timedelta(days=offset)).isoformat()

    def before(**delta: float) -> str:
        return iso(now - timedelta(**delta))

    main = services.save_household(conn, HouseholdIn(
        name=MAIN, subnet_cidr="192.168.11.0/24",
        notes="Synthetic demo household. Probe runs on the media server."), now)  # fmt: skip
    parents = services.save_household(conn, HouseholdIn(
        name=PARENTS, subnet_cidr="192.168.1.0/24",
        notes="Synthetic demo household. Its probe is quiet to show an outage."), now)  # fmt: skip
    quiet_since = now - timedelta(minutes=26)
    conn.execute("UPDATE households SET last_seen_at = ?, last_probe_version = 'demo' WHERE id = ?",
                 (iso(now), main))  # fmt: skip
    conn.execute("UPDATE households SET last_seen_at = ?, last_probe_version = 'demo' WHERE id = ?",
                 (iso(quiet_since), parents))  # fmt: skip
    m = _add_devices(conn, main, "192.168.11", _MAIN_DEVICES, now, now)
    p = _add_devices(conn, parents, "192.168.1", _PARENTS_DEVICES, now, quiet_since)

    def firmware(device_id: int, verified_days_ago: int | None, **fields: object) -> None:
        services.save_firmware(conn, device_id, FirmwareIn(**fields))
        if verified_days_ago is not None:
            conn.execute(
                "UPDATE firmware_records SET last_verified_at = ? WHERE device_id = ?",
                (iso(now - timedelta(days=verified_days_ago)), device_id),
            )

    firmware(m["Main Router"], 40, tier="tracked", current_version="1.2.4", latest_version="1.3.0",
             release_url="https://example.com/northwind/ax6000/firmware")  # fmt: skip
    firmware(m["Core Switch"], 200, tier="checkin", current_version="2.0.1",
             release_url="https://example.com/northwind/gs-16/firmware")  # fmt: skip
    firmware(m["Mesh Node Upstairs"], 12, tier="tracked", current_version="1.4.2",
             latest_version="1.4.2", release_url="https://example.com/northwind/mesh")  # fmt: skip
    firmware(m["Camera Recorder (NVR)"], 10, tier="tracked", current_version="4.1.0",
             latest_version="4.1.0", release_url="https://example.com/kestrel/nvr-8")  # fmt: skip
    firmware(m["Media Server"], 5, tier="auto", current_version="15.1", latest_version="15.1",
             eol_product="macos", check_interval_days=30)  # fmt: skip
    firmware(p["Probe Mac mini"], None, tier="auto", current_version="12.7.6",
             eol_product="macos", check_interval_days=30)  # fmt: skip
    for mac in (m["Media Server"], p["Probe Mac mini"]):
        services.apply_eol_cycles(conn, mac, _MACOS_CYCLES, now - timedelta(hours=2))
    firmware(m["Driveway Camera"], 20, tier="checkin", check_interval_days=180,
             notes="Check in the camera app; the vendor has no download page.")  # fmt: skip
    conn.execute("UPDATE firmware_records SET update_status = 'up_to_date' WHERE device_id = ?",
                 (m["Driveway Camera"],))  # fmt: skip
    firmware(p["Home Router"], None, tier="checkin",
             release_url="https://example.com/northwind/ax1800/firmware")  # fmt: skip
    firmware(p["Fibre ONT"], 2, tier="checkin", current_version="3.1.02",
             notes="ISP-supplied; the ISP pushes updates.")  # fmt: skip
    conn.execute("UPDATE firmware_records SET update_status = 'up_to_date' WHERE device_id = ?",
                 (p["Fibre ONT"],))  # fmt: skip

    def item(household_id: int, item_type: str, title: str, expiry: int, **fields: object) -> int:
        return services.save_lifecycle(conn, LifecycleIn(
            household_id=household_id, item_type=item_type, title=title,
            expiry_date=day(expiry), **fields), now)  # fmt: skip

    washer = item(main, "warranty", "Washing Machine warranty", 18, provider="Tidal Care",
                  device_id=m["Washing Machine"], purchase_date=day(18 - 730))  # fmt: skip
    item(main, "renewal", "Fibre broadband plan (yearly)", 12, provider="Skyline Fibre",
         purchase_date=day(12 - 365), renewal_cost=11988)  # fmt: skip
    item(main, "renewal", "Camera cloud storage", -4, provider="Kestrel Cloud",
         device_id=m["Camera Recorder (NVR)"], purchase_date=day(-4 - 365), renewal_cost=2499,
         auto_renews=True)  # fmt: skip
    item(main, "amc", "UPS battery service contract", 200, provider="PowerSure",
         purchase_date=day(200 - 365), renewal_cost=3500)  # fmt: skip
    item(main, "warranty", "Studio Hub extended cover", 214, provider="Apple",
         device_id=m["Studio Hub"], purchase_date=day(214 - 1095), renewal_cost=16900)  # fmt: skip
    item(parents, "amc", "Water Purifier service contract", 25, provider="Clearwell Service",
         device_id=p["Water Purifier"], purchase_date=day(25 - 365), renewal_cost=4200)  # fmt: skip
    item(parents, "warranty", "Refrigerator compressor warranty", 2400, provider="Tidal Care",
         device_id=p["Refrigerator"], purchase_date=day(2400 - 3650))  # fmt: skip
    item(parents, "renewal", "Fibre broadband plan (yearly)", 75, provider="Skyline Fibre",
         purchase_date=day(75 - 365), renewal_cost=8400)  # fmt: skip
    item(parents, "insurance", "Home contents insurance", 140, provider="Harbour Mutual",
         purchase_date=day(140 - 365), renewal_cost=6100)  # fmt: skip

    # LAN neighbours the probes noticed: a guest phone, five new gadgets waiting for review
    # (with the service ports and mDNS names the probe heard; one says nothing at all), one
    # phone that keeps changing its private address, one flagged stranger, and a set-top box at
    # the quiet home. Each carries the built-in guess the hub would make; none claims to come
    # from a model.
    neighbours = [
        (main, "192.168.11.87", "02:00:00:aa:00:01", "guest-phone", None, None, "guest", 5 * 60, 0),
        (main, "192.168.11.93", "88:a6:8d:00:00:01", "smart-plug-kitchen", None, None, "pending",
         3 * 60, 0),
        (main, "192.168.11.101", "30:05:5c:00:00:02", "printer", "Printer",
         "IPP Printer · Brother DCP-L2540DW series", "pending", 140, 0),
        (main, "192.168.11.118", "00:00:5e:00:53:a4", "gate-cam", "RTSP", None, "pending", 95, 0),
        (main, "192.168.11.125", "00:00:5e:00:53:a5", None, "Telnet", None, "pending", 40, 1),
        (main, "192.168.11.96", "88:a6:8d:00:00:03", None, None, None, "pending", 200, 0),
        *((main, "192.168.11.58", f"02:00:00:cc:00:0{n}", None, None, None, "pending",
           400 - 60 * n, 300 - 60 * n) for n in (1, 2, 3)),
        (main, "192.168.11.140", "02:00:00:bb:00:02", None, None, None, "quarantined", 120, 60),
        (parents, "192.168.1.64", "00:00:5e:00:53:b1", "set-top-box", "Google Cast", None,
         "pending", 5 * 60, 26),
    ]  # fmt: skip
    for household_id, ip, mac, hostname, ports, mdns, state, first_min, last_min in neighbours:
        private = oui.is_randomized_mac(mac)
        maker = oui.RANDOMISED_HINT if private else oui.lookup_vendor(mac)
        clues = {"hostname": hostname, "vendor_hint": maker, "service_hints": ports,
                 "mdns_hints": mdns, "ssdp_hints": None, "tls_hints": None}  # fmt: skip
        guess = services.deduction_fields(services.guess_for(mac, clues),
                                          now - timedelta(minutes=last_min))  # fmt: skip
        columns = {"household_id": household_id, "ip_address": ip, "mac_address": mac, **clues,
                   "first_seen_at": before(minutes=first_min),
                   "last_seen_at": before(minutes=last_min), "state": state, **guess}  # fmt: skip
        conn.execute(
            f"INSERT INTO discovered_devices ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            tuple(columns.values()),
        )

    services.ingest_dns_summary(conn, main, dns_summary(now), now)
    _seed_daily_stats(conn, main, now)
    for mode, dom, cat, note in (
        ("block", "telemetry.smart-tv.example", "Smart Home IoT", "Stop Smart TV ACR beacons"),
        ("block", "log.iot-hub.example", "Smart Home IoT", "Quiet background appliance pings"),
        ("block", "metrics.ads.example", "Trackers", "Block extra ad-measurement host"),
        ("allow", "api.weather.example", "False Positive Fix", "Keep weather widget working"),
    ):
        services.save_custom_rule(
            conn,
            services.models.DnsCustomRuleIn(
                household_id=None, mode=mode, domain=dom, category=cat, note=note
            ),
            now,
            mark_applied=True,
        )

    # The media server is on both Ethernet and Wi-Fi (two MACs, one device), and the TV got a
    # new address from the router that Home Pulse followed, so its page offers an Undo.
    server = m["Media Server"]
    conn.execute("UPDATE device_identities SET interface_label = 'Ethernet' WHERE device_id = ?",
                 (server,))  # fmt: skip
    services.bind_mac(conn, main, server, "00:00:5e:00:53:c7", now, label="Wi-Fi",
                      first_seen_at=before(days=20), last_seen_at=before(hours=2))  # fmt: skip
    conn.execute(
        "UPDATE devices SET previous_ip = '192.168.11.47', previous_check_target = "
        "'192.168.11.47', ip_auto_moved_at = ? WHERE id = ?",
        (before(hours=6), m["Living Room TV"]),
    )

    history = [
        (main, "approved", "Approved and now tracked: Robot Vacuum.", {"days": 1},
         m["Robot Vacuum"], "192.168.11.84"),
        (main, "offline", "Mesh Node Upstairs went offline.", {"minutes": 490},
         m["Mesh Node Upstairs"], "192.168.11.5"),
        (main, "online", "Mesh Node Upstairs is back online.", {"minutes": 460},
         m["Mesh Node Upstairs"], "192.168.11.5"),
        (main, "ip_changed", "Living Room TV moved from 192.168.11.47 to 192.168.11.52 "
         "(auto-followed after 2 reports)", {"hours": 6}, m["Living Room TV"],
         "192.168.11.52"),
        (main, "joined", "New device joined: guest-phone (192.168.11.87), randomised MAC "
         "(likely a phone or tablet).", {"hours": 5}, None, "192.168.11.87"),
        (parents, "joined", "New device joined: set-top-box (192.168.1.64).", {"hours": 5},
         None, "192.168.1.64"),
        (main, "joined", "New device joined: smart-plug-kitchen (192.168.11.93).", {"hours": 3},
         None, "192.168.11.93"),
        (main, "offline", "Driveway Camera went offline.", {"hours": 3},
         m["Driveway Camera"], "192.168.11.31"),
        (main, "joined", "New device joined: printer (192.168.11.101).", {"minutes": 140},
         None, "192.168.11.101"),
        (main, "joined", "New device joined: gate-cam (192.168.11.118).", {"minutes": 95},
         None, "192.168.11.118"),
        (main, "joined", "New device joined: unnamed device (192.168.11.125).", {"minutes": 40},
         None, "192.168.11.125"),
        (main, "joined", "New device joined: unnamed device (192.168.11.140), randomised MAC "
         "(likely a phone or tablet).", {"minutes": 120}, None, "192.168.11.140"),
        (main, "quarantined", "Flagged as suspicious: 192.168.11.140 (02:00:00:bb:00:02).",
         {"minutes": 110}, None, "192.168.11.140"),
        (main, "guest_seen", "Guest back on the network: guest-phone (192.168.11.87), last seen "
         "2 h ago.", {"minutes": 35}, None, "192.168.11.87"),
    ]  # fmt: skip
    for household_id, event, summary, delta, device_id, ip in history:
        services.record_event(conn, household_id, event, summary, before(**delta),
                              device_id=device_id, ip_address=ip)  # fmt: skip

    for household_id, keys in [
        (main, ("malware_dns", "ipv6_firewall", "config_backup", "tailscale_only")),
        (parents, ("malware_dns", "ipv6_firewall")),
    ]:
        conn.executemany(
            "UPDATE hardening_checks SET verified = 1, updated_at = ? "
            "WHERE household_id = ? AND check_key = ?",
            [(before(days=3), household_id, key) for key in keys],
        )

    files = [
        (main, m["Washing Machine"], washer, "receipt", "washing-machine-receipt.txt",
         b"Synthetic demo receipt. Not a real purchase.\n", "text/plain"),
        (main, m["Main Router"], None, "config_backup", "main-router-backup.cfg",
         b"# Synthetic demo router backup. No real settings.\n", "application/octet-stream"),
        (main, m["Camera Recorder (NVR)"], None, "config_backup", "nvr-settings.backup",
         b"# Synthetic demo NVR backup. No real settings.\n", "application/octet-stream"),
        (main, m["Main Router"], None, "firmware_copy", "northwind-ax6000-v1.3.0.bin",
         b"Synthetic demo firmware placeholder. Not real firmware.\n",
         "application/octet-stream"),
        (parents, p["Fibre ONT"], None, "config_backup", "parents-ont-backup.xml",
         b"<!-- Synthetic demo ONT backup. No real settings. -->\n", "application/xml"),
    ]  # fmt: skip
    for household_id, device_id, item_id, kind, name, content, content_type in files:
        services.store_attachment(
            conn, uploads_dir, io.BytesIO(content), household_id=household_id,
            device_id=device_id, lifecycle_item_id=item_id, kind=kind, original_filename=name,
            content_type=content_type, now=now,
        )  # fmt: skip


def _seed_daily_stats(conn: sqlite3.Connection, household_id: int, now: datetime) -> None:
    """Seed 14 prior days of synthetic effectiveness rollups for the 15-day OLED sparkline."""
    today_utc = now.astimezone(UTC).date()
    base_q = [21400, 23800, 19600, 24100, 26300, 25100, 22900,
              24600, 27200, 25800, 23900, 26100, 24800, 25900]
    base_b = [245, 310, 198, 284, 342, 319, 267, 298, 365, 338, 289, 341, 312, 329]
    for idx, (dq, db) in enumerate(zip(base_q, base_b, strict=True)):
        day_str = (today_utc - timedelta(days=14 - idx)).isoformat()
        conn.execute(
            "INSERT OR IGNORE INTO dns_daily_stats "
            "(household_id, day_utc, queries, blocked, malware, unique_domains, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (household_id, day_str, dq, db, 1 if idx in (5, 11) else 0, 340 + idx * 5, iso(now)),
        )


def tick(conn: sqlite3.Connection, now: datetime) -> None:
    """Stand in for the Main Home probe so the demo stays live: repeat each device's current
    status with a slightly different latency. Parents Home stays quiet on purpose."""
    house = conn.execute("SELECT * FROM households WHERE name = ?", (MAIN,)).fetchone()
    if house is None:
        return
    wobble = 0.2 if now.minute % 2 else -0.2  # alternates, so latency does not drift
    results = []
    for target in services.probe_targets(conn, house["id"]):
        device = conn.execute(
            "SELECT status, latency_ms FROM devices WHERE id = ?", (target["device_id"],)
        ).fetchone()
        status = "online" if device["status"] == "unknown" else device["status"]
        base = device["latency_ms"] or 3.0
        latency = round(max(0.3, base + wobble), 1) if status != "offline" else None
        results.append(ProbeResult(device_id=target["device_id"], status=status,
                                   latency_ms=latency))  # fmt: skip
    last = conn.execute("SELECT reported_at FROM dns_snapshots WHERE household_id = ?",
                        (house["id"],)).fetchone()  # fmt: skip
    due = last is None or parse_ts(last["reported_at"]) <= now - timedelta(minutes=5)
    report = ProbeReport(probe_version="demo", results=results,
                         dns=dns_summary(now) if due else None)  # fmt: skip
    services.ingest_report(conn, house, report, now)
