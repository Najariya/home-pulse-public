"""Business rules: the Needs Attention engine, probe ingestion, firmware, lifecycle and vault.

Functions take an open SQLite connection and the current time, so tests can pin both.
The caller (web request, CLI, demo ticker) commits.
"""

from __future__ import annotations

import calendar
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import secrets
import sqlite3
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from itertools import islice
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx

from . import __version__, device_deduce, models, oui, probe
from .db import iso, parse_ts, prune_health_checks, prune_network_events, uptime_24h
from .models import (
    CASE_STATUSES,
    CLOSED_CASES,
    HARDENING_DEFAULTS,
    ActionCaseIn,
    ActionCasePatch,
    CaseApplyIn,
    ConfirmMatchIn,
    DeviceIn,
    DiscoveredLinkIn,
    FirmwareIn,
    FirmwareSyncIn,
    HouseholdIn,
    IdentityIn,
    LifecycleIn,
    ProbeDnsSummary,
    ProbeHostInfo,
    ProbeNeighbour,
    ProbeReport,
)

IST = ZoneInfo("Asia/Kolkata")
EXPIRY_WINDOW_DAYS = 30
GUEST_RETURN_GAP = timedelta(minutes=30)
BACKUP_FRESH_DAYS = 30  # the "config backup under 30 days old" safety check
OFFLINE_AFTER = 3  # missed checks in a row before an always-on device counts as offline
ON_LAN_FOR = timedelta(minutes=15)  # seen on the network this recently: it is there now
ASLEEP_FOR = timedelta(hours=24)  # a silence shorter than this is a nap, not an absence
QUIET_PRIVATE_MAC_AFTER = timedelta(hours=24)  # a private address unseen this long stops nagging
FOLLOW_AFTER = 2  # probe reports that must agree before a device's saved address follows it
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
_STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}$")
_UNSAFE_NAME_RE = re.compile(r"[\x00-\x1f\x7f/\\]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

Row = Mapping[str, Any]


class NotFound(LookupError):
    """The requested record does not exist (or belongs to another household)."""


class Rejected(ValueError):
    """A request we refuse, with a message that is safe to show to the user."""


class AttachmentTooLarge(Rejected):
    pass


class Conflict(Rejected):
    """Refused because another device already has that MAC or IP address."""


def today_local(now: datetime) -> date:
    return now.astimezone(IST).date()


def _insert(conn: sqlite3.Connection, table: str, values: dict[str, Any]) -> int:
    columns = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    sql = f"INSERT INTO {table} ({columns}) VALUES ({marks})"
    cursor = conn.execute(sql, tuple(values.values()))
    return int(cursor.lastrowid)


def _update(conn: sqlite3.Connection, table: str, row_id: int, values: dict[str, Any],
            key: str = "id") -> None:  # fmt: skip
    assignments = ", ".join(f"{column} = ?" for column in values)
    cursor = conn.execute(
        f"UPDATE {table} SET {assignments} WHERE {key} = ?", (*values.values(), row_id)
    )
    if cursor.rowcount == 0:
        raise NotFound(f"{table} {row_id}")


def get_row(conn: sqlite3.Connection, table: str, row_id: int, key: str = "id") -> sqlite3.Row:
    row = conn.execute(f"SELECT * FROM {table} WHERE {key} = ?", (row_id,)).fetchone()
    if row is None:
        raise NotFound(f"{table} {row_id}")
    return row


# ------------------------------------------------------- households and probes


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def save_household(conn: sqlite3.Connection, data: HouseholdIn, now: datetime,
                   household_id: int | None = None) -> int:  # fmt: skip
    values = {**data.model_dump(), "updated_at": iso(now)}
    if household_id is None:
        household_id = _insert(conn, "households", {**values, "created_at": iso(now)})
        seed_hardening(conn, household_id, now)
        return household_id
    _update(conn, "households", household_id, values)
    return household_id


def seed_hardening(conn: sqlite3.Connection, household_id: int, now: datetime) -> None:
    """Give a home the starter safety checklist, all unverified. Existing rows are kept."""
    conn.executemany(
        "INSERT OR IGNORE INTO hardening_checks (household_id, check_key, label, detail, "
        "verified, updated_at) VALUES (?, ?, ?, ?, 0, ?)",
        [(household_id, key, label, detail, iso(now)) for key, label, detail in HARDENING_DEFAULTS],
    )


def _checklist_item(row: Row, latest_backup: str | None, now: datetime) -> dict[str, Any]:
    """One checklist item as the UI and the Shield Score count it. Most items are verified by
    Naveen's tick and stay verified. The config backup item says "under 30 days old", so it
    counts only while its newest proof (a config_backup file uploaded for that home, or the
    tick) is under BACKUP_FRESH_DAYS old; after that it has expired and needs doing again."""
    ticked = bool(row["verified"])
    tick = row["updated_at"] if ticked else None
    item = {**dict(row), "verified": ticked, "verified_by": "tick" if ticked else None,
            "verified_at": tick, "expired": False}  # fmt: skip
    if row["check_key"] != "config_backup":
        return item
    cutoff = iso(now - timedelta(days=BACKUP_FRESH_DAYS))
    if latest_backup and latest_backup >= cutoff:  # a file only goes away by deleting it
        return item | {"verified": True, "verified_by": "backup", "verified_at": latest_backup}
    if tick and tick >= cutoff:
        return item
    last = max(latest_backup or "", tick or "")
    if not last:
        return item  # never done: plain "not yet", nothing has expired
    return item | {"verified": False, "verified_by": "backup" if last == latest_backup else "tick",
                   "verified_at": last, "expired": True}  # fmt: skip


def _latest_backups(conn: sqlite3.Connection) -> dict[int, str]:
    return {
        row["household_id"]: row["uploaded_at"]
        for row in conn.execute(
            "SELECT household_id, MAX(uploaded_at) AS uploaded_at FROM attachments "
            "WHERE kind = 'config_backup' GROUP BY household_id"
        )
    }


def checklist_views(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    """Every home's safety checklist, with the config backup's 30-day window applied."""
    backups = _latest_backups(conn)
    return [
        _checklist_item(row, backups.get(row["household_id"]), now)
        for row in conn.execute("SELECT * FROM hardening_checks ORDER BY household_id, id")
    ]


def toggle_hardening(conn: sqlite3.Connection, check_id: int, now: datetime) -> bool:
    """Flip one checklist item between verified and not verified, as the checklist shows it,
    and return the new value. An expired config backup shows as not verified, so clicking it
    verifies it again with today's date rather than clearing an old tick."""
    row = get_row(conn, "hardening_checks", check_id)
    backup = _latest_backups(conn).get(row["household_id"])
    verified = not _checklist_item(row, backup, now)["verified"]
    _update(conn, "hardening_checks", check_id,
            {"verified": int(verified), "updated_at": iso(now)})  # fmt: skip
    return _checklist_item(get_row(conn, "hardening_checks", check_id), backup, now)["verified"]


# -------------------------------------------------------------- network events


def record_event(conn: sqlite3.Connection, household_id: int, event_type: str, summary: str,
                 stamp: str, *, device_id: int | None = None, mac_address: str | None = None,
                 ip_address: str | None = None, hostname: str | None = None) -> int:  # fmt: skip
    """One line of network history (joins, guests, outages, flags, IP moves)."""
    return _insert(conn, "network_events", {
        "household_id": household_id, "device_id": device_id, "mac_address": mac_address,
        "ip_address": ip_address, "hostname": hostname, "event_type": event_type,
        "summary": summary[:300], "created_at": stamp,
    })  # fmt: skip


def rotate_probe_token(conn: sqlite3.Connection, household_id: int, now: datetime) -> str:
    """Create a new probe token. Only its SHA-256 hash is stored; the raw value is returned
    once for display and cannot be recovered later."""
    token = secrets.token_urlsafe(32)
    _update(conn, "households", household_id,
            {"probe_token_hash": hash_token(token), "updated_at": iso(now)})  # fmt: skip
    return token


def household_for_token(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    """Find the household a bearer token belongs to (constant-time hash comparison)."""
    presented = hash_token(token)
    found = None
    for row in conn.execute("SELECT * FROM households WHERE probe_token_hash IS NOT NULL"):
        if hmac.compare_digest(row["probe_token_hash"], presented):
            found = row
    return found


def probe_state(household: Row, now: datetime) -> str:
    """never (no probe has checked in), ok, or unreachable (heartbeat overdue)."""
    last = parse_ts(household["last_seen_at"])
    if last is None:
        return "never"
    overdue = (now - last).total_seconds() > household["heartbeat_timeout_sec"]
    return "unreachable" if overdue else "ok"


def list_households(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT h.*,
          (SELECT COUNT(*) FROM devices d WHERE d.household_id = h.id AND d.archived = 0)
            AS device_count
        FROM households h ORDER BY h.name
        """
    ).fetchall()
    pending = pending_counts(conn, now)
    return [{**dict(row), "pending_count": pending[row["id"]],
             "probe_state": probe_state(row, now)} for row in rows]  # fmt: skip


def is_quiet_discovered(row: Row, now: datetime) -> bool:
    """Whether a waiting device is most likely an address a phone has stopped using: a private MAC
    not seen for a day. It keeps waiting, out of the way and out of the counts, and is loud again
    the moment it is seen. Never one the guess says to flag, nor one with a maker's own MAC."""
    last = parse_ts(row["last_seen_at"])
    return (
        row["state"] == "pending"
        and oui.is_randomized_mac(row["mac_address"])
        and row["deduced_action"] != "quarantine"
        and last is not None
        and now - last > QUIET_PRIVATE_MAC_AFTER
    )


def pending_counts(conn: sqlite3.Connection, now: datetime) -> Counter[int]:
    """How many devices wait for review in each home, the quiet ones left out."""
    waiting = conn.execute("SELECT household_id, state, mac_address, deduced_action, last_seen_at "
                           "FROM discovered_devices WHERE state = 'pending'")  # fmt: skip
    return Counter(row["household_id"] for row in waiting if not is_quiet_discovered(row, now))


# --------------------------------------------------------------------- devices


def check_parent(conn: sqlite3.Connection, household_id: int, device_id: int | None,
                 parent_id: int | None, kept_parent_id: int | None = None) -> None:  # fmt: skip
    """The upstream link must point at a device in the same home and must not make a loop (a
    device cannot sit downstream of itself, directly or through others). A new link must
    point at an active device; a link kept unchanged may point at one archived since."""
    if parent_id is None:
        return
    if parent_id == device_id:
        raise Rejected("A device cannot be connected to itself.")
    parent = conn.execute(
        "SELECT household_id, archived FROM devices WHERE id = ?", (parent_id,)
    ).fetchone()
    archived_new_link = parent is not None and parent["archived"] and parent_id != kept_parent_id
    if parent is None or parent["household_id"] != household_id or archived_new_link:
        raise Rejected("Connected to: choose an active device in the same home.")
    seen: set[int] = set()
    current: int | None = parent_id
    while current is not None and current not in seen:
        if current == device_id:
            raise Rejected("That link would make a loop: the chosen device is already "
                           "connected through this one.")  # fmt: skip
        seen.add(current)
        row = conn.execute(
            "SELECT parent_device_id FROM devices WHERE id = ?", (current,)
        ).fetchone()
        current = row["parent_device_id"] if row else None


def rewrite_check_target(check_type: str, check_target: str | None, old_ip: str | None,
                         new_ip: str | None) -> str | None:  # fmt: skip
    """The check target after a device moved from ``old_ip`` to ``new_ip``. Only a target whose
    host is exactly the old address moves with it (port, path and the rest stay as written); a
    host name, or any other address, is returned unchanged."""
    if not (check_target and old_ip and new_ip) or old_ip == new_ip:
        return check_target
    target = check_target.strip()
    host = f"[{new_ip}]" if ":" in new_ip else new_ip  # IPv6 needs brackets next to a port
    try:
        if check_type == "ping" and target == old_ip:
            return new_ip
        if check_type == "tcp":
            old_host, port = probe.split_host_port(target)
            return f"{host}:{port}" if old_host == old_ip else check_target
        if check_type == "http":
            parts = urlsplit(target)
            if parts.hostname == old_ip:
                user, at, address = parts.netloc.rpartition("@")
                port = address.rpartition("]")[2] if "]" in address else address[len(old_ip):]
                return target.replace(parts.netloc, f"{user}{at}{host}{port}", 1)
    except ValueError:  # not a target this version understands: leave it alone
        pass
    return check_target


# What the hub remembers about a DHCP move: the address it is waiting to confirm, and what an
# Undo would restore. An address or check set by hand settles the matter, so all of it goes.
NO_PENDING_MOVE = {"pending_ip": None, "pending_ip_count": 0}
NO_IP_MOVE = {**NO_PENDING_MOVE, "previous_ip": None, "previous_check_target": None,
              "ip_auto_moved_at": None}  # fmt: skip
# A stored result no longer describes a check that changed: unknown until the next report.
UNCHECKED = {"status": "unknown", "latency_ms": None, "last_checked_at": None,
             "consecutive_failures": 0}  # fmt: skip
# What a tracked device told the probe about itself. Kept until something newer replaces it.
NO_EVIDENCE = {"service_hints": None, "mdns_hints": None, "ssdp_hints": None,
               "tls_hints": None, "banner_hints": None}  # fmt: skip
# A better name worked out from that evidence, and what one that was applied replaced.
NO_ENRICHMENT = {"enrichment_proposal": None, "enrichment_dismissed_hash": None,
                 "enrichment_previous": None}  # fmt: skip


def save_device(conn: sqlite3.Connection, data: DeviceIn, now: datetime,
                device_id: int | None = None, *,
                expected_updated_at: str | None = None) -> int:  # fmt: skip
    """Add or change a device. A changed IP address takes the check target along when that
    still points at the old one, and the MAC address is kept in step with device_identities:
    a new one is added; the one it replaces goes, unless the new one was already this device's
    (then the two only swapped places); a blank one is forgotten.

    ``expected_updated_at`` is the version of the device an edit form was filled from. The form
    sends every field, so when the device changed since (it was followed to a new address, say)
    saving would put old details back: refused. A caller that leaves it out is not checked."""
    get_row(conn, "households", data.household_id)
    before = get_row(conn, "devices", device_id) if device_id is not None else None
    if before and expected_updated_at is not None and expected_updated_at != before["updated_at"]:
        raise Conflict("This device changed while you were editing it. Close and reopen Edit to "
                       "see the latest details.")  # fmt: skip
    check_parent(conn, data.household_id, device_id, data.parent_device_id,
                 before["parent_device_id"] if before else None)  # fmt: skip
    values = {**data.model_dump(), "updated_at": iso(now)}
    if before is None:
        if data.mac_address:
            _require_free_mac(conn, data.household_id, data.mac_address, None)
        device_id = _insert(conn, "devices", {**values, "created_at": iso(now)})
        if data.mac_address:
            bind_mac(conn, data.household_id, device_id, data.mac_address, now)
        relink_dns(conn, data.household_id)
        return device_id
    moved_home = before["household_id"] != data.household_id
    own = {row["mac_address"]: row for row in device_macs(conn, device_id)}
    old_mac, new_mac = before["mac_address"], data.mac_address
    dropped = old_mac if old_mac != new_mac and new_mac not in own else None
    new_macs = {new_mac} if new_mac and new_mac != old_mac else set()
    if moved_home:
        new_macs |= {mac for mac in (*own, new_mac) if mac and mac != dropped}
    for mac in new_macs:
        _require_free_mac(conn, data.household_id, mac, device_id)
    if data.check_target == before["check_target"]:  # not changed by hand: follows the address
        values["check_target"] = rewrite_check_target(
            data.check_type, data.check_target, before["ip_address"], data.ip_address
        )
    check_changed = (before["check_type"], before["check_target"]) != (
        data.check_type, values["check_target"])  # fmt: skip
    if check_changed:
        values.update(UNCHECKED)
    elif data.check_type == "none" and (
        before["role_mode"] != data.role_mode or before["ip_address"] != data.ip_address
    ):
        values["latency_ms"] = None
    if check_changed or moved_home or before["ip_address"] != data.ip_address:
        values.update(NO_IP_MOVE)
    if any(values[key] != before[key] for key in device_deduce.ENRICHED):
        values["enrichment_previous"] = None  # named by hand since: nothing left to undo
    if dropped and new_mac:  # another network part, so likely other hardware: ask it again
        values.update({**NO_EVIDENCE, **NO_ENRICHMENT})
    _update(conn, "devices", device_id, values)
    if dropped:
        _release_mac(conn, before, dropped)
    if moved_home:
        conn.execute("DELETE FROM device_identities WHERE device_id = ?", (device_id,))
    for mac in new_macs:
        known = own.get(mac)
        bind_mac(
            conn, data.household_id, device_id, mac, now,
            label=known["interface_label"] if known else "",
            first_seen_at=known["first_seen_at"] if known else None,
            last_seen_at=known["last_seen_at"] if known else None,
        )  # fmt: skip
    if moved_home:
        # Its action cases and files go with it. Devices left behind can no longer hang off it.
        conn.execute(
            "UPDATE attachments SET household_id = ? "
            "WHERE device_id = ? OR action_case_id IN "
            "(SELECT id FROM action_cases WHERE device_id = ?)",
            (data.household_id, device_id, device_id),
        )
        conn.execute("UPDATE action_cases SET household_id = ? WHERE device_id = ?",
                     (data.household_id, device_id))  # fmt: skip
        conn.execute(
            "UPDATE devices SET parent_device_id = NULL WHERE parent_device_id = ? "
            "AND household_id != ?",
            (device_id, data.household_id),
        )
    old_ip = before["ip_address"]
    if old_ip and data.ip_address and old_ip != data.ip_address:
        record_event(
            conn, data.household_id, "ip_changed",
            f"{data.name}: IP address changed by hand from {old_ip} to {data.ip_address}.",
            iso(now), device_id=device_id, mac_address=data.mac_address,
            ip_address=data.ip_address,
        )  # fmt: skip
    refresh_proposal(conn, device_id)
    for home in {before["household_id"], data.household_id}:
        relink_dns(conn, home)
    return device_id


def device_input(row: Row, changes: Mapping[str, Any]) -> DeviceIn:
    """A stored device with some fields changed, checked as a whole. Fields not sent keep
    their value; a field sent blank is cleared."""
    current = {name: row[name] for name in DeviceIn.model_fields}
    return DeviceIn.model_validate({**current, **changes})


def set_archived(conn: sqlite3.Connection, device_id: int, archived: bool, now: datetime) -> None:
    """Archive or restore a device. Restoring is refused while another active device has taken
    over its MAC address: one MAC is never two active devices."""
    device = get_row(conn, "devices", device_id)
    if not archived and device["archived"] and device["mac_address"]:
        bind_mac(conn, device["household_id"], device_id, device["mac_address"], now)
    _update(conn, "devices", device_id, {"archived": int(archived), "consecutive_failures": 0,
                                         **NO_PENDING_MOVE, "updated_at": iso(now)})  # fmt: skip
    relink_dns(conn, device["household_id"])


# ------------------------------------------------- the MAC addresses of a device


def device_macs(conn: sqlite3.Connection, device_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM device_identities WHERE device_id = ? ORDER BY id", (device_id,)
    ).fetchall()


def device_by_mac(conn: sqlite3.Connection, household_id: int, mac: str, *,
                  besides: int | None = None) -> sqlite3.Row | None:  # fmt: skip
    """The active device in this home that answers to a MAC address: the one it is recorded
    for or, in old data where two devices share a main MAC, the oldest that shows it."""
    return conn.execute(
        "SELECT d.* FROM devices d "
        "LEFT JOIN device_identities i ON i.device_id = d.id AND i.mac_address = :mac "
        "WHERE d.household_id = :home AND d.archived = 0 AND d.id IS NOT :besides "
        "AND (i.id IS NOT NULL OR d.mac_address = :mac) ORDER BY i.id IS NULL, d.id LIMIT 1",
        {"mac": mac, "home": household_id, "besides": besides},
    ).fetchone()


def _require_free_mac(conn: sqlite3.Connection, household_id: int, mac: str,
                      device_id: int | None) -> None:  # fmt: skip
    other = device_by_mac(conn, household_id, mac, besides=device_id)
    if other:
        raise Conflict(f"{mac} already belongs to {other['name']}. Remove it there first.")


def bind_mac(conn: sqlite3.Connection, household_id: int, device_id: int, mac: str,
             now: datetime, *, label: str = "", first_seen_at: str | None = None,
             last_seen_at: str | None = None) -> int:  # fmt: skip
    """Record that a device answers to a MAC address (returns the identity's id). In one home a
    MAC belongs to one device: refused while another active device has it. An archived device
    gives it up, and the network history says so."""
    _require_free_mac(conn, household_id, mac, device_id)
    stamp = iso(now)
    row = conn.execute(
        "SELECT i.*, d.name AS owner FROM device_identities i JOIN devices d ON d.id = i.device_id "
        "WHERE i.household_id = ? AND i.mac_address = ?",
        (household_id, mac),
    ).fetchone()
    if row is None:
        return _insert(conn, "device_identities", {
            "household_id": household_id, "device_id": device_id, "mac_address": mac,
            "interface_label": label, "first_seen_at": first_seen_at or stamp,
            "last_seen_at": last_seen_at or stamp,
        })  # fmt: skip
    if row["device_id"] != device_id:
        name = get_row(conn, "devices", device_id)["name"]
        _update(conn, "device_identities", row["id"],
                {"device_id": device_id, "interface_label": label})  # fmt: skip
        record_event(conn, household_id, "approved",
                     f"MAC {mac} now belongs to {name}; it was on the archived {row['owner']}.",
                     stamp, device_id=device_id, mac_address=mac)  # fmt: skip
    elif label:
        _update(conn, "device_identities", row["id"], {"interface_label": label})
    return row["id"]


def _release_mac(conn: sqlite3.Connection, device: Row, mac: str) -> None:
    """A device no longer answers to a MAC address. If it came from the device gate it goes
    back there, so an address nobody owns is reviewed again instead of vanishing."""
    conn.execute("DELETE FROM device_identities WHERE device_id = ? AND mac_address = ?",
                 (device["id"], mac))  # fmt: skip
    conn.execute(
        "UPDATE discovered_devices SET state = 'pending', promoted_device_id = NULL "
        "WHERE household_id = ? AND mac_address = ? AND state = 'promoted' "
        "AND promoted_device_id = ?",
        (device["household_id"], mac, device["id"]),
    )


def _learn_mac(conn: sqlite3.Connection, device: Row, mac: str, now: datetime,
               **details: Any) -> int:  # fmt: skip
    """Bind a MAC to an active device; it becomes the main one when the device has none."""
    identity_id = bind_mac(conn, device["household_id"], device["id"], mac, now, **details)
    if not device["mac_address"]:
        _update(conn, "devices", device["id"], {"mac_address": mac, "updated_at": iso(now)})
    return identity_id


def add_identity(conn: sqlite3.Connection, device_id: int, data: IdentityIn,
                 now: datetime) -> int:  # fmt: skip
    """Record one more MAC address of a device by hand. Adding one it already has only
    changes the label."""
    device = get_row(conn, "devices", device_id)
    if device["archived"]:
        raise Rejected("This device is archived. Restore it first.")
    identity_id = _learn_mac(conn, device, data.mac_address, now, label=data.interface_label)
    conn.execute(  # said by hand to be this device: it need not wait at the gate any longer
        "UPDATE discovered_devices SET state = 'promoted', promoted_device_id = ? "
        "WHERE household_id = ? AND mac_address = ?",
        (device_id, device["household_id"], data.mac_address),
    )
    for row in conn.execute(
        "SELECT id FROM discovered_devices WHERE household_id = ? AND mac_address = ?",
        (device["household_id"], data.mac_address),
    ).fetchall():
        _move_discovered_dns_cases(conn, device["household_id"], row["id"], device_id)
    relink_dns(conn, device["household_id"])
    return identity_id


def remove_identity(conn: sqlite3.Connection, device_id: int, identity_id: int,
                    now: datetime) -> None:  # fmt: skip
    """Forget one MAC address of a device. Removing its main one leaves the device without a
    main MAC, exactly as blanking the field in Edit does; its other MACs stay."""
    device = get_row(conn, "devices", device_id)
    identity = get_row(conn, "device_identities", identity_id)
    if identity["device_id"] != device_id:
        raise NotFound("MAC address of this device")
    _release_mac(conn, device, identity["mac_address"])
    if device["mac_address"] == identity["mac_address"]:
        _update(conn, "devices", device_id, {"mac_address": None, "updated_at": iso(now)})


def link_discovered(conn: sqlite3.Connection, discovered_id: int, data: DiscoveredLinkIn,
                    now: datetime) -> None:  # fmt: skip
    """The device at the gate is another connection of one already tracked (a Mac's Wi-Fi next
    to its Ethernet): its MAC joins that device instead of making a twin."""
    found = get_row(conn, "discovered_devices", discovered_id)
    device = get_row(conn, "devices", data.device_id)
    if found["state"] == "promoted" and found["promoted_device_id"]:
        raise Rejected("This device is already tracked.")
    if device["archived"] or device["household_id"] != found["household_id"]:
        raise Rejected("Choose an active device in the same home.")
    mac, label = found["mac_address"], data.interface_label
    if mac:
        _learn_mac(conn, device, mac, now, label=label, first_seen_at=found["first_seen_at"],
                   last_seen_at=found["last_seen_at"])  # fmt: skip
    _add_evidence(conn, device["id"], found)
    _update(conn, "discovered_devices", discovered_id,
            {"state": "promoted", "promoted_device_id": device["id"]})  # fmt: skip
    _move_discovered_dns_cases(conn, found["household_id"], discovered_id, device["id"])
    what = f"MAC {mac}" if mac else found["hostname"] or found["ip_address"] or "a device"
    record_event(
        conn, found["household_id"], "approved",
        f"Linked {what}{f' ({label})' if label else ''} to {device['name']}.", iso(now),
        device_id=device["id"], mac_address=mac, ip_address=found["ip_address"],
        hostname=found["hostname"],
    )  # fmt: skip
    relink_dns(conn, found["household_id"])


def effective_status(device: Row, household_probe_state: str) -> str:
    """A stored status is only trusted while the household probe is reporting. When the probe
    is silent we do not know, so the answer is unknown (never a stale online/offline)."""
    return device["status"] if household_probe_state == "ok" else "unknown"


PRESENCE_KEYS = ("presence_state", "presence_source", "presence_label")


def _dns_last_asked(conn: sqlite3.Connection, now: datetime) -> dict[int, datetime]:
    """When each tracked device last looked up a name, for those that did within a day. The probe
    says so itself (v0.7.2). An older one only counts lookups per hour, so all that is known is
    that the device asked at some point since the start of the last hour with a count; that start
    is used, never a later time. With neither, nothing is known: just after a start a probe has
    only AdGuard's own list of the whole day, which also names a phone that left this morning."""
    asked: dict[int, datetime] = {}
    for row in conn.execute(
        "SELECT s.device_id, s.last_query_at, s.hourly_json, s.updated_at FROM dns_device_stats s "
        "JOIN devices d ON d.id = s.device_id AND d.household_id = s.household_id"
    ):
        last = parse_ts(row["last_query_at"])
        if last is None:
            hours_ago = next((n for n, count in enumerate(reversed(
                _stored(row["hourly_json"]) or [])) if count), None)  # fmt: skip
            if hours_ago is None:
                continue
            last = parse_ts(row["updated_at"]).replace(minute=0, second=0)
            last -= timedelta(hours=hours_ago)
        if now - last <= ASLEEP_FOR:
            asked[row["device_id"]] = max(last, asked.get(row["device_id"], last))
    return asked


def presence(device: Row, household_probe_state: str, now: datetime,
             dns_asked: datetime | None = None) -> dict[str, str]:  # fmt: skip
    """Is it there now, how do we know, and the same in plain words. The device's own check has the
    first word, so an outage is never explained away. Without an answer from one it goes by when
    the device was last seen on the network and, for its owner only, last looked up a name
    (``dns_asked``)."""

    def said(state: str, source: str, label: str) -> dict[str, str]:
        return dict(zip(PRESENCE_KEYS, (state, source, label), strict=True))

    if household_probe_state != "ok":
        never = household_probe_state == "never"
        return said("unknown", "none", "No probe yet" if never else "Probe offline")
    check, status = device["check_type"], effective_status(device, household_probe_state)
    if check != "none" and status in ("online", "degraded"):
        latency = device["latency_ms"]
        return said("online", check,
                    "Online" if latency is None else f"Online · {round(latency)} ms")  # fmt: skip
    if check != "none" and status == "offline":
        return said("offline", check, "Offline")
    if not device["ip_address"]:
        return said("unknown", "none", "Unmanaged (no IP)")
    on_lan = parse_ts(device["last_seen_at"])
    if on_lan and now - on_lan <= ON_LAN_FOR:
        return said("online", "arp", "Active on LAN")
    if dns_asked and now - dns_asked <= DNS_STALE_AFTER:
        return said("online", "dns", "Active via DNS")
    seen = [(at, source) for at, source in ((on_lan, "arp"), (dns_asked, "dns")) if at]
    if not seen:
        return said("unknown", "none", "Not seen yet")  # never seen is not the same as gone
    last, source = max(seen)
    if now - last <= ASLEEP_FOR:
        return said("asleep", source, "Asleep")
    return said("offline", "none", "Away" if device["role_mode"] == "passive" else "Offline")


def _joined_firmware(row: Row) -> dict[str, Any]:
    """The firmware half of a device row joined with its firmware record. Both tables have a
    ``last_checked_at`` (the health check, the version source), so firmware's comes along as
    ``firmware_checked_at`` and gets its own name back here."""
    return {**dict(row), "last_checked_at": row["firmware_checked_at"]}


def device_views(conn: sqlite3.Connection, now: datetime, *, household_id: int | None = None,
                 category: str | None = None, status: str | None = None,
                 archived: bool = False, include_dns: bool = True
                 ) -> list[dict[str, Any]]:  # fmt: skip
    """Devices with everything the list page shows: live status, presence, uptime, firmware,
    warranty. ``include_dns`` False is for anyone but the owner: who looked up names, and when, is
    then left out of a device's presence."""
    states = {h["id"]: h["probe_state"] for h in list_households(conn, now)}
    dns_asked = _dns_last_asked(conn, now) if include_dns else {}
    uptime = uptime_24h(conn, now)
    today = today_local(now)
    warranties: dict[int, sqlite3.Row] = {}
    for item in conn.execute(
        "SELECT * FROM lifecycle_items WHERE device_id IS NOT NULL AND item_type = 'warranty' "
        "AND status = 'active' AND expiry_date IS NOT NULL ORDER BY expiry_date DESC"
    ):
        warranties.setdefault(item["device_id"], item)  # the longest-running active warranty
    rows = conn.execute(
        """
        SELECT d.*, h.name AS household_name,
               f.tier, f.current_version, f.latest_version, f.update_status, f.release_url,
               f.eol_product, f.check_interval_days, f.last_verified_at, f.eol_date,
               f.vendor_eol, f.last_checked_at AS firmware_checked_at, f.notes AS firmware_notes
        FROM devices d
        JOIN households h ON h.id = d.household_id
        LEFT JOIN firmware_records f ON f.device_id = d.id
        WHERE d.archived = ?
        ORDER BY h.name, d.name
        """,
        (int(archived),),
    ).fetchall()
    views = []
    for row in rows:
        view = dict(row)
        view["effective_status"] = effective_status(row, states[row["household_id"]])
        view |= presence(row, states[row["household_id"]], now, dns_asked.get(row["id"]))
        view["uptime_24h"] = uptime.get(row["id"])
        view["firmware_state"] = firmware_state(_joined_firmware(row), now) if row["tier"] else None
        warranty = warranties.get(row["id"])
        view["warranty_expiry"] = warranty["expiry_date"] if warranty else None
        view["warranty_state"] = lifecycle_state(warranty, today) if warranty else None
        if household_id is not None and row["household_id"] != household_id:
            continue
        if category and row["category"] != category:
            continue
        if status and view["effective_status"] != status:
            continue
        views.append(view)
    return views


# ------------------------------------------------------------- probe ingestion


def probe_targets(conn: sqlite3.Connection, household_id: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id AS device_id, role_mode, ip_address, check_type, check_target FROM devices "
        "WHERE household_id = ? AND archived = 0 AND role_mode != 'manual' "
        "AND (check_type != 'none' OR (role_mode = 'passive' AND ip_address IS NOT NULL)) "
        "ORDER BY id",
        (household_id,),
    ).fetchall()
    targets: list[dict[str, Any]] = []
    for row in rows:
        if row["check_type"] != "none":
            targets.append({
                "device_id": row["device_id"],
                "check_type": row["check_type"],
                "check_target": row["check_target"],
            })
        elif row["role_mode"] == "passive" and probe.is_rfc1918(row["ip_address"]):
            targets.append({
                "device_id": row["device_id"],
                "check_type": "ping",
                "check_target": row["ip_address"],
                "presence_only": True,
            })
    return targets


def _other_mac_fresher_at_ip(
    conn: sqlite3.Connection,
    household_id: int,
    device: Row,
    known_macs: set[str],
    seen_macs_by_ip: Mapping[str, set[str]],
    *,
    probe_host: ProbeHostInfo | None = None,
) -> bool:
    """Whether another MAC holds ``device['ip_address']`` now or was seen there more recently."""
    ip = device["ip_address"]
    if not ip:
        return False
    known = {m.lower() for m in known_macs}
    if probe_host is not None and probe_host.ip_address == ip:
        host_macs = {m.lower() for m in (probe_host.mac_address, probe_host.active_mac) if m}
        if known:
            if not (known & host_macs):
                return True
        elif device["category"] != "computer" or any(
            (owner := device_by_mac(conn, household_id, m)) is not None
            and owner["id"] != device["id"]
            for m in host_macs
        ):
            return True
    ip_macs = {m.lower() for m in seen_macs_by_ip.get(ip, set())}
    dev_freshest = max(
        (t for t in (device["last_seen_at"], device["ip_auto_moved_at"]) if t),
        default=None,
    )
    if not known:
        if ip_macs:
            return any(
                (owner := device_by_mac(conn, household_id, m)) is not None
                and owner["id"] != device["id"]
                for m in ip_macs
            )
        for other in conn.execute(
            "SELECT id, last_seen_at FROM devices "
            "WHERE household_id = ? AND (ip_address = ? OR pending_ip = ?) "
            "AND archived = 0 AND id != ?",
            (household_id, ip, ip, device["id"]),
        ).fetchall():
            if other["last_seen_at"] and (
                not dev_freshest or other["last_seen_at"] >= dev_freshest
            ):
                return True
            if any(
                ident["last_seen_at"]
                and (not dev_freshest or ident["last_seen_at"] >= dev_freshest)
                for ident in device_macs(conn, other["id"])
            ):
                return True
        for ev in conn.execute(
            "SELECT created_at FROM network_events "
            "WHERE household_id = ? AND ip_address = ? AND event_type = 'ip_changed' "
            "AND device_id IS NOT NULL AND device_id != ?",
            (household_id, ip, device["id"]),
        ).fetchall():
            if ev["created_at"] and (not dev_freshest or ev["created_at"] >= dev_freshest):
                return True
        return False
    if ip_macs:
        return not bool(known & ip_macs)
    for row in conn.execute(
        "SELECT mac_address, last_seen_at FROM discovered_devices "
        "WHERE household_id = ? AND ip_address = ? AND state != 'promoted' "
        "AND COALESCE(mac_address, '') != ''",
        (household_id, ip),
    ).fetchall():
        if (
            row["mac_address"].lower() not in known
            and row["last_seen_at"]
            and (not dev_freshest or row["last_seen_at"] >= dev_freshest)
        ):
            return True
    for other in conn.execute(
        "SELECT id, mac_address, last_seen_at FROM devices "
        "WHERE household_id = ? AND (ip_address = ? OR pending_ip = ?) "
        "AND archived = 0 AND id != ?",
        (household_id, ip, ip, device["id"]),
    ).fetchall():
        if (
            other["mac_address"]
            and other["mac_address"].lower() not in known
            and other["last_seen_at"]
            and (not dev_freshest or other["last_seen_at"] >= dev_freshest)
        ):
            return True
        for ident in device_macs(conn, other["id"]):
            if (
                ident["mac_address"].lower() not in known
                and ident["last_seen_at"]
                and (not dev_freshest or ident["last_seen_at"] >= dev_freshest)
            ):
                return True
    for ev in conn.execute(
        "SELECT mac_address, created_at FROM network_events "
        "WHERE household_id = ? AND ip_address = ? "
        "AND event_type IN ('ip_changed', 'joined', 'guest_seen') "
        "AND COALESCE(mac_address, '') != ''",
        (household_id, ip),
    ).fetchall():
        if (
            ev["mac_address"].lower() not in known
            and ev["created_at"]
            and (not dev_freshest or ev["created_at"] >= dev_freshest)
        ):
            return True
    return False


def ingest_report(conn: sqlite3.Connection, household: Row, report: ProbeReport,
                  now: datetime) -> dict[str, int]:  # fmt: skip
    """Record one probe report. Results for devices outside this household are dropped."""
    stamp = iso(now)
    conn.execute(
        "UPDATE households SET last_seen_at = ?, last_probe_version = ? WHERE id = ?",
        (stamp, report.probe_version, household["id"]),
    )
    allowed = {target["device_id"] for target in probe_targets(conn, household["id"])}
    previous = {
        row["id"]: row
        for row in conn.execute(
            "SELECT id, name, category, status, role_mode, ip_address, mac_address, check_type, "
            "check_target, consecutive_failures, last_seen_at, ip_auto_moved_at "
            "FROM devices WHERE household_id = ? AND archived = 0",
            (household["id"],),
        )
    }
    accepted = 0
    answered: set[int] = set()  # reachable in this very report
    answered_at_saved: set[int] = set()  # reachable at the saved IP address in this very report
    failed: set[int] = set()  # asked in this very report, and no answer
    seen_macs_by_ip: dict[str, set[str]] = {}
    for neighbour in report.discovered:
        if neighbour.ip_address and neighbour.mac_address:
            seen_macs_by_ip.setdefault(neighbour.ip_address, set()).add(neighbour.mac_address)
    for result in report.results:
        if result.device_id not in allowed:
            continue
        allowed.discard(result.device_id)  # one result per device per report
        reachable = result.status in ("online", "degraded")
        latency = result.latency_ms if reachable else None
        device = previous[result.device_id]
        # Passive devices without an explicit check are pinged softly for live presence only:
        # a reply refreshes last_seen_at/latency unless a different MAC currently holds the IP;
        # a miss clears latency and stays quiet (never fires outages or blocks IP move tracking).
        if device["role_mode"] == "passive" and device["check_type"] == "none":
            known_macs = {
                m for m in (
                    device["mac_address"],
                    *(one["mac_address"] for one in device_macs(conn, result.device_id)),
                )
                if m
            }
            wrong_mac_at_ip = _other_mac_fresher_at_ip(
                conn, household["id"], device, known_macs, seen_macs_by_ip,
                probe_host=report.probe_host,
            )
            if reachable and not wrong_mac_at_ip:
                _update(
                    conn, "devices", result.device_id,
                    {"last_seen_at": stamp, "latency_ms": latency},
                )
            else:
                _update(conn, "devices", result.device_id, {"latency_ms": None})
            accepted += 1
            continue
        status, failures = settle_status(device, result.status)
        _record_transition(conn, household["id"], device, status, stamp)
        # The raw answer always goes in the history, also while the status is being patient.
        conn.execute(
            "INSERT INTO health_checks (device_id, status, latency_ms, detail, checked_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (result.device_id, result.status, latency, result.detail, stamp),
        )
        conn.execute(
            "UPDATE devices SET status = ?, consecutive_failures = ?, latency_ms = ?, "
            "last_checked_at = ? WHERE id = ?",
            (status, failures, latency, stamp, result.device_id),
        )
        if reachable:  # it is where we think it is, so there is no move to confirm
            answered.add(result.device_id)
            if (device["ip_address"]
                    and probe.target_host(device["check_type"], device["check_target"] or "")
                    == device["ip_address"]):  # fmt: skip
                answered_at_saved.add(result.device_id)
            _update(conn, "devices", result.device_id, {"last_seen_at": stamp, **NO_PENDING_MOVE})
        elif result.status == "offline":
            failed.add(result.device_id)
        if result.installed_version:
            _record_installed_version(conn, result.device_id, result.installed_version)
        accepted += 1
    # A device with no check has no status of its own; only a probe can vouch for its own machine,
    # and only for as long as it reports from there.
    conn.execute("UPDATE devices SET status = 'unknown' WHERE household_id = ? "
                 "AND check_type = 'none' AND status != 'unknown'", (household["id"],))  # fmt: skip
    probe_self = None
    if report.probe_host is not None:  # first, so the neighbours are matched with what it settles
        probe_self = _record_probe_host(
            conn, household, report.probe_host, now, answered, failed, answered_at_saved,
        )
    queued = _record_neighbours(conn, household, report, now, answered, probe_self)
    mac_by_ip, cur_ips, cur_macs = _clear_stale_dns_macs(conn, household, report.discovered,
                                                         probe_self)  # fmt: skip
    if report.dns is not None:  # after the neighbours, so an address leads to who has it now
        ingest_dns_summary(
            conn, household["id"], report.dns, now,
            mac_by_ip=mac_by_ip, current_ips_by_mac=cur_ips, current_macs_by_ip=cur_macs,
            probe_self=probe_self,
        )  # fmt: skip
    else:
        snap = conn.execute(
            "SELECT reported_at FROM dns_snapshots WHERE household_id = ?", (household["id"],)
        ).fetchone()
        if snap and (now - parse_ts(snap["reported_at"])) > DNS_FORGOTTEN_AFTER:
            conn.execute("DELETE FROM dns_device_stats WHERE household_id = ?", (household["id"],))
        else:
            relink_dns(conn, household["id"], current_ips_by_mac=cur_ips,
                       current_macs_by_ip=cur_macs, probe_self=probe_self)  # fmt: skip
    if report.command_results:
        record_command_results(conn, household["id"], report.command_results, now)
    prune_health_checks(conn, now)
    prune_network_events(conn, now)
    return {"accepted": accepted, "rejected": len(report.results) - accepted, "queued": queued}


_MACOS_PREFIX_RE = re.compile(r"^macos\s+(?=\d)", re.IGNORECASE)


def _record_installed_version(conn: sqlite3.Connection, device_id: int,
                              version: str) -> None:  # fmt: skip
    """The probe read the version a device runs. A device with no firmware record starts a
    tracked one (status unknown: nothing to compare with yet). A changed version is compared
    with the latest known one; with no latest known, only the installed version changes, so
    an update status is never made up. This is a reading of the device, not a check of the
    vendor and not Naveen's word, so neither date moves.

    ``macOS 27.2.1`` is stored as ``27.2.1``, and a Mac with no endoflife.date product yet
    gets ``macos``, so its latest version can be looked up."""
    number = _MACOS_PREFIX_RE.sub("", version)
    product = "macos" if number != version else None
    row = conn.execute(
        "SELECT current_version, latest_version, eol_product FROM firmware_records "
        "WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if row is None:
        _insert(conn, "firmware_records", {"device_id": device_id, "tier": "tracked",
                                           "current_version": number, "eol_product": product,
                                           "update_status": "unknown"})  # fmt: skip
        return
    values: dict[str, Any] = {}
    if product and not row["eol_product"]:
        values["eol_product"] = product
    if row["current_version"] != number:
        values["current_version"] = number
        if row["latest_version"]:  # versions that cannot be compared are honestly unknown
            values["update_status"] = compare_versions(number, row["latest_version"]) or "unknown"
        if _plain_version(row["current_version"]) != _plain_version(number):
            values.update(NO_VENDOR_EOL)
    if values:
        _update(conn, "firmware_records", device_id, values, key="device_id")


def settle_status(device: Row, answer: str) -> tuple[str, int]:
    """The status to store after one check answer, and how many checks in a row were missed.

    An always-on device is offline only at the OFFLINE_AFTER-th miss in a row; until then it
    keeps the status it had, so a blip never raises an alarm. Any answer, ``online`` or
    ``degraded`` (slow, but it answered), starts the count again. ``unknown`` (the check could
    not run) shows as it is and leaves the count alone: it is neither a miss nor an answer.
    Other devices never alert, so their answer is stored as it is."""
    failures = device["consecutive_failures"]
    if device["role_mode"] != "always_on" or answer in ("online", "degraded"):
        return answer, 0
    if answer != "offline":
        return answer, failures
    failures += 1
    return "offline" if failures >= OFFLINE_AFTER else device["status"], failures


def _record_transition(conn: sqlite3.Connection, household_id: int, device: Row, status: str,
                       stamp: str) -> None:  # fmt: skip
    """History for always-on devices that go down or come back, by the settled status (so an
    outage is OFFLINE_AFTER missed checks, not one). Coming up from unknown is not news, nor
    is an outage already reported that a check which could not run (unknown) interrupted."""
    if device["role_mode"] != "always_on":
        return
    if (status == "offline" and device["status"] != "offline"
            and device["consecutive_failures"] < OFFLINE_AFTER):  # fmt: skip
        event, summary = "offline", f"{device['name']} went offline."
    elif device["status"] == "offline" and status in ("online", "degraded"):
        event, summary = "online", f"{device['name']} is back online."
    else:
        return
    record_event(conn, household_id, event, summary, stamp, device_id=device["id"],
                 mac_address=device["mac_address"], ip_address=device["ip_address"])  # fmt: skip


def _active_at_ip(conn: sqlite3.Connection, household_id: int, ip: str,
                  besides: int) -> sqlite3.Row | None:  # fmt: skip
    return conn.execute(
        "SELECT id, name FROM devices WHERE household_id = ? AND ip_address = ? AND archived = 0 "
        "AND id != ? ORDER BY id LIMIT 1",
        (household_id, ip, besides),
    ).fetchone()


def _undo_summary(name: str, ip: str) -> str:
    return f"Reverted {name} back to {ip}"


def _undone(conn: sqlite3.Connection, device: Row, new_ip: str) -> bool:
    """Whether a move to ``new_ip`` was undone since the device was last edited. Undo records
    the address it turned down, so the next two reports do not simply follow it again."""
    return conn.execute(
        "SELECT 1 FROM network_events WHERE device_id = ? AND event_type = 'ip_changed' "
        "AND ip_address = ? AND created_at >= ? AND summary = ? LIMIT 1",
        (device["id"], new_ip, device["updated_at"],
         _undo_summary(device["name"], device["ip_address"])),
    ).fetchone() is not None  # fmt: skip


def _track_address(conn: sqlite3.Connection, household_id: int, device: Row,
                   sighted: Mapping[str, tuple[str, set[str]]], answered: bool,
                   stamp: str) -> None:  # fmt: skip
    """Compare where a tracked device's MACs were seen in one report with its saved address.
    ``sighted`` holds, per MAC, the best sighting's address and every address it was seen at;
    ``answered`` says whether the device's own check reached it in the same report.

    One sighting is not proof of a move (a stale or spoofed ARP entry looks the same), so an
    address is followed only when FOLLOW_AFTER reports name the same one (see
    ``_followable_ip``), and the move can be undone. Whatever does not qualify is only noted.
    A device with no address yet gets its first one filled in; its check is never touched."""
    main = device["mac_address"]
    mac = main if main in sighted else min(sighted)
    saved, seen_ip = device["ip_address"], sighted[mac][0]
    if not saved:
        _update(conn, "devices", device["id"], {"ip_address": seen_ip})
        return
    if any(saved in addresses for _, addresses in sighted.values()):  # still there
        if device["pending_ip"]:
            _update(conn, "devices", device["id"], NO_PENDING_MOVE)
        return
    follow = None if answered else _followable_ip(conn, household_id, device, sighted)
    if follow is None:
        # A second connection next to one that just answered is normal, not news.
        if mac == main or not answered:
            _note_new_ip(conn, household_id, device, mac, seen_ip, stamp)
        return
    mac, new_ip = follow
    count = device["pending_ip_count"] + 1 if device["pending_ip"] == new_ip else 1
    if count < FOLLOW_AFTER:
        _update(conn, "devices", device["id"], {"pending_ip": new_ip, "pending_ip_count": count})
        return
    _move_address(conn, household_id, device, mac, new_ip, stamp,
                  f"auto-followed after {FOLLOW_AFTER} reports")  # fmt: skip


def _move_address(conn: sqlite3.Connection, household_id: int, device: Row, mac: str | None,
                  new_ip: str, stamp: str, why: str) -> bool:  # fmt: skip
    """Give a device its new address, take its check along, and keep what an Undo would restore.
    Whether the check pointed at the old address, and so now asks somewhere else."""
    saved, old_target = device["ip_address"], device["check_target"]
    target = rewrite_check_target(device["check_type"], old_target, saved, new_ip)
    values = {**NO_PENDING_MOVE, "ip_address": new_ip, "check_target": target,
              "previous_ip": saved, "previous_check_target": old_target,
              "ip_auto_moved_at": stamp, "updated_at": stamp}  # fmt: skip
    if target != old_target:  # the misses were at the old address; the status waits for a check
        values["consecutive_failures"] = 0
    _update(conn, "devices", device["id"], values)
    record_event(conn, household_id, "ip_changed",
                 f"{device['name']} moved from {saved} to {new_ip} ({why})", stamp,
                 device_id=device["id"], mac_address=mac, ip_address=new_ip)  # fmt: skip
    return target != old_target


class ProbeSelf(NamedTuple):
    """The tracked device a report came from, while that machine shows the network a MAC address
    that is not its own (Private Wi-Fi Address): where it is and which MAC it shows there. True for
    this one report and never stored, because such a MAC changes."""

    device_id: int
    ip_address: str
    active_mac: str


_PROBE_NAME_RE = re.compile(r"\bprobe\b", re.IGNORECASE)  # whole word: not "unprobed"


def _probe_device(
    conn: sqlite3.Connection,
    household_id: int,
    host: ProbeHostInfo,
    answered_at_saved: set[int],
) -> sqlite3.Row | None:
    """The tracked computer that is the machine the probe runs on: the one with its MAC address;
    else the only one saved at its address without a MAC; else (when no active device holds the
    probe's address) the only one without a MAC that is called a probe and did not just answer at
    its saved address. One known by another MAC is another machine. None when that leaves any
    doubt."""
    if host.mac_address:
        owner = device_by_mac(conn, household_id, host.mac_address)
        if owner:
            return owner if owner["category"] == "computer" else None
    without_mac = conn.execute(
        "SELECT * FROM devices WHERE household_id = ? AND archived = 0 AND category = 'computer' "
        "AND COALESCE(mac_address, '') = '' "
        "AND id NOT IN (SELECT device_id FROM device_identities)",
        (household_id,),
    ).fetchall()
    here = [one for one in without_mac if one["ip_address"] == host.ip_address]
    if len(here) == 1:
        return here[0]
    if _active_at_ip(conn, household_id, host.ip_address, 0) is not None:
        return None
    named = [
        one for one in without_mac
        if _PROBE_NAME_RE.search(one["name"]) and one["id"] not in answered_at_saved
    ]
    return named[0] if len(named) == 1 else None


def _mac_on_record(conn: sqlite3.Connection, household_id: int, mac: str) -> bool:
    """Whether any device in this home, archived ones included, has this MAC address."""
    return conn.execute(
        "SELECT 1 FROM devices WHERE household_id = :home "
        "AND REPLACE(LOWER(TRIM(mac_address)), '-', ':') = :mac "  # old data is not tidied
        "UNION ALL SELECT 1 FROM device_identities "
        "WHERE household_id = :home AND mac_address = :mac LIMIT 1",
        {"home": household_id, "mac": mac},
    ).fetchone() is not None  # fmt: skip


def _record_probe_host(conn: sqlite3.Connection, household: Row, host: ProbeHostInfo,
                       now: datetime, answered: set[int], failed: set[int],
                       answered_at_saved: set[int] | None = None) -> ProbeSelf | None:  # fmt: skip
    """The probe said which machine it runs on. That machine is up, whatever its saved address
    says: a report just came from it. So its tracked device is seen now, learns its MAC address if
    it had none, moves to the address the probe has and leaves the device gate. ``answered`` and
    ``failed``: devices whose own check did, or did not, get an answer in this report.

    Not moved: a device that just answered at its saved address, one whose move here was undone,
    one saved by an address outside the home network (Tailscale, say), and any device to an address
    another one holds. A MAC on record for another device, an archived one too, is not taken: it
    waits at the gate, where Naveen decides.

    A web or port check watches a service, and a machine that is up does not vouch for it. One
    that failed keeps its answer, and one that now asks a new address is unknown until it has.

    Returns how to recognise the machine in the rest of the report when it hides its own MAC."""
    home, stamp = household["id"], iso(now)
    subnet = household["subnet_cidr"]
    if subnet and ipaddress.ip_address(host.ip_address) not in ipaddress.ip_network(
            subnet, strict=False):  # fmt: skip
        return None
    at_saved = answered if answered_at_saved is None else answered_at_saved
    device = _probe_device(conn, home, host, at_saved)
    if device is None or device["role_mode"] == "manual":
        return None
    device_id, saved = device["id"], device["ip_address"]
    mac = host.mac_address if oui.is_factory_mac(host.mac_address) else None
    if mac and mac not in {device["mac_address"], *(
            one["mac_address"] for one in device_macs(conn, device_id))}:  # fmt: skip
        if _mac_on_record(conn, home, mac):
            mac = None
        else:
            _learn_mac(conn, device, mac, now, first_seen_at=stamp, last_seen_at=stamp)
    other = _active_at_ip(conn, home, host.ip_address, device_id)
    check_moved = False
    if not saved and not other:
        _update(conn, "devices", device_id, {"ip_address": host.ip_address})
    elif (saved != host.ip_address and device_id not in at_saved and not other
          and probe.is_rfc1918(saved) and not _undone(conn, device, host.ip_address)):  # fmt: skip
        check_moved = _move_address(conn, home, device, mac, host.ip_address, stamp,
                                    "the probe on it reported its new address")  # fmt: skip
    if device["check_type"] in ("tcp", "http"):
        if check_moved:
            _update(conn, "devices", device_id, {**UNCHECKED, "last_seen_at": stamp})
        elif device_id not in failed:
            _update(conn, "devices", device_id, {"last_seen_at": stamp})
    elif device_id not in answered:
        _record_transition(conn, home, get_row(conn, "devices", device_id), "online", stamp)
        _update(conn, "devices", device_id,
                {"status": "online", "consecutive_failures": 0, "last_seen_at": stamp})  # fmt: skip
    # Its own waiting row: by its MAC, by the MAC it shows at this address, a stale rotated
    # private MAC at its own IP with its own hostname (when the probe has a factory MAC and no
    # other device holds that IP), or a row without a MAC that has its address and its name.
    has_factory_mac = bool(
        mac
        or oui.is_factory_mac(device["mac_address"])
        or any(oui.is_factory_mac(one["mac_address"]) for one in device_macs(conn, device_id))
    )
    for row in conn.execute(
        "SELECT id, mac_address, hostname FROM discovered_devices "
        "WHERE household_id = :home AND state = 'pending' AND (mac_address = :mac "
        "OR ip_address = :ip)",
        {"home": home, "mac": mac, "ip": host.ip_address},
    ).fetchall():
        row_mac = row["mac_address"]
        exact_mac = bool(row_mac and (row_mac == mac or row_mac == host.active_mac))
        same_hostname = bool(
            host.hostname and host.hostname.lower() == (row["hostname"] or "").lower()
        )
        stale_private_self = bool(
            not other and has_factory_mac and same_hostname
            and row_mac and oui.is_randomized_mac(row_mac)
        )
        by_name = bool(not other and not row_mac and same_hostname)
        if exact_mac or stale_private_self or by_name:
            _update(conn, "discovered_devices", row["id"],
                    {"state": "promoted", "promoted_device_id": device_id})  # fmt: skip
            if exact_mac or by_name:
                _move_discovered_dns_cases(conn, home, row["id"], device_id)
    return ProbeSelf(device_id, host.ip_address, host.active_mac) if host.active_mac else None


def _followable_ip(
    conn: sqlite3.Connection,
    household_id: int,
    device: Row,
    sighted: Mapping[str, tuple[str, set[str]]],
) -> tuple[str, str] | None:
    """The MAC and new address this report vouches for, or None. It takes a maker-given MAC (a
    phone's randomised one, or a multicast one, proves nothing) seen at exactly one private LAN
    address that no other active device here has and that was not undone before. Both ends must
    be LAN addresses: a device saved by, say, its Tailscale address did not move by DHCP.
    Manual devices keep what was typed in. The main MAC is asked first."""
    if device["role_mode"] == "manual" or not probe.is_rfc1918(device["ip_address"]):
        return None
    for mac in sorted(sighted, key=lambda mac: (mac != device["mac_address"], mac)):
        addresses = [ip for ip in sighted[mac][1] if probe.is_rfc1918(ip)]
        if len(addresses) != 1 or not oui.is_factory_mac(mac):
            continue
        [new_ip] = addresses
        if not (_active_at_ip(conn, household_id, new_ip, device["id"])
                or _undone(conn, device, new_ip)):  # fmt: skip
            return mac, new_ip
    return None


def undo_ip_move(conn: sqlite3.Connection, device_id: int, now: datetime) -> None:
    """Put back the address and check a device had before it was followed to a new address.
    That address is not followed again until the device is next edited."""
    device = get_row(conn, "devices", device_id)
    back, target = device["previous_ip"], device["previous_check_target"]
    if device["archived"] or not back or not device["ip_auto_moved_at"]:
        raise Rejected("There is no automatic address change to undo.")
    other = _active_at_ip(conn, device["household_id"], back, device_id)
    if other:
        raise Conflict(f"{back} is now the address of {other['name']}, so it cannot be put back.")
    values = {**NO_IP_MOVE, "ip_address": back, "check_target": target, "updated_at": iso(now)}
    if target != device["check_target"]:
        values.update(UNCHECKED)
    _update(conn, "devices", device_id, values)
    record_event(conn, device["household_id"], "ip_changed", _undo_summary(device["name"], back),
                 iso(now), device_id=device_id, mac_address=device["mac_address"],
                 ip_address=device["ip_address"])  # fmt: skip


def _note_new_ip(conn: sqlite3.Connection, household_id: int, device: Row, mac: str,
                 new_ip: str, stamp: str) -> None:  # fmt: skip
    """A tracked device showed up at another address in a way that is not followed: the saved
    address and check are left alone and the history says where it was seen, once per address
    until the device is next edited (the probe reports every minute)."""
    already = conn.execute(
        "SELECT 1 FROM network_events WHERE household_id = ? AND created_at >= ? "
        "AND device_id = ? AND event_type = 'ip_changed' AND ip_address = ? LIMIT 1",
        (household_id, device["updated_at"], device["id"], new_ip),
    ).fetchone()
    if already:
        return
    summary = (f"{device['name']} was seen at {new_ip}, not its saved address "
               f"{device['ip_address']}. Nothing was changed; if it really moved, update it in "
               "Edit.")  # fmt: skip
    record_event(conn, household_id, "ip_changed", summary, stamp, device_id=device["id"],
                 mac_address=mac, ip_address=new_ip)  # fmt: skip


def _best_sighting(sightings: list[ProbeNeighbour], known_ip: str | None) -> ProbeNeighbour:
    """The sighting to go by when one report lists a MAC at several addresses: the address on
    record if it is among them, else the one that says most about the device."""
    return max(sightings, key=lambda seen: (
        seen.ip_address == known_ip,
        sum(map(bool, (seen.hostname, seen.vendor_hint, seen.service_hints, seen.mdns_hints,
                       seen.ssdp_hints, seen.tls_hints)))))  # fmt: skip


def _seen_services(stored: str | None, sightings: Iterable[ProbeNeighbour]) -> str | None:
    """The stored service labels plus the ones in these sightings of one device. Telnet alone
    can leave again: a warning must end once it is fixed. It goes when the device itself showed
    that port 23 is closed and no sighting says it is open."""
    sightings = list(sightings)
    if (any(seen.telnet_closed for seen in sightings)
            and not any(has_telnet_open(seen.service_hints) for seen in sightings)):  # fmt: skip
        stored = ", ".join(x for x in _service_labels(stored) if x != probe.TELNET)
    for seen in sightings:
        stored = merge_service_hints(stored, seen.service_hints)
    return stored or None


def _seen_mdns(stored: str | None, sightings: Iterable[ProbeNeighbour]) -> str | None:
    for seen in sightings:
        stored = probe.merge_mdns_hints(stored, seen.mdns_hints)
    return stored


def _seen_ssdp(stored: str | None, sightings: Iterable[ProbeNeighbour]) -> str | None:
    for seen in sightings:
        stored = probe.merge_ssdp_hints(stored, seen.ssdp_hints)
    return stored


def _seen_tls(stored: str | None, sightings: Iterable[ProbeNeighbour]) -> str | None:
    for seen in sightings:  # a renewed certificate replaces the old one
        stored = oui.pick_hint(stored, seen.tls_hints)
    return stored


def _save_evidence(conn: sqlite3.Connection, device_id: int,
                   evidence: Mapping[str, str | None],
                   serials: Iterable[str] | None = None) -> None:  # fmt: skip
    """Write what is new about a tracked device, and work out whether it now has a better name.
    ``updated_at`` stays: nobody edited it."""
    device = get_row(conn, "devices", device_id)
    news = {key: value for key, value in evidence.items() if value != device[key]}
    if news:
        _update(conn, "devices", device_id, news)
    refresh_proposal(conn, device_id, serials)


def _evidence_of(found: Row) -> dict[str, str | None]:
    """What a waiting device told us, under the names a tracked device keeps it by."""
    return {**{key: found[key] for key in NO_EVIDENCE if key != "banner_hints"},
            "banner_hints": oui.banner_part(found["vendor_hint"])}  # fmt: skip


def _add_evidence(conn: sqlite3.Connection, device_id: int, found: Row) -> None:
    """What a waiting device told us joins what its tracked device already knows. A blank adds
    nothing and never wipes anything out."""
    device, fresh = get_row(conn, "devices", device_id), _evidence_of(found)
    _save_evidence(conn, device_id, {
        "service_hints": merge_service_hints(device["service_hints"], fresh["service_hints"]),
        "mdns_hints": probe.merge_mdns_hints(device["mdns_hints"], fresh["mdns_hints"]),
        "ssdp_hints": probe.merge_ssdp_hints(device["ssdp_hints"], fresh["ssdp_hints"]),
        "tls_hints": oui.pick_hint(device["tls_hints"], fresh["tls_hints"]),
        "banner_hints": oui.pick_hint(device["banner_hints"], fresh["banner_hints"]),
    })  # fmt: skip


def _learn_evidence(conn: sqlite3.Connection, device_id: int, sightings: list[ProbeNeighbour],
                    serials: Iterable[str]) -> None:  # fmt: skip
    """The same for sightings of a tracked device in one report, one per MAC it was seen by."""
    device = get_row(conn, "devices", device_id)
    banner = device["banner_hints"]
    for seen in sightings:
        banner = oui.pick_hint(banner, oui.banner_part(seen.vendor_hint))
    _save_evidence(conn, device_id, {
        "service_hints": _seen_services(device["service_hints"], sightings),
        "mdns_hints": _seen_mdns(device["mdns_hints"], sightings),
        "ssdp_hints": _seen_ssdp(device["ssdp_hints"], sightings),
        "tls_hints": _seen_tls(device["tls_hints"], sightings),
        "banner_hints": banner,
    }, serials)  # fmt: skip


# ------------------------------------------------- a better name for a tracked device


def _stored(text: str | None) -> Any:
    """JSON this module wrote into a column earlier; None when there is none."""
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def refresh_proposal(conn: sqlite3.Connection, device_id: int,
                     serials: Iterable[str] | None = None) -> None:  # fmt: skip
    """Work out again what a tracked device could better be called. Rules over text already in
    the database, no network and no model, so it is safe within a probe report. The same clues
    give the same suggestion, which is then left alone, and one that was turned down stays
    away. ``updated_at`` stays: nobody edited the device."""
    device = get_row(conn, "devices", device_id)
    proposal = None
    if not device["archived"]:
        proposal = device_deduce.propose_enrichment(
            device, macs=[row["mac_address"] for row in device_macs(conn, device_id)],
            serials=known_serials(conn) if serials is None else serials)  # fmt: skip
    if proposal and proposal["hash"] == device["enrichment_dismissed_hash"]:
        proposal = None
    if proposal != _stored(device["enrichment_proposal"]):
        _update(conn, "devices", device_id,
                {"enrichment_proposal": json.dumps(proposal) if proposal else None})  # fmt: skip


def enrichment_views(device: Row) -> dict[str, Any]:
    """The suggestion waiting for a device and what an Undo would bring back, for its owner."""
    previous = _stored(device["enrichment_previous"])
    return {
        "enrichment_proposal": _stored(device["enrichment_proposal"]),
        "enrichment_previous": previous
        and {key: previous[key] for key in (*device_deduce.ENRICHED, "applied_at")},
    }


def _waiting_proposal(device: Row) -> dict[str, Any]:
    proposal = _stored(device["enrichment_proposal"])
    if not proposal or device["archived"]:
        raise Rejected("There is no suggestion waiting for this device.")
    return proposal


# Kept when a suggestion is applied. The check comes along for the record, but no suggestion
# changes it, so an Undo leaves it alone: the device may have moved to a new address since.
_BEFORE_ENRICHMENT = (*device_deduce.ENRICHED, "check_type", "check_target")


def apply_enrichment(conn: sqlite3.Connection, device_id: int, now: datetime,
                     expected_hash: str | None = None) -> None:  # fmt: skip
    """Give a device the suggested name, vendor, model and category, and remember the old ones.
    ``expected_hash`` is the suggestion Naveen was looking at: refused when a newer one took
    its place."""
    device = get_row(conn, "devices", device_id)
    proposal = _waiting_proposal(device)
    if expected_hash and expected_hash != proposal["hash"]:
        raise Conflict("The suggestion changed while you were looking at it. Check the new one.")
    before = {key: device[key] for key in _BEFORE_ENRICHMENT}
    _update(conn, "devices", device_id, {
        **{key: proposal[key] for key in device_deduce.ENRICHED},
        "enrichment_previous": json.dumps({**before, "hash": proposal["hash"],
                                           "applied_at": iso(now)}),
        "enrichment_proposal": None, "updated_at": iso(now),
    })  # fmt: skip
    label = models.CATEGORIES[proposal["category"]][0]
    changed = (f"{device['name']} is now {proposal['name']} ({label})"
               if proposal["name"] != device["name"] else f"{device['name']} is now a {label}")
    _record_enrichment(conn, device, f"Suggestion applied: {changed}.", now)


def undo_enrichment(conn: sqlite3.Connection, device_id: int, now: datetime) -> None:
    """Put back what a suggestion replaced. The same suggestion is not made again."""
    device = get_row(conn, "devices", device_id)
    previous = _stored(device["enrichment_previous"])
    if not previous or device["archived"]:
        raise Rejected("There is no applied suggestion to undo.")
    _update(conn, "devices", device_id, {
        **{key: previous[key] for key in device_deduce.ENRICHED},
        "enrichment_previous": None, "enrichment_dismissed_hash": previous["hash"],
        "updated_at": iso(now),
    })  # fmt: skip
    refresh_proposal(conn, device_id)
    _record_enrichment(conn, device, f"Suggestion undone: {device['name']} is "
                       f"{previous['name']} again.", now)  # fmt: skip


def dismiss_enrichment(conn: sqlite3.Connection, device_id: int) -> None:
    """Turn a suggestion down. It comes back only when the device says something new."""
    proposal = _waiting_proposal(get_row(conn, "devices", device_id))
    _update(conn, "devices", device_id, {"enrichment_dismissed_hash": proposal["hash"],
                                         "enrichment_proposal": None})  # fmt: skip


def _record_enrichment(conn: sqlite3.Connection, device: Row, summary: str,
                       now: datetime) -> None:  # fmt: skip
    relink_dns(conn, device["household_id"])  # a better name can answer a DNS clue
    record_event(conn, device["household_id"], "approved", summary, iso(now),
                 device_id=device["id"], mac_address=device["mac_address"],
                 ip_address=device["ip_address"])  # fmt: skip


def _record_neighbours(conn: sqlite3.Connection, household: Row, report: ProbeReport,
                       now: datetime, answered: set[int],
                       probe_self: ProbeSelf | None = None) -> int:  # fmt: skip
    """LAN neighbours seen by the probe. A tracked device, known by any of its MACs, with no
    check of its own gets its last-seen refreshed (a device with a check is only "seen" when
    that check answers); anything else waits in the discovered queue until Naveen promotes,
    links or ignores it. ``answered``: devices whose own check answered in this report.

    An ARP table can list a MAC at its live address and at a stale one, so all sightings of one
    MAC in a report are weighed together: a stale one alone never looks like news.

    ``probe_self``: the probe's own machine behind a private MAC. It is recognised by that MAC in
    this report, and the MAC is not saved."""
    stamp = iso(now)
    network = (
        ipaddress.ip_network(household["subnet_cidr"], strict=False)
        if household["subnet_cidr"] else None
    )  # fmt: skip
    tracked = [
        dict(row)
        for row in conn.execute(
            # Newest first, so when two devices share a MAC or an IP the oldest one wins
            # below, the same device promote_discovered picks.
            "SELECT id, name, role_mode, ip_address, mac_address, vendor, check_type, "
            "check_target, pending_ip, pending_ip_count, updated_at "
            "FROM devices WHERE household_id = ? AND archived = 0 ORDER BY id DESC",
            (household["id"],),
        )
    ]
    by_id = {d["id"]: d for d in tracked}
    by_mac = {d["mac_address"]: d for d in tracked if d["mac_address"]}
    by_mac |= {
        row["mac_address"]: by_id[row["device_id"]]
        for row in conn.execute(
            "SELECT device_id, mac_address FROM device_identities WHERE household_id = ?",
            (household["id"],),
        )
        if row["device_id"] in by_id
    }  # an archived device's MACs match nothing: it shows up at the gate again
    has_mac = {d["id"] for d in tracked if d["mac_address"]} | {d["id"] for d in by_mac.values()}
    by_ip = {d["ip_address"]: d for d in tracked if d["ip_address"] and d["id"] not in has_mac}
    if probe_self:  # a MAC somebody was given by hand stays theirs
        by_mac.setdefault(probe_self.active_mac, by_id[probe_self.device_id])
    sightings: dict[str, list[ProbeNeighbour]] = {}
    for seen in report.discovered:
        if network is not None and ipaddress.ip_address(seen.ip_address) not in network:
            continue
        # Devices known only by address stay apart, even behind one Wi-Fi extender's MAC.
        by_address = seen.mac_address not in by_mac and seen.ip_address in by_ip
        key = seen.ip_address if by_address else seen.mac_address or seen.ip_address
        sightings.setdefault(key, []).append(seen)
    located: dict[int, dict[str, tuple[str, set[str]]]] = {}  # device -> MAC -> where it was
    said: dict[int, list[ProbeNeighbour]] = {}  # device -> what it told us, a sighting per MAC
    queued = 0
    for group in sightings.values():
        mac = group[0].mac_address
        private = oui.is_randomized_mac(mac)
        vendor = oui.lookup_vendor(mac)
        device = by_mac.get(mac) if mac else None
        seen = _best_sighting(group, device["ip_address"] if device else None)
        own_mac = device is not None  # matched by its own MAC: the only proof of identity
        if own_mac:
            located.setdefault(device["id"], {})[mac] = (
                seen.ip_address, {s.ip_address for s in group})  # fmt: skip
            said.setdefault(device["id"], []).append(seen)
            conn.execute(
                "UPDATE device_identities SET last_seen_at = ? "
                "WHERE device_id = ? AND mac_address = ?",
                (stamp, device["id"], mac),
            )
            if mac == device["mac_address"]:  # a plug-in Ethernet adapter's maker is not its own
                _fill_vendor(conn, device, vendor)
        # A device known only by IP is recognised by IP, but learns nothing from the sighting:
        # the MAC seen there may be a new DHCP lease, a phone's randomised address or a Wi-Fi
        # extender answering for its clients. Approve & track is what binds a MAC.
        device = device or by_ip.get(seen.ip_address)
        if device:
            device_id = device["id"]
            conn.execute(
                "UPDATE devices SET last_seen_at = ? WHERE id = ? AND check_type = 'none'",
                (stamp, device_id),
            )
            # Queued earlier, then added by hand: it is tracked now, so its pending row leaves
            # the queue. Matched by its own MAC, that MAC's row goes. Matched only by IP (#10),
            # only a row with no MAC at that IP goes: a row with a MAC may be a stranger that
            # a DHCP reshuffle moved onto this address, and only Approve & track binds a MAC.
            # Ignored rows stay ignored.
            if own_mac:
                moved = conn.execute(
                    "SELECT id FROM discovered_devices "
                    "WHERE household_id = ? AND state = 'pending' AND mac_address = ?",
                    (household["id"], seen.mac_address),
                ).fetchall()
                conn.execute(
                    "UPDATE discovered_devices SET state = 'promoted', promoted_device_id = ? "
                    "WHERE household_id = ? AND state = 'pending' AND mac_address = ?",
                    (device_id, household["id"], seen.mac_address),
                )
            else:
                moved = conn.execute(
                    "SELECT id FROM discovered_devices "
                    "WHERE household_id = ? AND state = 'pending' "
                    "AND (mac_address IS NULL OR mac_address = '') AND ip_address = ?",
                    (household["id"], seen.ip_address),
                ).fetchall()
                conn.execute(
                    "UPDATE discovered_devices SET state = 'promoted', promoted_device_id = ? "
                    "WHERE household_id = ? AND state = 'pending' "
                    "AND (mac_address IS NULL OR mac_address = '') AND ip_address = ?",
                    (device_id, household["id"], seen.ip_address),
                )
            for row in moved:
                _move_discovered_dns_cases(conn, household["id"], row["id"], device_id)
            continue
        if seen.mac_address:
            existing = conn.execute(
                "SELECT * FROM discovered_devices WHERE household_id = ? AND mac_address = ?",
                (household["id"], seen.mac_address),
            ).fetchone()
        else:
            existing = conn.execute(
                "SELECT * FROM discovered_devices WHERE household_id = ? "
                "AND mac_address IS NULL AND ip_address = ?",
                (household["id"], seen.ip_address),
            ).fetchone()
        seen = _best_sighting(group, existing["ip_address"] if existing else None)
        # Old probes send no hint, so the hub always adds the vendor from the MAC itself.
        hints = {s.ip_address: oui.RANDOMISED_HINT if private
                 else oui.compose_hint(vendor, s.vendor_hint) for s in group}  # fmt: skip
        names = [s.hostname for s in group if s.hostname]
        services_seen = _seen_services(existing["service_hints"] if existing else None, group)
        told = {
            "service_hints": services_seen,
            "mdns_hints": _seen_mdns(existing["mdns_hints"] if existing else None, group),
            "ssdp_hints": _seen_ssdp(existing["ssdp_hints"] if existing else None, group),
            "tls_hints": _seen_tls(existing["tls_hints"] if existing else None, group),
        }
        if existing:  # keeps its state: an ignored device stays ignored
            last = parse_ts(existing["last_seen_at"])
            if existing["state"] == "guest" and last and now - last > GUEST_RETURN_GAP:
                name = seen.hostname or existing["hostname"] or "Guest device"
                record_event(
                    conn, household["id"], "guest_seen",
                    f"Guest back on the network: {name} ({seen.ip_address}), "
                    f"last seen {ago(last, now)}.",
                    stamp, mac_address=seen.mac_address, ip_address=seen.ip_address,
                    hostname=seen.hostname or existing["hostname"],
                )  # fmt: skip
            # What is stored stays as long as any sighting still says the same.
            stored_name, stored_hint = existing["hostname"], existing["vendor_hint"]
            if stored_name not in names:
                stored_name = seen.hostname or stored_name or next(iter(names), None)
            if not stored_hint or stored_hint not in hints.values():
                stored_hint = (oui.pick_hint(stored_hint, hints[seen.ip_address])
                               or next(filter(None, hints.values()), None))  # fmt: skip
            kept = {"hostname": stored_name, "vendor_hint": stored_hint, **told}
            reopen: dict[str, Any] = {}
            if (
                existing["state"] == "promoted"
                and seen.mac_address
                and oui.is_randomized_mac(seen.mac_address)
                and seen.ip_address != existing["ip_address"]
                and (probe_self is None or seen.ip_address != probe_self.ip_address)
            ):
                reopen = {"state": "pending", "promoted_device_id": None}
                queued += 1
            _update(
                conn, "discovered_devices", existing["id"],
                {"last_seen_at": stamp, "ip_address": seen.ip_address, **kept, **reopen},
            )
            # Only a service not seen before is news: a missed port check is not.
            known = set(_service_labels(existing["service_hints"]))
            changed = not known.issuperset(_service_labels(kept["service_hints"])) or any(
                kept[key] != existing[key] for key in FINGERPRINT if key != "service_hints")
            if existing["deduced_source"] is None or changed:
                # A first guess for a row from before v3, or a fresh one because the device
                # told us something new. A model's answer is kept until then; after that it
                # is the built-in guess again until the model is asked once more.
                guess = guess_for(seen.mac_address, kept)
                _update(conn, "discovered_devices", existing["id"], deduction_fields(guess, now))
            continue
        clues = {"hostname": seen.hostname, "vendor_hint": hints[seen.ip_address], **told}
        _insert(conn, "discovered_devices", {
            "household_id": household["id"], "ip_address": seen.ip_address,
            "mac_address": seen.mac_address, **clues,
            "first_seen_at": stamp, "last_seen_at": stamp,
            **deduction_fields(guess_for(seen.mac_address, clues), now),
        })  # fmt: skip
        record_event(
            conn, household["id"], "joined",
            f"New device joined: {seen.hostname or 'unnamed device'} ({seen.ip_address})"
            + (", randomised MAC (likely a phone or tablet)." if private else "."),
            stamp, mac_address=seen.mac_address, ip_address=seen.ip_address,
            hostname=seen.hostname,
        )  # fmt: skip
        queued += 1
    serials = known_serials(conn) if said else []
    for device_id, sightings_of_it in said.items():
        _learn_evidence(conn, device_id, sightings_of_it, serials)
    # Only now, with every MAC of a device in hand: one of them still at the saved address
    # means the device has not moved, whatever the others say.
    for device_id, sighted in located.items():
        _track_address(conn, household["id"], by_id[device_id], sighted,
                       device_id in answered, stamp)  # fmt: skip
    return queued


# What a waiting device has told us about itself. A guess stands until one of these changes.
FINGERPRINT = ("hostname", "vendor_hint", "service_hints", "mdns_hints", "ssdp_hints",
               "tls_hints")  # fmt: skip
MODEL_SOURCES = ("gemma4", "llm")  # deduced_source of an answer from the local model


def _service_labels(hints: str | None) -> list[str]:
    return [label.strip() for label in (hints or "").split(",") if label.strip()]


def has_telnet_open(hints: str | None) -> bool:
    """Whether a device answered on port 23: a login that travels the network unencrypted."""
    return probe.TELNET in _service_labels(hints)


def merge_service_hints(stored: str | None, fresh: str | None) -> str | None:
    """Every service label ever seen on a device, each once, in the probe's port order
    (then any label this version does not know, oldest first). The port check is short, so a
    service missing from one round has not gone away. Whole labels only, up to the limit."""
    labels = dict.fromkeys(_service_labels(stored) + _service_labels(fresh))
    known = dict.fromkeys(label for _, label in probe.SERVICE_PORTS)
    text = ""
    for label in [*(k for k in known if k in labels), *(x for x in labels if x not in known)]:
        joined = f"{text}, {label}" if text else label
        if len(joined) > probe.SERVICE_HINTS_MAX:
            break
        text = joined
    return text or None


def guess_for(mac_address: str | None, clues: Mapping[str, Any]) -> dict[str, Any]:
    """The built-in guess for a waiting device from its MAC and FINGERPRINT clues, with what it
    could be (``candidate_matches``) when they say next to nothing."""
    clues = {key: clues[key] for key in FINGERPRINT}
    return device_deduce.deduce_heuristic(mac_address=mac_address, **clues) | {
        "candidate_matches": device_deduce.candidate_matches(
            {"mac_address": mac_address, **clues})}  # fmt: skip


def candidates_of(row: Mapping[str, Any]) -> list[str]:
    """The possible matches stored for a waiting device; for a row from before v7, which has
    none stored yet, the built-in ones."""
    stored = _stored(row["candidate_matches"])
    return stored if isinstance(stored, list) else device_deduce.candidate_matches(row)


def deduction_fields(guess: Mapping[str, Any], now: datetime | None) -> dict[str, Any]:
    """The columns for a guess (built-in or the model's). ``now`` None: shown, not stored, so
    it has no time."""
    return {
        "deduced_label": guess["label"], "deduced_category": guess["category"],
        "deduced_action": guess["action"], "deduced_confidence": guess["confidence"],
        "deduced_reason": guess["reason"], "deduced_source": guess["source"],
        "deduced_at": iso(now) if now else None,
        "candidate_matches": json.dumps(guess["candidate_matches"]),
    }  # fmt: skip


def save_deduction(conn: sqlite3.Connection, discovered_id: int, guess: Mapping[str, Any],
                   now: datetime, *, expected: Mapping[str, Any]) -> bool:  # fmt: skip
    """Store a guess made from ``expected`` (the row as it was read), but only if the device
    has told us nothing new since: a slow model must not overwrite a fresher sighting. True
    when it was stored. A model's answer also settles the row for the automatic queue: this
    evidence is answered for, and earlier failures are forgotten. When the model names no
    possible matches, the built-in ones stand."""
    fields = deduction_fields(
        {"candidate_matches": device_deduce.candidate_matches(expected), **guess}, now)
    if guess["source"] in MODEL_SOURCES:
        fields |= {"deduced_evidence_hash": device_deduce.evidence_hash(expected),
                   "deduce_failures": 0, "deduce_retry_after": None}  # fmt: skip
    assignments = ", ".join(f"{column} = ?" for column in fields)
    unchanged = " AND ".join(f"{column} IS ?" for column in FINGERPRINT)
    cursor = conn.execute(
        f"UPDATE discovered_devices SET {assignments} WHERE id = ? AND {unchanged}",
        (*fields.values(), discovered_id, *(expected[key] for key in FINGERPRINT)),
    )
    return cursor.rowcount == 1


def save_fallback(conn: sqlite3.Connection, row: Mapping[str, Any], now: datetime) -> str | None:
    """The model was asked about ``row`` and gave no usable answer: store the built-in guess,
    unless a model's answer is there by now (from before, or from another click meanwhile),
    which is worth more and stays. The source of the guess that is stored afterwards, or None
    when the device told us something new meanwhile."""
    current = conn.execute("SELECT deduced_source FROM discovered_devices WHERE id = ?",
                           (row["id"],)).fetchone()  # fmt: skip
    if current and current["deduced_source"] in MODEL_SOURCES:
        return current["deduced_source"]
    guess = guess_for(row["mac_address"], row)
    return guess["source"] if save_deduction(conn, row["id"], guess, now, expected=row) else None


def pending_for_deduction(conn: sqlite3.Connection,
                          limit: int | None = 10) -> list[sqlite3.Row]:  # fmt: skip
    """Waiting devices the model has not answered for yet, most recently seen first (all of
    them when ``limit`` is None)."""
    return conn.execute(
        "SELECT * FROM discovered_devices WHERE state = 'pending' "
        "AND (deduced_source IS NULL OR deduced_source = 'heuristic') "
        "ORDER BY last_seen_at DESC, id DESC LIMIT ?",
        (-1 if limit is None else limit,),
    ).fetchall()


# How long the automatic queue leaves a device alone after its 1st, 2nd, ... failure in a row,
# so a model server that sleeps or is switched off is not asked over and over.
DEDUCE_BACKOFF = (timedelta(minutes=2), timedelta(minutes=10), timedelta(minutes=30),
                  timedelta(hours=2), timedelta(hours=6))  # fmt: skip


def deduce_queue(conn: sqlite3.Connection, now: datetime, limit: int) -> list[sqlite3.Row]:
    """Waiting devices to ask the model about by itself: those it has not answered for, or
    whose evidence changed since, that are not resting after a failure. Untroubled devices
    first, then the most recently seen."""
    due = conn.execute(
        "SELECT * FROM discovered_devices WHERE state = 'pending' "
        "AND (deduce_retry_after IS NULL OR deduce_retry_after <= ?) "
        "ORDER BY deduce_failures, last_seen_at DESC, id DESC",
        (iso(now),),
    )
    wanted = (row for row in due if row["deduced_source"] not in MODEL_SOURCES
              or row["deduced_evidence_hash"] != device_deduce.evidence_hash(row))  # fmt: skip
    return list(islice(wanted, limit))


def note_deduce_failure(conn: sqlite3.Connection, discovered_id: int, now: datetime) -> None:
    """The model gave no usable answer: let the device rest, longer each time. The guess it
    has stays."""
    failures = get_row(conn, "discovered_devices", discovered_id)["deduce_failures"] + 1
    rest = DEDUCE_BACKOFF[min(failures, len(DEDUCE_BACKOFF)) - 1]
    _update(conn, "discovered_devices", discovered_id,
            {"deduce_failures": failures, "deduce_retry_after": iso(now + rest)})  # fmt: skip


def forget_deduce_failures(conn: sqlite3.Connection) -> None:
    """Another model or server is in use now: failures of the one before say nothing about it."""
    conn.execute("UPDATE discovered_devices SET deduce_failures = 0, deduce_retry_after = NULL "
                 "WHERE deduce_failures > 0 OR deduce_retry_after IS NOT NULL")  # fmt: skip


def _fill_vendor(conn: sqlite3.Connection, device: dict[str, Any], vendor: str | None) -> None:
    """A device matched by its own MAC gets a blank vendor filled from that MAC's known
    prefix. Never overwrites what is there."""
    if vendor and not device["vendor"]:
        conn.execute(
            "UPDATE devices SET vendor = ? WHERE id = ? AND (vendor IS NULL OR vendor = '')",
            (vendor, device["id"]),
        )
        device["vendor"] = vendor


def promote_discovered(conn: sqlite3.Connection, discovered_id: int, now: datetime, *,
                       name: str | None = None, category: str | None = None) -> int:  # fmt: skip
    """Turn a queued neighbour into a tracked device (passive, no check, until edited), with
    its vendor from the MAC prefix, a cautious category guess and what it told the probe about
    itself. ``name`` and ``category`` are Naveen's own word and beat any guess. Linking to a
    device that is already tracked changes nothing about that device beyond learning its MAC
    and those details."""
    found = get_row(conn, "discovered_devices", discovered_id)
    if found["state"] == "promoted" and found["promoted_device_id"]:
        return found["promoted_device_id"]
    seen = {"first_seen_at": found["first_seen_at"], "last_seen_at": found["last_seen_at"]}
    tracked = found["mac_address"] and device_by_mac(
        conn, found["household_id"], found["mac_address"]
    )
    if not tracked and found["ip_address"]:
        # Added by hand with only an IP address: the same device, known by IP instead of MAC.
        tracked = conn.execute(
            "SELECT * FROM devices WHERE household_id = ? AND ip_address = ? AND archived = 0 "
            "AND (mac_address IS NULL OR mac_address = '') "
            "AND id NOT IN (SELECT device_id FROM device_identities) ORDER BY id LIMIT 1",
            (found["household_id"], found["ip_address"]),
        ).fetchone()
        if tracked and found["mac_address"]:
            # No active device here has this MAC (checked above), so the device learns it and
            # later sightings match by MAC even if its IP changes.
            _learn_mac(conn, tracked, found["mac_address"], now, **seen)
    if tracked:  # already added by hand: link to that device instead of making a twin
        _add_evidence(conn, tracked["id"], found)
        _update(conn, "discovered_devices", discovered_id,
                {"state": "promoted", "promoted_device_id": tracked["id"]})  # fmt: skip
        _move_discovered_dns_cases(conn, found["household_id"], discovered_id, tracked["id"])
        relink_dns(conn, found["household_id"])
        return tracked["id"]
    vendor = oui.lookup_vendor(found["mac_address"])
    # The device's own name first, then the guess shown in the gate (unless it was only a
    # low-confidence one), then its address.
    guessed = found["deduced_label"] if found["deduced_confidence"] in ("high", "medium") else None
    category = category or found["deduced_category"]
    if category not in models.CATEGORIES:
        category = oui.suggest_category(vendor, found["hostname"], found["vendor_hint"])
    device_id = _insert(conn, "devices", {
        "household_id": found["household_id"],
        "name": name or found["hostname"] or guessed
        or f"Device {found['ip_address'] or found['mac_address']}",
        "vendor": vendor,
        "category": category,
        "role_mode": "passive", "check_type": "none",
        "ip_address": found["ip_address"], "mac_address": found["mac_address"],
        "last_seen_at": found["last_seen_at"], "created_at": iso(now), "updated_at": iso(now),
        **_evidence_of(found),
    })  # fmt: skip
    if found["mac_address"]:
        bind_mac(conn, found["household_id"], device_id, found["mac_address"], now, **seen)
    refresh_proposal(conn, device_id)
    _update(conn, "discovered_devices", discovered_id,
            {"state": "promoted", "promoted_device_id": device_id})  # fmt: skip
    _move_discovered_dns_cases(conn, found["household_id"], discovered_id, device_id)
    relink_dns(conn, found["household_id"])
    return device_id


def ignore_discovered(conn: sqlite3.Connection, discovered_id: int) -> None:
    found = get_row(conn, "discovered_devices", discovered_id)
    if found["state"] == "pending":
        _update(conn, "discovered_devices", discovered_id, {"state": "ignored"})


def confirm_match(conn: sqlite3.Connection, discovered_id: int, data: ConfirmMatchIn,
                  now: datetime) -> int:  # fmt: skip
    """Naveen says which of its possible matches a waiting device is: it is tracked under that
    name. Returns the device id."""
    found = get_row(conn, "discovered_devices", discovered_id)
    if found["state"] == "promoted":
        raise Rejected("This device is already tracked.")
    device_id = promote_discovered(
        conn, discovered_id, now, name=data.label,
        category=data.category or device_deduce.category_for(data.label))  # fmt: skip
    name = get_row(conn, "devices", device_id)["name"]
    record_event(
        conn, found["household_id"], "approved", f"Confirmed and now tracked: {name}.", iso(now),
        device_id=device_id, mac_address=found["mac_address"], ip_address=found["ip_address"],
        hostname=found["hostname"],
    )  # fmt: skip
    return device_id


_ACTION_STATES = {"guest": "guest", "quarantine": "quarantined", "ignore": "ignored"}


def act_on_discovered(conn: sqlite3.Connection, discovered_id: int, action: str,
                      now: datetime) -> int | None:  # fmt: skip
    """The device gate. ``promote`` tracks it (returns the device id); ``guest`` marks a known
    visitor (its returns are logged); ``quarantine`` flags it as suspicious (Home Pulse cannot
    block anything; the router has to); ``ignore`` stops suggesting it. A device already
    tracked stays tracked."""
    found = get_row(conn, "discovered_devices", discovered_id)
    label = found["hostname"] or found["ip_address"] or found["mac_address"] or "device"
    if action == "promote":
        device_id = promote_discovered(conn, discovered_id, now)
        if found["state"] != "promoted":
            name = get_row(conn, "devices", device_id)["name"]
            record_event(
                conn, found["household_id"], "approved", f"Approved and now tracked: {name}.",
                iso(now), device_id=device_id, mac_address=found["mac_address"],
                ip_address=found["ip_address"], hostname=found["hostname"],
            )  # fmt: skip
        return device_id
    if action not in _ACTION_STATES:
        raise Rejected("Unknown action.")
    if found["state"] == "promoted":
        raise Rejected("This device is already tracked. Archive it from its panel instead.")
    state = _ACTION_STATES[action]
    if found["state"] == state:
        return None
    _update(conn, "discovered_devices", discovered_id, {"state": state})
    relink_dns(conn, found["household_id"])
    if state == "quarantined":
        record_event(
            conn, found["household_id"], "quarantined",
            f"Flagged as suspicious: {label} ({found['mac_address'] or found['ip_address']}).",
            iso(now), mac_address=found["mac_address"], ip_address=found["ip_address"],
            hostname=found["hostname"],
        )  # fmt: skip
    return None


# -------------------------------------------------------------------- firmware


# "Vendor support ended" was said of one installed version; it does not follow to another.
NO_VENDOR_EOL = {"vendor_eol": 0, "eol_date": None}
_YEARS = range(1990, 2101)  # a version that starts with one of these is a date
_HUGE_BUILD = 10_000  # a build number, not the first part of a version such as 27.2.1
_LABEL = r"(?:version|ver|v)?[\s.]*"  # may stand in front of a version without changing it
_LABEL_RE = re.compile(rf"^(?:macos\s+)?{_LABEL}(?=\d)")
_NAMED_RE = re.compile(rf"(.*?)[\s_-]{_LABEL}(?=\d+\.\d)")  # "r7000-v" of "r7000-v1.0.11"
_DASHED_DATE_RE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)")
_NUMBERS_RE = re.compile(
    r"(\d+(?:\.\d+)*)(?:[\s._-]*(alpha|beta|rc)(?![^\W\d_])[\s._-]*(\d*))?")
_STAGES = ("alpha", "beta", "rc", None)  # oldest first; None is the release itself
_BUILD_WORDS = {"build", "rel", "update"}


class _Version(NamedTuple):
    name: str  # a model or product in front, "r7000"; blank for a plain version
    numbers: tuple[int, ...]
    stage: tuple[int, int]  # how far a prerelease is, highest for the release itself
    build_words: tuple[str, ...]
    build: tuple[int, ...]


def _plain_version(version: str | None) -> str:
    """A version without what does not change its meaning: case, spaces around it, a leading
    ``v``, ``ver`` or ``macOS``."""
    return _LABEL_RE.sub("", (version or "").strip().lower())


def _read_version(version: str) -> _Version | None:
    """The parts of a version, or None when it is not clearly one: only numbers and dots, a
    prerelease (``-rc1``) and a build (``Build 20240101``, ``-72806 Update 3``) are understood.
    A build date reads the same however it is written: ``20240615`` is ``2024.6.15``."""
    text, name = _DASHED_DATE_RE.sub(r"\1.\2.\3", _plain_version(version)), ""
    if not re.match(r"\d+\.\d", text) and (named := _NAMED_RE.match(text)):
        name, text = named[1], text[named.end():]  # also a model such as 2600AC
    found = _NUMBERS_RE.match(text)
    if not found:
        return None
    rest = text[found.end():]
    words = tuple(re.findall(r"[^\W\d_]+", rest))
    if not _BUILD_WORDS.issuperset(words) or re.search(r"[^\w\s.:()+-]", rest):
        return None
    numbers = found[1].split(".")
    first = numbers[0]
    if len(first) == 8 and int(first[:4]) in _YEARS:
        month, day = int(first[4:6]), int(first[6:])
        if 1 <= month <= 12 and 1 <= day <= 31:
            numbers[:1] = [first[:4], first[4:6], first[6:]]
    return _Version(name, tuple(int(n) for n in numbers),
                    (_STAGES.index(found[2]), int(found[3] or 0)),
                    words, tuple(int(n) for n in re.findall(r"\d+", rest)))  # fmt: skip


def _comparable(one: tuple[int, ...], other: tuple[int, ...]) -> bool:
    """Whether two versions are written in the same scheme. A date (2024.6.15) or a lone build
    number (208681) says nothing about a version such as 1.3.0, however large it is."""
    if (one[0] in _YEARS) != (other[0] in _YEARS):
        return False
    lone_builds = len(one) == 1 and len(other) == 1
    return lone_builds or (one[0] >= _HUGE_BUILD) == (other[0] >= _HUGE_BUILD)


def _in_order(one: tuple[int, ...], other: tuple[int, ...]) -> int:
    """Below 0 when ``one`` is older, 0 when they are equal. 1.2 and 1.2.0 are the same."""
    width = max(len(one), len(other))
    padded = [key + (0,) * (width - len(key)) for key in (one, other)]
    return (padded[0] > padded[1]) - (padded[0] < padded[1])


def compare_versions(current: str | None, latest: str | None) -> str | None:
    """up_to_date / update_available when both versions are known, clearly versions, of the
    same named model (or of none) and written in the same scheme; otherwise None: we cannot
    tell, and saying so beats a false "up to date"."""
    if not current or not latest:
        return None
    if _plain_version(current) == _plain_version(latest):
        return "up_to_date"
    one, other = _read_version(current), _read_version(latest)
    if not one or not other or one.name != other.name:
        return None
    if not _comparable(one.numbers, other.numbers):
        return None
    order = _in_order(one.numbers, other.numbers) or _in_order(one.stage, other.stage)
    if not order and other.build:  # the same release: its build decides, when both name one
        if one.build_words != other.build_words or not one.build:
            return None
        if not _comparable(one.build, other.build):
            return None
        order = _in_order(one.build, other.build)
    return "update_available" if order < 0 else "up_to_date"


def eol_text(eol_date: str | None) -> str:
    return f"Security support ended {eol_date}" if eol_date else "Security support has ended"


def firmware_state(record: Row, now: datetime) -> str:
    """What to show and alert on, most serious first.

    - The vendor stopped supporting the installed release: ``vendor_eol``, whatever else is
      known.
    - A known newer version: ``update_available``. A stored answer about two versions that
      cannot be compared (older builds gave one) does not count.
    - Nothing installed is known and Naveen never verified it: ``unknown``, also when the
      latest version or a source is known; there is nothing to compare. The same for a
      version the probe found on its own that has nothing to check it against yet. Scheduled
      check-ins (tier ``checkin``) are a reminder, so they do fall due.
    - ``check_due`` when neither Naveen's word nor a source check that found this very version
      to be the latest is recent enough.
    - Otherwise the stored answer (up to date, or honestly unknown)."""
    if record["vendor_eol"]:
        return "vendor_eol"
    status, verified = record["update_status"], parse_ts(record["last_verified_at"])
    current, latest = record["current_version"], record["latest_version"]
    compared = compare_versions(current, latest)
    if current and latest and compared is None and status != "check_due":
        status = "unknown"
    if status == "update_available":
        return "update_available"
    if record["tier"] != "checkin" and verified is None:
        checkable = latest or record["release_url"] or record["eol_product"]
        if not current or (record["tier"] == "tracked" and status == "unknown" and not checkable):
            return "unknown"
    checked = parse_ts(record["last_checked_at"]) if compared == "up_to_date" else None
    vouched = max((moment for moment in (verified, checked) if moment), default=None)
    interval = timedelta(days=record["check_interval_days"])
    if status == "check_due" or vouched is None or now - vouched > interval:
        return "check_due"
    return status


def save_firmware(conn: sqlite3.Connection, device_id: int, data: FirmwareIn) -> None:
    get_row(conn, "devices", device_id)
    previous = conn.execute(
        "SELECT * FROM firmware_records WHERE device_id = ?", (device_id,)
    ).fetchone()
    compared = compare_versions(data.current_version, data.latest_version)
    both_known = data.current_version and data.latest_version
    if compared:
        status = compared
    elif previous and previous["update_status"] != "update_available" and not both_known:
        status = previous["update_status"]
    else:
        status = "unknown"
    values: dict[str, Any] = {**data.model_dump(), "update_status": status}
    if previous is None:
        _insert(conn, "firmware_records", {"device_id": device_id, **values})
        return
    other_product = data.eol_product != previous["eol_product"]
    if other_product or (_plain_version(previous["current_version"])
                         != _plain_version(data.current_version)):  # fmt: skip
        values.update(NO_VENDOR_EOL)
    if other_product or data.latest_version != previous["latest_version"]:
        values["last_checked_at"] = None  # no source has vouched for what is typed here now
    _update(conn, "firmware_records", device_id, values, key="device_id")


def verify_firmware(conn: sqlite3.Connection, device_id: int, now: datetime) -> None:
    """Naveen confirms: I checked, this device runs the latest firmware. The only thing that
    moves ``last_verified_at``."""
    get_row(conn, "devices", device_id)
    record = conn.execute(
        "SELECT current_version, latest_version FROM firmware_records WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if record is None:
        _insert(conn, "firmware_records", {
            "device_id": device_id, "tier": "checkin", "update_status": "up_to_date",
            "last_verified_at": iso(now),
        })  # fmt: skip
        return
    values: dict[str, Any] = {"update_status": "up_to_date", "last_verified_at": iso(now)}
    if record["latest_version"]:
        values["current_version"] = record["latest_version"]
        if _plain_version(record["current_version"]) != _plain_version(record["latest_version"]):
            values.update(NO_VENDOR_EOL)
    _update(conn, "firmware_records", device_id, values, key="device_id")


def fetch_eol_cycles(product: str) -> list[dict[str, Any]]:
    """Release cycles for a product from endoflife.date (public, read-only, on demand)."""
    response = httpx.get(f"https://endoflife.date/api/{product}.json", timeout=10)
    response.raise_for_status()
    cycles = response.json()
    if not isinstance(cycles, list):
        raise ValueError("unexpected endoflife.date response")
    return cycles


def _installed_line(cycles: list[dict[str, Any]], version: str | None) -> dict[str, Any] | None:
    """The release line a version belongs to: 27.2.1 is on "27", 10.15.7 on "10.15" rather
    than "10". None when the version is not known or its line is not listed."""
    names = {str(cycle.get("cycle") or "").strip(): cycle for cycle in reversed(cycles)}
    parts = _MACOS_PREFIX_RE.sub("", (version or "").strip()).split(".")
    for length in range(len(parts), 0, -1):
        name = ".".join(parts[:length])
        if name and name in names:
            return names[name]
    return None


def _support_ended(cycle: dict[str, Any], today: date) -> tuple[bool, str | None]:
    """Whether endoflife.date says a release line is past its end of life, and the day when it
    names one. Anything it does not say is not claimed."""
    ended = cycle.get("eol")
    if ended is True:
        return True, None
    try:
        day = date.fromisoformat(ended) if isinstance(ended, str) else None
    except ValueError:
        day = None
    return (True, day.isoformat()) if day and day <= today else (False, None)


def apply_eol_cycles(conn: sqlite3.Connection, device_id: int, cycles: list[dict[str, Any]],
                     now: datetime) -> str:  # fmt: skip
    """Store what endoflife.date says: the latest version, and whether the vendor still
    supports the installed release line. Returns a notice code for the UI.

    The latest version is the newest on the installed line while that line is supported, else
    the newest of all. Support is judged by the installed line. When the line is not listed, or
    the installed version is not known, only the end of the newest line proves the product is
    no longer supported, and never for a version newer than anything listed."""
    record = get_row(conn, "firmware_records", device_id, key="device_id")
    cycles = [cycle for cycle in cycles if isinstance(cycle, dict)]
    released = [cycle for cycle in cycles if cycle.get("latest")]
    if not released:
        return "eol_empty"
    today = today_local(now)
    current = record["current_version"]
    line = _installed_line(cycles, current)
    supported = line is not None and (
        line.get("eol") is False
        or (isinstance(line.get("eol"), str) and not _support_ended(line, today)[0])
    )
    chosen = line if supported and line.get("latest") else released[0]
    latest = str(chosen["latest"])[:120]
    compared = compare_versions(current, latest)
    if line is None and current and compared != "update_available":
        ended, ended_on = False, None
    else:
        ended, ended_on = _support_ended(line or released[0], today)
    values: dict[str, Any] = {"latest_version": latest, "last_checked_at": iso(now),
                              "vendor_eol": int(ended), "eol_date": ended_on}  # fmt: skip
    if current:  # versions that cannot be compared are honestly unknown
        values["update_status"] = compared or "unknown"
    _update(conn, "firmware_records", device_id, values, key="device_id")
    if ended:
        return "eol_ended"
    return {"up_to_date": "eol_current", "update_available": "eol_update"}.get(
        compared or "", "eol_latest_only"
    )


NOTES_MAX_CHARS = 4000  # the firmware form's limit, so a synced record can still be edited
SYNC_LOG_MAX_CHARS = 1000  # dated sync lines kept at the top of the notes, newest first
SYNC_SUMMARY_MAX_CHARS = 240
_SYNC_LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \[[^\]\n]{1,60}\]: ")


def _one_line(text: str | None) -> str:
    return " ".join(_CONTROL_RE.sub(" ", text or "").split())


def _merge_sync_note(notes: str | None, line: str) -> str:
    """Notes with ``line`` added on top. Lines Naveen wrote are kept as they are; dated sync
    lines are newest first, one per day and source, at most SYNC_LOG_MAX_CHARS together, and
    the oldest go first when the whole would pass the form's limit."""
    tag = line[: line.index("]: ") + 3]
    lines = (notes or "").split("\n")
    manual = "\n".join(text for text in lines if not _SYNC_LINE_RE.match(text)).strip("\n")
    synced, used = [], 0
    for text in [line] + [t for t in lines if _SYNC_LINE_RE.match(t) and not t.startswith(tag)]:
        if used + len(text) + 1 > SYNC_LOG_MAX_CHARS:
            break
        synced.append(text)
        used += len(text) + 1
    while synced and len("\n".join(synced)) + (len(manual) + 1 if manual else 0) > NOTES_MAX_CHARS:
        synced.pop()
    return "\n".join(synced + ([manual] if manual else []))


def apply_firmware_sync(conn: sqlite3.Connection, device_id: int, data: FirmwareSyncIn,
                        now: datetime) -> str:  # fmt: skip
    """Store what a check of the official vendor page found. Returns a notice code.

    With a latest version: it is saved (with the release page, if given) and compared with
    the installed one; when they cannot be compared the status is honestly unknown. Without
    one: nothing known is overwritten; a summary, if given, is noted on an existing record. A
    dated line goes on top of the notes, keeping Naveen's own notes.

    ``last_checked_at`` moves only when the source named a version: a page that said nothing
    must not keep an old "up to date" looking fresh. ``last_verified_at`` never moves here."""
    get_row(conn, "devices", device_id)
    row = conn.execute("SELECT * FROM firmware_records WHERE device_id = ?",
                       (device_id,)).fetchone()  # fmt: skip
    day = today_local(now).isoformat()
    source = (data.source or "sync").replace("[", "(").replace("]", ")")
    if data.latest_version is None:
        if row is None or not data.summary:
            return "sync_checked_no_version"
        line = f"{day} [{source}]: {_one_line(data.summary)[:SYNC_SUMMARY_MAX_CHARS]}"
        _update(conn, "firmware_records", device_id,
                {"notes": _merge_sync_note(row["notes"], line)}, key="device_id")  # fmt: skip
        return "sync_checked_no_version"
    summary = _one_line(data.summary)[:SYNC_SUMMARY_MAX_CHARS] or (
        f"Latest version {data.latest_version}."
    )
    if not data.verified:
        summary += " (unverified)"
    values: dict[str, Any] = {
        "latest_version": data.latest_version,
        "notes": _merge_sync_note(row["notes"] if row else None, f"{day} [{source}]: {summary}"),
    }
    if data.release_url:
        values["release_url"] = data.release_url
    current = row["current_version"] if row else None
    compared = compare_versions(current, data.latest_version)
    values.update(update_status=compared or "unknown", last_checked_at=iso(now))
    if row is None:
        _insert(conn, "firmware_records", {"device_id": device_id, "tier": "tracked", **values})
    else:
        _update(conn, "firmware_records", device_id, values, key="device_id")
    return {"up_to_date": "sync_current", "update_available": "sync_updated"}.get(
        compared or "", "sync_latest_only"
    )


# ------------------------------------------------------------------- lifecycle


def lifecycle_state(item: Row, today: date) -> str:
    """closed, no_date, overdue, expiring (within 30 days) or ok."""
    if item["status"] != "active":
        return "closed"
    if not item["expiry_date"]:
        return "no_date"
    days = (date.fromisoformat(item["expiry_date"]) - today).days
    if days < 0:
        return "overdue"
    return "expiring" if days <= EXPIRY_WINDOW_DAYS else "ok"


def save_lifecycle(conn: sqlite3.Connection, data: LifecycleIn, now: datetime,
                   item_id: int | None = None) -> int:  # fmt: skip
    values = data.model_dump()
    if data.device_id is not None:  # an item on a device lives in that device's household
        values["household_id"] = get_row(conn, "devices", data.device_id)["household_id"]
    else:
        get_row(conn, "households", data.household_id)
    for key in ("purchase_date", "expiry_date"):
        values[key] = values[key].isoformat() if values[key] else None
    values.update(auto_renews=int(data.auto_renews), updated_at=iso(now))
    if item_id is None:
        return _insert(conn, "lifecycle_items", {**values, "created_at": iso(now)})
    _update(conn, "lifecycle_items", item_id, values)
    return item_id


def _add_months(day: date, months: int) -> date:
    index = day.year * 12 + day.month - 1 + months
    year, month = divmod(index, 12)
    return date(year, month + 1, min(day.day, calendar.monthrange(year, month + 1)[1]))


def _term_months(first_day: date, next_first_day: date) -> int:
    """Length of a term in whole months, to the nearest month (never less than one)."""
    guess = (next_first_day.year - first_day.year) * 12 + next_first_day.month - first_day.month
    return max(1, min(
        (guess - 1, guess, guess + 1),
        key=lambda months: abs((_add_months(first_day, months) - next_first_day).days),
    ))  # fmt: skip


def renew_lifecycle(conn: sqlite3.Connection, item_id: int, now: datetime) -> int:
    """Close the current term as renewed and open the next one of the same length (one year
    when the length is not known). The expiry date is the last day of a term, so the next
    term starts the day after it and ends the day before the following one would start:
    1 Apr to 31 Mar renews to 1 Apr to 31 Mar. Returns the new item's id."""
    item = get_row(conn, "lifecycle_items", item_id)
    if item["status"] != "active":
        return item_id
    today = today_local(now)
    day = timedelta(days=1)
    start = date.fromisoformat(item["expiry_date"]) + day if item["expiry_date"] else today
    months = 12
    if item["purchase_date"] and item["expiry_date"]:
        months = _term_months(date.fromisoformat(item["purchase_date"]), start)
    expiry = _add_months(start, months) - day
    if expiry <= today:  # it lapsed for longer than one term; start the new term today
        start, expiry = today, _add_months(today, months) - day
    _update(conn, "lifecycle_items", item_id, {"status": "renewed", "updated_at": iso(now)})
    successor = {key: item[key] for key in item.keys() if key != "id"}  # noqa: SIM118
    successor.update(purchase_date=start.isoformat(), expiry_date=expiry.isoformat(),
                     status="active", created_at=iso(now), updated_at=iso(now))  # fmt: skip
    return _insert(conn, "lifecycle_items", successor)


def expire_lifecycle(conn: sqlite3.Connection, item_id: int, now: datetime) -> None:
    """Acknowledge that a term ran out and was not renewed."""
    item = get_row(conn, "lifecycle_items", item_id)
    if lifecycle_state(item, today_local(now)) == "overdue":
        _update(conn, "lifecycle_items", item_id, {"status": "expired", "updated_at": iso(now)})


def lifecycle_views(conn: sqlite3.Connection, now: datetime, *, household_id: int | None = None,
                    device_id: int | None = None) -> list[dict[str, Any]]:  # fmt: skip
    today = today_local(now)
    rows = conn.execute(
        """
        SELECT l.*, h.name AS household_name, d.name AS device_name
        FROM lifecycle_items l
        JOIN households h ON h.id = l.household_id
        LEFT JOIN devices d ON d.id = l.device_id
        WHERE (? IS NULL OR l.household_id = ?) AND (? IS NULL OR l.device_id = ?)
        ORDER BY l.expiry_date IS NULL, l.expiry_date, l.title
        """,
        (household_id, household_id, device_id, device_id),
    ).fetchall()
    views = []
    for row in rows:
        view = dict(row)
        view["state"] = lifecycle_state(row, today)
        view["days_left"] = (
            (date.fromisoformat(row["expiry_date"]) - today).days if row["expiry_date"] else None
        )
        views.append(view)
    return views


def annual_spend(items: Iterable[Row], today: date) -> dict[str, float]:
    """Money due on active items in the next 12 months (overdue ones included), per currency."""
    horizon = (today + timedelta(days=365)).isoformat()
    totals: dict[str, float] = {}
    for item in items:
        due = item["expiry_date"]
        if item["status"] == "active" and item["renewal_cost"] and due and due <= horizon:
            totals[item["currency"]] = totals.get(item["currency"], 0.0) + item["renewal_cost"]
    return totals


# ----------------------------------------------------------------- attachments


def clean_filename(name: str | None) -> str:
    """Display name only (the file on disk gets a UUID). Drops any path and control bytes."""
    base = re.split(r"[/\\]", name or "")[-1]
    return _UNSAFE_NAME_RE.sub("", base).strip()[:200] or "file"


def attachment_path(uploads_dir: Path, stored_filename: str) -> Path:
    """Resolve a stored file and prove it sits directly inside the uploads folder."""
    if not _STORED_NAME_RE.match(stored_filename):
        raise NotFound("attachment file")
    root = uploads_dir.resolve()
    path = (root / stored_filename).resolve()
    if path.parent != root or not path.is_relative_to(root):
        raise NotFound("attachment file")
    return path


def store_attachment(conn: sqlite3.Connection, uploads_dir: Path, source: BinaryIO, *,
                     household_id: int | None, device_id: int | None,
                     lifecycle_item_id: int | None, kind: str, original_filename: str | None,
                     content_type: str | None, now: datetime,
                     max_bytes: int = MAX_ATTACHMENT_BYTES,
                     action_case_id: int | None = None) -> int:  # fmt: skip
    """Stream an upload to ``uploads_dir`` under a UUID name, enforcing the size limit while
    writing. The owning household comes from the linked device or item when there is one. A file
    for an action case belongs to the case's home, and to its device unless another is given."""
    case = None
    if action_case_id is not None:
        case = get_row(conn, "action_cases", action_case_id)
        if household_id not in (None, case["household_id"]):
            raise NotFound("action case in this household")
        household_id = case["household_id"]
        device_id = case["device_id"] if device_id is None else device_id
    if device_id is not None:
        household_id = get_row(conn, "devices", device_id)["household_id"]
    if lifecycle_item_id is not None:
        item = get_row(conn, "lifecycle_items", lifecycle_item_id)
        if device_id is not None and item["household_id"] != household_id:
            raise NotFound("lifecycle item in this household")
        household_id = item["household_id"]
    if household_id is None:
        raise NotFound("household")
    if case is not None and case["household_id"] != household_id:
        raise NotFound("action case in this household")
    get_row(conn, "households", household_id)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    stored = uuid.uuid4().hex
    path = attachment_path(uploads_dir, stored)
    size = 0
    try:
        with path.open("xb") as out:
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise AttachmentTooLarge(f"The file is larger than {max_bytes // 1024} KB.")
                out.write(chunk)
        if size == 0:
            raise Rejected("The file is empty.")
        name = clean_filename(original_filename)
        attachment_id = _insert(conn, "attachments", {
            "household_id": household_id, "device_id": device_id,
            "lifecycle_item_id": lifecycle_item_id, "action_case_id": action_case_id,
            "kind": kind, "original_filename": name, "stored_filename": stored,
            "content_type": (content_type or "application/octet-stream")[:120],
            "size_bytes": size, "uploaded_at": iso(now),
        })  # fmt: skip
        if action_case_id is not None:
            label = models.ATTACHMENT_KINDS[kind][0]
            log_case_event(conn, action_case_id, "attachment_added", f"{label}: {name}", now)
        return attachment_id
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def delete_attachment(conn: sqlite3.Connection, uploads_dir: Path, attachment_id: int) -> Row:
    row = get_row(conn, "attachments", attachment_id)
    conn.execute("DELETE FROM attachments WHERE id = ?", (attachment_id,))
    attachment_path(uploads_dir, row["stored_filename"]).unlink(missing_ok=True)
    return row


def list_attachments(conn: sqlite3.Connection, *, device_id: int | None = None,
                     action_case_id: int | None = None,
                     for_lifecycle: bool = False) -> list[sqlite3.Row]:  # fmt: skip
    where = "lifecycle_item_id IS NOT NULL" if for_lifecycle else "1 = 1"
    return conn.execute(
        "SELECT * FROM attachments WHERE (? IS NULL OR device_id = ?) "
        f"AND (? IS NULL OR action_case_id = ?) AND {where} ORDER BY uploaded_at DESC, id DESC",
        (device_id, device_id, action_case_id, action_case_id),
    ).fetchall()


def attachment_view(row: Row) -> dict[str, Any]:
    """A file as its owner's page sees it. Its name on disk stays in the hub."""
    keys = ("id", "household_id", "device_id", "lifecycle_item_id", "action_case_id", "kind",
            "original_filename", "content_type", "size_bytes", "uploaded_at")  # fmt: skip
    return {**{key: row[key] for key in keys}, "url": f"/attachments/{row['id']}/download"}


# ---------------------------------------------------------- DNS traffic (AdGuard)

DNS_STALE_AFTER = timedelta(minutes=20)  # the probe sends a summary every 5 minutes
DNS_FORGOTTEN_AFTER = timedelta(hours=24)  # by then "the last 24 hours" are not those any more
NIGHT_HOURS = range(1, 5)  # 01:00 to 05:00 in India
NIGHT_MIN_QUERIES = 60
NIGHT_SHARE = 0.4
# Whose cloud a name belongs to: (domains, what a device asking for them probably is, words that
# show the device already goes by that name). Google is left out: everything asks for Google.
_VENDOR_CLOUDS: tuple[tuple[tuple[str, ...], str, tuple[str, ...]], ...] = (
    (("airmatters.com", "philips.com"), "Philips Smart Air Purifier", ("philips",)),
    (("dreame.tech", "dreamehome.com"), "Dreame", ("dreame",)),
    (("tuyacn.com", "tuyaus.com", "tuyaeu.com", "tuyain.com"), "Tuya smart device", ("tuya",)),
    (("tplinkcloud.com", "tplinknbu.com", "tplinkra.com"), "TP-Link", ("tp-link", "tplink")),
    (("brother.co.jp", "brother.com"), "Brother", ("brother",)),
    (("cpplusworld.com", "easy4ipcloud.com", "dahuasecurity.com"), "CP Plus / Dahua CCTV",
     ("cp plus", "cpplus", "dahua")),
    (("sony.com", "sony.net", "sony.co.in"), "Sony", ("sony",)),
    (("xiaomi.com", "mi.com", "miui.com"), "Xiaomi", ("xiaomi",)),
    (("apple.com", "icloud.com"), "Apple", ("apple",)),
)  # fmt: skip
_CLUE_WORDS = {clue: words for _, clue, words in _VENDOR_CLOUDS}
# Relays that let a camera be watched from anywhere without opening the router.
_P2P_DOMAINS = ("easy4ipcloud.com", "tutk.com")
_P2P_LABEL_RE = re.compile(r"(?:^|\.)(?:p2p|dahuap2p|cpplus(?!world\.com$)[^.]*)\.")
_NIGHT_CATEGORIES = ("iot", "camera", "appliance", "other")


def _under(domain: str, parents: Iterable[str]) -> bool:
    """Whether a name is one of ``parents`` or below it: ``evil-philips.com`` is not Philips."""
    return any(domain == parent or domain.endswith(f".{parent}") for parent in parents)


def vendor_domain(domain: str) -> str | None:
    """The matched parent domain (e.g. ``sony.com`` for ``careers.sony.com``), or None."""
    for parents, _, _ in _VENDOR_CLOUDS:
        for parent in parents:
            if domain == parent or domain.endswith(f".{parent}"):
                return parent
    return None


def vendor_of_domain(domain: str) -> str | None:
    return next((clue for parents, clue, _ in _VENDOR_CLOUDS if _under(domain, parents)), None)


def _clear_stale_dns_macs(
    conn: sqlite3.Connection, household: Row, discovered: Iterable[ProbeNeighbour],
    probe_self: ProbeSelf | None = None,
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]]]:
    """Build exact current-report ARP facts (filtered to the home subnet).

    Each ``dns_device_stats.mac_address`` has three states:
    - ``NULL``: never observed in ARP yet (normal IP fallback allowed)
    - ``"<mac>"``: exclusively observed at this IP
    - ``""``: disputed (old MAC moved elsewhere, or a proxy/shared MAC appeared here) —
      persists across future empty-ARP reports and edits so a MAC-bearing device at this IP
      is never falsely blamed, while an IP-only device at this IP still links cleanly.
    """
    household_id = household["id"]
    network = (
        ipaddress.ip_network(household["subnet_cidr"], strict=False)
        if household["subnet_cidr"] else None
    )
    ips_by_mac: dict[str, set[str]] = {}
    macs_by_ip: dict[str, set[str]] = {}
    for neighbour in discovered:
        if not neighbour.mac_address:
            continue
        if network is not None and ipaddress.ip_address(neighbour.ip_address) not in network:
            continue
        mac = neighbour.mac_address.lower()
        ips_by_mac.setdefault(mac, set()).add(neighbour.ip_address)
        macs_by_ip.setdefault(neighbour.ip_address, set()).add(mac)
    existing_rows = conn.execute(
        "SELECT id, client_ip, mac_address FROM dns_device_stats WHERE household_id = ?",
        (household_id,),
    ).fetchall()
    disputed_ips = {row["client_ip"] for row in existing_rows if row["mac_address"] == ""}
    existing_mac_by_ip = {
        row["client_ip"]: (row["mac_address"] or "").lower()
        for row in existing_rows
    }
    # Router/switch MACs seen away from their saved IP are proxying/shared. Other tracked MACs
    # (e.g. extenders saved as "other") are only treated as proxying with corroboration — either
    # seen at multiple IPs in the same report (already in ``shared``) or arriving at an IP-only
    # device's IP whose DNS row is already marked disputed from a prior multi-IP proxy sighting.
    # That keeps ordinary DHCP churn (new lease / swapped leases) credited to the real MAC.
    tracked_devices = conn.execute(
        "SELECT id, category, ip_address, mac_address FROM devices "
        "WHERE household_id = ? AND archived = 0 AND ip_address IS NOT NULL",
        (household_id,),
    ).fetchall()
    owner_by_ip: dict[str, tuple[int, bool]] = {}
    dev_home: dict[str, tuple[int, str, str]] = {}
    for dev in tracked_devices:
        ident_macs = [
            ident["mac_address"].lower()
            for ident in conn.execute(
                "SELECT mac_address FROM device_identities WHERE device_id = ?", (dev["id"],)
            )
            if ident["mac_address"]
        ]
        owner_by_ip[dev["ip_address"]] = (dev["id"], bool(dev["mac_address"] or ident_macs))
        if dev["mac_address"]:
            dev_home[dev["mac_address"].lower()] = (dev["id"], dev["ip_address"], dev["category"])
        for ident_mac in ident_macs:
            dev_home[ident_mac] = (dev["id"], dev["ip_address"], dev["category"])
    if probe_self:  # its private MAC counts as its own, next to the maker's in a stale ARP entry
        dev_home.setdefault(probe_self.active_mac,
                            (probe_self.device_id, probe_self.ip_address, "computer"))  # fmt: skip
    shared = {mac for mac, ips in ips_by_mac.items() if len(ips) > 1}
    for mac, ips in ips_by_mac.items():
        home = dev_home.get(mac)
        if not home:
            continue
        dev_id, dev_ip, dev_cat = home
        for ip in ips:
            if ip == dev_ip:
                continue
            owner = owner_by_ip.get(ip)
            corroborated_proxy = (
                ip in disputed_ips
                and owner is not None
                and owner[0] != dev_id
                and not owner[1]
            )
            if dev_cat in ("router", "switch") or corroborated_proxy:
                shared.add(mac)
                break
    mac_for_ip: dict[str, str] = {}
    for ip, macs in macs_by_ip.items():
        if len(macs) == 1:
            only = next(iter(macs))
            mac_for_ip[ip] = only if only not in shared else ""
        else:
            owners = {dev_home[m][0] for m in macs if m in dev_home}
            if len(owners) == 1 and all(m in dev_home and m not in shared for m in macs):
                mac_for_ip[ip] = sorted(macs)[0]
            else:
                mac_for_ip[ip] = ""  # disputed / shared / proxy MAC at this IP
    for dev in tracked_devices:
        if dev["mac_address"]:
            primary = dev["mac_address"].lower()
            dev_ip = dev["ip_address"]
            if (
                dev_ip not in mac_for_ip
                and primary in ips_by_mac
                and dev_ip not in ips_by_mac[primary]
                and existing_mac_by_ip.get(dev_ip, "") in ("", primary)
            ):
                mac_for_ip[dev_ip] = ""
    for row in existing_rows:
        ip = row["client_ip"]
        old_mac = row["mac_address"]
        if ip in mac_for_ip:
            new_mac = mac_for_ip[ip]
            if old_mac != new_mac:
                _update(conn, "dns_device_stats", row["id"], {"mac_address": new_mac})
        elif old_mac and (
            old_mac.lower() in shared
            or (old_mac.lower() in ips_by_mac and ip not in ips_by_mac[old_mac.lower()])
        ):
            _update(conn, "dns_device_stats", row["id"], {"mac_address": ""})
    return mac_for_ip, ips_by_mac, macs_by_ip


def _move_discovered_dns_cases(conn: sqlite3.Connection, household_id: int,
                               discovered_id: int, device_id: int) -> None:
    """Keep a waiting device's DNS Action Case attached when it is approved or linked."""
    old_mid = f"dns:{household_id}:d{discovered_id}:"
    new_mid = f"dns:{household_id}:{device_id}:"
    for row in conn.execute(
        "SELECT id, issue_key FROM action_cases "
        "WHERE household_id = ? AND discovered_id = ? AND issue_key LIKE ?",
        (household_id, discovered_id, f"{old_mid}%"),
    ).fetchall():
        target = new_mid + row["issue_key"][len(old_mid):]
        taken = conn.execute(
            "SELECT 1 FROM action_cases WHERE issue_key = ?", (target,)
        ).fetchone()
        values: dict[str, Any] = {"device_id": device_id}
        if not taken:
            values["issue_key"] = target
        _update(conn, "action_cases", row["id"], values)


def domain_category(domain: str, probe_said: str) -> str:
    """What kind of name it is. Only a block is the probe's to say; the rest is judged here, so
    better rules also reach homes with an older probe."""
    if probe_said in ("malware", "tracker"):
        return probe_said
    if _under(domain, _P2P_DOMAINS) or _P2P_LABEL_RE.search(domain):
        return "p2p"
    return "vendor_cloud" if vendor_of_domain(domain) else "normal"


def _vendor_clue(domains: Iterable[Mapping[str, Any]]) -> str | None:
    """The maker most of a device's vendor lookups go to; None when two makers draw level."""
    asked: Counter[str] = Counter()
    for one in domains:
        clue = vendor_of_domain(one["domain"]) if one["category"] != "malware" else None
        if clue:
            asked[clue] += one["count"]
    first, second = (*asked.most_common(2), None, None)[:2]
    return first[0] if first and (second is None or first[1] > second[1]) else None


def night_queries(hourly: list[int], until: datetime) -> int:
    """Lookups in the hours that start between 01:00 and 05:00 in India. The last of the 24
    hours is the one ``until`` falls in; AdGuard counts whole UTC hours, so here they start at
    half past."""
    last = until.replace(minute=0, second=0, microsecond=0)
    return sum(count for back, count in enumerate(reversed(hourly))
               if (last - timedelta(hours=back)).astimezone(IST).hour in NIGHT_HOURS)


def _goes_by(device: Row, clue: str) -> bool:
    """Whether the device's own record already says what the clue would tell."""
    known = " ".join(filter(None, (device["name"], device["vendor"], device["model"]))).lower()
    return any(word in known for word in _CLUE_WORDS[clue])


def _is_unidentified(device: Row) -> bool:
    """A name that only says what kind of thing it is, or a maker of parts that sit inside other
    companies' products (when no real brand is already known)."""
    if device_deduce.is_vague_name(device["name"], [device["mac_address"]]):
        return True
    if device["category"] not in ("iot", "appliance", "other"):
        return False
    maker = oui.named_vendor_info(device["vendor"]) or {}
    if maker.get("role") == "module_maker":
        return True
    if device["vendor"]:
        return False
    return oui.lookup_vendor(device["mac_address"]) in oui.MODULE_MAKERS


def _dns_finding(stats: Row, domains: list[dict[str, Any]], clue: str | None, device: Row | None,
                 found: Row | None) -> tuple[str | None, str]:  # fmt: skip
    """The one thing most worth looking at in a device's lookups, and why. ``(None, "")`` when
    nothing stands out."""
    def named(category: str) -> str:
        return ", ".join([one["domain"].removeprefix("www.") for one in domains
                          if one["category"] == category][:3])  # fmt: skip

    if bad := stats["malware_24h"]:
        which = f" ({names})" if (names := named("malware")) else ""
        return "malware_blocked", (
            f"{bad} lookup{'s' if bad != 1 else ''} of known malware or phishing sites "
            f"{'were' if bad != 1 else 'was'} blocked{which}.")  # fmt: skip
    if device and device["category"] in ("camera", "nvr") and (relay := named("p2p")):
        return "p2p_cloud", (f"It asks for {relay}. Such a relay lets a camera be watched from "
                             "outside without opening the router.")  # fmt: skip
    if device and device["category"] in _NIGHT_CATEGORIES:
        total = stats["queries_24h"]
        hourly = _stored(stats["hourly_json"]) or []
        night = night_queries(hourly, parse_ts(stats["updated_at"]))
        # Against all it asked for, not only the hours the probe has seen: just after a restart
        # in the night those few hours would be everything.
        if total >= NIGHT_MIN_QUERIES and night >= NIGHT_SHARE * max(total, sum(hourly)):
            return "night_burst", (
                f"{night} of its {total} lookups came between 1 and 5 at night (India time).")
    if clue:
        decided = found is not None and found["state"] in ("guest", "ignored")
        if (not decided if device is None
                else _is_unidentified(device) and not _goes_by(device, clue)):  # fmt: skip
            names = [one["domain"] for one in domains if vendor_of_domain(one["domain"]) == clue]
            return "mystery_iot_clue", f"It asks for {names[0]}, which points to {clue}."
    return None, ""


def relink_dns(
    conn: sqlite3.Connection,
    household_id: int,
    *,
    current_ips_by_mac: Mapping[str, set[str]] | None = None,
    current_macs_by_ip: Mapping[str, set[str]] | None = None,
    probe_self: ProbeSelf | None = None,
) -> None:
    """Match each address in a home's DNS summary with the device that has it now, and judge it
    again: whether something stands out depends on what the device is. Prefers MAC address over
    saved IP and uses current-report ARP facts so a visitor or extender never frames a tracked
    device, while never falsely unlinking an auto-followed device that is asleep. What was asked
    from the address the probe has right now (``probe_self``) was asked by its own machine."""
    rows = conn.execute("SELECT * FROM dns_device_stats WHERE household_id = ?",
                        (household_id,)).fetchall()  # fmt: skip
    if not rows:
        return
    cur_ips = current_ips_by_mac or {}
    cur_macs = current_macs_by_ip or {}
    # In old data two records can share an address: the one seen last has it.
    devices = {row["id"]: row for row in conn.execute(
        "SELECT * FROM devices WHERE household_id = ? AND archived = 0 "
        "ORDER BY last_seen_at, id", (household_id,))}  # fmt: skip
    by_ip = {device["ip_address"]: device for device in devices.values()}
    by_mac: dict[str, Row] = {
        device["mac_address"].lower(): device
        for device in devices.values() if device["mac_address"]
    }
    for ident in conn.execute(
        "SELECT device_id, mac_address FROM device_identities WHERE household_id = ?",
        (household_id,),
    ):
        if ident["device_id"] in devices and ident["mac_address"]:
            by_mac[ident["mac_address"].lower()] = devices[ident["device_id"]]
    itself = devices.get(probe_self.device_id) if probe_self else None
    if itself:
        by_mac.setdefault(probe_self.active_mac, itself)
    waiting_rows = conn.execute(
        "SELECT * FROM discovered_devices WHERE household_id = ? ORDER BY last_seen_at, id",
        (household_id,),
    ).fetchall()
    waiting = {row["ip_address"]: row for row in waiting_rows if row["ip_address"]}
    waiting_by_mac = {row["mac_address"].lower(): row for row in waiting_rows if row["mac_address"]}
    for row in rows:
        ip = row["client_ip"]
        raw_mac = row["mac_address"]
        device = None
        found = None
        if itself and ip == probe_self.ip_address:
            device = itself
        elif raw_mac:
            row_mac = raw_mac.lower()
            found = waiting_by_mac.get(row_mac)
            device = by_mac.get(row_mac) or (
                devices.get(found["promoted_device_id"]) if found else None
            )
            if device is None:
                # Only fall back to saved IP when that tracked device has no MAC on record;
                # never blame a different MAC's lookups on a known device.
                ip_dev = by_ip.get(ip)
                if ip_dev is not None and not ip_dev["mac_address"]:
                    device = ip_dev
        elif raw_mac == "":
            # Disputed/shared/moved MAC persisted from an earlier report: only link an IP-only
            # tracked device (never blame a MAC-bearing tracked device on later empty-ARP reports).
            ip_dev = by_ip.get(ip)
            if ip_dev is not None and not ip_dev["mac_address"]:
                device = ip_dev
        else:
            candidate = waiting.get(ip)
            ip_dev = by_ip.get(ip)
            if ip_dev is not None:
                dev_mac = (ip_dev["mac_address"] or "").lower()
                if not dev_mac:
                    device = ip_dev
                else:
                    cand_mac = (candidate["mac_address"] or "").lower() if candidate else ""
                    moved_now = dev_mac in cur_ips and ip not in cur_ips[dev_mac]
                    other_arp_here = ip in cur_macs and dev_mac not in cur_macs[ip]
                    dev_freshest = max(
                        (t for t in (ip_dev["last_seen_at"], ip_dev["ip_auto_moved_at"]) if t),
                        default=None,
                    )
                    cand_is_fresher = bool(
                        candidate and candidate["last_seen_at"]
                        and (not dev_freshest or candidate["last_seen_at"] >= dev_freshest)
                    )
                    other_waiting_here = bool(
                        candidate and candidate["state"] != "promoted"
                        and cand_mac and cand_mac != dev_mac and cand_is_fresher
                    )
                    if not moved_now and not other_arp_here and not other_waiting_here:
                        device = ip_dev
            if device is None and candidate:
                if candidate["state"] != "promoted":
                    found = candidate
                elif (
                    (promoted := devices.get(candidate["promoted_device_id"])) is not None
                    and not (
                        (cand_mac := (candidate["mac_address"] or "").lower())
                        and (
                            (cand_mac in cur_ips and ip not in cur_ips[cand_mac])
                            or (ip in cur_macs and cand_mac not in cur_macs[ip])
                        )
                    )
                ):
                    device = promoted
        if device:
            found = None
        domains = _stored(row["top_domains_json"]) or []
        clue = _vendor_clue(domains)
        kind, summary = _dns_finding(row, domains, clue, device, found)
        values = {
            "device_id": device["id"] if device else None,
            "discovered_id": found["id"] if found else None,
            "vendor_clue": clue, "anomaly_kind": kind, "anomaly_summary": summary,
        }  # fmt: skip
        if any(row[key] != value for key, value in values.items()):
            _update(conn, "dns_device_stats", row["id"], values)


def ingest_dns_summary(
    conn: sqlite3.Connection,
    household_id: int,
    dns: ProbeDnsSummary,
    now: datetime,
    *,
    mac_by_ip: Mapping[str, str] | None = None,
    current_ips_by_mac: Mapping[str, set[str]] | None = None,
    current_macs_by_ip: Mapping[str, set[str]] | None = None,
    probe_self: ProbeSelf | None = None,
) -> None:
    """Replace what is known about a home's DNS lookups with a fresh 24-hour summary. A device
    that asked for nothing in that time is no longer in it, and its row goes. When it last asked is
    replaced too, also by nothing: a probe that has just started does not know."""
    stamp = iso(now)
    macs = mac_by_ip or {}
    health_json = json.dumps(dns.health.model_dump()) if dns.health is not None else None
    conn.execute(
        "INSERT OR REPLACE INTO dns_snapshots (household_id, provider, protection_enabled, "
        "total_queries_24h, blocked_queries_24h, malware_blocked_24h, avg_processing_ms, "
        "hourly_queries_json, hourly_blocked_json, hourly_malware_json, health_json, reported_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (household_id, dns.provider, dns.protection_enabled, dns.total_queries_24h,
         dns.blocked_queries_24h, dns.malware_blocked_24h, dns.avg_processing_ms,
         json.dumps(dns.hourly_queries), json.dumps(dns.hourly_blocked),
         json.dumps(dns.hourly_malware), health_json, stamp),
    )  # fmt: skip
    for client in dns.clients:
        domains = [{**one.model_dump(), "category": domain_category(one.domain, one.category)}
                   for one in client.top_domains]  # fmt: skip
        seen_mac = macs.get(client.client_ip)
        asked = client.last_query_at
        if asked and parse_ts(asked) > now:  # the clock over there is ahead
            asked = stamp
        conn.execute(
            "INSERT INTO dns_device_stats (household_id, client_ip, mac_address, queries_24h, "
            "blocked_24h, malware_24h, top_domains_json, hourly_json, last_query_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (household_id, client_ip) DO UPDATE SET "
            "mac_address = COALESCE(excluded.mac_address, dns_device_stats.mac_address), "
            "queries_24h = excluded.queries_24h, "
            "blocked_24h = excluded.blocked_24h, malware_24h = excluded.malware_24h, "
            "top_domains_json = excluded.top_domains_json, hourly_json = excluded.hourly_json, "
            "last_query_at = excluded.last_query_at, updated_at = excluded.updated_at",
            (household_id, client.client_ip, seen_mac, client.queries_24h, client.blocked_24h,
             client.malware_24h, json.dumps(domains), json.dumps(client.hourly), asked, stamp),
        )  # fmt: skip
    gone = {row["client_ip"] for row in conn.execute(
        "SELECT client_ip FROM dns_device_stats WHERE household_id = ?", (household_id,))
        } - {client.client_ip for client in dns.clients}  # fmt: skip
    conn.executemany("DELETE FROM dns_device_stats WHERE household_id = ? AND client_ip = ?",
                     [(household_id, address) for address in gone])  # fmt: skip

    # Complete household domain ledger (v12 / probe v0.7.4). For older probes that omit
    # dns.domains, synthesize rows from per-client top_domains so the explorer still fills.
    conn.execute("DELETE FROM dns_domains WHERE household_id = ?", (household_id,))
    domain_rows: list[tuple[Any, ...]] = []
    if dns.domains:
        for entry in dns.domains:
            cat = domain_category(entry.domain, entry.category)
            domain_rows.append((
                household_id, entry.domain, entry.count, entry.blocked, entry.malware, cat,
                json.dumps(entry.clients),
                stamp if (entry.last_seen_at and parse_ts(entry.last_seen_at) > now)
                else entry.last_seen_at,
                stamp,
            ))
    else:
        agg: dict[str, dict[str, Any]] = {}
        for client in dns.clients:
            for item in client.top_domains:
                bucket = agg.setdefault(item.domain, {
                    "count": 0, "blocked": 0, "malware": 0,
                    "cat": item.category, "clients": [], "last_seen": None,
                })
                bucket["count"] += item.count
                bucket["blocked"] += item.blocked
                if item.category == "malware":
                    bucket["malware"] += item.blocked
                    bucket["cat"] = "malware"
                elif bucket["cat"] == "normal" and item.category != "normal":
                    bucket["cat"] = item.category
                if client.client_ip not in bucket["clients"] and len(bucket["clients"]) < 16:
                    bucket["clients"].append(client.client_ip)
                if client.last_query_at and (
                    bucket["last_seen"] is None or client.last_query_at > bucket["last_seen"]
                ):
                    bucket["last_seen"] = client.last_query_at
        for domain, info in agg.items():
            total = min(info["count"], 1_000_000)
            blk = min(info["blocked"], total)
            mal = min(info["malware"], blk)
            cat = domain_category(domain, info["cat"])
            last = info["last_seen"]
            if last and parse_ts(last) > now:
                last = stamp
            domain_rows.append((
                household_id, domain, total, blk, mal, cat,
                json.dumps(info["clients"]), last, stamp,
            ))
    if domain_rows:
        conn.executemany(
            "INSERT INTO dns_domains (household_id, domain, lookups_24h, blocked_24h, "
            "malware_24h, category, devices_json, last_seen_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            domain_rows,
        )

    # Recent query ring buffer (v12 / probe v0.7.4). Always replace so old rows never linger
    # after a trimmed payload, disabled query log, or probe downgrade.
    conn.execute("DELETE FROM dns_recent_queries WHERE household_id = ?", (household_id,))
    if dns.recent_queries:
        recent_rows = []
        for entry in dns.recent_queries[:150]:
            asked_at = entry.asked_at
            if parse_ts(asked_at) > now:
                asked_at = stamp
            recent_rows.append((
                household_id, asked_at, entry.client_ip, entry.domain,
                domain_category(entry.domain, entry.category), entry.reason, entry.elapsed_ms,
            ))
        conn.executemany(
            "INSERT INTO dns_recent_queries (household_id, asked_at, client_ip, domain, "
            "category, reason, elapsed_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
            recent_rows,
        )

    # 15-day effectiveness daily rollup: assign each hourly bucket to its real UTC date so
    # rolling 24h totals never double-count across UTC midnight.
    now_utc = now.astimezone(UTC)
    this_hour = now_utc.replace(minute=0, second=0, microsecond=0)
    by_day: dict[str, list[int]] = {}
    for idx in range(24):
        bucket_dt = this_hour - timedelta(hours=23 - idx)
        day_key = bucket_dt.strftime("%Y-%m-%d")
        acc = by_day.setdefault(day_key, [0, 0, 0])
        acc[0] += int(dns.hourly_queries[idx])
        acc[1] += int(dns.hourly_blocked[idx])
        acc[2] += int(dns.hourly_malware[idx])
    today_key = now_utc.strftime("%Y-%m-%d")
    unique_count = len(domain_rows)
    for day_key, (dq, db, dm) in by_day.items():
        u_val = unique_count if day_key == today_key else 0
        conn.execute(
            "INSERT INTO dns_daily_stats (household_id, day_utc, queries, blocked, malware, "
            "unique_domains, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (household_id, day_utc) DO UPDATE SET "
            "queries = MAX(dns_daily_stats.queries, excluded.queries), "
            "blocked = MAX(dns_daily_stats.blocked, excluded.blocked), "
            "malware = MAX(dns_daily_stats.malware, excluded.malware), "
            "unique_domains = MAX(dns_daily_stats.unique_domains, excluded.unique_domains), "
            "updated_at = excluded.updated_at",
            (household_id, day_key, dq, db, dm, u_val, stamp),
        )
    cutoff_day = (now_utc.date() - timedelta(days=30)).isoformat()
    conn.execute(
        "DELETE FROM dns_daily_stats WHERE household_id = ? AND day_utc < ?",
        (household_id, cutoff_day),
    )

    relink_dns(conn, household_id, current_ips_by_mac=current_ips_by_mac,
               current_macs_by_ip=current_macs_by_ip, probe_self=probe_self)  # fmt: skip


def dns_malware_count(conn: sqlite3.Connection, household_id: int) -> int:
    """Devices in a home with a blocked malware or phishing site in their summary."""
    return conn.execute(
        "SELECT COUNT(*) FROM dns_device_stats WHERE household_id = ? "
        "AND anomaly_kind = 'malware_blocked'", (household_id,)).fetchone()[0]  # fmt: skip


def _hours_until(now: datetime, stored: str, reported_at: datetime) -> list[int]:
    """Stored hourly counters, moved so that the last hour is the present one. The hours since
    the summary are empty: nothing is known about them."""
    hourly = _stored(stored) or [0] * 24
    behind = int(now.timestamp() // 3600 - reported_at.timestamp() // 3600)
    return hourly if behind <= 0 else (hourly[behind:] + [0] * min(behind, len(hourly)))


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection on text cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _active_dns_home_ids(
    conn: sqlite3.Connection, now: datetime, household_id: int | None = None
) -> dict[int, sqlite3.Row]:
    """Households whose DNS snapshot is within DNS_FORGOTTEN_AFTER."""
    snapshots = {row["household_id"]: row for row in conn.execute("SELECT * FROM dns_snapshots")}
    active: dict[int, sqlite3.Row] = {}
    for home in list_households(conn, now):
        if household_id is not None and home["id"] != household_id:
            continue
        row = snapshots.get(home["id"])
        reported_at = parse_ts(row["reported_at"]) if row else None
        if reported_at is not None and now - reported_at <= DNS_FORGOTTEN_AFTER:
            active[home["id"]] = row
    return active


def _dns_device_labels(
    conn: sqlite3.Connection, home_ids: Iterable[int]
) -> dict[tuple[int, str], dict[str, Any]]:
    ids = list(home_ids)
    if not ids:
        return {}
    placeholders = ",".join("?" * len(ids))
    labels: dict[tuple[int, str], dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT s.household_id, s.client_ip, d.id AS live_id, d.name AS device_name, "
        "f.deduced_label, f.hostname "
        "FROM dns_device_stats s "
        "LEFT JOIN devices d ON d.id = s.device_id AND d.archived = 0 "
        "AND d.household_id = s.household_id "
        "LEFT JOIN discovered_devices f ON f.id = s.discovered_id "
        f"WHERE s.household_id IN ({placeholders})",
        ids,
    ):
        labels[(row["household_id"], row["client_ip"])] = {
            "ip": row["client_ip"],
            "device_id": row["live_id"],
            "name": row["device_name"] or row["deduced_label"] or row["hostname"]
            or row["client_ip"],
        }
    return labels


def traffic_effectiveness(
    conn: sqlite3.Connection, now: datetime, *, household_id: int | None = None
) -> dict[str, Any]:
    """15-day blocking effectiveness rollup and honest plain-English verdict."""
    today_utc = now.astimezone(UTC).date()
    days = [(today_utc - timedelta(days=offset)).isoformat() for offset in range(14, -1, -1)]
    snapshots = _active_dns_home_ids(conn, now, household_id=household_id)
    home_rows = [
        h for h in list_households(conn, now)
        if household_id is None or h["id"] == household_id
    ]
    scope_ids = [h["id"] for h in home_rows]
    daily_map: dict[str, dict[str, int]] = {
        d: {"queries": 0, "blocked": 0, "malware": 0, "unique_domains": 0, "has_data": 0}
        for d in days
    }
    if scope_ids:
        placeholders = ",".join("?" * len(scope_ids))
        for row in conn.execute(
            "SELECT day_utc, SUM(queries) AS q, SUM(blocked) AS b, SUM(malware) AS m, "
            "SUM(unique_domains) AS u FROM dns_daily_stats "
            f"WHERE household_id IN ({placeholders}) AND day_utc >= ? AND day_utc <= ? "
            "GROUP BY day_utc",
            (*scope_ids, days[0], days[-1]),
        ):
            bucket = daily_map.get(row["day_utc"])
            if bucket is not None:
                bucket["queries"] = int(row["q"] or 0)
                bucket["blocked"] = int(row["b"] or 0)
                bucket["malware"] = int(row["m"] or 0)
                bucket["unique_domains"] = int(row["u"] or 0)
                bucket["has_data"] = 1

    daily_15d = [{"day": d, **daily_map[d]} for d in days]
    tracked = [d for d in daily_15d if d["has_data"]]
    days_tracked = len(tracked)
    total_q = sum(d["queries"] for d in tracked)
    total_b = sum(d["blocked"] for d in tracked)
    total_m = sum(d["malware"] for d in tracked)
    queries_24h = sum(int(r["total_queries_24h"]) for r in snapshots.values())
    blocked_24h = sum(int(r["blocked_queries_24h"]) for r in snapshots.values())
    effective_q = max(total_q, queries_24h)
    effective_b = max(total_b, blocked_24h)
    rate = round(100.0 * effective_b / effective_q, 1) if effective_q > 0 else 0.0

    consecutive_zero = 0
    for d in reversed(tracked):
        if d["queries"] > 0 and d["blocked"] == 0:
            consecutive_zero += 1
        elif d["blocked"] > 0:
            break

    paused_count = sum(1 for r in snapshots.values() if not bool(r["protection_enabled"]))
    all_paused = bool(snapshots) and paused_count == len(snapshots)
    some_paused = 0 < paused_count < len(snapshots)
    if not snapshots:
        verdict = "no_traffic"
        label = "No Recent Data"
        detail = "No AdGuard Home snapshot in the last 24 hours — check your site probe."
    elif all_paused:
        verdict = "paused"
        label = "Shield Paused"
        detail = "AdGuard protection is currently paused; lookups are not being filtered."
    elif some_paused:
        active_blocked_24h = sum(
            int(r["blocked_queries_24h"]) for r in snapshots.values()
            if bool(r["protection_enabled"])
        )
        verdict = "partial_paused"
        label = f"{paused_count} of {len(snapshots)} Paused"
        detail = (
            f"Protection is paused on {paused_count} of {len(snapshots)} reporting homes. "
            f"{active_blocked_24h:,} blocked in the last 24h on the active home(s)."
        )
    elif queries_24h == 0:
        verdict = "no_traffic"
        label = "No DNS Traffic"
        detail = "No lookups reached AdGuard in the last 24h — check your router DNS setting."
    elif blocked_24h == 0:
        verdict = "idle_zero_blocks"
        label = "0 Blocked — Check Filter"
        streak_note = (
            f" ({consecutive_zero} zero-block days in a row)" if consecutive_zero > 1 else ""
        )
        detail = (
            f"{queries_24h:,} lookups arrived in the last 24h, but 0 domains were blocked"
            f"{streak_note}. Verify Level 2 filter lists are enabled."
        )
    else:
        verdict = "working"
        label = "Working"
        rate_24h = round(100.0 * blocked_24h / queries_24h, 1)
        day_word = "day" if days_tracked == 1 else "days"
        detail = (
            f"{blocked_24h:,} blocked in last 24h ({rate_24h:.1f}%) · "
            f"{effective_b:,} across {max(days_tracked, 1)} tracked {day_word}."
        )

    return {
        "verdict": verdict,
        "verdict_label": label,
        "verdict_detail": detail,
        "days_tracked": days_tracked,
        "total_queries_15d": effective_q,
        "total_blocked_15d": effective_b,
        "total_malware_15d": total_m,
        "block_rate_pct": rate,
        "consecutive_zero_block_days": consecutive_zero,
        "daily_15d": daily_15d,
    }


def traffic_domains(
    conn: sqlite3.Connection,
    now: datetime,
    *,
    household_id: int | None = None,
    status: str = "all",
    q: str = "",
    device: str = "",
    sort: str = "count",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Complete searchable/sortable household domain ledger (owner only)."""
    active = _active_dns_home_ids(conn, now, household_id=household_id)
    home_names = {h["id"]: h["name"] for h in list_households(conn, now)}
    labels = _dns_device_labels(conn, active.keys())
    needle = q.strip().lower()
    dev_filter = device.strip()
    dev_id_filter = int(dev_filter) if dev_filter.isascii() and dev_filter.isdigit() else None

    matched_scope: list[dict[str, Any]] = []
    if active:
        placeholders = ",".join("?" * len(active))
        for row in conn.execute(
            f"SELECT * FROM dns_domains WHERE household_id IN ({placeholders})",
            tuple(active.keys()),
        ):
            domain = row["domain"]
            if needle and needle not in domain.lower():
                continue
            raw_ips = _stored(row["devices_json"]) or []
            resolved_devs = [
                labels.get((row["household_id"], ip), {"ip": ip, "device_id": None, "name": ip})
                for ip in raw_ips
            ]
            if dev_filter:
                hit = any(
                    d["ip"] == dev_filter
                    or (dev_id_filter is not None and d["device_id"] == dev_id_filter)
                    for d in resolved_devs
                )
                if not hit:
                    continue
            matched_scope.append({
                "household_id": row["household_id"],
                "household_name": home_names.get(row["household_id"], ""),
                "domain": domain,
                "lookups_24h": int(row["lookups_24h"]),
                "blocked_24h": int(row["blocked_24h"]),
                "malware_24h": int(row["malware_24h"]),
                "category": row["category"],
                "devices": resolved_devs,
                "last_seen_at": row["last_seen_at"],
            })

    counts = {
        "all": len(matched_scope),
        "blocked": sum(1 for x in matched_scope if x["blocked_24h"] > 0),
        "allowed": sum(1 for x in matched_scope if x["blocked_24h"] == 0),
        "malware": sum(
            1 for x in matched_scope if x["malware_24h"] > 0 or x["category"] == "malware"
        ),
    }

    if status == "blocked":
        rows = [x for x in matched_scope if x["blocked_24h"] > 0]
    elif status == "allowed":
        rows = [x for x in matched_scope if x["blocked_24h"] == 0]
    elif status == "malware":
        rows = [x for x in matched_scope if x["malware_24h"] > 0 or x["category"] == "malware"]
    else:
        rows = list(matched_scope)

    if sort == "blocked":
        rows.sort(key=lambda x: (-x["blocked_24h"], -x["lookups_24h"], x["domain"]))
    elif sort == "recent":
        rows.sort(key=lambda x: (x["last_seen_at"] is None, x["domain"]))
        rows.sort(key=lambda x: x["last_seen_at"] or "", reverse=True)
    elif sort == "alpha":
        rows.sort(key=lambda x: (x["domain"], -x["lookups_24h"]))
    else:
        rows.sort(key=lambda x: (-x["lookups_24h"], -x["blocked_24h"], x["domain"]))

    total = len(rows)
    safe_limit = max(1, min(int(limit), 200))
    safe_offset = max(0, int(offset))
    return {
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "counts": counts,
        "items": rows[safe_offset: safe_offset + safe_limit],
        "effectiveness": traffic_effectiveness(conn, now, household_id=household_id),
    }


def traffic_recent(
    conn: sqlite3.Connection,
    now: datetime,
    *,
    household_id: int | None = None,
    status: str = "all",
    q: str = "",
    device: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    """Newest-first chronological DNS query feed (owner only)."""
    active = _active_dns_home_ids(conn, now, household_id=household_id)
    home_names = {h["id"]: h["name"] for h in list_households(conn, now)}
    labels = _dns_device_labels(conn, active.keys())
    needle = q.strip().lower()
    dev_filter = device.strip()
    dev_id_filter = int(dev_filter) if dev_filter.isascii() and dev_filter.isdigit() else None
    safe_limit = max(1, min(int(limit), 150))
    items: list[dict[str, Any]] = []
    if active:
        placeholders = ",".join("?" * len(active))
        for row in conn.execute(
            f"SELECT * FROM dns_recent_queries WHERE household_id IN ({placeholders}) "
            "ORDER BY asked_at DESC, id DESC",
            tuple(active.keys()),
        ):
            cat = row["category"]
            is_blocked = cat in ("tracker", "malware")
            if status == "blocked" and not is_blocked:
                continue
            if status == "allowed" and is_blocked:
                continue
            if status == "malware" and cat != "malware":
                continue
            dev = labels.get(
                (row["household_id"], row["client_ip"]),
                {"ip": row["client_ip"], "device_id": None, "name": row["client_ip"]},
            )
            if dev_filter and not (
                dev["ip"] == dev_filter
                or (dev_id_filter is not None and dev["device_id"] == dev_id_filter)
            ):
                continue
            if needle and needle not in row["domain"].lower() and needle not in dev["name"].lower():
                continue
            items.append({
                "asked_at": row["asked_at"],
                "household_id": row["household_id"],
                "household_name": home_names.get(row["household_id"], ""),
                "client_ip": row["client_ip"],
                "device_id": dev["device_id"],
                "device_name": dev["name"],
                "domain": row["domain"],
                "category": cat,
                "blocked": is_blocked,
                "reason": row["reason"],
                "elapsed_ms": row["elapsed_ms"],
            })
            if len(items) >= safe_limit:
                break
    latest_report = max((r["reported_at"] for r in active.values()), default=None)
    return {"items": items, "reported_at": latest_report}


def traffic_domains_csv(
    conn: sqlite3.Connection,
    now: datetime,
    *,
    household_id: int | None = None,
    status: str = "all",
    q: str = "",
    device: str = "",
    sort: str = "count",
) -> str:
    """Export filtered household domain ledger as formula-safe CSV."""
    all_rows = traffic_domains(
        conn, now, household_id=household_id, status=status, q=q, device=device,
        sort=sort, limit=200, offset=0,
    )
    items = list(all_rows["items"])
    offset = len(items)
    while offset < all_rows["total"]:
        page = traffic_domains(
            conn, now, household_id=household_id, status=status, q=q, device=device,
            sort=sort, limit=200, offset=offset,
        )
        if not page["items"]:
            break
        items.extend(page["items"])
        offset += len(page["items"])

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["household", "domain", "category", "lookups_24h", "blocked_24h",
                     "malware_24h", "devices", "last_seen_at"])
    for item in items:
        dev_names = "; ".join(d["name"] for d in item["devices"])
        writer.writerow([
            _csv_safe(item["household_name"]),
            _csv_safe(item["domain"]),
            _csv_safe(item["category"]),
            item["lookups_24h"],
            item["blocked_24h"],
            item["malware_24h"],
            _csv_safe(dev_names),
            _csv_safe(item["last_seen_at"] or ""),
        ])
    return buf.getvalue()


def pending_probe_commands(
    conn: sqlite3.Connection, household_id: int, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Up to 10 pending outbound commands for one household's site probe.
    Commands older than 15 minutes are expired so stale pauses never fire days later."""
    if now is not None:
        cutoff = iso(now - timedelta(minutes=15))
        conn.execute(
            "UPDATE probe_commands SET status = 'expired', detail = 'Expired before probe poll', "
            "applied_at = ? WHERE household_id = ? AND status = 'pending' "
            "AND command_type != 'dns_sync_rules' AND created_at < ?",
            (iso(now), household_id, cutoff),
        )
    rows = conn.execute(
        "SELECT id, command_type, payload_json, created_at FROM probe_commands "
        "WHERE household_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 10",
        (household_id,),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        payload = _stored(row["payload_json"])
        out.append({
            "id": row["id"],
            "command_type": row["command_type"],
            "payload": payload if isinstance(payload, dict) else {},
            "created_at": row["created_at"],
        })
    return out


def record_command_results(
    conn: sqlite3.Connection,
    household_id: int,
    results: Iterable[models.ProbeCommandResult],
    now: datetime,
) -> None:
    """Record command outcomes reported back by the household's site probe."""
    stamp = iso(now)
    for res in results:
        conn.execute(
            "UPDATE probe_commands SET status = ?, detail = ?, applied_at = ? "
            "WHERE id = ? AND household_id = ? AND status = 'pending'",
            (res.status, res.detail, stamp, res.id, household_id),
        )
    cutoff = iso(now - timedelta(days=7))
    conn.execute(
        "DELETE FROM probe_commands WHERE household_id = ? AND status != 'pending' "
        "AND applied_at IS NOT NULL AND applied_at < ?",
        (household_id, cutoff),
    )


def _rule_syntax(mode: str, domain: str) -> str:
    return f"@@||{domain}^" if mode == "allow" else f"||{domain}^"


def _enqueue_rules_sync(
    conn: sqlite3.Connection, household_id: int | None, now: datetime, *, mark_applied: bool = False
) -> None:
    """Queue a deduplicated dns_sync_rules command for affected AdGuard homes."""
    if household_id is not None:
        target_ids = [
            row["household_id"]
            for row in conn.execute(
                "SELECT household_id FROM dns_snapshots WHERE household_id = ?", (household_id,)
            )
        ]
    else:
        target_ids = [
            row["household_id"] for row in conn.execute("SELECT household_id FROM dns_snapshots")
        ]
    stamp = iso(now)
    for hid in target_ids:
        rows = conn.execute(
            "SELECT mode, domain FROM dns_custom_rules "
            "WHERE household_id IS NULL OR household_id = ? "
            "ORDER BY CASE WHEN household_id IS NULL THEN 0 ELSE 1 END, id ASC",
            (hid,),
        ).fetchall()
        merged: dict[str, str] = {}
        for r in rows:
            merged[r["domain"]] = r["mode"]
        rules = [_rule_syntax(mode, dom) for dom, mode in merged.items()][:500]
        conn.execute(
            "UPDATE probe_commands SET status = 'superseded', detail = 'Replaced by newer rules', "
            "applied_at = ? WHERE household_id = ? AND command_type = 'dns_sync_rules' "
            "AND status = 'pending'",
            (stamp, hid),
        )
        conn.execute(
            "INSERT INTO probe_commands (household_id, command_type, payload_json, status, "
            "detail, created_at, applied_at) VALUES (?, 'dns_sync_rules', ?, ?, ?, ?, ?)",
            (
                hid,
                json.dumps({"rules": rules}),
                "applied" if mark_applied else "pending",
                f"Synced {len(rules)} custom rules (demo)" if mark_applied else None,
                stamp,
                stamp if mark_applied else None,
            ),
        )


def list_custom_rules(
    conn: sqlite3.Connection, *, household_id: int | None = None
) -> list[dict[str, Any]]:
    """Return owner custom block/allow rules for the selected scope."""
    home_names = {
        r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM households")
    }
    if household_id is None:
        rows = conn.execute(
            "SELECT * FROM dns_custom_rules ORDER BY updated_at DESC, id DESC"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM dns_custom_rules WHERE household_id IS NULL OR household_id = ? "
            "ORDER BY updated_at DESC, id DESC",
            (household_id,),
        ).fetchall()
    pending_sync = {
        r["household_id"]
        for r in conn.execute(
            "SELECT DISTINCT household_id FROM probe_commands "
            "WHERE command_type = 'dns_sync_rules' AND status = 'pending'"
        )
    }
    out: list[dict[str, Any]] = []
    for r in rows:
        hid = r["household_id"]
        is_pending = (hid in pending_sync) if hid is not None else bool(pending_sync)
        out.append({
            "id": r["id"],
            "household_id": hid,
            "household_name": home_names.get(hid, "All homes") if hid is not None else "All homes",
            "mode": r["mode"],
            "domain": r["domain"],
            "rule": _rule_syntax(r["mode"], r["domain"]),
            "category": r["category"],
            "note": r["note"],
            "sync_status": "pending" if is_pending else "synced",
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        })
    return out


def save_custom_rule(
    conn: sqlite3.Connection,
    data: models.DnsCustomRuleIn,
    now: datetime,
    *,
    mark_applied: bool = False,
) -> dict[str, Any]:
    """Upsert a custom DNS block/allow rule and queue probe sync."""
    stamp = iso(now)
    if data.household_id is None:
        existing = conn.execute(
            "SELECT id FROM dns_custom_rules WHERE household_id IS NULL AND domain = ?",
            (data.domain,),
        ).fetchone()
    else:
        existing = conn.execute(
            "SELECT id FROM dns_custom_rules WHERE household_id = ? AND domain = ?",
            (data.household_id, data.domain),
        ).fetchone()
    if existing:
        conn.execute(
            "UPDATE dns_custom_rules SET mode = ?, category = ?, note = ?, updated_at = ? "
            "WHERE id = ?",
            (data.mode, data.category, data.note, stamp, existing["id"]),
        )
        rule_id = existing["id"]
    else:
        cur = conn.execute(
            "INSERT INTO dns_custom_rules (household_id, mode, domain, category, note, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (data.household_id, data.mode, data.domain, data.category, data.note, stamp, stamp),
        )
        rule_id = int(cur.lastrowid)
    _enqueue_rules_sync(conn, data.household_id, now, mark_applied=mark_applied)
    items = list_custom_rules(conn, household_id=data.household_id)
    return next(item for item in items if item["id"] == rule_id)


def delete_custom_rule(
    conn: sqlite3.Connection, rule_id: int, now: datetime, *, mark_applied: bool = False
) -> bool:
    row = conn.execute(
        "SELECT household_id FROM dns_custom_rules WHERE id = ?", (rule_id,)
    ).fetchone()
    if row is None:
        return False
    conn.execute("DELETE FROM dns_custom_rules WHERE id = ?", (rule_id,))
    _enqueue_rules_sync(conn, row["household_id"], now, mark_applied=mark_applied)
    return True


def queue_dns_control(
    conn: sqlite3.Connection,
    data: models.DnsControlIn,
    now: datetime,
    *,
    demo_apply: bool = False,
) -> dict[str, Any]:
    """Queue a pause, resume, or level-switch command for one household's site probe."""
    stamp = iso(now)
    if data.action == "pause":
        ctype, payload = "dns_pause", {"minutes": data.minutes}
        detail = f"Paused {data.minutes}m (demo)" if demo_apply else None
    elif data.action == "resume":
        ctype, payload = "dns_resume", {}
        detail = "Protection resumed (demo)" if demo_apply else None
    else:
        ctype, payload = "dns_level", {"level": data.level}
        detail = f"Level {data.level} set (demo)" if demo_apply else None

    if demo_apply:
        snap = conn.execute(
            "SELECT health_json FROM dns_snapshots WHERE household_id = ?", (data.household_id,)
        ).fetchone()
        if snap:
            if data.action in ("pause", "resume"):
                conn.execute(
                    "UPDATE dns_snapshots SET protection_enabled = ? WHERE household_id = ?",
                    (0 if data.action == "pause" else 1, data.household_id),
                )
            elif data.action == "level":
                health = _stored(snap["health_json"]) or {}
                health["filtering_enabled"] = data.level == 2
                health["filter_lists_count"] = 1 if data.level == 2 else 0
                health["filter_rules_count"] = 100900 if data.level == 2 else 0
                conn.execute(
                    "UPDATE dns_snapshots SET health_json = ? WHERE household_id = ?",
                    (json.dumps(health), data.household_id),
                )

    # Supersede pending command of the same kind (never delete, so AUTOINCREMENT IDs never reuse).
    dedup_types = ("dns_pause", "dns_resume") if ctype in ("dns_pause", "dns_resume") else (ctype,)
    placeholders = ",".join("?" * len(dedup_types))
    conn.execute(
        f"UPDATE probe_commands SET status = 'superseded', detail = 'Replaced by newer command', "
        f"applied_at = ? WHERE household_id = ? AND status = 'pending' "
        f"AND command_type IN ({placeholders})",
        (stamp, data.household_id, *dedup_types),
    )
    cur = conn.execute(
        "INSERT INTO probe_commands (household_id, command_type, payload_json, status, detail, "
        "created_at, applied_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            data.household_id,
            ctype,
            json.dumps(payload),
            "applied" if demo_apply else "pending",
            detail,
            stamp,
            stamp if demo_apply else None,
        ),
    )
    return {
        "id": int(cur.lastrowid),
        "household_id": data.household_id,
        "command_type": ctype,
        "payload": payload,
        "status": "applied" if demo_apply else "pending",
        "detail": detail,
        "created_at": stamp,
        "applied_at": stamp if demo_apply else None,
    }


def list_recent_commands(
    conn: sqlite3.Connection, now: datetime, *, household_id: int | None = None
) -> list[dict[str, Any]]:
    cutoff = iso(now - timedelta(hours=24))
    home_names = {
        r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM households")
    }
    if household_id is None:
        rows = conn.execute(
            "SELECT * FROM probe_commands WHERE status = 'pending' OR created_at >= ? "
            "ORDER BY id DESC LIMIT 12",
            (cutoff,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM probe_commands WHERE household_id = ? "
            "AND (status = 'pending' OR created_at >= ?) ORDER BY id DESC LIMIT 12",
            (household_id, cutoff),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "household_id": r["household_id"],
            "household_name": home_names.get(r["household_id"], ""),
            "command_type": r["command_type"],
            "payload": _stored(r["payload_json"]) or {},
            "status": r["status"],
            "detail": r["detail"],
            "created_at": r["created_at"],
            "applied_at": r["applied_at"],
        }
        for r in rows
    ]


def custom_blocklist_txt(
    conn: sqlite3.Connection, now: datetime, *, household_id: int | None = None
) -> str:
    """Render owner custom rules in standard AdGuard Home / Pi-hole subscribeable format."""
    rules = list_custom_rules(conn, household_id=household_id)
    lines = [
        "! Title: Home Pulse Community Custom Blocklist",
        "! Homepage: https://najariya.github.io/home-pulse-public",
        "! Format: AdGuard Home / Adblock",
        f"! Rules: {len(rules)}",
        f"! Updated: {now.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
    ]
    for r in rules:
        note = f" - {r['note']}" if r.get("note") else ""
        lines.append(f"! [{r['category']}]{note}")
        lines.append(r["rule"])
    return "\n".join(lines) + "\n"


def traffic_summary(conn: sqlite3.Connection, now: datetime, *,
                    household_id: int | None = None) -> dict[str, Any]:  # fmt: skip
    """What every home looked up in the last 24 hours, for the owner only: it says who asked for
    what. A summary goes stale after 20 minutes without a new one (shown, and said so) and is
    left out after a day."""
    homes = [home for home in list_households(conn, now)
             if household_id is None or home["id"] == household_id]  # fmt: skip
    snapshots = {row["household_id"]: row for row in conn.execute("SELECT * FROM dns_snapshots")}
    households, kept = [], {}
    hourly = {"queries": [0] * 24, "blocked": [0] * 24, "malware": [0] * 24}
    for home in homes:
        row = snapshots.get(home["id"])
        reported_at = parse_ts(row["reported_at"]) if row else None
        age = now - reported_at if reported_at else None
        view = {"id": home["id"], "name": home["name"], "connected": False, "is_stale": False,
                "reported_at": row["reported_at"] if row else None}  # fmt: skip
        if age is not None and age <= DNS_FORGOTTEN_AFTER:
            kept[home["id"]] = view["is_stale"] = age > DNS_STALE_AFTER
            view |= {
                "connected": not view["is_stale"], "provider": row["provider"],
                "protection_enabled": bool(row["protection_enabled"]),
                "queries_24h": row["total_queries_24h"], "blocked_24h": row["blocked_queries_24h"],
                "malware_24h": row["malware_blocked_24h"],
                "avg_processing_ms": row["avg_processing_ms"],
                "health": _stored(row["health_json"]),
            }  # fmt: skip
            view["hourly"] = {key: _hours_until(now, row[f"hourly_{key}_json"], reported_at)
                              for key in hourly}  # fmt: skip
            for key, series in hourly.items():
                hourly[key] = [a + b for a, b in zip(series, view["hourly"][key], strict=True)]
        households.append(view)
    clients = []
    for row in conn.execute(
        # The device as it is called now, and only while it is an active one of this home.
        "SELECT s.*, h.name AS household_name, d.id AS live_id, d.name AS device_name, "
        "d.category AS device_category, f.deduced_label, f.hostname "
        "FROM dns_device_stats s JOIN households h ON h.id = s.household_id "
        "LEFT JOIN devices d ON d.id = s.device_id AND d.archived = 0 "
        "AND d.household_id = s.household_id "
        "LEFT JOIN discovered_devices f ON f.id = s.discovered_id"
    ):
        if row["household_id"] not in kept:
            continue
        clients.append({
            **{key: row[key] for key in (
                "client_ip", "household_id", "household_name", "device_name", "device_category",
                "discovered_id", "queries_24h", "blocked_24h", "malware_24h", "anomaly_kind",
                "anomaly_summary", "vendor_clue", "updated_at")},
            "device_id": row["live_id"],
            "display_name": row["device_name"] or row["deduced_label"] or row["hostname"]
            or row["client_ip"],
            "top_domains": _stored(row["top_domains_json"]) or [],
            "hourly": _stored(row["hourly_json"]) or [0] * 24,
            "is_stale": kept[row["household_id"]],
        })  # fmt: skip
    order = {kind: rank for rank, kind in enumerate(models.DNS_ANOMALY_KINDS)}
    clients.sort(key=lambda one: (order.get(one["anomaly_kind"], len(order)), -one["queries_24h"],
                                  one["household_id"], one["client_ip"]))  # fmt: skip
    return {
        "households": households,
        "totals": {
            **{key: sum(home.get(key, 0) for home in households)
               for key in ("queries_24h", "blocked_24h", "malware_24h")},
            "needs_review": sum(one["anomaly_kind"] is not None for one in clients),
            "connected_homes": sum(home["connected"] for home in households),
            "total_homes": len(households),
        },
        "hourly_24h": hourly,
        "clients": clients,
        "effectiveness": traffic_effectiveness(conn, now, household_id=household_id),
    }  # fmt: skip


# ---------------------------------------------------------------- action cases

CASE_EVENTS_SHOWN = 100
CASE_EVENT_MAX = 1200
# Said with every step that names a menu: no two firmware versions word them alike.
MENU_NOTE = "Menu names can differ between firmware versions."
_BROTHER_RE = re.compile(r"\bbrother\b|\b(?:DCP|MFC|HL)-?[A-Z]?\d", re.IGNORECASE)


def default_playbook(kind: str | None, device_name: str | None = None, vendor: str | None = None,
                     model: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """The built-in steps for a kind of finding: fixed text, no AI. Empty for any other kind."""
    device = (device_name or "the device")[:120]
    steps: list[tuple[str, str]] = []
    if kind == "telnet_open":
        if _BROTHER_RE.search(" ".join(filter(None, (device_name, vendor, model)))):
            steps = [
                ("Open the printer's own admin page",
                 f"In a browser on the same network, open the address of {device} and log in as "
                 "administrator. The first password is often on a label on the back."),
                ("Turn Telnet off (port 23)",
                 "Go to Network, then Protocol, and untick Telnet. Leave the ticks for printing "
                 f"(Raw Port 9100, IPP, AirPrint) and for HTTPS as they are. {MENU_NOTE}"),
                ("Save and restart the printer",
                 "Press Submit. If the printer asks to restart so the change takes effect, say "
                 "yes, then print a test page."),
            ]  # fmt: skip
        else:
            steps = [
                ("Open the device's own admin page",
                 f"In a browser on the same network, open the address of {device} and log in as "
                 "administrator."),
                ("Turn Telnet off (port 23)",
                 "Look under Network, Services, Management or Security. Leave what you use every "
                 f"day, such as printing or HTTPS, switched on. {MENU_NOTE}"),
                ("Save and restart the device",
                 "Some devices close the port only after a restart. Check that it still works as "
                 "before."),
            ]  # fmt: skip
        steps.append(("Check port 23 again",
                      "Wait for the site probe's next look at the network. The Telnet warning "
                      "goes away by itself once the port is seen closed."))  # fmt: skip
    elif kind == "security_advisory":
        steps = [
            ("Read the note and look at the setting",
             f"Open {device} in Home Pulse, read its security note, then look at that setting on "
             f"the device itself. {MENU_NOTE}"),
            ("Decide: fix it or accept it",
             "Fix it if you can without losing something you need. Otherwise accept the risk and "
             "write down why."),
            ("Save the proof",
             "Attach a screenshot or write a short note, so you know next year what was decided."),
            ("Close the case or keep tracking",
             "Mark it resolved once it is fixed. Leave it in progress if you want to look again."),
        ]  # fmt: skip
    elif kind == "firmware_update":
        steps = [
            ("Check the vendor's official page",
             f"Confirm the latest version for the exact model and hardware revision of {device}. "
             "Use only the vendor's own site or app."),
            ("Save a config backup first",
             "Export the settings from the device's admin page and attach the file to this case. "
             f"{MENU_NOTE}"),
            ("Install the update",
             "Pick a quiet moment, and do not cut the power while it runs."),
            ("Mark it verified",
             "Check the new version on the device, then press Mark verified in its Firmware tab."),
        ]  # fmt: skip
    elif kind == "firmware_eol":
        steps = [
            ("Look at your options",
             f"The vendor no longer fixes security problems in {device}. Replace it, or keep it "
             "away from the internet and from your other devices, for example on a guest network."),
            ("Write down the decision and a date",
             "Note what you chose and by when. Add a renewal reminder if you plan to buy a new "
             "one."),
            ("Accept the risk or schedule the upgrade",
             "Accept the risk if it stays as it is. Otherwise keep the case in progress until the "
             "new device is in."),
        ]  # fmt: skip
    elif kind == "discovered_pending":
        steps = [
            ("Match it with something you own",
             f"Look for the IP address or host name of {device} in the router's client list, or "
             "switch devices off one by one and see which one goes quiet."),
            ("Approve it and give it a name",
             "If it is yours, press Approve in Devices -> Needs Review and name it."),
            ("Otherwise mark it as a guest, or ignore it",
             "A visitor's phone is a guest. If nobody knows it, flag it and change the Wi-Fi "
             "password."),
        ]  # fmt: skip
    elif kind == "dns_anomaly":
        steps = [
            ("Read the flagged names",
             f"Open DNS & Updates -> AdGuard DNS, pick {device} and read the names marked in "
             "color. A name that belongs to an app or a maker you know is usually harmless."),
            ("Work out which device it is",
             "If the maker clue fits something you own, give the device that name in Home Pulse. "
             "One still waiting at the gate has to be approved first."),
            ("Check the device itself",
             "Blocked bad site: update the device, remove apps nobody knows and, on a computer, "
             "run a virus scan. Camera on a cloud relay: look for P2P or cloud access in its "
             f"settings, and switch it off if nobody watches from outside. {MENU_NOTE}"),
            ("Keep the proof if you like",
             "Attach a screenshot, or write a short note about what you found."),
            ("Close the case or accept it",
             "Mark it resolved once it is fixed or explained. Accept the risk if it stays as it "
             "is on purpose."),
        ]  # fmt: skip
    return [{"title": title, "detail": detail, "done": False} for title, detail in steps]


_CASE_SQL = """
    SELECT c.*, h.name AS household_name, d.name AS device_name,
      (SELECT COUNT(*) FROM attachments a WHERE a.action_case_id = c.id) AS attachment_count
    FROM action_cases c JOIN households h ON h.id = c.household_id
    LEFT JOIN devices d ON d.id = c.device_id
"""


def _case_view(row: Row) -> dict[str, Any]:
    case = dict(row)
    playbook = _stored(case.pop("playbook_json"))
    return case | {"playbook": playbook if isinstance(playbook, list) else [],
                   "save_to_obsidian": bool(case["save_to_obsidian"])}  # fmt: skip


def log_case_event(conn: sqlite3.Connection, case_id: int, kind: str, summary: str,
                   now: datetime) -> None:  # fmt: skip
    """One line in a case's history. The case counts as worked on just now."""
    _update(conn, "action_cases", case_id, {"updated_at": iso(now)})
    _insert(conn, "case_events", {"case_id": case_id, "kind": kind,
                                  "summary": _one_line(summary)[:CASE_EVENT_MAX],
                                  "created_at": iso(now)})  # fmt: skip


def list_action_cases(conn: sqlite3.Connection, *, household_id: int | None = None,
                      device_id: int | None = None,
                      status: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Cases still being worked on first, then the most serious, then the latest."""
    rows = conn.execute(
        f"{_CASE_SQL} WHERE (? IS NULL OR c.household_id = ?) AND (? IS NULL OR c.device_id = ?) "
        "AND (? IS NULL OR c.status = ?) ORDER BY c.closed_at IS NOT NULL, "
        "CASE c.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, "
        "c.updated_at DESC, c.id DESC",
        (household_id, household_id, device_id, device_id, status, status),
    )
    return [_case_view(row) for row in rows]


def get_action_case(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    """One case with its history (newest first) and its files."""
    row = conn.execute(f"{_CASE_SQL} WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        raise NotFound(f"action_cases {case_id}")
    events = conn.execute(
        "SELECT id, kind, summary, created_at FROM case_events WHERE case_id = ? "
        "ORDER BY created_at DESC, id DESC LIMIT ?", (case_id, CASE_EVENTS_SHOWN))  # fmt: skip
    return _case_view(row) | {
        "events": [dict(event) for event in events],
        "attachments": [attachment_view(file)
                        for file in list_attachments(conn, action_case_id=case_id)],
    }  # fmt: skip


def open_or_get_case(conn: sqlite3.Connection, data: ActionCaseIn, now: datetime,
                     ) -> dict[str, Any]:  # fmt: skip
    """The case for a finding: the one its ``issue_key`` already has, whatever its status (a
    closed one is not re-opened behind the owner's back), else a new one with its first steps."""
    get_row(conn, "households", data.household_id)
    device = found = None
    if data.device_id is not None:
        device = get_row(conn, "devices", data.device_id)
        if device["household_id"] != data.household_id:
            raise NotFound("device in this household")
    if data.discovered_id is not None:
        found = get_row(conn, "discovered_devices", data.discovered_id)
        if found["household_id"] != data.household_id:
            raise NotFound("discovered device in this household")
    if data.issue_key:
        known = conn.execute("SELECT id, household_id FROM action_cases WHERE issue_key = ?",
                             (data.issue_key,)).fetchone()  # fmt: skip
        if known and known["household_id"] != data.household_id:
            raise Conflict("Another home already has a case for this finding.")
        if known:
            return get_action_case(conn, known["id"])
    if data.playbook is not None:
        playbook = [step.model_dump() for step in data.playbook]
    elif device is not None:
        playbook = default_playbook(data.kind, device["name"], device["vendor"], device["model"])
    else:
        name = found and (found["deduced_label"] or found["hostname"] or found["ip_address"])
        playbook = default_playbook(data.kind, name)
    case_id = _insert(conn, "action_cases", {
        **data.model_dump(exclude={"playbook", "kind"}), "playbook_json": json.dumps(playbook),
        "created_at": iso(now), "updated_at": iso(now),
    })  # fmt: skip
    log_case_event(conn, case_id, "created", data.title, now)
    return get_action_case(conn, case_id)


def _change_case(conn: sqlite3.Connection, case: Row, changes: Mapping[str, Any], now: datetime,
                 reason: str = "") -> None:  # fmt: skip
    """Save changed columns. A new status also sets or clears ``closed_at`` and is logged."""
    before, after = case["status"], changes.get("status", case["status"])
    values = {**changes, "updated_at": iso(now)}
    if after != before:
        values["closed_at"] = iso(now) if after in CLOSED_CASES else None
    _update(conn, "action_cases", case["id"], values)
    if after != before:
        reopened = before in CLOSED_CASES and after not in CLOSED_CASES
        moved = f"{CASE_STATUSES[before]} to {CASE_STATUSES[after]}"
        log_case_event(conn, case["id"], "reopened" if reopened else "status_changed",
                       f"{moved}. {reason}" if reason else f"{moved}.", now)  # fmt: skip


def update_action_case(conn: sqlite3.Connection, case_id: int, data: ActionCasePatch,
                       now: datetime) -> dict[str, Any]:  # fmt: skip
    case = get_row(conn, "action_cases", case_id)
    changes = data.model_dump(exclude_none=True)
    if "playbook" in changes:
        changes["playbook_json"] = json.dumps(changes.pop("playbook"))
    _change_case(conn, case, changes, now)
    return get_action_case(conn, case_id)


def apply_case_actions(conn: sqlite3.Connection, case_id: int, data: CaseApplyIn,
                       now: datetime) -> dict[str, Any]:  # fmt: skip
    """Make the changes the owner approved, all or none: the caller rolls back when one is
    refused. A device is changed the way its Edit form would, with the same checks, and only in
    the case's own home, whatever the proposal says."""
    case = get_row(conn, "action_cases", case_id)
    case_changes: dict[str, Any] = {}
    reason, said = "", []
    for action in data.actions:
        if action.type == "set_case_status":
            case_changes["status"], reason = action.status, action.reason
            said.append(f"case marked {CASE_STATUSES[action.status]}")
            continue
        if action.type == "set_case_note":
            current = case_changes.get("resolution_note", case["resolution_note"])
            merged = f"{current}\n{action.resolution_note}" if current else action.resolution_note
            if len(merged) > 4000:
                raise Rejected(
                    "Adding that note would make the case note longer than 4,000 characters."
                )
            case_changes["resolution_note"] = merged
            said.append("note saved")
            continue
        device = get_row(conn, "devices", action.device_id)
        if device["household_id"] != case["household_id"]:
            raise Rejected("That device is in another home than this case.")
        if action.type == "set_device_security":
            changes = {"security_level": action.security_level,
                       "security_note": action.security_note}  # fmt: skip
            told = ("security flag cleared" if action.security_level == "ok" else
                    f"security {models.SECURITY_LEVELS[action.security_level].lower()} set")
        elif action.type == "set_device_parent":
            parent = action.parent_device_id  # save_device refuses other homes and loops
            changes = {"parent_device_id": parent}
            told = (f"connected to {get_row(conn, 'devices', parent)['name']}" if parent
                    else "no longer connected to anything")  # fmt: skip
        else:
            changes = action.changes()
            told = ", ".join(f"{key} set to {value}" for key, value in changes.items())
        save_device(conn, device_input(device, changes), now, device["id"])
        said.append(f"{device['name']}: {told}")
    log_case_event(conn, case_id, "applied", "; ".join(said), now)
    _change_case(conn, case, case_changes, now, reason)
    return get_action_case(conn, case_id) | {"applied_count": len(data.actions)}


# -------------------------------------------------------------- needs attention


@dataclass(frozen=True)
class AttentionItem:
    kind: str  # site_outage | device_offline | lifecycle_overdue | firmware_eol |
    #            firmware_update | telnet_open | lifecycle_expiring | firmware_check_due |
    #            discovered_pending
    severity: int  # 0 = act now ... 4 = calm note
    tone: str  # err | warn | info (drives colour; red is only for real problems)
    icon: str
    title: str
    detail: str
    household_id: int
    household_name: str
    device_id: int | None = None
    lifecycle_id: int | None = None
    admin_url: str | None = None
    release_url: str | None = None
    count: int = 1
    suppressed_count: int = 0  # device_offline: devices behind it whose own alert it stands for


def ago(moment: datetime | None, now: datetime) -> str:
    if moment is None:
        return "never"
    minutes = int((now - moment).total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    if minutes < 48 * 60:
        return f"{minutes // 60} h ago"
    return f"{minutes // (24 * 60)} days ago"


def _outage_behind(device: Row, active: Mapping[int, Row], core: Mapping[int, str]) -> int | None:
    """Which device's outage explains this one: the topmost device upstream of it that is down
    itself (its own alert is the one that shows, so each device behind it is counted once,
    there), or None when nothing upstream is down. ``core`` holds the status of every always-on
    device.

    The walk stops at an always-on device that answers: the probe gets that far, so nothing
    above it is the reason. A passive, manual or unknown device proves nothing and is walked
    past. The walk stays in the home and among active devices. Bad data that links devices in a loop
    has no top, so nothing is explained away: every device in or behind it alerts by itself."""
    explains, seen, current = None, {device["id"]}, device["parent_device_id"]
    while current is not None:
        if current in seen:
            return None
        seen.add(current)
        parent = active.get(current)
        if parent is None or parent["household_id"] != device["household_id"]:
            break
        status = core.get(current)
        if status in ("online", "degraded"):
            break
        if status == "offline":
            explains = current
        current = parent["parent_device_id"]
    return explains


def build_attention(*, households: Iterable[Row], devices: Iterable[Row], firmware: Iterable[Row],
                    lifecycle: Iterable[Row], pending: Mapping[int, int],
                    now: datetime) -> list[AttentionItem]:  # fmt: skip
    """Pure triage. Everything that needs Naveen, most urgent first, and nothing else.

    - A household is unreachable only if its probe has checked in before and is now overdue.
    - A device alerts only when it is ``always_on``, stored offline, and its probe is live.
      Passive and manual devices never alert; unknown is not offline.
    - A device behind another one that is alerting (a camera behind a dead switch) does not
      alert as well: the upstream alert says how many it stands for. A passive or manual
      device upstream has no alert of its own, so it never silences one, and an always-on one
      that answers in between shows the two outages are separate, so both alert.
    - A tracked device that answers on Telnet (``service_hints``) is worth fixing whatever its
      role: a passive device with an open door has an open door.
    - ``firmware`` rows are firmware_records joined with their device (name, household_id,
      archived, admin_url); ``lifecycle`` rows are lifecycle_items.
    """
    households = list(households)
    names = {h["id"]: h["name"] for h in households}
    states = {h["id"]: probe_state(h, now) for h in households}
    today = today_local(now)
    items: list[AttentionItem] = []

    for house in households:
        if states[house["id"]] == "unreachable":
            items.append(AttentionItem(
                "site_outage", 0, "err", "cloud_off", f"{house['name']} is unreachable",
                f"The site probe last checked in {ago(parse_ts(house['last_seen_at']), now)}. "
                "Internet, power or the probe machine may be down. Device statuses there are "
                "unknown until it reports again.",
                house["id"], house["name"],
            ))  # fmt: skip

    active = {device["id"]: device for device in devices if not device["archived"]}
    core = {
        device["id"]: effective_status(device, states.get(device["household_id"], "never"))
        for device in active.values() if device["role_mode"] == "always_on"
    }  # fmt: skip
    causes = {device_id: _outage_behind(active[device_id], active, core)
              for device_id, status in core.items() if status == "offline"}  # fmt: skip
    behind = Counter(cause for cause in causes.values() if cause is not None)
    for device_id, device in active.items():
        if device_id not in causes or causes[device_id] is not None:
            continue
        detail = f"Last seen {ago(parse_ts(device['last_seen_at']), now)}."
        count = behind[device_id]
        if count:
            detail += (" 1 connected device behind it is also unreachable." if count == 1 else
                       f" {count} connected devices behind it are also unreachable.")  # fmt: skip
        items.append(AttentionItem(
            "device_offline", 0, "err", "wifi_off", f"{device['name']} is offline", detail,
            device["household_id"], names.get(device["household_id"], ""),
            device_id=device_id, admin_url=device["admin_url"], suppressed_count=count,
        ))  # fmt: skip

    for device_id, device in active.items():
        if has_telnet_open(device["service_hints"]):
            items.append(AttentionItem(
                "telnet_open", 1, "warn", "lock_open", f"Telnet is open on {device['name']}",
                f"Unencrypted Telnet (port 23) is open on {device['name']}. Anyone on the "
                "network could try to log in without encryption. Turn Telnet off in the "
                "device's settings page.",
                device["household_id"], names.get(device["household_id"], ""),
                device_id=device_id, admin_url=device["admin_url"],
            ))  # fmt: skip

    for item in lifecycle:
        state = lifecycle_state(item, today)
        if state not in ("overdue", "expiring"):
            continue
        expiry = date.fromisoformat(item["expiry_date"])
        days = (expiry - today).days
        on = expiry.strftime("%d %b %Y")
        if state == "overdue":
            when = f"Ran out {-days} day{'s' if days != -1 else ''} ago ({on})."
        elif days == 0:
            when = "Runs out today."
        else:
            when = f"Runs out in {days} day{'s' if days != 1 else ''} ({on})."
        if item["auto_renews"]:
            when += " Set to renew automatically."
        items.append(AttentionItem(
            f"lifecycle_{state}", 1 if state == "overdue" else 2, "warn",
            "event_busy" if state == "overdue" else "event_upcoming", item["title"], when,
            item["household_id"], names.get(item["household_id"], ""),
            device_id=item["device_id"], lifecycle_id=item["id"],
        ))  # fmt: skip

    for record in firmware:
        if record["archived"]:
            continue
        state = firmware_state(record, now)
        known = (record["current_version"], record["latest_version"])
        versions = " to ".join(version for version in known if version)
        if state == "vendor_eol":
            detail = f"{eol_text(record['eol_date'])}: the vendor no longer fixes it."
            if record["update_status"] == "update_available" and versions:
                detail += f" Newer version: {versions}."
            item = ("firmware_eol", 1, "warn", "gpp_maybe")
        elif state == "update_available":
            detail = f"Firmware update available{': ' + versions if versions else ''}."
            item = ("firmware_update", 1, "warn", "system_update")
        elif state == "check_due":
            verified = parse_ts(record["last_verified_at"])
            checked = parse_ts(record["last_checked_at"])
            if verified:
                detail = f"Firmware last verified {ago(verified, now)}; check the vendor page."
            elif checked:
                detail = (f"Source checked {ago(checked, now)}, but nobody has verified this "
                          "device; compare its version yourself.")  # fmt: skip
            else:
                detail = "Firmware has never been verified; check the vendor page."
            item = ("firmware_check_due", 3, "info", "event_repeat")
        else:
            continue
        items.append(AttentionItem(
            *item, record["name"], detail,
            record["household_id"], names.get(record["household_id"], ""),
            device_id=record["device_id"], admin_url=record["admin_url"],
            release_url=record["release_url"],
        ))  # fmt: skip

    for household_id, count in pending.items():
        if count:
            items.append(AttentionItem(
                "discovered_pending", 4, "info", "radar",
                f"{count} new device{'s' if count != 1 else ''} seen on the network",
                "Review them in the discovered queue: track the ones you care about, "
                "ignore the rest.",
                household_id, names.get(household_id, ""), count=count,
            ))  # fmt: skip

    return sorted(
        items,
        key=lambda entry: (
            entry.severity, entry.kind != "site_outage", entry.household_name, entry.title
        ),
    )  # a whole home going quiet leads its severity group


def load_attention(conn: sqlite3.Connection, now: datetime) -> list[AttentionItem]:
    return build_attention(
        households=conn.execute("SELECT * FROM households").fetchall(),
        devices=conn.execute("SELECT * FROM devices WHERE archived = 0").fetchall(),
        firmware=conn.execute(
            "SELECT f.*, d.name, d.household_id, d.archived, d.admin_url "
            "FROM firmware_records f JOIN devices d ON d.id = f.device_id"
        ).fetchall(),
        lifecycle=conn.execute("SELECT * FROM lifecycle_items WHERE status = 'active'").fetchall(),
        pending=pending_counts(conn, now),
        now=now,
    )


# -------------------------------------------------------------- debug snapshot

SNAPSHOT_EVENTS = 10
_MAC_TEXT_RE = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5}"  # aa:bb:.., a-b-c-d-e-f
    r"(?:[:-][0-9A-Fa-f]{1,2}(?![0-9A-Za-z]))*(?![0-9A-Fa-f])"  # ..with any parts glued on
    r"|(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f])"  # Cisco
    r"|(?<![0-9A-Za-z])[0-9A-Fa-f]{12}(?![0-9A-Za-z])"  # bare aabbccddeeff
)
SNAPSHOT_NOTE = (
    "Redacted for sharing: MAC addresses keep only the vendor prefix; serial numbers, probe "
    "tokens, device and security notes, firmware notes other than dated sync lines, admin "
    "links, check paths and stored files are left out."
)


def mask_mac(mac: str | None) -> str | None:
    """Keep only a MAC address's vendor prefix: ``00:00:5e:••:••:••``. None when blank or not
    a MAC address."""
    try:
        normal = oui.normalize_mac(mac) if mac else None
    except ValueError:
        return None
    return f"{normal[:8]}:••:••:••" if normal else None


def _masked_mac_text(found: re.Match[str]) -> str:
    """A MAC address found in free text, cut to its vendor prefix."""
    text = found.group(0)
    if ":" not in text and "-" not in text:  # Cisco aabb.ccdd.eeff or bare aabbccddeeff
        return mask_mac(":".join(re.findall(r"[0-9A-Fa-f]{2}", text))) or "[redacted]"
    parts, lead = re.split(r"[:-]", text), ""
    if len(parts) > 6 and found.start() and found.string[found.start() - 1].isalpha():
        lead, parts = text[: len(parts[0]) + 1], parts[1:]  # the end of a word: MAC:aa:..
    if len(parts) == 6:
        return lead + (mask_mac(":".join(parts)) or "[redacted]")
    # More parts than a MAC address has: wherever it starts, only the first three show.
    return lead + ":".join(part.lower().zfill(2) for part in parts[:3]) + ":••" * (len(parts) - 3)


def redact_text(text: str | None, *, serial: str | None = None,
                secrets: Iterable[str] = ()) -> str:  # fmt: skip
    """Free text made safe to share: every full MAC address keeps only its vendor prefix,
    however it is written (``aa:bb:cc:dd:ee:ff``, ``aa-bb-..``, macOS ``a:b:c:d:e:f``, Cisco
    ``aabb.ccdd.eeff`` or bare ``aabbccddeeff``, also right after ``MAC:`` or ``host-``),
    and the serial number and any other given secret of four characters or more become
    ``[redacted]``, in any letter case."""
    out = _MAC_TEXT_RE.sub(_masked_mac_text, text or "")
    hidden = {value.strip() for value in (serial, *secrets) if value and len(value.strip()) >= 4}
    for value in sorted(hidden, key=len, reverse=True):  # longest first: no half-hidden values
        out = re.sub(re.escape(value), "[redacted]", out, flags=re.IGNORECASE)
    return out


def share_text(text: str | None, macs: Iterable[str | None], secrets: Iterable[str] = ()) -> str:
    """``redact_text`` for text that can hold a device's own name for itself, such as
    ``BRN30055C123456`` or ``ESP_ABCDEF``: also without a MAC address glued to a word, and
    without the device half of ``macs`` (every MAC address of the device it is about), which
    next to the masked address would give the rest away."""
    return device_deduce.scrub_macs(redact_text(text, secrets=secrets), macs)


def share_exact(text: str | None, macs: Iterable[str | None], secrets: Iterable[str] = ()) -> str:
    """``share_text`` for an address or a file name: takes out only ``macs``, because there any
    other long run of digits is more likely ``10.10.10.10:8080`` or ``20261222-101112``."""
    return device_deduce.scrub_own_macs(redact_text(text, secrets=secrets), macs)


def macs_by_device(conn: sqlite3.Connection) -> dict[int, list[str]]:
    """Device id -> every MAC address it has or, going by its history, once had. Archived
    devices too: their names are in the history."""
    found: dict[int, list[str]] = {}
    for row in conn.execute(
        "SELECT id AS device_id, mac_address FROM devices WHERE mac_address IS NOT NULL "
        "UNION SELECT device_id, mac_address FROM device_identities "
        "UNION SELECT device_id, mac_address FROM network_events "
        "WHERE device_id IS NOT NULL AND mac_address IS NOT NULL"
    ):  # fmt: skip
        found.setdefault(row["device_id"], []).append(row["mac_address"])
    return found


def _md(value: Any) -> str:
    """One line of snapshot text: no control characters or line breaks, table pipes escaped."""
    text = _one_line(str(value)) if value is not None else ""
    return text.replace("|", "\\|") if text else "—"


def _label(mapping: Mapping[str, Any], key: str | None) -> str:
    value = mapping.get(key or "", key)
    return _md(value[0] if isinstance(value, tuple) else value)


def _ist(stamp: str | None) -> str:
    moment = parse_ts(stamp)
    return moment.astimezone(IST).strftime("%Y-%m-%d %H:%M IST") if moment else "never"


def shareable_target(check_type: str, target: str | None) -> str:
    """A health-check target without anything after the host: an HTTP path or query could
    carry a session or token. Ping and TCP targets are only a host (and port) already."""
    target = target or ""
    if check_type == "http":
        parts = urlsplit(target)
        target = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}" if parts.netloc else ""
    return target


def synced_lines(notes: str | None, secrets: Iterable[str] = ()) -> list[str]:
    """Of a firmware record's notes, only the dated lines firmware sync wrote, redacted.
    Naveen's own lines can hold anything (a password, a support PIN), so they never leave."""
    return [redact_text(line, secrets=secrets)
            for line in (notes or "").splitlines() if _SYNC_LINE_RE.match(line)]  # fmt: skip


def _safe_check(device: Row, macs: Iterable[str], hidden: list[str]) -> str:
    """The health check without anything after the host, or the device's own MAC in it."""
    if device["role_mode"] == "manual" or device["check_type"] == "none":
        return "none"
    target = shareable_target(device["check_type"], device["check_target"])
    return f"{device['check_type']} {share_exact(target, macs, hidden)}".strip()


def known_serials(conn: sqlite3.Connection) -> list[str]:
    """Every serial number on record in every home, archived devices included: one can turn up
    anywhere."""
    return [
        row["serial_number"]
        for row in conn.execute(
            "SELECT serial_number FROM devices WHERE serial_number IS NOT NULL "
            "AND serial_number != ''"
        )
    ]


def known_macs(conn: sqlite3.Connection) -> list[str]:
    """Every MAC address on record in every home, normalized: of tracked and archived devices, of
    everything that was ever at the gate, and in the history."""
    rows = conn.execute(
        "SELECT mac_address FROM devices UNION SELECT mac_address FROM device_identities "
        "UNION SELECT mac_address FROM discovered_devices "
        "UNION SELECT mac_address FROM network_events"
    )
    found = {device_deduce._normal_mac(row["mac_address"]) for row in rows}
    return sorted(filter(None, found))


def _household_secrets(conn: sqlite3.Connection, household_id: int) -> list[str]:
    """Every serial number in the home, archived devices included: a serial can turn up in
    another device's notes or history."""
    return [
        row["serial_number"]
        for row in conn.execute(
            "SELECT serial_number FROM devices WHERE household_id = ? AND serial_number IS NOT "
            "NULL AND serial_number != ''",
            (household_id,),
        )
    ]


def _snapshot_head(house: Row, title: str, now: datetime) -> list[str]:
    last = ago(parse_ts(house["last_seen_at"]), now)
    probe = {
        "never": "never reported (no site probe has checked in yet)",
        "ok": f"reporting (last report {last})",
        "unreachable": f"silent (last report {last}; heartbeat overdue)",
    }[probe_state(house, now)]
    return [
        f"# Home Pulse debug snapshot: {title}",
        "",
        f"Generated {_ist(iso(now))} by Home Pulse {__version__}. {SNAPSHOT_NOTE}",
        "",
        "## Home",
        f"- Name: {_md(house['name'])}",
        f"- Subnet: {_md(house['subnet_cidr'])}",
        f"- Site probe: {probe}; probe version {_md(house['last_probe_version'])}",
    ]


def _event_lines(rows: Iterable[Row], hidden: list[str],
                 macs: Mapping[int, list[str]]) -> list[str]:  # fmt: skip
    lines = []
    for event in rows:
        own = [event["mac_address"], *macs.get(event["device_id"], ())]
        line = (f"- {_ist(event['created_at'])} · {_label(models.EVENT_TYPES, event['event_type'])}"
                f" · {_md(share_text(event['summary'], own, hidden))}")  # fmt: skip
        if event["ip_address"]:
            line += f" · IP {_md(event['ip_address'])}"
        if event["mac_address"]:
            line += f" · MAC {mask_mac(event['mac_address']) or '[redacted]'}"
        lines.append(line)
    return lines or ["- None recorded."]


def _checklist_lines(conn: sqlite3.Connection, household_id: int, now: datetime) -> list[str]:
    items = [item for item in checklist_views(conn, now) if item["household_id"] == household_id]
    done = sum(item["verified"] for item in items)
    return [f"## Safety checklist: {done} of {len(items)} verified"] + [
        f"- [{'x' if item['verified'] else ' '}] {_md(item['label'])}"
        + (" (expired)" if item["expired"] else "")
        for item in items
    ]


def _firmware_cell(row: Row, now: datetime) -> str:
    if not row["tier"]:
        return "not tracked"
    state = models.FIRMWARE_STATES[firmware_state(_joined_firmware(row), now)][0]
    return f"{row['current_version'] or '?'} → {row['latest_version'] or '?'} ({state})"


def build_device_debug_snapshot(conn: sqlite3.Connection, device_id: int,
                                now: datetime) -> dict[str, Any]:  # fmt: skip
    """A Markdown summary of one device to paste into a support chat, redacted: no serial
    numbers, probe tokens, device notes, admin links or files, and of the firmware notes
    only the dated lines firmware sync wrote (Naveen's own lines can hold anything); MAC
    addresses keep only their vendor prefix, also inside those lines and history."""
    device = get_row(conn, "devices", device_id)
    house = get_row(conn, "households", device["household_id"])
    hidden, macs = _household_secrets(conn, house["id"]), macs_by_device(conn)

    def clean(value: Any) -> str:
        return _md(redact_text(str(value), secrets=hidden)) if value not in (None, "") else "—"

    def named(value: str | None, whose: int = device_id) -> str:
        return _md(share_text(value, macs.get(whose, ()), hidden))

    def said(key: str) -> str:  # the device's own words: also without any IP address
        safe = share_text(device[key], macs.get(device_id, ()), hidden)
        return _md(device_deduce.scrub(safe, device["mac_address"], hidden))

    parent = conn.execute(
        "SELECT id, name FROM devices WHERE id = ?", (device["parent_device_id"],)
    ).fetchone() if device["parent_device_id"] else None  # fmt: skip
    shown = effective_status(device, probe_state(house, now))
    status = _label(models.DEVICE_STATUSES, shown)
    if shown != device["status"]:
        status += (f" (last stored answer: {_label(models.DEVICE_STATUSES, device['status'])}; "
                   "not trusted while the site probe is silent)")  # fmt: skip
    uptime = uptime_24h(conn, now).get(device_id)
    answered = f"{uptime}%" if uptime is not None else "no checks"
    latency = f"{device['latency_ms']} ms" if device["latency_ms"] is not None else "—"
    others = [
        (mask_mac(row["mac_address"]) or "[redacted]")
        + (f" ({named(row['interface_label'])})" if row["interface_label"] else "")
        for row in device_macs(conn, device_id) if row["mac_address"] != device["mac_address"]
    ]  # fmt: skip
    lines = _snapshot_head(house, named(device["name"]), now) + [
        "",
        "## Device",
        f"- Name: {named(device['name'])}" + (" (archived)" if device["archived"] else ""),
        f"- Vendor / model: {named(device['vendor'])} / {named(device['model'])}",
        f"- Category: {_label(models.CATEGORIES, device['category'])} · Role: "
        f"{_label(models.ROLE_MODES, device['role_mode'])} · Link: "
        f"{_label(models.CONNECTION_TYPES, device['connection_type'])} · Connected to: "
        f"{named(parent['name'], parent['id']) if parent else 'top of the map'}",
        f"- IP: {_md(device['ip_address'])} · MAC: {mask_mac(device['mac_address']) or '—'}",
        *([f"- Other MACs: {', '.join(others)}"] if others else []),
        f"- Health check: {_md(_safe_check(device, macs.get(device_id, ()), hidden))}",
        f"- Says about itself: web page {said('banner_hints')} · mDNS {said('mdns_hints')} · "
        f"UPnP {said('ssdp_hints')} · TLS certificate {said('tls_hints')} · "
        f"open services {said('service_hints')}",
        f"- Status: {status}" + (f" · Missed checks in a row: {device['consecutive_failures']}"
                                 if device["consecutive_failures"] else ""),
        f"- Latency: {latency} · Answered in the last 24 h: {answered} · Last seen: "
        f"{_ist(device['last_seen_at'])} · Last checked: {_ist(device['last_checked_at'])}",
        "",
        "## Firmware",
    ]
    record = conn.execute(
        "SELECT * FROM firmware_records WHERE device_id = ?", (device_id,)
    ).fetchone()
    if record is None:
        lines.append("- Not tracked.")
    else:
        lines += [
            f"- Tracking: {_label(models.FIRMWARE_TIERS, record['tier'])} · State: "
            f"{_label(models.FIRMWARE_STATES, firmware_state(record, now))}",
            f"- Installed: {clean(record['current_version'])} · Latest known: "
            f"{clean(record['latest_version'])}",
            f"- Source checked: {_ist(record['last_checked_at'])} · Last verified: "
            f"{_ist(record['last_verified_at'])} · Check every "
            f"{record['check_interval_days']} days · endoflife.date: "
            f"{clean(record['eol_product'])}",
            *([f"- {eol_text(record['eol_date'])}"] if record["vendor_eol"] else []),
            f"- Release page: {clean(models.http_url(record['release_url']))}",
        ]
        synced = synced_lines(record["notes"], hidden)
        if synced:
            lines += ["- Notes (automated sync lines only):"]
            lines += [f"  > {_md(line)}" for line in synced]
    events = conn.execute(
        "SELECT * FROM network_events WHERE device_id = ? ORDER BY created_at DESC, id DESC "
        "LIMIT ?", (device_id, SNAPSHOT_EVENTS),
    ).fetchall()  # fmt: skip
    lines += ["", f"## Recent network events (newest {SNAPSHOT_EVENTS})"]
    lines += _event_lines(events, hidden, macs)
    lines += [""] + _checklist_lines(conn, house["id"], now)
    return {"markdown": "\n".join(lines) + "\n", "redacted": True}


def build_household_debug_snapshot(conn: sqlite3.Connection, household_id: int,
                                   now: datetime) -> dict[str, Any]:  # fmt: skip
    """A Markdown summary of one home to paste into a support chat, redacted the same way
    as the device snapshot: a device table with masked MACs and no serials, the newest
    history and the safety checklist."""
    house = get_row(conn, "households", household_id)
    hidden, macs = _household_secrets(conn, household_id), macs_by_device(conn)
    state = probe_state(house, now)
    uptime = uptime_24h(conn, now)
    devices = conn.execute(
        "SELECT d.*, f.tier, f.current_version, f.latest_version, f.update_status, "
        "f.release_url, f.eol_product, f.check_interval_days, f.last_verified_at, "
        "f.vendor_eol, f.last_checked_at AS firmware_checked_at FROM devices d "
        "LEFT JOIN firmware_records f ON f.device_id = d.id "
        "WHERE d.household_id = ? ORDER BY d.name, d.id",
        (household_id,),
    ).fetchall()
    names = {row["id"]: _md(share_text(row["name"], macs.get(row["id"], ()), hidden))
             for row in devices}  # fmt: skip
    active = [row for row in devices if not row["archived"]]

    def clean(value: Any) -> str:
        return _md(redact_text(str(value), secrets=hidden)) if value not in (None, "") else "—"

    lines = _snapshot_head(house, clean(house["name"]), now)
    pending = pending_counts(conn, now)[household_id]  # as everywhere else, without quiet ones
    lines += [
        f"- Devices: {len(active)} active, {len(devices) - len(active)} archived (not listed);"
        f" {pending} waiting in the discovered queue",
        "",
        "## Devices",
        "| Device | Category | Role | Link | Connected to | IP | MAC | Status | 24 h | Firmware |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in active:
        answered = uptime.get(row["id"])
        lines.append("| " + " | ".join([
            names[row["id"]], _label(models.CATEGORIES, row["category"]),
            _label(models.ROLE_MODES, row["role_mode"]),
            _label(models.CONNECTION_TYPES, row["connection_type"]),
            names.get(row["parent_device_id"], "—"),
            _md(row["ip_address"]), mask_mac(row["mac_address"]) or "—",
            _label(models.DEVICE_STATUSES, effective_status(row, state)),
            f"{answered}%" if answered is not None else "—",
            clean(_firmware_cell(row, now)),
        ]) + " |")  # fmt: skip
    events = conn.execute(
        "SELECT * FROM network_events WHERE household_id = ? ORDER BY created_at DESC, id DESC "
        "LIMIT ?", (household_id, SNAPSHOT_EVENTS),
    ).fetchall()  # fmt: skip
    lines += ["", f"## Recent network events (newest {SNAPSHOT_EVENTS})"]
    lines += _event_lines(events, hidden, macs)
    lines += [""] + _checklist_lines(conn, household_id, now)
    return {"markdown": "\n".join(lines) + "\n", "redacted": True}
