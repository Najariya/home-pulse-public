from __future__ import annotations

import re
import sqlite3
from datetime import timedelta

import pytest

from home_pulse import db, models
from home_pulse.models import HARDENING_DEFAULTS

from .conftest import NOW, add_device, add_household

TABLES = {
    "households", "devices", "health_checks", "firmware_records", "lifecycle_items",
    "attachments", "discovered_devices", "network_events", "hardening_checks",
}  # fmt: skip
V1_STAMP = "2026-06-01T00:00:00Z"


def test_schema_pragmas_and_tables(conn):
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert TABLES <= names
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS)


def test_migrate_is_idempotent_and_refuses_newer_schema(conn):
    assert db.migrate(conn) == len(db.MIGRATIONS)
    conn.execute(f"PRAGMA user_version = {len(db.MIGRATIONS) + 1}")
    with pytest.raises(RuntimeError, match="newer"):
        db.migrate(conn)


def test_failed_migration_rolls_back_completely(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS, "CREATE TABLE extra (id); SELECT nope;"])
    connection = db.connect(tmp_path / "broken.db")
    with pytest.raises(sqlite3.Error):
        db.migrate(connection)
    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
    assert "extra" not in names
    assert connection.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) - 1
    connection.close()


def test_constraints_reject_bad_enums_and_orphans(conn, now):
    stamp = db.iso(now)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO devices (household_id, name, created_at, updated_at) VALUES (99, 'x', ?, ?)",
            (stamp, stamp),
        )
    home = add_household(conn)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO devices (household_id, name, role_mode, created_at, updated_at) "
            "VALUES (?, 'x', 'sometimes', ?, ?)",
            (home, stamp, stamp),
        )


def _check(conn, device_id, status, moment):
    conn.execute(
        "INSERT INTO health_checks (device_id, status, checked_at) VALUES (?, ?, ?)",
        (device_id, status, db.iso(moment)),
    )


def test_uptime_24h_counts_only_the_last_day(conn, now):
    home = add_household(conn)
    router = add_device(conn, home)
    silent = add_device(conn, home, name="Never checked")
    for hours, status in [(1, "online"), (2, "degraded"), (3, "offline"), (4, "online")]:
        _check(conn, router, status, now - timedelta(hours=hours))
    _check(conn, router, "offline", now - timedelta(hours=30))  # outside the window
    uptime = db.uptime_24h(conn, now)
    assert uptime[router] == 75.0
    assert silent not in uptime  # unknown stays unknown, never 0% or 100%


def test_prune_removes_only_checks_older_than_30_days(conn, now):
    device = add_device(conn, add_household(conn))
    _check(conn, device, "online", now - timedelta(days=31))
    _check(conn, device, "online", now - timedelta(days=29))
    assert db.prune_health_checks(conn, now) == 1
    assert conn.execute("SELECT COUNT(*) FROM health_checks").fetchone()[0] == 1


def test_online_backup_is_a_complete_copy(conn, tmp_path):
    add_household(conn, name="Backed Up Home")
    conn.commit()
    target = tmp_path / "copy.db"
    db.backup(conn, target)
    copy = sqlite3.connect(target)
    assert copy.execute("SELECT name FROM households").fetchone()[0] == "Backed Up Home"
    assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    copy.close()


# ------------------------------------------------------------ schema v2


def v1_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v1 code left it, with a little of everything."""
    conn = db.connect(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[0]}\nPRAGMA user_version = 1;\nCOMMIT;")
    s = V1_STAMP
    conn.executescript(f"""
        INSERT INTO households (id, name, subnet_cidr, created_at, updated_at)
            VALUES (1, 'Home', '192.0.2.0/24', '{s}', '{s}'),
                   (2, 'Parents', '198.51.100.0/24', '{s}', '{s}');
        INSERT INTO devices (id, household_id, name, category, role_mode, check_type,
            check_target, ip_address, created_at, updated_at)
            VALUES (1, 1, 'Router', 'router', 'always_on', 'ping', '192.0.2.1', '192.0.2.1',
                    '{s}', '{s}'),
                   (2, 2, 'Camera', 'camera', 'always_on', 'ping', '198.51.100.9',
                    '198.51.100.9', '{s}', '{s}');
        INSERT INTO discovered_devices (id, household_id, ip_address, mac_address, state,
            promoted_device_id, first_seen_at, last_seen_at)
            VALUES (1, 1, '192.0.2.50', '00:00:5e:00:53:50', 'pending', NULL, '{s}', '{s}'),
                   (2, 1, '192.0.2.51', '00:00:5e:00:53:51', 'ignored', NULL, '{s}', '{s}'),
                   (3, 1, '192.0.2.1', '00:00:5e:00:53:01', 'promoted', 1, '{s}', '{s}');
        INSERT INTO attachments (id, household_id, device_id, kind, original_filename,
            stored_filename, size_bytes, uploaded_at)
            VALUES (7, 1, 1, 'config_backup', 'router.cfg', '{"a" * 32}', 10, '{s}'),
                   (8, 2, NULL, 'receipt', 'bill.pdf', '{"b" * 32}', 20, '{s}');
    """)
    return conn


def test_v1_database_upgrades_to_the_newest_and_keeps_every_row(tmp_path):
    path = tmp_path / "old.db"
    v1_database(path).close()
    conn = db.open_db(path)  # what the app does at start-up
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    devices = conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
    assert [d["name"] for d in devices] == ["Router", "Camera"]
    for device in devices:  # the new columns start empty, not guessed
        assert (device["hw_icon"], device["parent_device_id"], device["connection_type"],
                device["security_level"], device["security_note"]) == ("", None, "wired", "ok", "")
    queue = conn.execute("SELECT id, state, promoted_device_id FROM discovered_devices")
    assert [tuple(r) for r in queue] == [(1, "pending", None), (2, "ignored", None),
                                         (3, "promoted", 1)]  # fmt: skip
    files = conn.execute("SELECT id, kind, stored_filename FROM attachments ORDER BY id")
    assert [tuple(r) for r in files] == [(7, "config_backup", "a" * 32), (8, "receipt", "b" * 32)]
    checks = conn.execute("SELECT household_id, check_key, label, detail, verified "
                          "FROM hardening_checks ORDER BY id").fetchall()  # fmt: skip
    expected = [(home, key, label, detail, 0) for home in (1, 2)
                for key, label, detail in HARDENING_DEFAULTS]  # fmt: skip
    assert [tuple(r) for r in checks] == expected  # backfill matches what new homes get
    indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_discovered_mac", "idx_discovered_state", "idx_attachments_device",
            "idx_devices_parent", "idx_events_household_time"} <= indexes  # fmt: skip
    # the widened CHECKs accept the new values; the old unique MAC rule still holds
    conn.execute("UPDATE discovered_devices SET state = 'guest' WHERE id = 1")
    conn.execute("UPDATE discovered_devices SET state = 'quarantined' WHERE id = 2")
    conn.execute("UPDATE attachments SET kind = 'firmware_copy' WHERE id = 7")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO discovered_devices (household_id, ip_address, mac_address, "
                     "first_seen_at, last_seen_at) VALUES (1, '192.0.2.99', "
                     "'00:00:5e:00:53:50', 'x', 'x')")  # fmt: skip
    assert db.migrate(conn) == 13  # running again changes nothing
    conn.close()


def test_failed_v2_upgrade_leaves_the_v1_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    v1_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [db.MIGRATIONS[0], db.MIGRATIONS[1] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert not names & {"network_events", "hardening_checks", "discovered_devices_v2",
                        "attachments_v2"}  # fmt: skip
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(devices)")}
    assert "hw_icon" not in columns and "parent_device_id" not in columns
    assert conn.execute("SELECT COUNT(*) FROM discovered_devices").fetchone()[0] == 3
    assert conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 2
    conn.close()


@pytest.mark.parametrize(
    ("column", "value"),
    [("hw_icon", "spaceship"), ("connection_type", "pigeon"), ("security_level", "panic")],
)
def test_v2_device_columns_reject_unknown_values(conn, column, value):
    device = add_device(conn, add_household(conn))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(f"UPDATE devices SET {column} = ? WHERE id = ?", (value, device))  # noqa: S608


def test_v2_links_events_and_checklists_follow_their_owners(conn):
    home = add_household(conn)
    router = add_device(conn, home)
    camera = add_device(conn, home, name="Camera", parent_device_id=router,
                        check_target="192.0.2.9")  # fmt: skip
    stamp = db.iso(NOW)
    conn.execute("INSERT INTO network_events (household_id, device_id, event_type, summary, "
                 "created_at) VALUES (?, ?, 'offline', 'Camera went offline.', ?)",
                 (home, camera, stamp))  # fmt: skip
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO network_events (household_id, event_type, summary, created_at)"
                     " VALUES (?, 'exploded', 'x', ?)", (home, stamp))  # fmt: skip
    with pytest.raises(sqlite3.IntegrityError):  # one row per check per home
        conn.execute("INSERT INTO hardening_checks (household_id, check_key, label, detail, "
                     "updated_at) VALUES (?, 'malware_dns', 'x', 'x', ?)", (home, stamp))
    conn.execute("DELETE FROM devices WHERE id = ?", (router,))
    assert conn.execute("SELECT parent_device_id FROM devices WHERE id = ?",
                        (camera,)).fetchone()[0] is None  # upstream gone: link cleared
    conn.execute("DELETE FROM devices WHERE id = ?", (camera,))
    event = conn.execute("SELECT device_id, summary FROM network_events").fetchone()
    assert tuple(event) == (None, "Camera went offline.")  # history outlives the device
    conn.execute("DELETE FROM households WHERE id = ?", (home,))
    assert conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM hardening_checks").fetchone()[0] == 0


def test_prune_removes_only_events_older_than_90_days(conn, now):
    home = add_household(conn)
    for days in (91, 89):
        conn.execute("INSERT INTO network_events (household_id, event_type, summary, created_at) "
                     "VALUES (?, 'joined', 'x', ?)", (home, db.iso(now - timedelta(days=days))))
    assert db.prune_network_events(conn, now) == 1
    assert conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == 1


def test_hourly_history_buckets_the_last_day(conn, now):
    home = add_household(conn)
    device = add_device(conn, home)
    quiet = add_device(conn, home, name="Quiet")
    _check(conn, device, "online", now - timedelta(minutes=10))  # this hour: newest bucket
    _check(conn, device, "online", now - timedelta(hours=2, minutes=5))
    _check(conn, device, "offline", now - timedelta(hours=2, minutes=35))  # mixed hour
    _check(conn, device, "offline", now - timedelta(hours=5, minutes=1))  # all down
    _check(conn, device, "unknown", now - timedelta(hours=7))  # unknown is not drawn
    _check(conn, device, "online", now - timedelta(hours=25))  # too old
    conn.execute("UPDATE health_checks SET latency_ms = 4.0 WHERE status = 'online'")
    bars, latency = db.hourly_history(conn, now)[device]
    assert len(bars) == len(latency) == 24
    assert bars[23] == 1 and bars[21] == 2 and bars[18] == 3 and bars[16] is None
    assert latency[23] == 4.0 and latency[18] is None
    assert sum(bar is not None for bar in bars) == 3
    assert quiet not in db.hourly_history(conn, now)  # unknown stays unknown


# ------------------------------------------------------------ schema v3

V3_COLUMNS = ("service_hints", "deduced_label", "deduced_category", "deduced_action",
              "deduced_confidence", "deduced_reason", "deduced_source", "deduced_at")  # fmt: skip


def v2_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v2 code left it, with queue rows in every state."""
    conn = v1_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[1]}\nPRAGMA user_version = 2;\nCOMMIT;")
    conn.executescript(f"""
        UPDATE discovered_devices SET hostname = 'printer', vendor_hint = 'Canon' WHERE id = 1;
        INSERT INTO discovered_devices (id, household_id, ip_address, mac_address, hostname,
            vendor_hint, state, first_seen_at, last_seen_at)
            VALUES (4, 1, '192.0.2.60', '02:00:00:00:00:60', NULL,
                    'Randomised address (likely phone or tablet)', 'guest', '{V1_STAMP}',
                    '{V1_STAMP}'),
                   (5, 1, '192.0.2.61', '00:00:5e:00:53:61', 'box', NULL, 'quarantined',
                    '{V1_STAMP}', '{V1_STAMP}');
        INSERT INTO network_events (household_id, event_type, summary, created_at)
            VALUES (1, 'joined', 'New device joined: printer (192.0.2.50).', '{V1_STAMP}');
    """)
    return conn


def test_v2_database_upgrades_to_the_newest_and_keeps_every_row(tmp_path):
    path = tmp_path / "v2.db"
    old = v2_database(path)
    before = [tuple(row) for row in old.execute("SELECT * FROM discovered_devices ORDER BY id")]
    events = old.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    old.close()
    conn = db.open_db(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    columns = [r["name"] for r in conn.execute("PRAGMA table_info(discovered_devices)")]
    added = [*V3_COLUMNS, "mdns_hints", *V6_QUEUE_COLUMNS, *V7_QUEUE_COLUMNS]
    assert columns[-len(added):] == added  # added at the end, nothing else moved
    rows = conn.execute("SELECT * FROM discovered_devices ORDER BY id").fetchall()
    assert [tuple(row)[: -len(added)] for row in rows] == before  # zero data loss
    assert all(row[name] is None for row in rows for name in added
               if name != "deduce_failures")  # fmt: skip  # nothing guessed
    assert all(row["deduce_failures"] == 0 for row in rows)
    assert conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == events
    indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_discovered_mac", "idx_discovered_state"} <= indexes
    assert db.migrate(conn) == 13  # running again changes nothing
    conn.close()


@pytest.mark.parametrize(
    ("column", "value"),
    [("deduced_category", "spaceship"), ("deduced_action", "block"),
     ("deduced_confidence", "certain"), ("deduced_source", "crystal-ball")],
)  # fmt: skip
def test_v3_deduction_columns_reject_unknown_values(conn, column, value):
    home = add_household(conn)
    conn.execute("INSERT INTO discovered_devices (id, household_id, ip_address, first_seen_at, "
                 "last_seen_at) VALUES (1, ?, '192.0.2.70', 'x', 'x')", (home,))  # fmt: skip
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(f"UPDATE discovered_devices SET {column} = ? WHERE id = 1", (value,))  # noqa: S608
    conn.execute("UPDATE discovered_devices SET deduced_category = 'appliance', "
                 "deduced_action = 'promote', deduced_confidence = 'high', "
                 "deduced_source = 'gemma4' WHERE id = 1")  # fmt: skip


def test_failed_v3_upgrade_leaves_the_v2_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "v2.db"
    v2_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:2], db.MIGRATIONS[2] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(discovered_devices)")}
    assert not columns & set(V3_COLUMNS)
    assert conn.execute("SELECT COUNT(*) FROM discovered_devices").fetchone()[0] == 5
    conn.close()


V4_COLUMNS = ("consecutive_failures", "pending_ip", "pending_ip_count", "previous_ip",
              "previous_check_target", "ip_auto_moved_at")  # fmt: skip


def v3_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v3 code left it, with the MACs old data can hold: the
    same one on two devices, written two ways, on an archived device, blank, and in two homes."""
    conn = v2_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[2]}\nPRAGMA user_version = 3;\nCOMMIT;")
    conn.executescript(f"""
        UPDATE discovered_devices SET deduced_source = 'heuristic' WHERE id = 1;
        UPDATE devices SET mac_address = '00:00:5e:00:53:01', status = 'offline' WHERE id = 1;
        INSERT INTO devices (id, household_id, name, mac_address, archived, last_seen_at,
            created_at, updated_at)
            VALUES (3, 1, 'Archived twin', '00:00:5e:00:53:0a', 1, NULL, '{V1_STAMP}', '{V1_STAMP}'),
                   (4, 1, 'Active twin', '00:00:5e:00:53:0a', 0, '2026-06-05T00:00:00Z',
                    '{V1_STAMP}', '{V1_STAMP}'),
                   (5, 1, 'Later twin', ' 00-00-5E-00-53-0A ', 0, NULL, '{V1_STAMP}', '{V1_STAMP}'),
                   (6, 1, 'Blank', '  ', 0, NULL, '{V1_STAMP}', '{V1_STAMP}'),
                   (7, 1, 'No MAC', NULL, 0, NULL, '{V1_STAMP}', '{V1_STAMP}'),
                   (8, 1, 'Only archived', '00:00:5e:00:53:0b', 1, NULL, '{V1_STAMP}', '{V1_STAMP}'),
                   (9, 2, 'Other home', '00:00:5e:00:53:0a', 0, NULL, '{V1_STAMP}', '{V1_STAMP}');
    """)
    return conn


V5_COLUMNS = ("service_hints", "mdns_hints", "banner_hints")


def v4_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v4 code left it: known MACs copied in, a device that
    was followed to a new address, and a waiting device with its services and a guess."""
    conn = v3_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[3]}\nPRAGMA user_version = 4;\nCOMMIT;")
    conn.executescript(f"""
        UPDATE devices SET consecutive_failures = 0, previous_ip = '192.0.2.7',
            previous_check_target = '192.0.2.7', ip_auto_moved_at = '{V1_STAMP}' WHERE id = 4;
        INSERT INTO device_identities (household_id, device_id, mac_address, interface_label,
            first_seen_at, last_seen_at)
            VALUES (1, 4, '00:00:5e:00:53:1c', 'Wi-Fi', '{V1_STAMP}', '{V1_STAMP}');
        UPDATE discovered_devices SET service_hints = 'Printer', deduced_label = 'Canon printer',
            deduced_category = 'other', deduced_action = 'promote', deduced_confidence = 'high'
            WHERE id = 1;
    """)
    return conn


def test_upgrade_from_v4_only_adds_blank_columns(tmp_path):
    path = tmp_path / "v4.db"
    old = v4_database(path)
    before = {table: [tuple(r) for r in old.execute(f"SELECT * FROM {table}")]  # noqa: S608
              for table in ("devices", "discovered_devices", "device_identities")}  # fmt: skip
    old.close()
    conn = db.open_db(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    blank = {"devices": (None,) * 8,
             "discovered_devices": (None, None, None, 0, None, None, None),
             "device_identities": ()}  # fmt: skip
    for table, added in blank.items():
        rows = [tuple(r) for r in conn.execute(f"SELECT * FROM {table}")]  # noqa: S608
        assert rows == [(*row, *added) for row in before[table]], table
    listed = [r["name"] for r in conn.execute("PRAGMA table_info(devices)")]
    assert listed[-8:] == [*V5_COLUMNS, *V7_COLUMNS]
    conn.close()


def test_failed_v5_upgrade_leaves_the_v4_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "v4.db"
    v4_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:4], db.MIGRATIONS[4] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
    assert not {r["name"] for r in conn.execute("PRAGMA table_info(devices)")} & set(V5_COLUMNS)
    waiting = {r["name"] for r in conn.execute("PRAGMA table_info(discovered_devices)")}
    assert "mdns_hints" not in waiting and "service_hints" in waiting
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 9
    conn.close()


V6_QUEUE_COLUMNS = ("deduced_evidence_hash", "deduce_retry_after", "deduce_failures")
V6_FIRMWARE_COLUMNS = ("last_checked_at", "eol_date", "vendor_eol")
V7_COLUMNS = ("ssdp_hints", "tls_hints", "enrichment_proposal", "enrichment_dismissed_hash",
              "enrichment_previous")  # fmt: skip
V7_QUEUE_COLUMNS = ("ssdp_hints", "tls_hints", "candidate_matches")


def v5_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v5 code left it: what devices said about themselves,
    a waiting device a model answered for, and firmware in every tier."""
    conn = v4_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[4]}\nPRAGMA user_version = 5;\nCOMMIT;")
    conn.executescript(f"""
        UPDATE devices SET service_hints = 'SSH', mdns_hints = 'AirPlay', banner_hints = 'Admin'
            WHERE id = 1;
        UPDATE discovered_devices SET mdns_hints = 'Printer · Canon', deduced_source = 'gemma4'
            WHERE id = 1;
        INSERT INTO firmware_records (device_id, tier, current_version, latest_version,
            update_status, last_verified_at, eol_product, check_interval_days, notes)
            VALUES (1, 'tracked', '1.2.4', '1.3.0', 'update_available', '{V1_STAMP}', NULL, 90,
                    'mine'),
                   (4, 'auto', '26.3', '26.3', 'up_to_date', '{V1_STAMP}', 'macos', 30, NULL),
                   (5, 'checkin', NULL, NULL, 'unknown', NULL, NULL, 90, NULL);
    """)
    return conn


def test_upgrade_to_v6_only_adds_queue_and_firmware_columns(tmp_path):
    path = tmp_path / "v5.db"
    old = v5_database(path)
    before = {table: [tuple(r) for r in old.execute(f"SELECT * FROM {table}")]  # noqa: S608
              for table in ("devices", "discovered_devices", "firmware_records")}  # fmt: skip
    old.close()
    conn = db.open_db(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    blank = {"devices": (None,) * 5, "discovered_devices": (None, None, 0, None, None, None),
             "firmware_records": (None, None, 0)}  # fmt: skip
    for table, added in blank.items():
        rows = [tuple(r) for r in conn.execute(f"SELECT * FROM {table}")]  # noqa: S608
        assert rows == [(*row, *added) for row in before[table]], table
    for table, columns in (("discovered_devices", (*V6_QUEUE_COLUMNS, *V7_QUEUE_COLUMNS)),
                           ("firmware_records", V6_FIRMWARE_COLUMNS)):  # fmt: skip
        listed = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]
        assert listed[-len(columns):] == list(columns)
    for wrong in ("UPDATE discovered_devices SET deduce_failures = -1",
                  "UPDATE firmware_records SET vendor_eol = 2",
                  "UPDATE firmware_records SET vendor_eol = NULL"):  # fmt: skip
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(wrong)
    conn.close()


def test_failed_v6_upgrade_leaves_the_v5_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "v5.db"
    v5_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:5], db.MIGRATIONS[5] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
    for table, columns in (("discovered_devices", V6_QUEUE_COLUMNS),
                           ("firmware_records", V6_FIRMWARE_COLUMNS)):  # fmt: skip
        listed = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        assert not listed & set(columns)
    assert conn.execute("SELECT COUNT(*) FROM firmware_records").fetchone()[0] == 3
    conn.close()


def v6_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v6 code left it: a model's answer with the evidence it
    was for, a device resting after failures, and a release whose support ended."""
    conn = v5_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[5]}\nPRAGMA user_version = 6;\nCOMMIT;")
    conn.executescript(f"""
        UPDATE discovered_devices SET deduced_evidence_hash = 'abc123', deduce_failures = 2,
            deduce_retry_after = '{V1_STAMP}' WHERE id = 1;
        UPDATE firmware_records SET last_checked_at = '{V1_STAMP}', eol_date = '2026-09-16',
            vendor_eol = 1 WHERE device_id = 4;
    """)
    return conn


def test_upgrade_to_v7_only_adds_blank_columns(tmp_path):
    path = tmp_path / "v6.db"
    old = v6_database(path)
    tables = [r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                        "AND name NOT LIKE 'sqlite_%'")]  # fmt: skip
    before = {t: [tuple(r) for r in old.execute(f"SELECT * FROM {t}")] for t in tables}  # noqa: S608
    old.close()
    conn = db.open_db(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    blank = {"devices": (None,) * 5, "discovered_devices": (None,) * 3,
             "attachments": (None,)}  # fmt: skip  # the last one is v8's
    for table in tables:
        rows = [tuple(r) for r in conn.execute(f"SELECT * FROM {table}")]  # noqa: S608
        assert rows == [(*row, *blank.get(table, ())) for row in before[table]], table
    for table, columns in (("devices", V7_COLUMNS), ("discovered_devices", V7_QUEUE_COLUMNS)):
        listed = [(r["name"], r["type"], r["notnull"])
                  for r in conn.execute(f"PRAGMA table_info({table})")]  # fmt: skip
        assert listed[-len(columns):] == [(name, "TEXT", 0) for name in columns]
    conn.close()


def test_failed_v7_upgrade_leaves_the_v6_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "v6.db"
    v6_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:6], db.MIGRATIONS[6] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    for table in ("devices", "discovered_devices"):
        listed = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        assert not listed & {*V7_COLUMNS, *V7_QUEUE_COLUMNS}
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 9
    conn.close()


def v7_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v7 code left it: a suggestion waiting for the owner."""
    conn = v6_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[6]}\nPRAGMA user_version = 7;\nCOMMIT;")
    conn.execute("UPDATE devices SET ssdp_hints = 'Maker · Synthetic', "
                 "enrichment_proposal = '{}' WHERE id = 1")  # fmt: skip
    conn.commit()
    return conn


def v8_database(path) -> sqlite3.Connection:
    """A database exactly as the shipped v8 code left it: a case with its history and a file."""
    conn = v7_database(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[7]}\nPRAGMA user_version = 8;\nCOMMIT;")
    conn.execute(
        "INSERT INTO action_cases (household_id, device_id, issue_key, title, created_at, "
        "updated_at) VALUES (1, 1, 'telnet:1', 'Synthetic case', ?, ?)", (V1_STAMP, V1_STAMP))
    conn.execute("INSERT INTO case_events (case_id, kind, summary, created_at) "
                 "VALUES (1, 'created', 'Synthetic case', ?)", (V1_STAMP,))  # fmt: skip
    conn.execute("UPDATE attachments SET action_case_id = 1 WHERE id = "
                 "(SELECT min(id) FROM attachments)")  # fmt: skip
    conn.commit()
    return conn


@pytest.mark.parametrize(
    "shipped",
    [v1_database, v2_database, v3_database, v4_database, v5_database, v6_database, v7_database,
     v8_database],
)  # fmt: skip
def test_every_shipped_version_upgrades_to_the_newest_without_losing_a_row(tmp_path, shipped):
    path = tmp_path / "old.db"
    old = shipped(path)
    tables = [r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                        "AND name NOT LIKE 'sqlite_%' ORDER BY name")]  # fmt: skip
    columns = {t: [r["name"] for r in old.execute(f"PRAGMA table_info({t})")] for t in tables}

    def rows(conn):
        return {t: [tuple(r) for r in conn.execute(f"SELECT {', '.join(columns[t])} FROM {t}")]  # noqa: S608
                for t in tables}  # fmt: skip

    before = rows(old)
    old.close()
    conn = db.open_db(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 13
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    after = rows(conn)
    assert {t: found[:len(before[t])] for t, found in after.items()} == before
    for row in conn.execute("SELECT * FROM devices"):
        if shipped not in (v7_database, v8_database):
            assert [row[name] for name in V7_COLUMNS] == [None] * 5
        if shipped not in (v5_database, v6_database, v7_database, v8_database):
            assert [row[name] for name in V5_COLUMNS] == [None] * 3
        if shipped not in (v4_database, v5_database, v6_database, v7_database, v8_database):
            assert [row[name] for name in V4_COLUMNS] == [0, None, 0, None, None, None]
    listed = [r["name"] for r in conn.execute("PRAGMA table_info(devices)")]
    added = [*V4_COLUMNS, *V5_COLUMNS, *V7_COLUMNS]
    assert listed[-len(added):] == added  # added at the end, nothing else moved
    for row in conn.execute("SELECT * FROM discovered_devices"):
        assert [row[name] for name in V7_QUEUE_COLUMNS] == [None] * 3
        if shipped not in (v6_database, v7_database, v8_database):
            assert [row[name] for name in V6_QUEUE_COLUMNS] == [None, None, 0]
    for row in conn.execute("SELECT * FROM firmware_records"):
        if shipped not in (v6_database, v7_database, v8_database):
            assert [row[name] for name in V6_FIRMWARE_COLUMNS] == [None, None, 0]
    assert db.migrate(conn) == 13  # running again changes nothing
    conn.close()


def test_v4_copies_each_homes_macs_once_and_an_active_device_wins(tmp_path):
    path = tmp_path / "v3.db"
    v3_database(path).close()
    conn = db.open_db(path)
    found = conn.execute("SELECT * FROM device_identities ORDER BY household_id, mac_address")
    copied = [tuple(r)[1:] for r in found]
    s, seen = V1_STAMP, "2026-06-05T00:00:00Z"
    assert copied == [
        (1, 1, "00:00:5e:00:53:01", "", s, s),
        (1, 4, "00:00:5e:00:53:0a", "", s, seen),  # active before archived, then oldest
        (1, 8, "00:00:5e:00:53:0b", "", s, s),
        (2, 9, "00:00:5e:00:53:0a", "", s, s),  # another home is another network
    ]
    # The device that lost the tie keeps its own field as it was: nothing is rewritten.
    macs = dict(conn.execute("SELECT id, mac_address FROM devices WHERE id IN (3, 5)").fetchall())
    assert macs == {3: "00:00:5e:00:53:0a", 5: " 00-00-5E-00-53-0A "}
    conn.close()


def test_failed_v4_upgrade_leaves_the_v3_database_untouched(tmp_path, monkeypatch):
    path = tmp_path / "v3.db"
    v3_database(path).close()
    monkeypatch.setattr(db, "MIGRATIONS", [*db.MIGRATIONS[:3], db.MIGRATIONS[3] + "\nSELECT nope;"])
    conn = db.connect(path)
    with pytest.raises(sqlite3.Error):
        db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(devices)")}
    assert not columns & set(V4_COLUMNS)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "device_identities" not in tables
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 9
    conn.close()


def test_v4_identities_follow_their_device_and_stay_unique_per_home(conn):
    home, away = add_household(conn), add_household(conn, "Away", subnet="198.51.100.0/24")
    device = add_device(conn, home, mac_address="00:00:5e:00:53:01")
    insert = ("INSERT INTO device_identities (household_id, device_id, mac_address, first_seen_at, "
              "last_seen_at) VALUES (?, ?, '00:00:5e:00:53:01', 'x', 'x')")  # fmt: skip
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(insert, (home, device))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(insert, (away, 999))
    for column in ("consecutive_failures", "pending_ip_count"):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(f"UPDATE devices SET {column} = -1 WHERE id = ?", (device,))  # noqa: S608
    conn.execute("DELETE FROM devices WHERE id = ?", (device,))
    assert conn.execute("SELECT COUNT(*) FROM device_identities").fetchone()[0] == 0


@pytest.mark.parametrize("content", [b"this is not a database at all, just text" * 200,
                                     b"SQLite format 3\x00" + b"\xff" * 4096])  # fmt: skip
def test_read_only_check_says_plainly_when_the_file_is_not_a_database(tmp_path, content):
    """#4 P3-2: a corrupt or foreign file gives a plain error, not a traceback."""
    path = tmp_path / "home-pulse.db"
    path.write_bytes(content)
    with pytest.raises(RuntimeError, match="unreadable or corrupted"):
        db.check_read_only_ready(path)
    assert path.read_bytes() == content  # looked at, never changed


def test_v3_checks_match_the_vocabulary_they_were_copied_from():
    """MIGRATIONS[2] holds frozen copies of the category and action lists; a later change to
    models must come with a new migration, not drift silently."""

    def listed(column: str) -> list[str]:
        block = re.search(rf"{column} TEXT\s+CHECK \({column} IN \(([^)]*)\)\)", db.MIGRATIONS[2])
        return re.findall(r"'([^']+)'", block.group(1))

    assert listed("deduced_category") == list(models.CATEGORIES)
    assert listed("deduced_action") == list(models.DISCOVERED_ACTIONS)
    assert listed("deduced_confidence") == ["high", "medium", "low"]
    assert listed("deduced_source") == ["heuristic", "gemma4", "llm"]
