"""SQLite storage: connection setup, schema migrations, time helpers and health-check upkeep.

Timestamps are stored as UTC ISO-8601 text (``2026-12-16T02:30:00Z``); dates as ``YYYY-MM-DD``.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

HEALTH_RETENTION_DAYS = 30
EVENT_RETENTION_DAYS = 90

# One entry per schema version. Never edit a shipped entry; append a new one.
MIGRATIONS: list[str] = [
    """
    CREATE TABLE households (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        subnet_cidr TEXT,
        notes TEXT,
        probe_token_hash TEXT,
        heartbeat_timeout_sec INTEGER NOT NULL DEFAULT 180 CHECK (heartbeat_timeout_sec > 0),
        last_seen_at TEXT,
        last_probe_version TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE devices (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        name TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'other' CHECK (category IN (
            'router','modem_ont','switch','nvr','camera','tv','computer','iot',
            'appliance','service','other')),
        role_mode TEXT NOT NULL DEFAULT 'manual'
            CHECK (role_mode IN ('always_on','passive','manual')),
        ip_address TEXT,
        mac_address TEXT,
        admin_url TEXT,
        check_type TEXT NOT NULL DEFAULT 'none' CHECK (check_type IN ('ping','tcp','http','none')),
        check_target TEXT,
        vendor TEXT,
        model TEXT,
        serial_number TEXT,
        status TEXT NOT NULL DEFAULT 'unknown'
            CHECK (status IN ('online','offline','degraded','unknown')),
        latency_ms REAL,
        last_seen_at TEXT,
        last_checked_at TEXT,
        notes TEXT,
        archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX idx_devices_household ON devices(household_id, archived);

    CREATE TABLE health_checks (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        status TEXT NOT NULL CHECK (status IN ('online','offline','degraded','unknown')),
        latency_ms REAL,
        detail TEXT,
        checked_at TEXT NOT NULL
    );
    CREATE INDEX idx_health_device_time ON health_checks(device_id, checked_at);
    CREATE INDEX idx_health_time ON health_checks(checked_at);

    CREATE TABLE firmware_records (
        device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
        tier TEXT NOT NULL DEFAULT 'checkin' CHECK (tier IN ('auto','tracked','checkin')),
        current_version TEXT,
        latest_version TEXT,
        update_status TEXT NOT NULL DEFAULT 'unknown' CHECK (update_status IN (
            'up_to_date','update_available','check_due','unknown')),
        release_url TEXT,
        eol_product TEXT,
        check_interval_days INTEGER NOT NULL DEFAULT 90 CHECK (check_interval_days > 0),
        last_verified_at TEXT,
        notes TEXT
    );

    CREATE TABLE lifecycle_items (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        item_type TEXT NOT NULL CHECK (item_type IN (
            'warranty','amc','renewal','insurance','maintenance')),
        title TEXT NOT NULL,
        provider TEXT,
        purchase_date TEXT,
        expiry_date TEXT,
        renewal_cost REAL CHECK (renewal_cost IS NULL OR renewal_cost >= 0),
        currency TEXT NOT NULL DEFAULT 'INR',
        auto_renews INTEGER NOT NULL DEFAULT 0 CHECK (auto_renews IN (0, 1)),
        status TEXT NOT NULL DEFAULT 'active'
            CHECK (status IN ('active','renewed','expired','cancelled')),
        notes TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX idx_lifecycle_household ON lifecycle_items(household_id, status);

    CREATE TABLE attachments (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        lifecycle_item_id INTEGER REFERENCES lifecycle_items(id) ON DELETE SET NULL,
        kind TEXT NOT NULL DEFAULT 'other'
            CHECK (kind IN ('receipt','manual','config_backup','other')),
        original_filename TEXT NOT NULL,
        stored_filename TEXT NOT NULL UNIQUE,
        content_type TEXT,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        uploaded_at TEXT NOT NULL
    );

    CREATE TABLE discovered_devices (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        ip_address TEXT,
        mac_address TEXT,
        hostname TEXT,
        vendor_hint TEXT,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','promoted','ignored')),
        promoted_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL
    );
    CREATE UNIQUE INDEX idx_discovered_mac ON discovered_devices(household_id, mac_address)
        WHERE mac_address IS NOT NULL;
    CREATE INDEX idx_discovered_state ON discovered_devices(household_id, state);
    """,
    # v2: hardware map (icon, upstream device, link type), security notes, network event
    # history, per-home safety checklist, guest/flagged states for discovered devices and
    # firmware copies in the vault. SQLite cannot change a CHECK constraint in place, so the
    # two tables whose allowed values grow are rebuilt (copy, drop, rename) in this same
    # transaction. Nothing references those two tables, so foreign keys stay on throughout.
    """
    ALTER TABLE devices ADD COLUMN hw_icon TEXT NOT NULL DEFAULT '' CHECK (hw_icon IN (
        '','ont','mesh','router','switch','nvr','camera_dome','camera_bullet','mac_studio',
        'mac_mini','tv','vacuum','generic'));
    ALTER TABLE devices ADD COLUMN parent_device_id INTEGER
        REFERENCES devices(id) ON DELETE SET NULL;
    ALTER TABLE devices ADD COLUMN connection_type TEXT NOT NULL DEFAULT 'wired'
        CHECK (connection_type IN ('wired','wifi','poe','wan','other'));
    ALTER TABLE devices ADD COLUMN security_level TEXT NOT NULL DEFAULT 'ok'
        CHECK (security_level IN ('ok','warn','err'));
    ALTER TABLE devices ADD COLUMN security_note TEXT NOT NULL DEFAULT '';
    CREATE INDEX idx_devices_parent ON devices(parent_device_id);

    CREATE TABLE network_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        mac_address TEXT,
        ip_address TEXT,
        hostname TEXT,
        event_type TEXT NOT NULL CHECK (event_type IN (
            'joined','guest_seen','offline','online','quarantined','approved','ip_changed')),
        summary TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX idx_events_household_time ON network_events(household_id, created_at DESC);
    CREATE INDEX idx_events_time ON network_events(created_at);

    CREATE TABLE hardening_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        check_key TEXT NOT NULL,
        label TEXT NOT NULL,
        detail TEXT NOT NULL,
        verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
        updated_at TEXT NOT NULL,
        UNIQUE (household_id, check_key)
    );
    -- Backfill the six starter checks for homes that already exist. Frozen copy of
    -- models.HARDENING_DEFAULTS as of v2 (a test keeps the two in step).
    INSERT INTO hardening_checks (household_id, check_key, label, detail, verified, updated_at)
    SELECT h.id, c.column2, c.column3, c.column4, 0, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
    FROM households h CROSS JOIN (VALUES
        (1, 'malware_dns', 'Malware-blocking DNS (1.1.1.2)',
         'The router hands out 1.1.1.2 / 1.0.0.2, so known bad sites are blocked.'),
        (2, 'ipv6_firewall', 'IPv6 inbound firewall locked',
         'The router blocks unasked-for IPv6 traffic from the internet to cameras and the NVR.'),
        (3, 'unique_passwords', 'Unique admin passwords on router, NVR and cameras',
         'No factory-default or shared admin passwords anywhere.'),
        (4, 'config_backup', 'Router and NVR config backup saved (under 30 days old)',
         'A recent settings backup sits in the vault, ready if a device has to be reset.'),
        (5, 'upnp_off', 'UPnP turned off on the router',
         'Devices cannot quietly open ports to the internet by themselves.'),
        (6, 'tailscale_only', 'Admin pages reachable only over Tailscale',
         'No admin page or management port is open to the public internet.')
    ) c
    ORDER BY h.id, c.column1;

    CREATE TABLE discovered_devices_v2 (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        ip_address TEXT,
        mac_address TEXT,
        hostname TEXT,
        vendor_hint TEXT,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending'
            CHECK (state IN ('pending','promoted','guest','quarantined','ignored')),
        promoted_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL
    );
    INSERT INTO discovered_devices_v2 (id, household_id, ip_address, mac_address, hostname,
        vendor_hint, first_seen_at, last_seen_at, state, promoted_device_id)
    SELECT id, household_id, ip_address, mac_address, hostname, vendor_hint, first_seen_at,
        last_seen_at, state, promoted_device_id FROM discovered_devices;
    DROP TABLE discovered_devices;
    ALTER TABLE discovered_devices_v2 RENAME TO discovered_devices;
    CREATE UNIQUE INDEX idx_discovered_mac ON discovered_devices(household_id, mac_address)
        WHERE mac_address IS NOT NULL;
    CREATE INDEX idx_discovered_state ON discovered_devices(household_id, state);

    CREATE TABLE attachments_v2 (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id),
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        lifecycle_item_id INTEGER REFERENCES lifecycle_items(id) ON DELETE SET NULL,
        kind TEXT NOT NULL DEFAULT 'other'
            CHECK (kind IN ('receipt','manual','config_backup','firmware_copy','other')),
        original_filename TEXT NOT NULL,
        stored_filename TEXT NOT NULL UNIQUE,
        content_type TEXT,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        uploaded_at TEXT NOT NULL
    );
    INSERT INTO attachments_v2 (id, household_id, device_id, lifecycle_item_id, kind,
        original_filename, stored_filename, content_type, size_bytes, uploaded_at)
    SELECT id, household_id, device_id, lifecycle_item_id, kind, original_filename,
        stored_filename, content_type, size_bytes, uploaded_at FROM attachments;
    DROP TABLE attachments;
    ALTER TABLE attachments_v2 RENAME TO attachments;
    CREATE INDEX idx_attachments_device ON attachments(device_id);
    """,
    # v3: what the probe heard on common service ports, and the best guess at what each
    # waiting device is (built-in rules, or the local model when asked). New columns only:
    # every existing row keeps its values and starts with no guess (NULL passes each CHECK).
    # The category list is a frozen copy of models.CATEGORIES as of v3.
    """
    ALTER TABLE discovered_devices ADD COLUMN service_hints TEXT;
    ALTER TABLE discovered_devices ADD COLUMN deduced_label TEXT;
    ALTER TABLE discovered_devices ADD COLUMN deduced_category TEXT
        CHECK (deduced_category IN ('router','modem_ont','switch','nvr','camera','tv',
                                    'computer','iot','appliance','service','other'));
    ALTER TABLE discovered_devices ADD COLUMN deduced_action TEXT
        CHECK (deduced_action IN ('promote','guest','quarantine','ignore'));
    ALTER TABLE discovered_devices ADD COLUMN deduced_confidence TEXT
        CHECK (deduced_confidence IN ('high','medium','low'));
    ALTER TABLE discovered_devices ADD COLUMN deduced_reason TEXT;
    ALTER TABLE discovered_devices ADD COLUMN deduced_source TEXT
        CHECK (deduced_source IN ('heuristic','gemma4','llm'));
    ALTER TABLE discovered_devices ADD COLUMN deduced_at TEXT;
    """,
    # v4: every MAC address a device answers to (Wi-Fi and Ethernet are two MACs, one
    # device), what is needed to follow a DHCP address change and undo it, and how many checks
    # in a row an always-on device has missed. A new table and new columns only. Each home's
    # known MACs are copied in; where old data has one MAC on two devices, an active device
    # wins over an archived one, then the oldest, the same one the probe intake picked before.
    """
    CREATE TABLE device_identities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        mac_address TEXT NOT NULL,
        interface_label TEXT NOT NULL DEFAULT '',
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        UNIQUE (household_id, mac_address)
    );
    CREATE INDEX idx_device_identities_device ON device_identities(device_id);
    INSERT OR IGNORE INTO device_identities (household_id, device_id, mac_address,
        first_seen_at, last_seen_at)
    SELECT household_id, id, lower(replace(trim(mac_address), '-', ':')),
        min(created_at, COALESCE(last_seen_at, created_at)), COALESCE(last_seen_at, created_at)
    FROM devices WHERE trim(COALESCE(mac_address, '')) != ''
    ORDER BY archived, id;

    ALTER TABLE devices ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0
        CHECK (consecutive_failures >= 0);
    ALTER TABLE devices ADD COLUMN pending_ip TEXT;
    ALTER TABLE devices ADD COLUMN pending_ip_count INTEGER NOT NULL DEFAULT 0
        CHECK (pending_ip_count >= 0);
    ALTER TABLE devices ADD COLUMN previous_ip TEXT;
    ALTER TABLE devices ADD COLUMN previous_check_target TEXT;
    ALTER TABLE devices ADD COLUMN ip_auto_moved_at TEXT;
    """,
    # v5: what a device told the probe about itself stays with it once it is tracked: the open
    # service ports, its mDNS name and model, and its web-page title. New columns only, blank
    # until the next report that has something to say.
    """
    ALTER TABLE devices ADD COLUMN service_hints TEXT;
    ALTER TABLE devices ADD COLUMN mdns_hints TEXT;
    ALTER TABLE devices ADD COLUMN banner_hints TEXT;
    ALTER TABLE discovered_devices ADD COLUMN mdns_hints TEXT;
    """,
    # v6: the automatic identification queue remembers which evidence the model already
    # answered for (a hash, never the clues) and when a failed device may be tried again;
    # firmware keeps "a source was checked" apart from "Naveen verified it", and whether the
    # vendor still supports the installed release. New columns only.
    """
    ALTER TABLE discovered_devices ADD COLUMN deduced_evidence_hash TEXT;
    ALTER TABLE discovered_devices ADD COLUMN deduce_retry_after TEXT;
    ALTER TABLE discovered_devices ADD COLUMN deduce_failures INTEGER NOT NULL DEFAULT 0
        CHECK (deduce_failures >= 0);
    ALTER TABLE firmware_records ADD COLUMN last_checked_at TEXT;
    ALTER TABLE firmware_records ADD COLUMN eol_date TEXT;
    ALTER TABLE firmware_records ADD COLUMN vendor_eol INTEGER NOT NULL DEFAULT 0
        CHECK (vendor_eol IN (0, 1));
    """,
    # v7: two more things a device says about itself (UPnP, and the names on its certificate);
    # a better name worked out from them, waiting for a yes, with what an Undo would put back
    # and which one was turned down (a hash); and, for a silent device with another company's
    # Wi-Fi part inside, what it could be. New columns only.
    """
    ALTER TABLE devices ADD COLUMN ssdp_hints TEXT;
    ALTER TABLE devices ADD COLUMN tls_hints TEXT;
    ALTER TABLE devices ADD COLUMN enrichment_proposal TEXT;
    ALTER TABLE devices ADD COLUMN enrichment_dismissed_hash TEXT;
    ALTER TABLE devices ADD COLUMN enrichment_previous TEXT;
    ALTER TABLE discovered_devices ADD COLUMN ssdp_hints TEXT;
    ALTER TABLE discovered_devices ADD COLUMN tls_hints TEXT;
    ALTER TABLE discovered_devices ADD COLUMN candidate_matches TEXT;
    """,
    # v8: action cases: one finding worked through to an answer, with its steps, its history and
    # the files that prove it. ``issue_key`` names the finding a case was opened from
    # ("telnet:12"), so asking twice opens the same case. A case outlives the device it is about.
    """
    CREATE TABLE action_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        discovered_id INTEGER REFERENCES discovered_devices(id) ON DELETE SET NULL,
        issue_key TEXT,
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'medium'
            CHECK (severity IN ('high', 'medium', 'low', 'info')),
        status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open', 'in_progress', 'resolved', 'accepted')),
        playbook_json TEXT,
        resolution_note TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'owner'
            CHECK (source IN ('probe', 'guardian', 'owner')),
        save_to_obsidian INTEGER NOT NULL DEFAULT 1 CHECK (save_to_obsidian IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
    );
    CREATE UNIQUE INDEX idx_action_cases_issue_key ON action_cases(issue_key)
        WHERE issue_key IS NOT NULL;
    CREATE INDEX idx_action_cases_household_status ON action_cases(household_id, status);

    CREATE TABLE case_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES action_cases(id) ON DELETE CASCADE,
        kind TEXT NOT NULL
            CHECK (kind IN ('created', 'finding', 'ai_analysis', 'applied', 'status_changed',
                            'attachment_added', 'reopened')),
        summary TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX idx_case_events_case_time ON case_events(case_id, created_at DESC, id DESC);

    ALTER TABLE attachments ADD COLUMN action_case_id INTEGER
        REFERENCES action_cases(id) ON DELETE SET NULL;
    CREATE INDEX idx_attachments_case ON attachments(action_case_id);
    """,
    # v9: what a home's own DNS filter (AdGuard Home) counted in the last 24 hours: one row per
    # home and one per address that asked. Both are replaced by every fresh summary, so they
    # hold totals and a dozen names per device, never a log of who looked up what and when.
    """
    CREATE TABLE dns_snapshots (
        household_id INTEGER PRIMARY KEY REFERENCES households(id) ON DELETE CASCADE,
        provider TEXT NOT NULL DEFAULT 'adguard_home',
        protection_enabled INTEGER NOT NULL DEFAULT 0 CHECK (protection_enabled IN (0, 1)),
        total_queries_24h INTEGER NOT NULL DEFAULT 0 CHECK (total_queries_24h >= 0),
        blocked_queries_24h INTEGER NOT NULL DEFAULT 0 CHECK (blocked_queries_24h >= 0),
        malware_blocked_24h INTEGER NOT NULL DEFAULT 0 CHECK (malware_blocked_24h >= 0),
        avg_processing_ms REAL,
        hourly_queries_json TEXT NOT NULL DEFAULT '[]',
        hourly_blocked_json TEXT NOT NULL DEFAULT '[]',
        hourly_malware_json TEXT NOT NULL DEFAULT '[]',
        reported_at TEXT NOT NULL
    );

    CREATE TABLE dns_device_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        client_ip TEXT NOT NULL,
        mac_address TEXT,
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        discovered_id INTEGER REFERENCES discovered_devices(id) ON DELETE SET NULL,
        queries_24h INTEGER NOT NULL DEFAULT 0 CHECK (queries_24h >= 0),
        blocked_24h INTEGER NOT NULL DEFAULT 0 CHECK (blocked_24h >= 0),
        malware_24h INTEGER NOT NULL DEFAULT 0 CHECK (malware_24h >= 0),
        top_domains_json TEXT NOT NULL DEFAULT '[]',
        hourly_json TEXT NOT NULL DEFAULT '[]',
        anomaly_kind TEXT CHECK (anomaly_kind IS NULL OR anomaly_kind IN
            ('malware_blocked', 'p2p_cloud', 'night_burst', 'mystery_iot_clue')),
        anomaly_summary TEXT NOT NULL DEFAULT '',
        vendor_clue TEXT,
        updated_at TEXT NOT NULL,
        UNIQUE (household_id, client_ip)
    );
    CREATE INDEX idx_dns_device_household ON dns_device_stats(household_id, queries_24h DESC);
    CREATE INDEX idx_dns_device_device ON dns_device_stats(device_id);
    """,
    # v10: optional AdGuard Home protection mode, filter-list freshness, and sanitized upstream
    # DNS metadata on each home's snapshot (probe v0.7.1; NULL for older probes).
    """
    ALTER TABLE dns_snapshots ADD COLUMN health_json TEXT;
    """,
    # v11: when each device last looked up a name (probe v0.7.2), so that "Active via DNS" goes by
    # the lookup and not by the summary it came in. The time alone, never which name it was. NULL
    # is unknown: an older probe, or one that has not seen the device ask since it started.
    """
    ALTER TABLE dns_device_stats ADD COLUMN last_query_at TEXT;
    """,
    # v12: complete household DNS domain ledger, recent query ring buffer, and 15-day daily
    # effectiveness rollups (probe v0.7.4). Owner-only like dns_snapshots and dns_device_stats.
    """
    CREATE TABLE dns_domains (
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        domain TEXT NOT NULL,
        lookups_24h INTEGER NOT NULL CHECK (lookups_24h >= 1),
        blocked_24h INTEGER NOT NULL CHECK (blocked_24h >= 0 AND blocked_24h <= lookups_24h),
        malware_24h INTEGER NOT NULL CHECK (malware_24h >= 0 AND malware_24h <= blocked_24h),
        category TEXT NOT NULL CHECK (category IN (
            'normal','tracker','malware','p2p','vendor_cloud')),
        devices_json TEXT NOT NULL,
        last_seen_at TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (household_id, domain)
    );
    CREATE INDEX idx_dns_domains_household_sort ON dns_domains(household_id, lookups_24h DESC);
    CREATE INDEX idx_dns_domains_household_blocked ON dns_domains(household_id, blocked_24h DESC);

    CREATE TABLE dns_recent_queries (
        id INTEGER PRIMARY KEY,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        asked_at TEXT NOT NULL,
        client_ip TEXT NOT NULL,
        domain TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN (
            'normal','tracker','malware','p2p','vendor_cloud')),
        reason TEXT,
        elapsed_ms REAL
    );
    CREATE INDEX idx_dns_recent_household_time
        ON dns_recent_queries(household_id, asked_at DESC, id DESC);

    CREATE TABLE dns_daily_stats (
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        day_utc TEXT NOT NULL,
        queries INTEGER NOT NULL CHECK (queries >= 0),
        blocked INTEGER NOT NULL CHECK (blocked >= 0),
        malware INTEGER NOT NULL CHECK (malware >= 0),
        unique_domains INTEGER NOT NULL DEFAULT 0 CHECK (unique_domains >= 0),
        updated_at TEXT NOT NULL,
        PRIMARY KEY (household_id, day_utc)
    );
    """,
    # v13: owner-managed custom DNS block/allow rules and outbound site-probe command queue
    # (probe v0.7.5). AdGuard stays strictly on loopback 127.0.0.1:3000; probes pull commands
    # over their existing authenticated outbound poll.
    """
    CREATE TABLE dns_custom_rules (
        id INTEGER PRIMARY KEY,
        household_id INTEGER REFERENCES households(id) ON DELETE CASCADE,
        mode TEXT NOT NULL CHECK (mode IN ('block', 'allow')),
        domain TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'Trackers',
        note TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX idx_dns_custom_home_dom
        ON dns_custom_rules(household_id, domain) WHERE household_id IS NOT NULL;
    CREATE UNIQUE INDEX idx_dns_custom_global_dom
        ON dns_custom_rules(domain) WHERE household_id IS NULL;

    CREATE TABLE probe_commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
        command_type TEXT NOT NULL CHECK (command_type IN (
            'dns_pause', 'dns_resume', 'dns_level', 'dns_sync_rules')),
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
            'pending', 'applied', 'failed', 'superseded', 'expired')),
        detail TEXT,
        created_at TEXT NOT NULL,
        applied_at TEXT
    );
    CREATE INDEX idx_probe_cmd_pending ON probe_commands(household_id, status, id);
    """,
]


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def connect(path: Path | str, *, read_only: bool = False) -> sqlite3.Connection:
    """A connection to the database. ``read_only`` opens it so SQLite itself refuses every
    write (and creates nothing): the read-only viewer shares the live database with the main
    hub and still sees its changes as they land (WAL readers never block the writer)."""
    if read_only:
        conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        return conn
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def check_read_only_ready(path: Path | str) -> None:
    """Raise RuntimeError with a plain message unless the database exists at this build's
    schema version. The read-only viewer never creates or upgrades a database: the main hub
    (started without --read-only) does that."""
    if not Path(path).is_file():
        raise RuntimeError(
            f"No database at {path}. Start Home Pulse once without --read-only so it creates "
            "the database, then start the read-only viewer."
        )
    try:
        conn = connect(path, read_only=True)
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as error:
        raise RuntimeError(
            f"Database file is unreadable or corrupted: {path} ({error}). Check the path, or "
            "restore it from a backup; the read-only viewer never repairs or replaces it."
        ) from error
    if version != len(MIGRATIONS):
        raise RuntimeError(
            f"The database at {path} is schema v{version}; this build reads v{len(MIGRATIONS)}. "
            "Start the main hub without --read-only on the same build first, so the two agree."
        )


def migrate(conn: sqlite3.Connection) -> int:
    """Bring the schema up to date. Each version applies in one transaction."""
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > len(MIGRATIONS):
        raise RuntimeError(
            f"Database schema v{version} is newer than this code (v{len(MIGRATIONS)}); "
            "upgrade Home Pulse instead of opening it with an older build."
        )
    for index in range(version, len(MIGRATIONS)):
        try:
            conn.executescript(
                f"BEGIN;\n{MIGRATIONS[index]}\nPRAGMA user_version = {index + 1};\nCOMMIT;"
            )
        except sqlite3.Error:
            conn.rollback()
            raise
    return len(MIGRATIONS)


def open_db(path: Path | str) -> sqlite3.Connection:
    """Connect and migrate; creates the parent folder for a new database."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    migrate(conn)
    return conn


def backup(conn: sqlite3.Connection, destination: Path | str) -> None:
    """Consistent online copy (safe while the server is writing)."""
    target = sqlite3.connect(destination)
    try:
        conn.backup(target)
    finally:
        target.close()


def uptime_24h(conn: sqlite3.Connection, now: datetime) -> dict[int, float]:
    """Percent of checks in the last 24 hours where the device answered (online or degraded).

    Devices with no checks in the window are absent: unknown stays unknown.
    """
    rows = conn.execute(
        """
        SELECT device_id,
               100.0 * SUM(status IN ('online','degraded')) / COUNT(*) AS pct
        FROM health_checks
        WHERE checked_at >= ? AND status != 'unknown'
        GROUP BY device_id
        """,
        (iso(now - timedelta(hours=24)),),
    ).fetchall()
    return {row["device_id"]: round(row["pct"], 1) for row in rows}


def prune_health_checks(conn: sqlite3.Connection, now: datetime) -> int:
    cutoff = iso(now - timedelta(days=HEALTH_RETENTION_DAYS))
    return conn.execute("DELETE FROM health_checks WHERE checked_at < ?", (cutoff,)).rowcount


def prune_network_events(conn: sqlite3.Connection, now: datetime) -> int:
    cutoff = iso(now - timedelta(days=EVENT_RETENTION_DAYS))
    return conn.execute("DELETE FROM network_events WHERE created_at < ?", (cutoff,)).rowcount


def hourly_history(
    conn: sqlite3.Connection, now: datetime
) -> dict[int, tuple[list[int | None], list[float | None]]]:
    """Per device, 24 hourly buckets for the last day (oldest first): a health bar and the
    average latency. Bar values: 1 every check answered, 2 mixed or degraded, 3 every check
    failed, None no checks that hour (unknown stays unknown, never drawn as up or down)."""
    rows = conn.execute(
        """
        SELECT device_id,
               CAST((julianday(?) - julianday(checked_at)) * 24 AS INTEGER) AS hours_ago,
               SUM(status = 'online') AS up, SUM(status = 'degraded') AS slow,
               SUM(status = 'offline') AS down, AVG(latency_ms) AS latency
        FROM health_checks
        WHERE checked_at > ? AND checked_at <= ? AND status != 'unknown'
        GROUP BY device_id, hours_ago
        """,
        (iso(now), iso(now - timedelta(hours=24)), iso(now)),
    ).fetchall()
    history: dict[int, tuple[list[int | None], list[float | None]]] = {}
    for row in rows:
        bucket = 23 - min(max(row["hours_ago"], 0), 23)
        bars, latency = history.setdefault(row["device_id"], ([None] * 24, [None] * 24))
        if row["down"] and not (row["up"] or row["slow"]):
            bars[bucket] = 3
        elif row["down"] or row["slow"]:
            bars[bucket] = 2
        else:
            bars[bucket] = 1
        latency[bucket] = round(row["latency"], 1) if row["latency"] is not None else None
    return history
