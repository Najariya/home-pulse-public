"""Tests for Schema v12, Probe v0.7.4 complete DNS ledger, 15-day effectiveness,
formula-safe CSV export, and strict owner-only read-only isolation."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from home_pulse import app as app_mod
from home_pulse import db, models, probe, services

UI_HEADERS = {"X-Requested-With": "home-pulse", "Origin": "http://testserver"}


def _make_home(conn: sqlite3.Connection, now: datetime, name: str = "Parents Home") -> int:
    return services.save_household(
        conn, models.HouseholdIn(name=name, subnet_cidr="192.168.10.0/24"), now
    )


def _dns_summary(
    *,
    protection: bool = True,
    total_q: int = 100,
    blocked_q: int = 10,
    malware_q: int = 0,
    domains: list[dict] | None = None,
    recent: list[dict] | None = None,
    clients: list[dict] | None = None,
) -> models.ProbeDnsSummary:
    return models.ProbeDnsSummary(
        protection_enabled=protection,
        total_queries_24h=total_q,
        blocked_queries_24h=blocked_q,
        malware_blocked_24h=malware_q,
        avg_processing_ms=6.5,
        hourly_queries=[0] * 23 + [total_q],
        hourly_blocked=[0] * 23 + [blocked_q],
        hourly_malware=[0] * 23 + [malware_q],
        clients=clients or [],
        domains=domains or [],
        recent_queries=recent or [],
    )


def test_v11_to_v12_migration_and_cascade(tmp_path):
    """Upgrading from v11 adds dns_domains, dns_recent_queries, and dns_daily_stats,
    and deleting a household cascades cleanly."""
    path = tmp_path / "v11.db"
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    for idx in range(11):
        conn.executescript(
            f"BEGIN;\n{db.MIGRATIONS[idx]}\nPRAGMA user_version = {idx + 1};\nCOMMIT;"
        )
    now = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    hid = _make_home(conn, now)
    conn.commit()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 11

    version = db.migrate(conn)
    assert version == len(db.MIGRATIONS)
    assert version >= 12
    assert conn.execute("SELECT COUNT(*) FROM households").fetchone()[0] == 1

    services.ingest_dns_summary(
        conn,
        hid,
        _dns_summary(
            domains=[{
                "domain": "ads.example", "count": 5, "blocked": 5, "malware": 0,
                "category": "tracker", "clients": ["192.168.10.22"],
                "last_seen_at": db.iso(now),
            }],
            recent=[{
                "asked_at": db.iso(now), "client_ip": "192.168.10.22",
                "domain": "ads.example", "category": "tracker",
                "reason": "FilteredBlackList", "elapsed_ms": 0.4,
            }],
        ),
        now,
    )
    assert conn.execute("SELECT COUNT(*) FROM dns_domains").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM dns_recent_queries").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM dns_daily_stats").fetchone()[0] == 2

    conn.execute("DELETE FROM households WHERE id = ?", (hid,))
    assert conn.execute("SELECT COUNT(*) FROM dns_domains").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM dns_recent_queries").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM dns_daily_stats").fetchone()[0] == 0
    conn.close()


def test_probe_v074_breaks_12_domain_cap_and_captures_recent_feed():
    """Probe v0.7.4 sends all household domains (beyond 12), keeps blocked priority,
    records sanitized reason + elapsed_ms, and trims cleanly under REPORT_MAX_BYTES."""
    assert probe.PROBE_VERSION == "0.7.5"
    base_ts = datetime(2026, 12, 28, 10, 0, tzinfo=UTC).timestamp()
    lookups = [
        probe.Lookup(base_ts + i, "192.168.10.12", f"site-{i}.example", "normal",
                     "NotFilteredNotFound", 8.2)
        for i in range(25)
    ]
    lookups.append(
        probe.Lookup(base_ts + 30, "192.168.10.15", "tracker-99.example", "tracker",
                     "FilteredBlackList", 0.3)
    )
    lookups.append(
        probe.Lookup(base_ts + 31, "192.168.10.15", "evil-malware.example", "malware",
                     "FilteredSafeBrowsing", 0.2)
    )
    summary = probe._dns_summary(
        {"protection_enabled": True, "running": True},
        {"time_units": "hours", "dns_queries": [27], "blocked_filtering": [1],
         "replaced_safebrowsing": [1]},
        lookups,
        int(base_ts // 3600),
        "192.168.10.0/24",
    )
    assert len(summary["domains"]) == 27
    assert summary["domains"][0]["domain"] == "evil-malware.example"
    assert summary["domains"][1]["domain"] == "tracker-99.example"
    assert summary["recent_queries"][0]["domain"] == "evil-malware.example"
    assert summary["recent_queries"][0]["reason"] == "FilteredSafeBrowsing"
    assert summary["recent_queries"][0]["elapsed_ms"] == 0.2

    # Progressive trimming keeps core DNS stats when domains push report over REPORT_MAX_BYTES.
    huge_dns = dict(summary)
    huge_dns["domains"] = [
        {"domain": f"very-long-domain-name-{i}-padding-segment.example.com", "count": 1,
         "blocked": 0, "malware": 0, "category": "normal",
         "clients": ["192.168.10.12", "192.168.10.13", "192.168.10.14"],
         "last_seen_at": "2026-12-28T10:00:00Z"}
        for i in range(1500)
    ]
    base_report = {"probe_version": "0.7.4", "results": [], "discovered": []}
    # Force overflow with extra filler inside base_report so trimming triggers deterministically.
    padded = {**base_report, "pad": "x" * (probe.REPORT_MAX_BYTES - 15_000)}
    fitted = probe._fit_dns_report(padded, huge_dns)
    assert fitted is not None
    assert fitted["total_queries_24h"] == summary["total_queries_24h"]
    assert len(fitted["domains"]) < len(huge_dns["domains"])


def test_legacy_v073_report_synthesizes_dns_domains(conn):
    now = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    hid = _make_home(conn, now)
    services.ingest_dns_summary(
        conn,
        hid,
        _dns_summary(
            total_q=40, blocked_q=4,
            clients=[{
                "client_ip": "192.168.10.50",
                "queries_24h": 40,
                "blocked_24h": 4,
                "malware_24h": 0,
                "last_query_at": db.iso(now),
                "top_domains": [
                    {"domain": "google.example", "count": 36, "blocked": 0, "category": "normal"},
                    {"domain": "ads.example", "count": 4, "blocked": 4, "category": "tracker"},
                ],
            }],
        ),
        now,
    )
    res = services.traffic_domains(conn, now, household_id=hid)
    assert res["counts"] == {"all": 2, "blocked": 1, "allowed": 1, "malware": 0}
    assert res["effectiveness"]["verdict"] == "working"


def test_effectiveness_verdicts(conn):
    now = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    hid = _make_home(conn, now)

    # No traffic yet
    eff = services.traffic_effectiveness(conn, now, household_id=hid)
    assert eff["verdict"] == "no_traffic"

    # Paused shield
    services.ingest_dns_summary(conn, hid, _dns_summary(protection=False, total_q=50, blocked_q=0),
                                now)
    eff = services.traffic_effectiveness(conn, now, household_id=hid)
    assert eff["verdict"] == "paused"

    # Active shield, 0 blocks -> idle_zero_blocks
    services.ingest_dns_summary(conn, hid, _dns_summary(protection=True, total_q=120, blocked_q=0),
                                now)
    eff = services.traffic_effectiveness(conn, now, household_id=hid)
    assert eff["verdict"] == "idle_zero_blocks"
    assert eff["consecutive_zero_block_days"] == 1

    # Seed historical blocked day while current 24h snapshot has 0 blocks -> still idle_zero_blocks
    yesterday = (now.date() - timedelta(days=1)).isoformat()
    conn.execute(
        "INSERT OR REPLACE INTO dns_daily_stats VALUES (?, ?, ?, ?, ?, ?, ?)",
        (hid, yesterday, 200, 15, 0, 12, db.iso(now)),
    )
    eff = services.traffic_effectiveness(conn, now, household_id=hid)
    assert eff["verdict"] == "idle_zero_blocks"
    assert eff["total_blocked_15d"] == 15
    assert len(eff["daily_15d"]) == 15

    # Active blocks in current 24h -> working
    services.ingest_dns_summary(conn, hid, _dns_summary(protection=True, total_q=120, blocked_q=9),
                                now)
    eff = services.traffic_effectiveness(conn, now, household_id=hid)
    assert eff["verdict"] == "working"

    # Second home paused with 40 blocks -> partial_paused credits ONLY active home's 9 blocks.
    hid2 = _make_home(conn, now, name="Main Home")
    services.ingest_dns_summary(conn, hid2, _dns_summary(protection=False, total_q=80, blocked_q=40),
                                now)
    eff_all = services.traffic_effectiveness(conn, now)
    assert eff_all["verdict"] == "partial_paused"
    assert "1 of 2" in eff_all["verdict_label"]
    assert "9 blocked in the last 24h on the active home(s)" in eff_all["verdict_detail"]
    assert "49 blocked" not in eff_all["verdict_detail"]


def test_recent_feed_device_filter_not_starved_by_busier_home(conn):
    now = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    busy = _make_home(conn, now, name="Busy Home")
    quiet = _make_home(conn, now, name="Quiet Home")
    busy_recent = [
        {"asked_at": db.iso(now - timedelta(seconds=i)), "client_ip": "192.168.10.10",
         "domain": f"busy-{i}.example", "category": "normal", "reason": "NotFilteredNotFound"}
        for i in range(150)
    ]
    quiet_recent = [
        {"asked_at": db.iso(now - timedelta(seconds=300 + i)), "client_ip": "192.168.10.77",
         "domain": f"quiet-{i}.example", "category": "tracker", "reason": "FilteredBlackList"}
        for i in range(5)
    ]
    services.ingest_dns_summary(conn, busy, _dns_summary(total_q=150, recent=busy_recent), now)
    services.ingest_dns_summary(conn, quiet, _dns_summary(total_q=5, blocked_q=5,
                                                          recent=quiet_recent), now)
    res = services.traffic_recent(conn, now, device="192.168.10.77", limit=50)
    assert len(res["items"]) == 5
    assert all(item["client_ip"] == "192.168.10.77" for item in res["items"])


def test_stale_recent_queries_cleared_and_hourly_utc_bucketing(conn):
    # 00:05 UTC: 22 hours earlier (02:00 UTC yesterday) had 100 lookups / 10 blocked.
    now = datetime(2026, 12, 28, 0, 5, tzinfo=UTC)
    hid = _make_home(conn, now)
    hourly_q = [0] * 24
    hourly_b = [0] * 24
    hourly_q[2] = 100  # 21 hours ago -> 2026-12-27
    hourly_b[2] = 10
    hourly_q[23] = 20  # current hour -> 2026-12-28
    hourly_b[23] = 2
    services.ingest_dns_summary(
        conn,
        hid,
        models.ProbeDnsSummary(
            protection_enabled=True,
            total_queries_24h=120,
            blocked_queries_24h=12,
            malware_blocked_24h=0,
            hourly_queries=hourly_q,
            hourly_blocked=hourly_b,
            hourly_malware=[0] * 24,
            recent_queries=[{
                "asked_at": db.iso(now), "client_ip": "192.168.10.22",
                "domain": "stale.example", "category": "tracker",
                "reason": "FilteredBlackList", "elapsed_ms": 0.4,
            }],
        ),
        now,
    )
    rows = dict(conn.execute(
        "SELECT day_utc, queries FROM dns_daily_stats WHERE household_id = ?", (hid,)
    ).fetchall())
    assert rows["2026-12-27"] == 100
    assert rows["2026-12-28"] == 20
    assert conn.execute("SELECT COUNT(*) FROM dns_recent_queries").fetchone()[0] == 1

    # Empty recent_queries clears stale rows instead of serving them with a fresh timestamp.
    services.ingest_dns_summary(conn, hid, _dns_summary(total_q=10, blocked_q=1, recent=[]), now)
    assert conn.execute("SELECT COUNT(*) FROM dns_recent_queries").fetchone()[0] == 0


def test_domains_api_csv_safety_and_read_only_isolation(tmp_path):
    now = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    settings = app_mod.Settings(data_dir=tmp_path, mode="live", auto_deduce=False)
    app = app_mod.create_app(settings, clock=lambda: now)
    with TestClient(app) as owner:
        conn = db.open_db(settings.db_path)
        hid = _make_home(conn, now)
        # Name a device with a formula payload to confirm CSV export neutralizes it.
        dev_id = services.save_device(
            conn,
            models.DeviceIn(household_id=hid, name="=CMD|'/C calc'!A0", category="other",
                            ip_address="192.168.10.22"),
            now,
        )
        services.ingest_dns_summary(
            conn,
            hid,
            _dns_summary(
                total_q=200, blocked_q=12, malware_q=1,
                clients=[{
                    "client_ip": "192.168.10.22", "queries_24h": 200, "blocked_24h": 12,
                    "malware_24h": 1, "last_query_at": db.iso(now),
                    "top_domains": [],
                }],
                domains=[
                    {"domain": "safe.example", "count": 188, "blocked": 0, "malware": 0,
                     "category": "normal", "clients": ["192.168.10.22"],
                     "last_seen_at": db.iso(now - timedelta(seconds=10))},
                    {"domain": "tracker.example", "count": 11, "blocked": 11, "malware": 0,
                     "category": "tracker", "clients": ["192.168.10.22"],
                     "last_seen_at": db.iso(now - timedelta(seconds=5))},
                    {"domain": "bad.example", "count": 1, "blocked": 1, "malware": 1,
                     "category": "malware", "clients": ["192.168.10.22"],
                     "last_seen_at": db.iso(now)},
                ],
                recent=[
                    {"asked_at": db.iso(now), "client_ip": "192.168.10.22",
                     "domain": "bad.example", "category": "malware",
                     "reason": "FilteredSafeBrowsing", "elapsed_ms": 0.2},
                ],
            ),
            now,
        )
        conn.commit()
        conn.close()

        # Missing header rejected
        assert owner.get("/api/ui/traffic/domains").status_code == 403
        assert owner.get("/api/ui/traffic/recent").status_code == 403
        assert owner.get("/api/ui/traffic/domains.csv").status_code == 403

        # Filtering works
        r_all = owner.get("/api/ui/traffic/domains", headers=UI_HEADERS)
        assert r_all.status_code == 200
        assert r_all.json()["counts"] == {"all": 3, "blocked": 2, "allowed": 1, "malware": 1}

        r_blk = owner.get("/api/ui/traffic/domains?status=blocked&sort=recent", headers=UI_HEADERS)
        assert [x["domain"] for x in r_blk.json()["items"]] == ["bad.example", "tracker.example"]

        r_q = owner.get(f"/api/ui/traffic/domains?q=safe&device={dev_id}", headers=UI_HEADERS)
        assert [x["domain"] for x in r_q.json()["items"]] == ["safe.example"]

        r_rec = owner.get("/api/ui/traffic/recent", headers=UI_HEADERS)
        assert r_rec.status_code == 200
        assert r_rec.json()["items"][0]["domain"] == "bad.example"

        r_rec_dev = owner.get(f"/api/ui/traffic/recent?device={dev_id}", headers=UI_HEADERS)
        assert len(r_rec_dev.json()["items"]) == 1
        r_rec_miss = owner.get("/api/ui/traffic/recent?device=192.168.10.99", headers=UI_HEADERS)
        assert r_rec_miss.json()["items"] == []

        # Formula-safe CSV export
        r_csv = owner.get("/api/ui/traffic/domains.csv", headers=UI_HEADERS)
        assert r_csv.status_code == 200
        assert "'=CMD" in r_csv.text

    # Read-only viewer (:8791) must get 403 on every new DNS route
    ro_settings = app_mod.Settings(data_dir=tmp_path, mode="live", read_only=True,
                                   auto_deduce=False)
    ro_app = app_mod.create_app(ro_settings, clock=lambda: now)
    with TestClient(ro_app) as viewer:
        for path in ("/api/ui/traffic/domains", "/api/ui/traffic/recent",
                     "/api/ui/traffic/domains.csv"):
            assert viewer.get(path, headers=UI_HEADERS).status_code == 403
            assert viewer.get(path).status_code == 403
