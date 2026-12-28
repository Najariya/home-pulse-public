"""Tests for Slice 2: Schema v13, HaGeZi Multi LIGHT browser & checker, custom rules,
Probe v0.7.5 AdGuard controls, :8791 read-only isolation, 10-min action auto-clear,
prominent visual network topology tree, and IST-only timestamps."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from home_pulse import blocklist, db, models, probe, services
from home_pulse.app import Settings, create_app
from tests.conftest import NOW, add_device, add_household
from tests.test_flagship_v3_ui import build, run_ui

HDR = {"X-Requested-With": "home-pulse"}


def _seed_v12_db(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    for idx, sql in enumerate(db.MIGRATIONS[:12], start=1):
        conn.executescript(sql)
        conn.execute(f"PRAGMA user_version = {idx};")
    conn.commit()
    return conn


def test_v12_to_v13_migration_and_cascade(tmp_path):
    db_path = tmp_path / "v12.db"
    old = _seed_v12_db(db_path)
    old.execute(
        "INSERT INTO households (name, subnet_cidr, created_at, updated_at) "
        "VALUES ('Test Home', '192.168.10.0/24', '2026-12-28T00:00:00Z', '2026-12-28T00:00:00Z')"
    )
    old.commit()
    old.close()

    conn = db.connect(db_path)
    assert db.migrate(conn) == 13
    hid = conn.execute("SELECT id FROM households").fetchone()["id"]
    now = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
    rule = services.save_custom_rule(
        conn,
        models.DnsCustomRuleIn(domain="ads.example.com", mode="block", household_id=hid),
        now,
    )
    assert rule["domain"] == "ads.example.com"
    cmd = services.queue_dns_control(
        conn,
        models.DnsControlIn(household_id=hid, action="pause", minutes=15),
        now,
    )
    assert cmd["status"] == "pending"

    conn.execute("DELETE FROM households WHERE id = ?", (hid,))
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM dns_custom_rules").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM probe_commands").fetchone()[0] == 0
    conn.close()


def test_blocklist_search_suffix_check_and_custom_precedence(tmp_path):
    cache_path = blocklist.cache_path(tmp_path)
    cache_path.write_text(
        "! comment\n||doubleclick.net^\n||metrics.icloud.com^\n||ads.yahoo.com^\n",
        encoding="utf-8",
    )
    res = blocklist.search_rules(tmp_path, q="double", limit=10, offset=0, demo=False)
    assert res["total_rules"] == 3
    assert [it["domain"] for it in res["items"]] == ["doubleclick.net"]

    # Subdomain suffix match works in O(1)
    chk = blocklist.check_domain(tmp_path, "sub.doubleclick.net", custom_rules=[], demo=False)
    assert chk["verdict"] == "blocked"
    assert chk["source"] == "hagezi_light"
    assert chk["matched_rule"] == "||doubleclick.net^"

    # Custom allow rule overrides HaGeZi blocklist
    chk_allow = blocklist.check_domain(
        tmp_path,
        "sub.doubleclick.net",
        custom_rules=[{"domain": "doubleclick.net", "mode": "allow", "note": "needed"}],
        demo=False,
    )
    assert chk_allow["verdict"] == "allowed"
    assert chk_allow["source"] == "custom_allow"

    # Custom block rule blocks domains not in HaGeZi
    chk_blk = blocklist.check_domain(
        tmp_path,
        "noisy.iot.example",
        custom_rules=[{"domain": "iot.example", "mode": "block", "note": "noisy"}],
        demo=False,
    )
    assert chk_blk["verdict"] == "blocked"
    assert chk_blk["source"] == "custom_block"


def test_probe_v075_execute_adguard_commands_validation_and_loopback(monkeypatch):
    posted: list[tuple[str, dict]] = []

    def fake_post(client, url: str, auth, payload: dict, deadline: float):
        posted.append((url, payload))

    def fake_json(client, url: str, auth, deadline: float):
        if url.endswith("/control/filtering/status"):
            return {
                "interval": 24,
                "filters": [],
                "user_rules": ["@@||my-manual-allow.example^", "! home-pulse:start", "||old.example^", "! home-pulse:end"],
            }
        return {}

    monkeypatch.setattr(probe, "_adguard_post", fake_post)
    monkeypatch.setattr(probe, "_adguard_json", fake_json)

    # Non-loopback URL is rejected
    bad_res = probe.execute_adguard_commands(
        [{"id": 1, "command_type": "dns_pause", "payload": {"minutes": 15}}],
        "http://192.168.1.5:3000",
        None,
        None,
    )
    assert bad_res[0]["status"] == "failed"
    assert "127.0.0.1" in bad_res[0]["detail"]

    # Strict rule regex rejects injection
    inj_res = probe.execute_adguard_commands(
        [{"id": 2, "command_type": "dns_sync_rules", "payload": {"rules": ["||good.com^", "evil\n$bad"]}}],
        "http://127.0.0.1:3000",
        None,
        None,
    )
    assert inj_res[0]["status"] == "failed"

    # Valid pause, resume, level, sync_rules all succeed
    ok_res = probe.execute_adguard_commands(
        [
            {"id": 3, "command_type": "dns_pause", "payload": {"minutes": 15}},
            {"id": 4, "command_type": "dns_resume", "payload": {}},
            {"id": 5, "command_type": "dns_level", "payload": {"level": 1}},
            {"id": 6, "command_type": "dns_sync_rules", "payload": {"rules": ["||ads.example.com^", "@@||ok.example.com^"]}},
        ],
        "http://127.0.0.1:3000",
        None,
        None,
    )
    assert [r["status"] for r in ok_res] == ["applied", "applied", "applied", "applied"]
    assert any(u.endswith("/control/protection") and body.get("enabled") is False for u, body in posted)
    assert any(u.endswith("/control/protection") and body.get("enabled") is True for u, body in posted)
    sync_calls = [body for u, body in posted if u.endswith("/control/filtering/set_rules")]
    assert len(sync_calls) == 1
    # Hand-made user rule outside Home Pulse markers is preserved; old managed block is replaced
    assert sync_calls[0]["rules"] == [
        "@@||my-manual-allow.example^",
        "! home-pulse:start",
        "||ads.example.com^",
        "@@||ok.example.com^",
        "! home-pulse:end",
    ]


def test_command_ids_never_reuse_on_supersede_and_expire_after_15m(tmp_path):
    conn = db.connect(tmp_path / "cmd.db")
    db.migrate(conn)
    hid = add_household(conn, name="HQ", subnet="192.168.50.0/24")
    t0 = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
    c1 = services.queue_dns_control(conn, models.DnsControlIn(household_id=hid, action="pause", minutes=15), t0)
    c2 = services.queue_dns_control(conn, models.DnsControlIn(household_id=hid, action="resume"), t0 + timedelta(seconds=5))
    assert c2["id"] > c1["id"]  # AUTOINCREMENT + supersede prevents ID reuse
    # Reporting result for superseded c1 must NOT mark c2 as applied
    services.record_command_results(
        conn, hid, [models.ProbeCommandResult(id=c1["id"], status="applied", detail="Paused 15m")], t0 + timedelta(seconds=10)
    )
    pending = services.pending_probe_commands(conn, hid, now=t0 + timedelta(seconds=15))
    assert [p["id"] for p in pending] == [c2["id"]]
    # After 16 minutes, unpolled momentary pause/resume expires, while dns_sync_rules survives
    conn.execute(
        "INSERT INTO probe_commands (household_id, command_type, payload_json, status, created_at) "
        "VALUES (?, 'dns_sync_rules', '{\"rules\":[\"||a.example^\"]}', 'pending', ?)",
        (hid, db.iso(t0)),
    )
    conn.commit()
    after_outage = services.pending_probe_commands(conn, hid, now=t0 + timedelta(minutes=16))
    assert [p["command_type"] for p in after_outage] == ["dns_sync_rules"]
    conn.close()


def test_owner_routes_and_readonly_8791_isolation(tmp_path):
    shared = tmp_path / "shared"
    owner_app = create_app(Settings(data_dir=shared, mode="demo"))
    ro_app = create_app(Settings(data_dir=shared, mode="demo", read_only=True))
    with TestClient(owner_app) as owner:
        with TestClient(ro_app) as viewer:
        # Owner can search HaGeZi, check domains, add/list/export/delete custom rules, queue control
            r_bl = owner.get("/api/ui/traffic/blocklist?q=double", headers=HDR)
            assert r_bl.status_code == 200
            assert any(it["domain"] == "doubleclick.net" for it in r_bl.json()["items"])

            r_chk = owner.get("/api/ui/traffic/check?domain=doubleclick.net", headers=HDR)
            assert r_chk.status_code == 200
            assert r_chk.json()["verdict"] == "blocked"

            r_add = owner.post(
                "/api/ui/traffic/rules",
                json={"domain": "custom-tracker.example", "mode": "block", "note": "test"},
                headers=HDR,
            )
            assert r_add.status_code == 200
            rule_id = r_add.json()["rule"]["id"]

            r_txt = owner.get("/api/ui/traffic/custom-blocklist.txt", headers=HDR)
            assert r_txt.status_code == 200
            assert "||custom-tracker.example^" in r_txt.text

            r_del = owner.delete(f"/api/ui/traffic/rules/{rule_id}", headers=HDR)
            assert r_del.status_code == 200

            homes = owner.get("/api/ui/state", headers=HDR).json()["households"]
            if not homes:
                owner.post(
                    "/api/ui/households",
                    json={"name": "Demo Home", "subnet_cidr": "192.168.10.0/24"},
                    headers=HDR,
                )
                homes = owner.get("/api/ui/state", headers=HDR).json()["households"]
            r_ctl = owner.post(
                "/api/ui/traffic/control",
                json={"household_id": homes[0]["id"], "action": "pause", "minutes": 15},
                headers=HDR,
            )
            assert r_ctl.status_code == 200
            assert r_ctl.json()["command"]["status"] in ("pending", "applied")

            # Viewer (:8791) gets 403 on ALL 8 new /api/ui/traffic/* routes
            for method, path in [
                ("GET", "/api/ui/traffic/blocklist"),
                ("POST", "/api/ui/traffic/blocklist/refresh"),
                ("GET", "/api/ui/traffic/check?domain=doubleclick.net"),
                ("GET", "/api/ui/traffic/rules"),
                ("POST", "/api/ui/traffic/rules"),
                ("DELETE", "/api/ui/traffic/rules/1"),
                ("GET", "/api/ui/traffic/custom-blocklist.txt"),
                ("POST", "/api/ui/traffic/control"),
            ]:
                resp = viewer.request(method, path, headers=HDR, json={})
                assert resp.status_code == 403, f"expected 403 on {method} {path}, got {resp.status_code}"

            # Viewer Home OLED Cockpit has zero DNS / AdGuard leaks
            ro_state = viewer.get("/api/ui/state", headers=HDR).json()
            assert ro_state["traffic"] is None
            overview = run_ui(tmp_path, ro_state, 'print(main("overview"));')
            assert "NETWORK GATEWAY" in overview
            assert "DNS SHIELD" not in overview
            assert "AdGuard" not in overview


def test_ten_minute_action_autoclear_and_prominent_topology_and_ist(tmp_path):
    conn = db.connect(tmp_path / "ui.db")
    db.migrate(conn)
    hid = add_household(conn, name="Parent Home", subnet="192.168.50.0/24")
    ont = add_device(conn, hid, name="Fiber ONT", hw_icon="ont", ip_address="192.168.50.1", connection_type="wan")
    router = add_device(
        conn, hid, name="Mesh Gateway", hw_icon="mesh", ip_address="192.168.50.2",
        parent_device_id=ont, connection_type="wired",
    )
    cam = add_device(
        conn, hid, name="Porch Camera", hw_icon="camera_dome", ip_address="192.168.50.20",
        parent_device_id=router, connection_type="poe",
    )
    # Mark a routine security advisory on cam and create a resolved case updated 15 minutes ago (> 10 min)
    conn.execute("UPDATE devices SET security_level = 'warn', security_note = 'Check port' WHERE id = ?", (cam,))
    conn.commit()
    case = services.open_or_get_case(
        conn,
        models.ActionCaseIn(
            household_id=hid,
            device_id=cam,
            issue_key=f"security:{cam}",
            title="Security advisory on Porch Camera",
            severity="medium",
            source="owner",
        ),
        NOW - timedelta(minutes=20),
    )
    conn.execute(
        "UPDATE action_cases SET status = 'accepted', resolution_note = 'Accepted risk', updated_at = ? "
        "WHERE id = ?",
        (db.iso(NOW - timedelta(minutes=15)), case["id"]),
    )
    conn.commit()
    state = build(conn)
    out = run_ui(
        tmp_path,
        state,
        """
ui.traffic.recentData = {
  items: [{ asked_at: "2026-12-28T10:00:00Z", device_name: "Porch Camera", domain: "ads.example.com", blocked: true, category: "tracker", reason: "Filtered", elapsed_ms: 4 }],
  reported_at: "2026-12-28T10:00:00Z"
};
print({
  overview: main("overview"),
  liveFeed: piece(dnsLiveFeedTable(ui.traffic.recentData)),
  inboxTitles: inboxRows().map((r) => r.title),
});
""",
    )
    # Resolved Telnet case older than 10 min is auto-cleared from active inbox
    assert not any("Porch Camera" in t for t in out["inboxTitles"])
    # Prominent visual topology tree is open on Home with parent-child links
    assert 'class="card topo-card"' in out["overview"]
    assert "topo-tree" in out["overview"]
    assert "Fiber ONT" in out["overview"] and "Mesh Gateway" in out["overview"] and "Porch Camera" in out["overview"]
    # IST time (10:00:00Z = 15:30:00 IST) and zero UTC label
    assert "Time (IST)" in out["liveFeed"]
    assert "15:30:00" in out["liveFeed"]
    assert "UTC" not in out["liveFeed"]
    conn.close()
