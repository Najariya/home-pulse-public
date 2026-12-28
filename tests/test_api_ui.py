"""The JSON API the browser UI uses (/api/ui/*): shape, the change guard, and every action."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from home_pulse import db, device_deduce, probe, services
from home_pulse.app import Settings, create_app

from .conftest import NOW, add_device, add_household

UI = {"X-Requested-With": "home-pulse"}


def call(client, method: str, path: str, **kwargs):
    headers = {**UI, **kwargs.pop("headers", {})}
    return client.request(method, path, headers=headers, **kwargs)


def ok(response) -> dict:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True
    return body


def state(client) -> dict:
    return client.get("/api/ui/state").json()


@pytest.fixture
def home(app_conn):
    household_id = add_household(app_conn)
    app_conn.commit()
    return household_id


# ----------------------------------------------------------------- state


def test_state_shape_has_no_secrets_and_is_never_cached(client, app_conn, home):
    services.rotate_probe_token(app_conn, home, NOW)
    router = add_device(app_conn, home, category="router")
    add_device(app_conn, home, name="Camera", category="camera", parent_device_id=router,
               connection_type="poe", check_target="192.0.2.9")  # fmt: skip
    app_conn.commit()
    response = client.get("/api/ui/state")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "probe_token_hash" not in response.text and "stored_filename" not in response.text
    data = response.json()
    assert {"mode", "demo", "version", "now", "households", "devices", "archived_devices",
            "discovered", "renewals", "attachments", "events", "hardening", "attention",
            "summary", "vocab", "max_upload_bytes"} <= set(data)  # fmt: skip
    assert data["mode"] == "live" and data["demo"] is False and data["now"] == db.iso(NOW)
    assert data["households"][0]["has_token"] is True
    camera = next(d for d in data["devices"] if d["name"] == "Camera")
    assert camera["parent_device_id"] == router and camera["connection_type"] == "poe"
    assert camera["hw_icon"] == "camera_dome" and camera["hw_icon_chosen"] == ""
    assert camera["bars"] == [None] * 24  # never checked: unknown, not up or down
    assert camera["uptime_24h"] is None and camera["security_level"] == "ok"
    assert [h["check_key"] for h in data["hardening"]][:2] == ["malware_dns", "ipv6_firewall"]
    assert data["summary"]["households"][str(home)]["hardening_total"] == 6
    assert ["camera_bullet", "Bullet camera"] in [list(x) for x in data["vocab"]["hw_icons"]]


def test_reading_state_needs_no_ui_header(client):
    assert client.get("/api/ui/state").status_code == 200


# ------------------------------------------------------------ change guard


@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/api/ui/households"), ("PATCH", "/api/ui/households/1"),
     ("POST", "/api/ui/devices"), ("PATCH", "/api/ui/devices/1"),
     ("POST", "/api/ui/devices/1/check-now"), ("POST", "/api/ui/hardening/1/toggle"),
     ("DELETE", "/api/ui/attachments/1"), ("POST", "/api/ui/households/1/token")],
)  # fmt: skip
def test_changes_without_the_ui_header_are_refused(client, home, method, path):
    """A form on another website can post here but cannot add a custom header."""
    response = client.request(method, path, json={"name": "Evil"})
    assert response.status_code == 403
    assert client.get("/api/ui/state").json()["households"][0]["name"] == "Test Home"


@pytest.mark.parametrize(
    "headers",
    [{"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
     {"Origin": "https://evil.example"}, {"Origin": "null"}],
)  # fmt: skip
def test_cross_site_changes_are_refused_even_with_the_header(client, home, headers):
    for method, path in [("POST", "/api/ui/households"), ("PATCH", f"/api/ui/households/{home}"),
                         ("POST", f"/api/ui/households/{home}/token")]:  # fmt: skip
        assert call(client, method, path, json={"name": "Evil"}, headers=headers).status_code == 403
    assert [h["name"] for h in state(client)["households"]] == ["Test Home"]
    assert state(client)["households"][0]["has_token"] is False


def test_legacy_delete_and_patch_style_routes_are_guarded_too(client, app_conn, home):
    blocked = {"Sec-Fetch-Site": "cross-site"}
    assert client.post(f"/households/{home}/token", headers=blocked).status_code == 403
    assert client.post("/attachments/1/delete", headers=blocked).status_code == 403


def test_same_origin_change_with_the_header_is_allowed(client):
    response = call(client, "POST", "/api/ui/households", json={"name": "Flat"},
                    headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"})
    assert ok(response)["id"] == 1


def test_api_errors_are_json_with_plain_messages(client, home):
    missing = call(client, "PATCH", "/api/ui/devices/999", json={"name": "x"})
    assert missing.status_code == 404 and missing.json()["ok"] is False
    assert missing.json()["error"] == "That record does not exist any more."
    bad = call(client, "POST", "/api/ui/devices", json={"household_id": home, "name": ""})
    assert bad.status_code == 422 and bad.json()["messages"]
    not_json = call(client, "POST", "/api/ui/devices", content=b"name=x",
                    headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert not_json.status_code == 400 and "JSON" in not_json.json()["error"]
    listed = call(client, "POST", "/api/ui/households", json=["Flat"])
    assert listed.status_code == 400


def test_oversized_json_is_refused(client, home):
    body = {"household_id": home, "name": "x", "notes": "y" * (1024 * 1024 + 1)}
    assert call(client, "POST", "/api/ui/devices", json=body).status_code == 413


# -------------------------------------------------------------- households


def test_household_create_rename_and_duplicate(client, app_conn):
    created = ok(call(client, "POST", "/api/ui/households",
                      json={"name": "Flat", "subnet_cidr": "192.0.2.9/24"}))  # fmt: skip
    row = app_conn.execute("SELECT * FROM households WHERE id = ?", (created["id"],)).fetchone()
    assert row["subnet_cidr"] == "192.0.2.0/24"
    checks = app_conn.execute("SELECT COUNT(*) FROM hardening_checks WHERE household_id = ?",
                              (created["id"],)).fetchone()[0]  # fmt: skip
    assert checks == 6  # every new home gets the safety checklist
    duplicate = call(client, "POST", "/api/ui/households", json={"name": "Flat"})
    assert duplicate.status_code == 400 and "already exists" in duplicate.json()["error"]
    bad = call(client, "POST", "/api/ui/households", json={"name": "B", "subnet_cidr": "nope"})
    assert bad.status_code == 422 and "network" in bad.json()["error"]
    ok(call(client, "PATCH", f"/api/ui/households/{created['id']}", json={"name": "Flat 2"}))
    row = app_conn.execute("SELECT * FROM households WHERE id = ?", (created["id"],)).fetchone()
    assert (row["name"], row["subnet_cidr"]) == ("Flat 2", "192.0.2.0/24")  # rest kept


def test_token_is_returned_once_and_rotation_kills_the_old_one(client, app_conn, home):
    first = call(client, "POST", f"/api/ui/households/{home}/token")
    assert first.headers["cache-control"] == "no-store"
    body = ok(first)
    token = body["token"]
    assert "--token-env HOME_PULSE_TOKEN" in body["command"] and token not in body["command"]
    bearer = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/probe/targets", headers=bearer).status_code == 200
    assert token not in client.get("/api/ui/state").text
    assert token not in "\n".join(app_conn.iterdump())
    second = ok(call(client, "POST", f"/api/ui/households/{home}/token"))["token"]
    assert second != token
    assert client.get("/api/probe/targets", headers=bearer).status_code == 401
    assert call(client, "POST", "/api/ui/households/999/token").status_code == 404


# ----------------------------------------------------------------- devices


def device_body(home: int, **fields) -> dict:
    return {"household_id": home, "name": "Router", "category": "router",
            "role_mode": "always_on", "check_type": "ping", "ip_address": "192.0.2.1",
            **fields}  # fmt: skip


def test_device_create_and_partial_edit(client, app_conn, home):
    router = ok(call(client, "POST", "/api/ui/devices", json=device_body(home)))["id"]
    camera = ok(call(client, "POST", "/api/ui/devices", json=device_body(
        home, name="Camera", category="camera", ip_address="192.0.2.30", hw_icon="camera_bullet",
        parent_device_id=router, connection_type="poe", security_level="warn",
        security_note="Default\tpassword\x07 not changed",
    )))["id"]  # fmt: skip
    row = app_conn.execute("SELECT * FROM devices WHERE id = ?", (camera,)).fetchone()
    assert row["check_target"] == "192.0.2.30"  # ping follows the IP when no target is given
    assert (row["hw_icon"], row["parent_device_id"], row["connection_type"]) == (
        "camera_bullet", router, "poe")  # fmt: skip
    assert "\x07" not in row["security_note"] and "\t" not in row["security_note"]
    ok(call(client, "PATCH", f"/api/ui/devices/{camera}", json={"name": "Gate Camera"}))
    row = app_conn.execute("SELECT * FROM devices WHERE id = ?", (camera,)).fetchone()
    assert (row["name"], row["parent_device_id"], row["security_level"]) == (
        "Gate Camera", router, "warn")  # fields not sent keep their value  # fmt: skip
    ok(call(client, "PATCH", f"/api/ui/devices/{camera}",
            json={"parent_device_id": None, "security_note": ""}))  # fmt: skip
    row = app_conn.execute("SELECT * FROM devices WHERE id = ?", (camera,)).fetchone()
    assert (row["parent_device_id"], row["security_note"]) == (None, "")


@pytest.mark.parametrize(
    "bad",
    [{"hw_icon": "spaceship"}, {"connection_type": "pigeon"}, {"security_level": "panic"},
     {"check_type": "ping", "check_target": "-c 5 192.0.2.1"},
     {"check_type": "ping", "check_target": "192.0.2.1; rm -rf /"},
     {"admin_url": "javascript:alert(1)"}, {"mac_address": "nope"},
     {"security_note": "x" * 301}, {"household_id": "abc"}],
)  # fmt: skip
def test_bad_device_input_is_rejected(client, app_conn, home, bad):
    response = call(client, "POST", "/api/ui/devices", json=device_body(home, **bad))
    assert response.status_code == 422 and response.json()["messages"]
    assert app_conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0


def test_topology_links_reject_self_loops_and_other_homes(client, app_conn, home):
    ont = ok(call(client, "POST", "/api/ui/devices", json=device_body(home, name="ONT")))["id"]
    router = ok(call(client, "POST", "/api/ui/devices",
                     json=device_body(home, parent_device_id=ont)))["id"]  # fmt: skip
    switch = ok(call(client, "POST", "/api/ui/devices",
                     json=device_body(home, name="Switch", parent_device_id=router)))["id"]
    itself = call(client, "PATCH", f"/api/ui/devices/{router}", json={"parent_device_id": router})
    assert itself.status_code == 400 and "itself" in itself.json()["error"]
    loop = call(client, "PATCH", f"/api/ui/devices/{ont}", json={"parent_device_id": switch})
    assert loop.status_code == 400 and "loop" in loop.json()["error"]
    other = add_household(app_conn, "Other", subnet="198.51.100.0/24")
    app_conn.commit()
    stranger = ok(call(client, "POST", "/api/ui/devices", json=device_body(
        other, name="Far", ip_address="198.51.100.1")))["id"]  # fmt: skip
    cross = call(client, "PATCH", f"/api/ui/devices/{switch}", json={"parent_device_id": stranger})
    assert cross.status_code == 400 and "same home" in cross.json()["error"]
    missing = call(client, "PATCH", f"/api/ui/devices/{switch}", json={"parent_device_id": 999})
    assert missing.status_code == 400
    links = dict(app_conn.execute("SELECT id, parent_device_id FROM devices"))
    assert links == {ont: None, router: ont, switch: router, stranger: None}  # nothing changed


def test_archive_and_restore(client, app_conn, home):
    device = add_device(app_conn, home)
    app_conn.commit()
    assert ok(call(client, "POST", f"/api/ui/devices/{device}/archive"))["archived"] is True
    assert state(client)["devices"] == [] and state(client)["archived_devices"][0]["id"] == device
    ok(call(client, "POST", f"/api/ui/devices/{device}/archive", json={"archived": False}))
    assert [d["id"] for d in state(client)["devices"]] == [device]


def test_check_now_runs_the_safe_probe_check_and_stores_nothing(client, app_conn, home,
                                                                monkeypatch):  # fmt: skip
    device = add_device(app_conn, home)
    manual = add_device(app_conn, home, name="Fridge", role_mode="manual", check_type="none",
                        check_target=None)  # fmt: skip
    app_conn.commit()
    calls = []

    def fake_check(check_type, target):
        calls.append((check_type, target))
        return probe.CheckResult("online", 3.5, "")

    monkeypatch.setattr(probe, "run_check", fake_check)
    body = ok(call(client, "POST", f"/api/ui/devices/{device}/check-now"))
    assert (body["status"], body["latency_ms"], body["target"]) == ("online", 3.5, "192.0.2.1")
    assert calls == [("ping", "192.0.2.1")]
    row = app_conn.execute("SELECT status, last_checked_at FROM devices WHERE id = ?",
                           (device,)).fetchone()  # fmt: skip
    assert (row["status"], row["last_checked_at"]) == ("unknown", None)  # not stored
    assert app_conn.execute("SELECT COUNT(*) FROM health_checks").fetchone()[0] == 0
    refused = call(client, "POST", f"/api/ui/devices/{manual}/check-now")
    assert refused.status_code == 400 and "no check" in refused.json()["error"]
    assert len(calls) == 1
    assert call(client, "POST", "/api/ui/devices/999/check-now").status_code == 404


def test_check_now_never_probes_from_the_demo(tmp_path, monkeypatch):
    """Demo addresses look like a real home network; Check now must not touch them."""
    from fastapi.testclient import TestClient

    from home_pulse import demo
    from home_pulse.app import Settings, create_app

    settings = Settings(data_dir=tmp_path / "demo", mode="demo")
    settings.data_dir.mkdir()
    conn = db.open_db(settings.db_path)
    demo.seed(conn, settings.uploads_dir, NOW)
    conn.commit()
    conn.close()
    monkeypatch.setattr(probe, "run_check", lambda *a: pytest.fail("demo must not probe"))
    with TestClient(create_app(settings, clock=lambda: NOW)) as demo_client:
        refused = call(demo_client, "POST", "/api/ui/devices/1/check-now")
    assert refused.status_code == 400 and "synthetic demo" in refused.json()["error"]


def test_check_now_still_validates_a_tampered_stored_target(client, app_conn, home):
    """probe.run_check validates again, so a bad value written straight into the database
    never reaches ping as an option."""
    device = add_device(app_conn, home)
    app_conn.execute("UPDATE devices SET check_target = '-f 192.0.2.1' WHERE id = ?", (device,))
    app_conn.commit()
    body = ok(call(client, "POST", f"/api/ui/devices/{device}/check-now"))
    assert body["status"] == "unknown" and "invalid target" in body["detail"]


# ---------------------------------------------------------------- firmware


def test_firmware_save_verify_and_eol(client, app_conn, home, monkeypatch):
    device = add_device(app_conn, home)
    app_conn.commit()
    ok(call(client, "POST", f"/api/ui/devices/{device}/firmware", json={
        "tier": "auto", "current_version": "15.1", "eol_product": "macos",
        "release_url": "https://example.com/notes",
    }))  # fmt: skip
    firmware = state(client)["devices"][0]["firmware"]
    assert (firmware["tier"], firmware["update_status"]) == ("auto", "unknown")

    def offline(product):
        raise OSError("no network")

    monkeypatch.setattr(services, "fetch_eol_cycles", offline)
    failed = call(client, "POST", f"/api/ui/devices/{device}/firmware/eol")
    assert failed.status_code == 200
    assert (failed.json()["ok"], failed.json()["notice"]) == (False, "eol_failed")
    assert state(client)["devices"][0]["firmware"]["update_status"] == "unknown"  # no guess
    monkeypatch.setattr(services, "fetch_eol_cycles",
                        lambda product: [{"cycle": "15", "latest": "15.7", "eol": False}])
    updated = ok(call(client, "POST", f"/api/ui/devices/{device}/firmware/eol"))
    assert updated["notice"] == "eol_update"
    ok(call(client, "POST", f"/api/ui/devices/{device}/firmware/verify"))
    firmware = state(client)["devices"][0]["firmware"]
    assert firmware["last_verified_at"] == db.iso(NOW)
    bad = call(client, "POST", f"/api/ui/devices/{device}/firmware",
               json={"release_url": "javascript:alert(1)"})  # fmt: skip
    assert bad.status_code == 422


def test_eol_without_a_product_name_says_so(client, app_conn, home):
    device = add_device(app_conn, home)
    app_conn.commit()
    body = call(client, "POST", f"/api/ui/devices/{device}/firmware/eol").json()
    assert body["notice"] == "eol_no_product" and body["ok"] is False


# ------------------------------------------------------------- attachments


def upload(client, path, data=b"synthetic config", name="router.cfg", kind="config_backup",
           **fields):  # fmt: skip
    return call(client, "POST", path, data={"kind": kind, **fields},
                files={"file": (name, data, "text/html")})  # fmt: skip


def test_vault_upload_list_download_and_delete(client, app_conn, settings, home):
    device = add_device(app_conn, home)
    app_conn.commit()
    files = [("router.cfg", "config_backup"), ("nvr.backup", "config_backup"),
             ("export.xml", "config_backup"), ("fw-1.3.0.bin", "firmware_copy"),
             ("../../<b>x</b>.html", "manual")]  # fmt: skip
    for name, kind in files:
        ok(upload(client, f"/api/ui/devices/{device}/attachments", name=name, kind=kind))
    shown = sorted(state(client)["devices"][0]["attachments"], key=lambda a: a["id"])
    assert [a["kind"] for a in shown] == [kind for _, kind in files]
    assert shown[-1]["original_filename"] == "b>.html"  # path parts removed
    assert all(re.fullmatch(r"/attachments/\d+/download", a["url"]) for a in shown)
    stored = [p.name for p in settings.uploads_dir.iterdir()]
    assert len(stored) == 5 and all(re.fullmatch(r"[0-9a-f]{32}", n) for n in stored)
    download = client.get(shown[3]["url"])
    assert download.content == b"synthetic config"
    assert download.headers["content-type"] == "application/octet-stream"
    assert download.headers["content-disposition"].startswith("attachment;")
    ok(call(client, "DELETE", f"/api/ui/attachments/{shown[3]['id']}"))
    assert client.get(shown[3]["url"]).status_code == 404
    assert len(list(settings.uploads_dir.iterdir())) == 4
    assert call(client, "DELETE", f"/api/ui/attachments/{shown[3]['id']}").status_code == 404


def test_vault_upload_limits_and_checks(client, app_conn, settings, home):
    device = add_device(app_conn, home)
    app_conn.commit()
    path = f"/api/ui/devices/{device}/attachments"
    limit = settings.max_upload_bytes
    ok(upload(client, path, data=b"x" * limit))
    too_big = upload(client, path, data=b"x" * (limit + 1))
    assert too_big.status_code == 413 and too_big.json()["ok"] is False
    assert upload(client, path, data=b"x" * (limit * 4)).status_code == 413
    assert upload(client, path, kind="virus").status_code == 400
    assert call(client, "POST", path, data={"kind": "manual"}).status_code == 400  # no file
    assert upload(client, "/api/ui/devices/999/attachments").status_code == 404
    assert len(list(settings.uploads_dir.iterdir())) == 1


def test_renewal_upload_attaches_to_the_renewal(client, app_conn, home):
    item = ok(call(client, "POST", "/api/ui/renewals", json={
        "household_id": home, "item_type": "warranty", "title": "Router warranty",
    }))["id"]  # fmt: skip
    ok(upload(client, f"/api/ui/renewals/{item}/attachments", name="bill.pdf", kind="receipt"))
    renewal = state(client)["renewals"][0]
    assert [a["original_filename"] for a in renewal["attachments"]] == ["bill.pdf"]


# ---------------------------------------------------------------- renewals


def test_renewal_create_edit_renew_and_expire(client, app_conn, home):
    device = add_device(app_conn, home)
    app_conn.commit()
    item = ok(call(client, "POST", "/api/ui/renewals", json={
        "household_id": home, "device_id": device, "item_type": "renewal", "title": "Broadband",
        "purchase_date": "2026-01-01", "expiry_date": "2026-12-31", "renewal_cost": 9000,
    }))["id"]  # fmt: skip
    assert state(client)["devices"][0]["renewals"] == [item]
    ok(call(client, "PATCH", f"/api/ui/renewals/{item}", json={"renewal_cost": 9500}))
    row = app_conn.execute("SELECT * FROM lifecycle_items WHERE id = ?", (item,)).fetchone()
    assert (row["title"], row["renewal_cost"]) == ("Broadband", 9500)
    renewed = ok(call(client, "POST", f"/api/ui/renewals/{item}/renew"))["id"]
    rows = {r["id"]: r for r in app_conn.execute("SELECT * FROM lifecycle_items")}
    assert rows[item]["status"] == "renewed" and rows[renewed]["expiry_date"] == "2027-12-31"
    ok(call(client, "POST", f"/api/ui/renewals/{renewed}/expire"))  # not run out: kept
    row = app_conn.execute("SELECT status FROM lifecycle_items WHERE id = ?", (renewed,)).fetchone()
    assert row["status"] == "active"
    lapsed = ok(call(client, "POST", "/api/ui/renewals", json={
        "household_id": home, "item_type": "amc", "title": "Old AMC", "expiry_date": "2026-11-30",
    }))["id"]  # fmt: skip
    ok(call(client, "POST", f"/api/ui/renewals/{lapsed}/expire"))
    row = app_conn.execute("SELECT status FROM lifecycle_items WHERE id = ?", (lapsed,)).fetchone()
    assert row["status"] == "expired"
    bad = call(client, "POST", "/api/ui/renewals", json={"household_id": home, "title": "X",
                                                         "item_type": "spaceship"})  # fmt: skip
    assert bad.status_code == 422


# ------------------------------------------------------------- device gate


def queue(app_conn, home, *rows):
    for ip, mac, hostname in rows:
        app_conn.execute(
            "INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname, "
            "first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)",
            (home, ip, mac, hostname, db.iso(NOW), db.iso(NOW)),
        )
    app_conn.commit()


def test_device_gate_actions(client, app_conn, home):
    queue(app_conn, home, ("192.0.2.50", "00:00:5e:00:53:50", "printer"),
          ("192.0.2.51", "02:00:00:00:00:51", "phone"), ("192.0.2.52", None, None),
          ("192.0.2.53", "00:00:5e:00:53:53", "plug"))  # fmt: skip
    promoted = ok(call(client, "POST", "/api/ui/discovered/1/action", json={"action": "promote"}))
    assert promoted["device_id"] == 1
    ok(call(client, "POST", "/api/ui/discovered/2/action", json={"action": "guest"}))
    ok(call(client, "POST", "/api/ui/discovered/3/action", json={"action": "quarantine"}))
    ok(call(client, "POST", "/api/ui/discovered/4/action", json={"action": "ignore"}))
    states = [r[0] for r in app_conn.execute("SELECT state FROM discovered_devices ORDER BY id")]
    assert states == ["promoted", "guest", "quarantined", "ignored"]
    shown = {x["id"]: x["state"] for x in state(client)["discovered"]}
    assert shown == {2: "guest", 3: "quarantined"}  # ignored and tracked rows leave the gate
    events = [r[0] for r in app_conn.execute("SELECT event_type FROM network_events ORDER BY id")]
    assert events == ["approved", "quarantined"]
    tracked = call(client, "POST", "/api/ui/discovered/1/action", json={"action": "quarantine"})
    assert tracked.status_code == 400 and "already tracked" in tracked.json()["error"]
    bad = call(client, "POST", "/api/ui/discovered/2/action", json={"action": "block"})
    assert bad.status_code == 422
    assert call(client, "POST", "/api/ui/discovered/99/action",
                json={"action": "guest"}).status_code == 404  # fmt: skip
    summary = state(client)["summary"]["all"]
    assert (summary["guests"], summary["flagged"], summary["pending"]) == (1, 1, 0)


# --------------------------------------------------- device gate: many at once

BATCH = "/api/ui/discovered/batch-action"


def gate_states(conn) -> dict[int, str]:
    return dict(conn.execute("SELECT id, state FROM discovered_devices ORDER BY id").fetchall())


def phones(app_conn, home, count: int) -> list[int]:
    queue(app_conn, home, *[(f"192.0.2.{100 + n}", f"02:00:00:00:01:{n:02x}", None)
                            for n in range(count)])  # fmt: skip
    return list(gate_states(app_conn))


@pytest.mark.parametrize(("action", "stored"), [("guest", "guest"), ("ignore", "ignored")])
def test_batch_action_settles_every_chosen_device(client, app_conn, home, action, stored):
    ids = phones(app_conn, home, 4)
    body = ok(call(client, "POST", BATCH, json={"ids": ids[:3], "action": action}))
    assert body == {"ok": True, "updated": 3, "skipped": 0, "action": action}
    assert list(gate_states(app_conn).values()) == [stored] * 3 + ["pending"]


def test_batch_action_skips_what_it_must_not_touch(client, app_conn, home):
    """Gone, tracked and flagged rows are left alone (a stale page must not un-flag a device),
    a row already settled counts as skipped, and a repeated id counts once."""
    ids = phones(app_conn, home, 5)
    ok(call(client, "POST", f"/api/ui/discovered/{ids[0]}/action", json={"action": "promote"}))
    ok(call(client, "POST", f"/api/ui/discovered/{ids[1]}/action", json={"action": "quarantine"}))
    ok(call(client, "POST", f"/api/ui/discovered/{ids[2]}/action", json={"action": "guest"}))
    chosen = [999, *ids, ids[3]]
    body = ok(call(client, "POST", BATCH, json={"ids": chosen, "action": "guest"}))
    assert (body["updated"], body["skipped"]) == (2, 4)
    assert list(gate_states(app_conn).values()) == [
        "promoted", "quarantined", "guest", "guest", "guest"]  # fmt: skip
    again = ok(call(client, "POST", BATCH, json={"ids": chosen, "action": "guest"}))
    assert (again["updated"], again["skipped"]) == (0, 6)


@pytest.mark.parametrize(
    "body",
    [{"ids": [1], "action": "promote"}, {"ids": [1], "action": "quarantine"},
     {"ids": [1], "action": "block"}, {"ids": [1]}, {"action": "guest"}, {},
     {"ids": [], "action": "guest"}, {"ids": list(range(1, 102)), "action": "guest"},
     {"ids": 1, "action": "guest"}, {"ids": "1", "action": "guest"},
     {"ids": ["1"], "action": "guest"}, {"ids": [True], "action": "guest"},
     {"ids": [1.5], "action": "guest"}, {"ids": [None], "action": "guest"},
     {"ids": [0], "action": "guest"}, {"ids": [-1], "action": "guest"},
     {"ids": [1, 10**30], "action": "guest"}, [1], "guest"],
)  # fmt: skip
def test_batch_action_refuses_bad_requests_and_changes_nothing(client, app_conn, home, body):
    phones(app_conn, home, 2)
    response = call(client, "POST", BATCH, json=body)
    assert response.status_code in (400, 422), response.text
    assert response.json()["ok"] is False and response.json()["messages"]
    assert set(gate_states(app_conn).values()) == {"pending"}


def test_batch_action_takes_a_hundred_at_most(client, app_conn, home):
    ids = phones(app_conn, home, 100)
    body = ok(call(client, "POST", BATCH, json={"ids": ids, "action": "guest"}))
    assert (body["updated"], body["skipped"]) == (100, 0)


def test_batch_action_is_all_or_nothing(settings, app_conn, home, monkeypatch):
    """One transaction: when something breaks half way, no row is left changed."""
    ids = phones(app_conn, home, 3)
    real, seen = services.act_on_discovered, []

    def breaks_on_the_third(conn, discovered_id, action, now):
        seen.append(discovered_id)
        if len(seen) == 3:
            raise RuntimeError("synthetic failure")
        return real(conn, discovered_id, action, now)

    monkeypatch.setattr(services, "act_on_discovered", breaks_on_the_third)
    with TestClient(create_app(settings, clock=lambda: NOW),
                    raise_server_exceptions=False) as client:  # fmt: skip
        response = call(client, "POST", BATCH, json={"ids": ids, "action": "guest"})
    assert response.status_code == 500 and seen == ids
    assert set(gate_states(app_conn).values()) == {"pending"}


def test_batch_action_is_guarded_like_every_change(client, app_conn, home):
    body = {"ids": phones(app_conn, home, 2), "action": "guest"}
    assert client.post(BATCH, json=body).status_code == 403  # no UI header
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
        assert call(client, "POST", BATCH, json=body, headers=headers).status_code == 403
    assert set(gate_states(app_conn).values()) == {"pending"}


# --------------------------------------------------------------- hardening


def test_hardening_toggle(client, app_conn, home):
    check = state(client)["hardening"][0]
    assert check["verified"] is False
    assert ok(call(client, "POST", f"/api/ui/hardening/{check['id']}/toggle"))["verified"] is True
    assert state(client)["hardening"][0]["verified"] is True
    assert state(client)["summary"]["all"]["hardening_verified"] == 1
    assert ok(call(client, "POST", f"/api/ui/hardening/{check['id']}/toggle"))["verified"] is False
    assert call(client, "POST", "/api/ui/hardening/999/toggle").status_code == 404


# ------------------------------------------------------------------ routes


@pytest.mark.parametrize("path", ["/", "/devices", "/security", "/firmware", "/renewals",
                                  "/households", "/devices/1"])  # fmt: skip
def test_every_tab_has_its_own_address(client, app_conn, home, path):
    add_device(app_conn, home)
    app_conn.commit()
    response = client.get(path)
    assert response.status_code == 200 and 'id="main"' in response.text


def test_old_probe_and_download_routes_still_work(client, app_conn, home):
    token = services.rotate_probe_token(app_conn, home, NOW)
    app_conn.commit()
    bearer = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/probe/targets", headers=bearer).status_code == 200
    report = client.post("/api/probe/report", json={"results": []}, headers=bearer)
    assert report.json() == {"accepted": 0, "rejected": 0, "queued": 0}  # no UI header needed
    assert client.get("/attachments/1/download").status_code == 404


# ------------------------------------------------------- device deduction

LLM_URL = "http://127.0.0.1:8000/v1"
LLM_KEY = "sk-synthetic-test-key-0000"
MODEL_ANSWER = {"label": "Dreame L10s robot vacuum", "category": "appliance", "action": "promote",
                "confidence": "high", "reason": "Dreame makes robot vacuums.",
                "source": "gemma4"}  # fmt: skip


@pytest.fixture
def llm_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME_PULSE_LLM_KEY", LLM_KEY)
    monkeypatch.delenv("OMLX_API_KEY", raising=False)
    return Settings(data_dir=tmp_path / "llm-var", llm_url=LLM_URL)


@pytest.fixture
def llm_client(llm_settings):
    with TestClient(create_app(llm_settings, clock=lambda: NOW),
                    follow_redirects=False) as test_client:  # fmt: skip
        yield test_client


@pytest.fixture
def llm_conn(llm_settings, llm_client):
    connection = db.connect(llm_settings.db_path)
    yield connection
    connection.close()


class FakeModel:
    """Stands in for the local model: records every question, answers from a script."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        # None = no usable answer, an exception = it blew up, a function = runs meanwhile
        self.answers: list = []

    def __call__(self, **question):
        self.calls.append(question)
        answer = self.answers.pop(0) if self.answers else MODEL_ANSWER
        if isinstance(answer, Exception):
            raise answer
        return answer(question) if callable(answer) else answer


@pytest.fixture
def asked(monkeypatch):
    model = FakeModel()
    monkeypatch.setattr(device_deduce, "deduce_with_llm", model)
    return model


def gate_row(conn, row_id: int) -> dict:
    return dict(conn.execute("SELECT * FROM discovered_devices WHERE id = ?", (row_id,)).fetchone())


def test_state_says_whether_a_local_model_is_set_up_but_never_where(client, llm_client):
    assert state(client)["llm_enabled"] is False
    response = llm_client.get("/api/ui/state")
    assert response.json()["llm_enabled"] is True
    assert response.json()["llm_label"] == "Gemma 4"
    assert LLM_URL not in response.text and "127.0.0.1:8000" not in response.text
    assert LLM_KEY not in response.text and "HOME_PULSE_LLM_KEY" not in response.text


def test_deduce_without_a_model_uses_the_built_in_guess(client, app_conn, home, asked):
    queue(app_conn, home, ("192.0.2.70", "00:ae:f7:00:00:70", "dreame_vacuum_r2228"))
    body = ok(call(client, "POST", "/api/ui/discovered/1/deduce"))
    assert body["source"] == "heuristic" and body["notice"]
    assert asked.calls == []  # no model set up: nothing is sent anywhere
    row = gate_row(app_conn, 1)
    assert (row["deduced_label"], row["deduced_category"], row["deduced_action"]) == (
        "Dreame Robot Vacuum", "appliance", "promote")  # fmt: skip
    assert row["deduced_source"] == "heuristic" and row["deduced_at"] == db.iso(NOW)
    shown = state(client)["discovered"][0]
    assert shown["deduced_label"] == "Dreame Robot Vacuum" and shown["deduced_source"] == "heuristic"


def test_deduce_asks_the_local_model_and_keeps_the_key_out_of_sight(llm_client, llm_conn, asked):
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.71", "00:ae:f7:00:00:71", "dreame_vacuum_r2228"))
    response = call(llm_client, "POST", "/api/ui/discovered/1/deduce")
    body = ok(response)
    assert body["source"] == "gemma4" and "Gemma 4" in body["notice"]
    assert LLM_KEY not in response.text and LLM_URL not in response.text
    (question,) = asked.calls
    assert question["llm_url"] == LLM_URL and question["api_key"] == LLM_KEY
    assert question["llm_model"] == "gemma-4-12B-it-oQ4e-mtp"
    assert (question["mac_address"], question["hostname"]) == (
        "00:ae:f7:00:00:71", "dreame_vacuum_r2228")  # fmt: skip
    row = gate_row(llm_conn, 1)
    assert (row["deduced_label"], row["deduced_source"], row["deduced_confidence"]) == (
        "Dreame L10s robot vacuum", "gemma4", "high")  # fmt: skip


def test_deduce_falls_back_to_the_built_in_guess_when_the_model_fails(llm_client, llm_conn,
                                                                     asked):  # fmt: skip
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.72", "00:ae:f7:00:00:72", "dreame_vacuum_r2228"))
    asked.answers.extend([None, RuntimeError("model crashed")])
    for _ in range(2):
        body = ok(call(llm_client, "POST", "/api/ui/discovered/1/deduce"))
        assert body["source"] == "heuristic" and "built-in" in body["notice"]
    assert gate_row(llm_conn, 1)["deduced_label"] == "Dreame Robot Vacuum"


def store_answer(conn, row_id: int, source: str = "gemma4") -> dict:
    """The model answered for this row earlier."""
    services.save_deduction(conn, row_id, MODEL_ANSWER | {"source": source}, NOW,
                            expected=gate_row(conn, row_id))  # fmt: skip
    conn.commit()
    return gate_row(conn, row_id)


@pytest.mark.parametrize("source", ["gemma4", "llm"])
@pytest.mark.parametrize("failure", [None, RuntimeError("model crashed")])
def test_a_failed_re_analyze_keeps_the_models_earlier_answer(llm_client, llm_conn, asked, source,
                                                             failure):  # fmt: skip
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.76", "00:00:5e:00:53:76", "box"))
    before = store_answer(llm_conn, 1, source)
    asked.answers.append(failure)
    body = ok(call(llm_client, "POST", "/api/ui/discovered/1/deduce"))
    assert len(asked.calls) == 1
    assert body["source"] == source
    assert body["notice"] == "Gemma 4 did not answer; kept its earlier guess."
    assert gate_row(llm_conn, 1) == before


@pytest.mark.parametrize("path", ["/api/ui/discovered/1/deduce", "/api/ui/discovered/deduce-pending"])
def test_a_failed_question_never_replaces_an_answer_stored_meanwhile(llm_settings, llm_client,
                                                                     llm_conn, asked, path):  # fmt: skip
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.77", "00:00:5e:00:53:77", "box"))

    def answered_meanwhile(question):  # another click gets an answer while this one times out
        other = db.connect(llm_settings.db_path)
        store_answer(other, 1)
        other.close()

    asked.answers.append(answered_meanwhile)
    body = ok(call(llm_client, "POST", path))
    row = gate_row(llm_conn, 1)
    assert (row["deduced_source"], row["deduced_label"]) == ("gemma4", MODEL_ANSWER["label"])
    if path.endswith("pending"):
        assert (body["deduced"], body["fallback"], body["kept"], body["errors"]) == (0, 0, 1, 0)
    else:
        assert body["source"] == "gemma4" and "kept" in body["notice"]


def test_a_failed_batch_leaves_earlier_model_answers_alone(llm_client, llm_conn, asked):
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.78", "00:00:5e:00:53:78", "box"),
          ("192.0.2.79", "00:ae:f7:00:00:79", None))  # fmt: skip
    before = store_answer(llm_conn, 1)
    asked.answers.append(None)
    body = ok(call(llm_client, "POST", "/api/ui/discovered/deduce-pending"))
    assert (body["deduced"], body["fallback"], body["kept"], body["errors"]) == (0, 1, 0, 0)
    assert gate_row(llm_conn, 1) == before
    assert gate_row(llm_conn, 2)["deduced_label"] == "Dreame Robot Vacuum"  # had none: built-in


@pytest.mark.parametrize("path", ["/api/ui/discovered/1/deduce", "/api/ui/discovered/deduce-pending"])
def test_the_model_call_is_told_which_serial_numbers_to_remove(llm_client, llm_conn, asked, path):
    home, other = add_household(llm_conn), add_household(llm_conn, name="Second")
    add_device(llm_conn, home, name="Camera", serial_number="QX-7731-ZZ")
    add_device(llm_conn, other, name="Printer", serial_number="VNB3K12345")
    llm_conn.commit()
    queue(llm_conn, home, ("192.0.2.95", "00:00:5e:00:53:95", "cam-QX-7731-ZZ"))
    ok(call(llm_client, "POST", path))
    (question,) = asked.calls
    assert sorted(question["serials"]) == ["QX-7731-ZZ", "VNB3K12345"]


def test_deduce_reads_the_key_from_the_fallback_variable(tmp_path, monkeypatch, asked):
    monkeypatch.delenv("HOME_PULSE_LLM_KEY", raising=False)
    monkeypatch.setenv("OMLX_API_KEY", "sk-synthetic-fallback")
    settings = Settings(data_dir=tmp_path / "var", llm_url=LLM_URL)
    with TestClient(create_app(settings, clock=lambda: NOW)) as test_client:
        conn = db.connect(settings.db_path)
        home = add_household(conn)
        conn.commit()
        queue(conn, home, ("192.0.2.73", "00:00:5e:00:53:73", None))
        ok(call(test_client, "POST", "/api/ui/discovered/1/deduce"))
        monkeypatch.delenv("OMLX_API_KEY")
        ok(call(test_client, "POST", "/api/ui/discovered/1/deduce"))
        conn.close()
    assert [c["api_key"] for c in asked.calls] == ["sk-synthetic-fallback", None]


def test_deduce_refuses_missing_and_tracked_rows(client, app_conn, home):
    assert call(client, "POST", "/api/ui/discovered/99/deduce").status_code == 404
    queue(app_conn, home, ("192.0.2.74", "00:00:5e:00:53:74", "printer"))
    ok(call(client, "POST", "/api/ui/discovered/1/action", json={"action": "promote"}))
    tracked = call(client, "POST", "/api/ui/discovered/1/deduce")
    assert tracked.status_code == 400 and "already tracked" in tracked.json()["error"]


def test_deduce_pending_needs_a_local_model(client, app_conn, home):
    queue(app_conn, home, ("192.0.2.75", "00:00:5e:00:53:75", None))
    refused = call(client, "POST", "/api/ui/discovered/deduce-pending")
    assert refused.status_code == 400 and "--llm-url" in refused.json()["error"]


def test_deduce_pending_asks_about_ten_waiting_devices_at_most(llm_settings, llm_client, llm_conn,
                                                              asked):  # fmt: skip
    home = add_household(llm_conn)
    llm_conn.commit()
    queue(llm_conn, home, *[(f"192.0.2.{80 + n}", f"00:00:5e:00:53:{80 + n:02x}", f"box-{n}")
                            for n in range(12)])  # fmt: skip
    llm_conn.execute("UPDATE discovered_devices SET state = 'guest' WHERE id = 12")
    llm_conn.commit()

    def renamed_meanwhile(question):  # the probe learns a new name while the model thinks
        other = db.connect(llm_settings.db_path)  # the model runs in a worker thread
        other.execute("UPDATE discovered_devices SET hostname = 'renamed' WHERE hostname = ?",
                      (question["hostname"],))  # fmt: skip
        other.commit()
        other.close()
        return MODEL_ANSWER

    asked.answers.extend([RuntimeError("model crashed"), renamed_meanwhile])
    body = ok(call(llm_client, "POST", "/api/ui/discovered/deduce-pending"))
    assert len(asked.calls) == 10
    assert (body["deduced"], body["fallback"], body["errors"]) == (8, 1, 1)
    assert body["remaining"] == 1  # one waiting device was not reached this time
    sources = [r[0] for r in llm_conn.execute(
        "SELECT deduced_source FROM discovered_devices WHERE state = 'pending' ORDER BY id")]
    # the crash falls back to the built-in guess; the stale answer and the one not reached
    # store nothing
    assert (sources.count("gemma4"), sources.count("heuristic"), sources.count(None)) == (8, 1, 2)
    assert sources[0] is None  # oldest waits for the next click
    again = ok(call(llm_client, "POST", "/api/ui/discovered/deduce-pending"))
    assert len(asked.calls) == 13  # the three without a model answer, nothing already answered
    assert (again["deduced"], again["fallback"], again["errors"], again["remaining"]) == (
        3, 0, 0, 0)  # fmt: skip


def test_deduce_pending_with_nothing_waiting_is_fine(llm_client, asked):
    body = ok(call(llm_client, "POST", "/api/ui/discovered/deduce-pending"))
    assert (body["deduced"], body["fallback"], body["errors"], body["remaining"]) == (0, 0, 0, 0)
    assert asked.calls == []


@pytest.mark.parametrize("path", ["/api/ui/discovered/1/deduce", "/api/ui/discovered/deduce-pending"])
def test_deduce_routes_are_guarded_like_every_change(llm_client, path):
    assert llm_client.post(path).status_code == 403
    cross = call(llm_client, "POST", path, headers={"Origin": "https://evil.example"})
    assert cross.status_code == 403
