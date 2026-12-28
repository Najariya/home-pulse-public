"""Read-only family view (#6): a whole read-only process (``--read-only``) and per-person access
from Tailscale identity (``--admin-login``). Covers the server-side gate, the scrubbed state, the
startup rules, the CLI loopback lock, the browser UI and firmware-sync.

Everything here is synthetic: documentation addresses, RFC 7042 MACs, made-up serial numbers
and example.com logins."""

from __future__ import annotations

import io
import json
import re
import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from home_pulse import app as app_module
from home_pulse import cli, dashboard, db, demo, services
from home_pulse import firmware_sync as fs
from home_pulse.app import SAFE_METHODS, Settings, create_app
from home_pulse.models import ActionCaseIn, FirmwareIn, IdentityIn, LifecycleIn

from .conftest import NOW, add_device, add_household
from .test_app import app_js_between, run_node

OWNER = "owner@example.com"
SECOND = "second@example.com"
FAMILY = "family@example.com"
UI = {"X-Requested-With": "home-pulse", "Sec-Fetch-Site": "same-origin"}
READ_ONLY_JSON = {"detail": "Read-only access."}

HOUSE_NOTE = "Hall cupboard, gate code 4711-SYNTHETIC"
TYPED_IN = "SyntheticPass123!"  # made up: what someone might type into a notes field
SERIAL = "SN-TEST-0042"
ARCHIVED_SERIAL = "SN-TEST-0099"
MAC = "00:00:5e:00:53:2c"
ARCHIVED_MAC = "00:00:5e:00:53:99"
GUEST_MAC = "00:00:5e:00:53:61"
WIFI_MAC = "00:00:5e:00:53:e7"  # the router's second address
MASKED = "00:00:5e:••:••:••"
SUGGESTED = "Suggested-Name-SYNTHETIC"  # in a suggestion, its undo and a possible match
ADMIN_URL = "http://192.0.2.1/cgi-bin/luci"
SESSION = "session=SYNTHETIC-SESSION"
RELEASE_URL = "https://www.tp-link.com/in/support/download/archer-c6/"
SYNC_LINE = f"2026-12-15 [www.tp-link.com via local-main]: Latest 1.2.4 noted for {SERIAL} at {MAC}."


def populate(conn: sqlite3.Connection, uploads_dir: Path) -> dict:
    """One home with a secret in every place one could hide: notes, serials, MACs written
    every way, an admin link, an HTTP check with a session in its query, an archived device,
    a config backup, a discovered phone and network history."""
    home = add_household(conn, notes=HOUSE_NOTE)
    token = services.rotate_probe_token(conn, home, NOW)
    router = add_device(
        conn, home, name="Router", category="router", ip_address="192.0.2.1",
        mac_address=MAC, serial_number=SERIAL,
        admin_url=ADMIN_URL, notes=TYPED_IN, security_level="warn",
        security_note=f"Label shows {SERIAL} / {MAC.upper()}",
        check_type="http", check_target=f"http://192.0.2.1/status?{SESSION}",
    )
    services.save_firmware(conn, router, FirmwareIn(
        tier="tracked", current_version="1.2.3", latest_version="1.2.4",
        release_url=RELEASE_URL, notes=f"{SYNC_LINE}\nAdmin password is {TYPED_IN}",
    ))  # fmt: skip
    services.add_identity(conn, router, IdentityIn(
        mac_address=WIFI_MAC, interface_label=f"{WIFI_MAC.upper()} {SERIAL}"), NOW)  # fmt: skip
    conn.execute("UPDATE devices SET previous_ip = '192.0.2.77', previous_check_target = ?, "
                 "ip_auto_moved_at = ? WHERE id = ?",
                 (f"http://192.0.2.77/?{SESSION}", db.iso(NOW), router))  # fmt: skip
    conn.execute("UPDATE devices SET service_hints = 'SSH, Telnet', mdns_hints = ?, "
                 "banner_hints = ? WHERE id = ?",
                 (f"Google Cast · TV{MAC.replace(':', '')} {SERIAL}; AirPlay · Mac14,2",
                  f"Login {MAC} S/N: {ARCHIVED_SERIAL} at 192.0.2.88", router))  # fmt: skip
    suggestion = {"name": SUGGESTED, "vendor": "Sony", "model": "VU2", "category": "tv"}
    conn.execute("UPDATE devices SET ssdp_hints = ?, tls_hints = ?, enrichment_proposal = ?, "
                 "enrichment_previous = ?, enrichment_dismissed_hash = 'feedbeef' WHERE id = ?",
                 (f"Maker · Sony; Model · {MAC[9:].replace(':', '')}; Name · {SERIAL} 192.0.2.88",
                  f"nas-{MAC.replace(':', '')}.example, home-of-synth.duckdns.org",
                  json.dumps({**suggestion, "reason": SUGGESTED, "hash": "beef"}),
                  json.dumps({**suggestion, "check_type": "none", "check_target": None,
                              "hash": "cafe", "applied_at": db.iso(NOW)}), router))  # fmt: skip
    old = add_device(conn, home, name="Retired Gateway", mac_address=ARCHIVED_MAC,
                     serial_number=ARCHIVED_SERIAL)  # fmt: skip
    services.set_archived(conn, old, True, NOW)
    conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (db.iso(NOW), home))
    conn.execute("UPDATE devices SET status = 'offline' WHERE id = ?", (router,))  # alerts
    item = services.save_lifecycle(conn, LifecycleIn(
        household_id=home, device_id=router, item_type="warranty", title="Router warranty",
        provider="Synthetic Shop", expiry_date="2027-01-05", notes=f"Invoice PIN {TYPED_IN}",
    ), NOW)  # fmt: skip
    backup = services.store_attachment(
        conn, uploads_dir, io.BytesIO(b"synthetic config"), household_id=None,
        device_id=router, lifecycle_item_id=None, kind="config_backup",
        original_filename=f"router-{SERIAL}.cfg", content_type="text/plain", now=NOW,
    )
    receipt = services.store_attachment(
        conn, uploads_dir, io.BytesIO(b"synthetic receipt"), household_id=None,
        device_id=None, lifecycle_item_id=item, kind="receipt",
        original_filename="receipt.pdf", content_type="application/pdf", now=NOW,
    )
    bare = GUEST_MAC.replace(":", "")
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname, "
        "vendor_hint, first_seen_at, last_seen_at, state, service_hints, deduced_label, "
        "deduced_category, deduced_action, deduced_confidence, deduced_reason, deduced_source, "
        "deduced_at) VALUES (?, '192.0.2.61', ?, ?, ?, ?, ?, 'pending', ?, ?, 'other', 'guest', "
        "'medium', ?, 'gemma4', ?)",
        (home, GUEST_MAC, f"host-{bare}", f"Phone {GUEST_MAC.replace(':', '-')}",
         db.iso(NOW), db.iso(NOW), f"SSH, {bare}", f"Phone {GUEST_MAC}",
         f"Label {ARCHIVED_SERIAL} near {GUEST_MAC.upper()}", db.iso(NOW)),
    )  # fmt: skip
    conn.execute("UPDATE discovered_devices SET mdns_hints = ?, ssdp_hints = ?, tls_hints = ?, "
                 "candidate_matches = ?",
                 (f"Google Cast · BRN{bare} {SERIAL} 192.0.2.88",
                  f"Maker · {SERIAL}; Name · 192.0.2.88 {GUEST_MAC[9:].replace(':', '')}",
                  f"{bare}.example, home-of-synth.duckdns.org",
                  json.dumps([SUGGESTED])))  # fmt: skip
    services.record_event(conn, home, "joined",
                          f"New device {GUEST_MAC.upper()} joined; label read {ARCHIVED_SERIAL}",
                          db.iso(NOW), mac_address=GUEST_MAC, ip_address="192.0.2.61",
                          hostname=f"host-{bare}")  # fmt: skip
    services.record_event(conn, home, "offline", f"Router ({SERIAL}) stopped answering",
                          db.iso(NOW), device_id=router, mac_address=MAC)  # fmt: skip
    hardening = conn.execute("SELECT id FROM hardening_checks WHERE household_id = ? "
                             "ORDER BY id LIMIT 1", (home,)).fetchone()["id"]  # fmt: skip
    return {"home": home, "token": token, "router": router, "archived": old, "item": item,
            "backup": backup, "receipt": receipt, "hardening": hardening}  # fmt: skip


def make_client(data_dir: Path, **options) -> TestClient:
    settings = Settings(data_dir=data_dir, max_upload_bytes=64 * 1024, **options)
    return TestClient(create_app(settings, clock=lambda: NOW), follow_redirects=False)


@pytest.fixture
def data_dir(tmp_path) -> Path:
    return tmp_path / "var"


@pytest.fixture
def ids(data_dir) -> dict:
    """A live database, written and closed before the app under test opens it."""
    settings = Settings(data_dir=data_dir)
    conn = db.open_db(settings.db_path)
    found = populate(conn, settings.uploads_dir)
    conn.commit()
    conn.close()
    return found


@pytest.fixture
def ro_client(data_dir, ids):
    with make_client(data_dir, read_only=True) as client:
        yield client


@pytest.fixture
def gated_client(data_dir, ids):
    with make_client(data_dir, admin_logins=(f"  {OWNER.upper()} ", "", SECOND)) as client:
        yield client


@pytest.fixture
def open_client(data_dir, ids):
    with make_client(data_dir) as client:
        yield client


def who(login: str | None) -> dict[str, str]:
    return {} if login is None else {"Tailscale-User-Login": login}


def dump(path: Path) -> list[str]:
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        return list(conn.iterdump())
    finally:
        conn.close()


def mutating_routes(client: TestClient) -> list[tuple[str, str]]:
    """Every route that changes something, with its path parameters filled in, plus methods
    no route takes at all."""
    found = {(method, re.sub(r"\{[^}]+\}", "1", route.path))
             for route in client.app.routes for method in getattr(route, "methods", None) or ()
             if method not in SAFE_METHODS}  # fmt: skip
    found |= {("PUT", "/api/ui/state"), ("PUT", "/"), ("TRACE", "/devices"),
              ("PATCH", "/api/ui/anything-new")}  # fmt: skip
    return sorted(found)


def assert_read_only_refusal(response, path: str) -> None:
    assert response.status_code == 403, (path, response.status_code, response.text)
    if path.startswith("/api/"):
        assert response.json() == READ_ONLY_JSON
    else:
        assert response.text == "Read-only access."


# ------------------------------------------------------------------ settings


def test_admin_logins_are_normalised():
    settings = Settings(data_dir=Path("var"), admin_logins=(" Owner@Example.COM ", "", "  ",
                                                            SECOND, OWNER))  # fmt: skip
    assert settings.admin_logins == (OWNER, SECOND)
    assert Settings(data_dir=Path("var"), admin_logins=f"{OWNER}, ,{SECOND.upper()}").admin_logins \
        == (OWNER, SECOND)  # a comma-separated string (the environment variable) works too
    default = Settings(data_dir=Path("var"))
    assert default.read_only is False and default.admin_logins == ()


# --------------------------------------------------------- read-only process


def test_read_only_process_refuses_every_change(ro_client, data_dir, ids):
    before = dump(Settings(data_dir=data_dir).db_path)
    routes = mutating_routes(ro_client)
    assert len(routes) > 30  # every form, JSON and probe route is in the list
    for method, path in routes:
        headers = {**UI, **who(OWNER)}  # neither the UI header nor a login unlocks it
        if path.startswith("/api/probe/"):
            headers["Authorization"] = f"Bearer {ids['token']}"
        assert_read_only_refusal(ro_client.request(method, path, headers=headers,
                                                   json={"name": "Changed"}), path)  # fmt: skip
    assert dump(Settings(data_dir=data_dir).db_path) == before


def test_batch_action_is_refused_for_everyone_who_may_only_look(data_dir, ids):
    """The gate's batch button writes many rows at once, so its refusal is pinned by name."""
    path, body = "/api/ui/discovered/batch-action", {"ids": [1], "action": "guest"}
    before = dump(Settings(data_dir=data_dir).db_path)
    for options, login in (({"read_only": True}, OWNER), ({"read_only": True}, None),
                           ({"admin_logins": (OWNER,)}, FAMILY),
                           ({"admin_logins": (OWNER,)}, None)):  # fmt: skip
        with make_client(data_dir, **options) as client:
            assert ("POST", path) in mutating_routes(client)
            assert_read_only_refusal(client.post(path, json=body, headers={**UI, **who(login)}),
                                     path)  # fmt: skip
    assert dump(Settings(data_dir=data_dir).db_path) == before
    with make_client(data_dir, admin_logins=(OWNER,)) as client:  # the owner still can
        assert client.post(path, json=body, headers={**UI, **who(OWNER)}).json()["updated"] == 1


@pytest.mark.parametrize(
    "path",
    ["/attachments/{backup}/download", "/attachments/{receipt}/download",
     "/api/ui/devices/{router}/debug-snapshot", "/api/ui/households/{home}/debug-snapshot",
     "/api/probe/targets", "/api/ui/anything-new", "/households/{home}/token", "/nowhere"],
)  # fmt: skip
def test_read_only_process_refuses_downloads_snapshots_and_the_probe_api(ro_client, ids, path):
    path = path.format(**ids)
    headers = {"Authorization": f"Bearer {ids['token']}", **who(OWNER)}
    assert_read_only_refusal(ro_client.get(path, headers=headers), path)


def test_read_only_process_lets_people_look(ro_client, ids):
    for path in ["/", "/devices", "/security", "/firmware", "/renewals", "/households",
                 f"/devices/{ids['router']}", "/static/app.js", "/static/styles.css",
                 "/api/ui/state"]:  # fmt: skip
        assert ro_client.get(path).status_code == 200, path
    assert ro_client.head("/api/ui/state").status_code in (200, 405)  # never 403
    data = ro_client.get("/api/ui/state", headers=who(OWNER)).json()
    assert data["read_only"] is True  # a login does not matter in a read-only process
    assert ro_client.get("/devices/999").status_code == 404


def test_read_only_process_opens_the_database_read_only(data_dir, ids, monkeypatch):
    """Even a route that tried to write could not: SQLite itself refuses."""
    opened: list[bool] = []
    real = db.connect
    monkeypatch.setattr(db, "connect", lambda path, **options: opened.append(
        options.get("read_only", False)) or real(path, **options))  # fmt: skip
    with make_client(data_dir, read_only=True) as client:
        assert client.get("/api/ui/state").status_code == 200
        assert client.get(f"/devices/{ids['router']}").status_code == 200
    assert opened and all(opened)  # startup and every request
    conn = real(Settings(data_dir=data_dir).db_path, read_only=True)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("UPDATE households SET name = 'Changed'")
    finally:
        conn.close()


def test_read_only_process_needs_an_existing_database(data_dir):
    with pytest.raises(RuntimeError, match="without --read-only"):
        with make_client(data_dir, read_only=True):
            pass
    assert not data_dir.exists()  # it created nothing


def test_read_only_process_never_upgrades_an_old_database(data_dir):
    path = Settings(data_dir=data_dir).db_path
    path.parent.mkdir(parents=True)
    conn = sqlite3.connect(path)
    conn.executescript(f"BEGIN;\n{db.MIGRATIONS[0]}\nPRAGMA user_version = 1;\nCOMMIT;")
    conn.close()
    with pytest.raises(RuntimeError, match="v1"):
        with make_client(data_dir, read_only=True):
            pass
    check = sqlite3.connect(path)
    assert check.execute("PRAGMA user_version").fetchone()[0] == 1
    check.close()


def test_read_only_demo_never_starts_the_background_ticker(tmp_path, monkeypatch):
    ticks: list = []
    monkeypatch.setattr(app_module, "DEMO_TICK_SECONDS", 0.01)
    monkeypatch.setattr(demo, "tick", lambda conn, now: ticks.append(now))
    data_dir = tmp_path / "demo"
    settings = Settings(data_dir=data_dir, mode="demo")
    conn = db.open_db(settings.db_path)
    demo.seed(conn, settings.uploads_dir, NOW)
    conn.commit()
    conn.close()
    for read_only, expect_ticks in ((False, True), (True, False)):
        ticks.clear()
        with make_client(data_dir, mode="demo", read_only=read_only) as client:
            assert client.get("/api/ui/state").json()["read_only"] is read_only
            time.sleep(0.3)
        assert bool(ticks) is expect_ticks, read_only


# ------------------------------------------------------- Tailscale identity


@pytest.mark.parametrize("login", [None, "", "   ", FAMILY, f"x{OWNER}", "owner@example"])
def test_unknown_or_missing_login_may_only_look(gated_client, data_dir, ids, login):
    before = dump(Settings(data_dir=data_dir).db_path)
    for method, path in mutating_routes(gated_client):
        if path.startswith("/api/probe/"):
            continue  # the probe API answers to its token, not to a login (next test)
        response = gated_client.request(method, path, headers={**UI, **who(login)},
                                        json={"name": "Changed"})  # fmt: skip
        assert_read_only_refusal(response, path)
    for path in [f"/attachments/{ids['backup']}/download",
                 f"/api/ui/devices/{ids['router']}/debug-snapshot",
                 f"/api/ui/households/{ids['home']}/debug-snapshot"]:  # fmt: skip
        assert_read_only_refusal(gated_client.get(path, headers=who(login)), path)
    assert gated_client.get("/api/ui/state", headers=who(login)).json()["read_only"] is True
    assert dump(Settings(data_dir=data_dir).db_path) == before


@pytest.mark.parametrize("logins", [[OWNER, FAMILY], [FAMILY, OWNER], [OWNER, OWNER]])
def test_more_than_one_login_header_may_only_look(gated_client, logins):
    """tailscale serve sends exactly one. Two means something added one along the way (a
    proxy that appends instead of replacing): never trust either."""
    headers = [("X-Requested-With", "home-pulse")] + [("Tailscale-User-Login", x) for x in logins]
    assert gated_client.get("/api/ui/state", headers=headers).json()["read_only"] is True
    refused = gated_client.post("/api/ui/households", headers=headers, json={"name": "Flat"})
    assert refused.status_code == 403 and refused.json() == READ_ONLY_JSON


@pytest.mark.parametrize("login", [OWNER, OWNER.upper(), f"  {OWNER}  ", SECOND])
def test_an_admin_login_has_full_access(gated_client, ids, login):
    headers = {**UI, **who(login)}
    data = gated_client.get("/api/ui/state", headers=headers).json()
    assert data["read_only"] is False and data["households"][0]["has_token"] is True
    assert SERIAL in json.dumps(data)  # the full record
    download = gated_client.get(f"/attachments/{ids['backup']}/download", headers=headers)
    assert download.status_code == 200 and download.content == b"synthetic config"
    snapshot = gated_client.get(f"/api/ui/devices/{ids['router']}/debug-snapshot", headers=headers)
    assert snapshot.status_code == 200
    created = gated_client.post("/api/ui/households", headers=headers, json={"name": "Flat"})
    assert created.status_code == 200 and created.json()["ok"] is True
    toggled = gated_client.post(f"/api/ui/hardening/{ids['hardening']}/toggle", headers=headers)
    assert toggled.status_code == 200


@pytest.mark.parametrize("login", [None, FAMILY, OWNER])
def test_probe_api_keeps_its_bearer_token_whatever_the_login(gated_client, ids, login):
    good = {"Authorization": f"Bearer {ids['token']}", **who(login)}
    assert gated_client.get("/api/probe/targets", headers=good).status_code == 200
    report = {"probe_version": "0.3", "results": [], "discovered": []}
    assert gated_client.post("/api/probe/report", headers=good, json=report).status_code == 200
    bad = {"Authorization": "Bearer not-the-token", **who(OWNER)}
    assert gated_client.get("/api/probe/targets", headers=bad).status_code == 401


def test_without_admin_logins_nothing_changes(open_client, ids):
    """The default: no login needed, a stray Tailscale header means nothing."""
    for login in (None, FAMILY):
        data = open_client.get("/api/ui/state", headers=who(login)).json()
        assert data["read_only"] is False and data["archived_devices"]
    assert open_client.post("/api/ui/households", headers={**UI, **who(FAMILY)},
                            json={"name": "Flat"}).status_code == 200  # fmt: skip


def test_the_page_shows_a_read_only_badge_and_no_add_button(gated_client, ro_client):
    for client, headers in ((gated_client, who(FAMILY)), (gated_client, {}), (ro_client, {})):
        page = client.get("/", headers=headers).text
        assert 'class="ro-badge"' in page and "Read-only" in page
        assert 'data-action="add-device"' not in page
        assert "style=" not in page  # the CSP forbids inline styles
    page = gated_client.get("/", headers=who(OWNER)).text
    assert 'data-action="add-device"' in page and 'class="ro-badge"' not in page


# ------------------------------------------------------- what a viewer sees


VIEWERS = [("ro", None), ("gated", None), ("gated", FAMILY)]


@pytest.fixture
def clients(ro_client, gated_client, open_client):
    return {"ro": ro_client, "gated": gated_client, "open": open_client}


def assert_nothing_secret(text: str, token: str) -> None:
    low = text.lower()
    for secret in (SERIAL, ARCHIVED_SERIAL, TYPED_IN, HOUSE_NOTE, SESSION, ADMIN_URL, "cgi-bin",
                   "Retired Gateway", "/attachments/", "probe_token_hash", "stored_filename",
                   SUGGESTED, "duckdns", "feedbeef", "enrichment_dismissed_hash",
                   token):  # fmt: skip
        assert secret.lower() not in low, secret
    for mac in (MAC, ARCHIVED_MAC, GUEST_MAC, WIFI_MAC):
        bare = mac.replace(":", "")
        for written in (mac, mac.replace(":", "-"), bare, f"{bare[:4]}.{bare[4:8]}.{bare[8:]}"):
            assert written not in low, written


@pytest.mark.parametrize(("kind", "login"), VIEWERS)
def test_viewer_state_never_carries_secrets(clients, ids, kind, login):
    response = clients[kind].get("/api/ui/state", headers=who(login))
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert_nothing_secret(response.text, ids["token"])
    data = response.json()
    assert data["read_only"] is True and data["archived_devices"] == []
    home = data["households"][0]
    assert home["notes"] is None and home["has_token"] is False and home["name"] == "Test Home"
    router = next(d for d in data["devices"] if d["id"] == ids["router"])
    assert (router["serial_number"], router["admin_url"], router["notes"]) == (None, None, None)
    assert router["mac_address"] == MASKED
    assert [(i["mac_address"], i["interface_label"], i["is_main"]) for i in router["identities"]] \
        == [(MASKED, "", True), (MASKED, f"{MASKED} [redacted]", False)]
    assert all("id" not in i for i in router["identities"])  # nothing to remove with
    assert router["previous_ip"] is None and router["ip_auto_moved_at"] is None  # no Undo to offer
    assert "192.0.2.77" not in json.dumps(data)
    assert router["updated_at"] is None  # only there for the Edit form
    assert router["security_note"] == f"Label shows [redacted] / {MASKED}"
    assert router["check_target"] == "http://192.0.2.1"  # no path or query (a session)
    assert router["firmware"]["notes"] == (
        f"2026-12-15 [www.tp-link.com via local-main]: Latest 1.2.4 noted for [redacted] at "
        f"{MASKED}.")  # the dated sync line only, redacted; never the typed-in line
    assert router["firmware"]["release_url"] == RELEASE_URL  # a public vendor page stays
    assert router["firmware"]["latest_version"] == "1.2.4" and router["ip_address"] == "192.0.2.1"
    file_keys = {"id", "household_id", "device_id", "lifecycle_item_id", "kind",
                 "original_filename", "size_bytes", "uploaded_at"}  # fmt: skip
    backup = next(f for f in data["attachments"] if f["id"] == ids["backup"])
    assert set(backup) == file_keys  # "Config backup on file", but no download link
    assert backup["kind"] == "config_backup" and backup["original_filename"] == "router-[redacted].cfg"
    assert [set(f) for f in router["attachments"]] == [file_keys]
    renewal = next(r for r in data["renewals"] if r["id"] == ids["item"])
    assert renewal["notes"] is None and [set(f) for f in renewal["attachments"]] == [file_keys]
    assert renewal["title"] == "Router warranty" and renewal["expiry_date"] == "2027-01-05"
    guest = data["discovered"][0]
    assert guest["mac_address"] == MASKED and guest["hostname"] == f"host-{MASKED}"
    assert guest["vendor_hint"] == f"Phone {MASKED}"
    assert guest["service_hints"] == f"SSH, {MASKED}"
    # what a device says about itself: also without a MAC glued to a word, or any IP address
    assert guest["mdns_hints"] == "Google Cast · BRN[mac] [redacted] [ip]"
    assert router["mdns_hints"] == "Google Cast · TV[mac] [redacted]; AirPlay · Mac14,2"
    assert router["banner_hints"] == f"Login {MASKED} S/N: [redacted] at [ip]"
    assert router["service_hints"] == "SSH, Telnet" and router["telnet_open"] is True
    assert router["ssdp_hints"] == "Maker · Sony; Model · [mac]; Name · [redacted] [ip]"
    assert router["tls_hints"] == f"nas-{MASKED}.example, [home name]"
    assert guest["tls_hints"] == f"{MASKED}.example, [home name]"
    assert guest["ssdp_hints"] == "Maker · [redacted]; Name · [ip] [mac]"
    # suggestions, their undo and possible matches are there to be acted on: not for a viewer
    assert router["enrichment_proposal"] is None and router["enrichment_previous"] is None
    assert guest["candidate_matches"] == []
    assert "192.0.2.88" not in response.text
    telnet = next(a for a in data["attention"] if a["kind"] == "telnet_open")
    assert telnet["title"] == "Telnet is open on Router" and telnet["admin_url"] is None
    assert guest["deduced_label"] == f"Phone {MASKED}"
    assert guest["deduced_reason"] == f"Label [redacted] near {MASKED}"
    assert (guest["deduced_category"], guest["deduced_source"]) == ("other", "gemma4")
    assert data["llm_enabled"] is False and data["llm_label"] is None
    assert {e["mac_address"] for e in data["events"]} == {MASKED}
    assert any(e["summary"] == f"New device {MASKED} joined; label read [redacted]"
               for e in data["events"])  # fmt: skip
    assert data["attention"] and all(a["admin_url"] is None for a in data["attention"])
    assert {"site_outage", "device_offline", "firmware_update"} & {a["kind"] for a in data["attention"]}
    assert data["hardening"] and data["summary"]["all"]["devices"] == 1


LLM = {"llm_url": "http://127.0.0.1:8000/v1"}


def test_a_viewer_never_learns_that_a_local_model_is_set_up(data_dir, ids):
    with make_client(data_dir, read_only=True, **LLM) as client:
        assert client.get("/api/ui/state").json()["llm_enabled"] is False
    with make_client(data_dir, admin_logins=(OWNER,), **LLM) as client:
        family = client.get("/api/ui/state", headers=who(FAMILY))
        assert family.json()["llm_enabled"] is False and "127.0.0.1:8000" not in family.text
        assert client.get("/api/ui/state", headers=who(OWNER)).json()["llm_enabled"] is True
        for path in ("/api/ui/discovered/1/deduce", "/api/ui/discovered/deduce-pending"):
            refused = client.post(path, headers={**UI, **who(FAMILY)})
            assert_read_only_refusal(refused, path)


def test_the_admin_state_still_has_everything(clients, ids):
    """The control for the test above: the same database, seen by an admin, has every value
    the viewer must not see."""
    for client, headers in ((clients["open"], {}), (clients["gated"], who(OWNER))):
        text = client.get("/api/ui/state", headers=headers).text
        for value in (SERIAL, TYPED_IN, HOUSE_NOTE, ADMIN_URL, MAC, "Retired Gateway", SUGGESTED,
                      f"/attachments/{ids['backup']}/download", f"Phone {GUEST_MAC}",
                      f"Label {ARCHIVED_SERIAL}"):  # fmt: skip
            assert value in text, value


def test_build_state_scrubs_without_the_web_layer(conn, tmp_path):
    ids = populate(conn, tmp_path / "uploads")
    full = dashboard.build_state(conn, NOW, mode="live", version="test")
    viewer = dashboard.build_state(conn, NOW, mode="live", version="test", read_only=True)
    assert full["read_only"] is False and viewer["read_only"] is True
    assert_nothing_secret(json.dumps(viewer, ensure_ascii=False), ids["token"])
    assert viewer["summary"] == full["summary"]  # the same counts and Shield Score
    assert SERIAL in json.dumps(full)  # building the viewer copy did not change the full one


# ----------------------------------------------------------------------- CLI


@pytest.fixture
def started(monkeypatch):
    """Record what ``home-pulse run`` would serve instead of starting a server."""
    import uvicorn

    served: list = []
    real = app_module.create_app
    monkeypatch.setattr(app_module, "create_app", lambda settings: served.append(settings)
                        or real(settings))  # fmt: skip
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: served.append(options))
    monkeypatch.delenv("HOME_PULSE_ADMIN_LOGINS", raising=False)
    return served


def test_run_flags_default_to_full_access():
    args = cli.build_parser().parse_args(["run"])
    assert args.read_only is False and args.admin_login is None


@pytest.mark.parametrize("host", ["0.0.0.0", "100.64.0.7", "192.0.2.10", "::", "studio"])  # noqa: S104
def test_admin_login_refuses_a_host_other_than_loopback(started, tmp_path, capsys, host):
    argv = ["run", "--data-dir", str(tmp_path / "var"), "--host", host, "--admin-login", OWNER]
    assert cli.main(argv) == 2
    assert started == []  # no server
    err = capsys.readouterr().err
    assert "Tailscale-User-Login" in err and "127.0.0.1" in err and "tailscale serve" in err


def test_admin_logins_from_the_environment_get_the_same_lock(started, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME_PULSE_ADMIN_LOGINS", f"{OWNER}, {SECOND}")
    assert cli.main(["run", "--data-dir", str(tmp_path / "var"), "--host", "0.0.0.0"]) == 2  # noqa: S104
    assert started == []


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_admin_login_on_loopback_starts(started, tmp_path, capsys, host):
    argv = ["run", "--data-dir", str(tmp_path / "var"), "--host", host,
            "--admin-login", " Owner@Example.com ", "--admin-login", SECOND]  # fmt: skip
    assert cli.main(argv) == 0
    settings, options = started
    assert settings.admin_logins == (OWNER, SECOND) and settings.read_only is False
    assert options["host"] == host
    out = capsys.readouterr()
    assert OWNER not in out.out + out.err  # says how many admins, never who


def test_admin_logins_come_from_the_environment_unless_given(started, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME_PULSE_ADMIN_LOGINS", f" Owner@Example.com , ,{SECOND}")
    assert cli.main(["run", "--data-dir", str(tmp_path / "var")]) == 0
    assert started[0].admin_logins == (OWNER, SECOND)
    started.clear()
    assert cli.main(["run", "--data-dir", str(tmp_path / "var"), "--admin-login", FAMILY]) == 0
    assert started[0].admin_logins == (FAMILY,)  # the flag wins


def test_read_only_run_ignores_admin_logins_from_the_environment(started, data_dir, ids,
                                                               monkeypatch):  # fmt: skip
    """#4 P3-1: a read-only process ignores admin logins, so a login list left in the shell
    must not stop it from listening on a Tailscale address."""
    monkeypatch.setenv("HOME_PULSE_ADMIN_LOGINS", f"{OWNER}, {SECOND}")
    argv = ["run", "--data-dir", str(data_dir), "--read-only", "--host", "100.64.0.7"]
    assert cli.main(argv) == 0
    settings, options = started
    assert settings.read_only is True and options["host"] == "100.64.0.7"
    started.clear()
    argv = ["run", "--data-dir", str(data_dir), "--read-only", "--host", "100.64.0.7",
            "--admin-login", OWNER]  # fmt: skip
    assert cli.main(argv) == 0 and started[0].read_only is True


def test_read_only_run_on_a_corrupt_database_is_a_plain_error(started, data_dir, capsys):
    """#4 P3-2: exit 2 with one plain line, never a traceback."""
    path = Settings(data_dir=data_dir).db_path
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not a database, just some bytes" * 100)
    assert cli.main(["run", "--data-dir", str(data_dir), "--read-only"]) == 2
    assert started == []
    err = capsys.readouterr().err
    assert err.startswith("error: Database file is unreadable or corrupted")
    assert "Traceback" not in err


def test_read_only_run_needs_a_database_and_creates_nothing(started, tmp_path, capsys):
    data_dir = tmp_path / "var"
    assert cli.main(["run", "--data-dir", str(data_dir), "--read-only"]) == 2
    assert started == [] and not data_dir.exists()
    assert "without --read-only" in capsys.readouterr().err


def test_read_only_run_serves_the_existing_database(started, data_dir, ids, capsys):
    before = dump(Settings(data_dir=data_dir).db_path)
    argv = ["run", "--data-dir", str(data_dir), "--read-only", "--port", "8791"]
    assert cli.main(argv) == 0
    settings, options = started
    assert settings.read_only is True and options["port"] == 8791
    assert "read-only" in capsys.readouterr().out
    assert dump(Settings(data_dir=data_dir).db_path) == before


def test_read_only_demo_does_not_reset_the_demo(started, tmp_path):
    data_dir = tmp_path / "var"
    settings = Settings(data_dir=data_dir, mode="demo")
    conn = db.open_db(settings.db_path)
    add_household(conn, name="Marker Home")
    conn.commit()
    conn.close()
    assert cli.main(["run", "--data-dir", str(data_dir), "--mode", "demo", "--read-only"]) == 0
    assert started[0].read_only is True and started[0].demo is True
    check = sqlite3.connect(settings.db_path)
    assert [row[0] for row in check.execute("SELECT name FROM households")] == ["Marker Home"]
    check.close()


# ------------------------------------------------------------- browser UI

WRITE_ACTIONS = {
    "add-device", "add-renewal", "edit-renewal", "renew", "expire", "edit-device", "archive",
    "check-now", "fw-edit", "fw-setup", "fw-verify", "fw-eol", "copy-snapshot", "delete-file",
    "discovered", "hardening", "token", "edit-household", "cancel-household", "hide-token",
    "deduce", "deduce-pending", "batch-guest", "ask", "ask-cancel", "vault-upload",
    "link-device", "mac-add", "identity-remove", "undo-move", "ai-settings",
    "apply-enrichment", "dismiss-enrichment", "undo-enrichment", "confirm-match",
    "brief-refresh", "ask-open", "ask-starter", "ask-clear", "ai-use",
    "case-open", "case-inbox", "case-brief", "case-show", "case-filter", "case-device", "case-status",
    "case-step", "case-obsidian", "case-pick", "case-check",
    "case-dns", "dns-client", "dns-filter", "dns-show",  # who looked up what: the owner only
}  # fmt: skip
BROWSE_ACTIONS = {"tab", "home", "open-device", "drawer-tab", "view", "cat", "status-filter",
                  "toggle-open"}  # fmt: skip


def run_ui(tmp_path, state: dict, script: str, stored: dict | None = None):
    """Run ``script`` against the real renderers from app.js in node, with ``state`` loaded.
    A tiny fake DOM stands in for the browser; ``elements`` holds what was drawn where, and
    ``stored`` is what the browser remembered from last time."""
    code = """
const elements = {};
const fake = (key) => elements[key] || (elements[key] = { innerHTML: "", hidden: false,
  textContent: "", setAttribute() {}, focus() {}, select() {}, scrollIntoView() {},
  classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } } });
globalThis.window = { HW_ICONS: (type) => `<svg data-hw="${type}"></svg>`, localStorage: { getItem: (key) => STORED[key] ?? null, setItem() {} },
  location: { pathname: "/", search: "" }, history: { pushState() {}, replaceState() {} }, scrollTo() {} };
globalThis.document = { querySelector: (s) => fake(s), querySelectorAll: () => [],
  documentElement: { classList: { contains: () => false } } };
globalThis.requestAnimationFrame = (fn) => fn();
""" + app_js_between("  class Safe {", "  // ------------------------------------------------------------------ actions") + """
ui.data = STATE;
ui.loadedAt = Date.now();
const main = (tab) => { ui.tab = tab; render(); return elements["#main"].innerHTML; };
const drawer = (id, tab, more = {}) => {
  ui.drawer = { id, tab, edit: false, fwEdit: false, check: null, snapshot: null, ...more };
  renderDrawer();
  return elements["#drawerBody"].innerHTML;
};
const modal = (kind) => { ui.modal = kind; renderModal(); return elements["#modalBody"].innerHTML; };
const top = () => elements["#homeSeg"].innerHTML + elements["#navTabs"].innerHTML;
const print = (value) => process.stdout.write(JSON.stringify(value));
"""
    given = f"const STATE = {json.dumps(state)}, STORED = {json.dumps(stored or {})};\n"
    return run_node(tmp_path, given + code + script)


DRAWER_TABS = ("overview", "firmware", "renewals", "backups", "activity")


def render_everything(tmp_path, state: dict) -> dict:
    """Every page, then every device's panel: on each of its three tabs, two of them also by the
    names they had when the panel had five (firmware, renewals, backups)."""
    return run_ui(tmp_path, state, f"""
const out = {{ tabs: {{}}, drawer: [] }};
for (const tab of TABS) out.tabs[tab] = main(tab);
out.top = top();
for (const d of STATE.devices) for (const tab of {json.dumps(DRAWER_TABS)}) out.drawer.push(drawer(d.id, tab));
print(out);
""")


def actions_in(html: str) -> set[str]:
    return set(re.findall(r'data-action="([^"]+)"', html))


def test_read_only_ui_hides_every_change_and_keeps_browsing(conn, tmp_path):
    ids = populate(conn, tmp_path / "uploads")
    viewer = render_everything(tmp_path, dashboard.build_state(conn, NOW, mode="live",
                                                               version="t", read_only=True,
                                                               llm_enabled=True))  # fmt: skip
    pages = [viewer["top"], *viewer["tabs"].values(), *viewer["drawer"]]
    everything = "".join(pages)
    assert not actions_in(everything) & WRITE_ACTIONS
    assert BROWSE_ACTIONS <= actions_in(everything)  # tabs, homes, panels and filters still work
    assert "data-form=" not in everything and "<form" not in everything
    assert "/attachments/" not in everything and "download>" not in everything
    assert "Copy debug snapshot" not in everything and "Rotate token" not in everything
    assert "Create token" not in everything and "Add a home" not in everything
    assert "router-[redacted].cfg" in everything  # files are listed, as plain rows
    assert "Vendor page" in everything  # a public vendor link is fine to follow
    security = viewer["tabs"]["security"]
    assert re.search(r'<span class="sig warn"[^>]*>Not yet</span>', security)  # status only
    assert len(viewer["drawer"]) == 5 and "Config backups" in viewer["drawer"][3]
    assert "stopped answering" in viewer["drawer"][4]  # a viewer may read the activity too
    assert SERIAL not in everything and MAC not in everything and WIFI_MAC not in everything
    assert "uardian" not in everything and "Ask Home Pulse" not in everything
    assert "Other MAC addresses" in viewer["drawer"][0]  # masked, but worth knowing
    assert ids["router"]


def test_admin_ui_keeps_every_control(conn, tmp_path):
    """The control for the test above: the same renderers with the full state draw the
    buttons the read-only view leaves out."""
    ids = populate(conn, tmp_path / "uploads")
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=ids["home"], title="Quieten the attic fan"), NOW)  # fmt: skip
    admin = render_everything(tmp_path, dashboard.build_state(conn, NOW, mode="live",
                                                              version="t",
                                                              llm_enabled=True))  # fmt: skip
    everything = "".join([admin["top"], *admin["tabs"].values(), *admin["drawer"]])
    assert {"archive", "check-now", "fw-verify", "fw-edit", "copy-snapshot", "delete-file",
            "discovered", "hardening", "token", "edit-household", "add-renewal", "renew",
            "edit-renewal", "edit-device", "deduce", "deduce-pending", "ask", "ask-cancel",
            "vault-upload", "link-device", "mac-add", "identity-remove", "undo-move",
            "ai-settings", "brief-refresh", "ask-open", "case-open", "case-filter",
            "case-inbox", "case-show",
            } <= actions_in(everything)  # fmt: skip
    assert "/attachments/" in everything and "<form" in everything


def test_read_only_badge_has_its_own_style():
    styles = (Path(__file__).parents[1] / "src/home_pulse/static/styles.css").read_text()
    assert ".ro-badge {" in styles


# ------------------------------------------------------------ firmware-sync


def no_network():
    def handler(request):
        raise AssertionError(f"no request expected, got {request.url}")

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_firmware_sync_stops_clearly_on_read_only_access(gated_client):
    with pytest.raises(fs.FirmwareSyncError, match="read-only"):
        fs.run_firmware_sync(hub="http://testserver", llm_url="http://127.0.0.1:8000/v1",
                             llm_model="local-main", hub_client=gated_client,
                             web_client=no_network(), llm_client=no_network())  # fmt: skip
    summary = fs.run_firmware_sync(hub="http://testserver", llm_url="http://127.0.0.1:8000/v1",
                                   llm_model="local-main", hub_client=gated_client,
                                   web_client=no_network(), llm_client=no_network(),
                                   dry_run=True, use_llm=False)  # fmt: skip
    assert summary["errors"] == 0  # looking is still fine
