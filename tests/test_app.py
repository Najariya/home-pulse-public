from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from home_pulse import db, demo, probe, services
from home_pulse.app import Settings, create_app

from .conftest import NOW, add_device, add_household

EMOJI = re.compile("[\U0001f000-\U0001faff☀-➿⬀-⯿️]")
PAGES = ["/", "/devices", "/security", "/firmware", "/renewals", "/households"]
INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)
INLINE_HANDLER = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def state(client) -> dict:
    response = client.get("/api/ui/state")
    assert response.status_code == 200
    return response.json()


def titles(client, household_id: int | None = None) -> list[str]:
    return [item["title"] for item in state(client)["attention"]
            if household_id is None or item["household_id"] == household_id]  # fmt: skip


@pytest.fixture
def home(app_conn):
    household_id = add_household(app_conn)
    app_conn.commit()
    return household_id


@pytest.fixture
def token(app_conn, home):
    value = services.rotate_probe_token(app_conn, home, NOW)
    app_conn.commit()
    return value


@pytest.fixture
def demo_client(tmp_path):
    settings = Settings(data_dir=tmp_path / "demo", mode="demo")
    settings.data_dir.mkdir()
    conn = db.open_db(settings.db_path)
    demo.seed(conn, settings.uploads_dir, NOW)
    conn.commit()
    conn.close()
    with TestClient(create_app(settings, clock=lambda: NOW), follow_redirects=False) as client:
        yield client


# ------------------------------------------------------------------- pages


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_on_an_empty_database(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert "Synthetic demo" not in response.text


@pytest.mark.parametrize(
    "path", [*PAGES, "/?household=1", "/devices?home=2", "/devices/1", "/devices/8",
             "/security?notice=saved"],
)  # fmt: skip
def test_demo_shell_is_static_strict_and_carries_the_banner(demo_client, path):
    response = demo_client.get(path)
    assert response.status_code == 200
    text = response.text
    assert "Synthetic demo" in text
    assert "/static/styles.css" in text and "/static/app.js" in text
    assert not EMOJI.search(text)
    assert "style=" not in text and "<style" not in text  # the CSP forbids inline styles
    assert not INLINE_SCRIPT.search(text) and not INLINE_HANDLER.search(text)
    assert "googleapis" not in text and "https://" not in text  # nothing from the internet
    assert "192.168." not in text  # the page carries no data; the browser asks the API


def test_static_assets_follow_the_csp_rules(client):
    for name in ["app.js", "hardware-icons.js", "theme.js", "styles.css"]:
        response = client.get(f"/static/{name}")
        assert response.status_code == 200
        text = response.text
        assert not re.search(r"\son[a-z]+=[\"'`$]", text, re.IGNORECASE), name  # onclick="
        assert 'style="' not in text and "@import" not in text and "url(http" not in text, name
        assert "googleapis" not in text and not EMOJI.search(text), name
    script = client.get("/static/app.js").text
    assert script.count("innerHTML") == 1  # only inside setHTML, which takes escaped html``
    styles = client.get("/static/styles.css").text
    # the modal's own backdrop must sit under the card, or the form cannot be clicked
    assert ".modal-wrap > .backdrop { z-index: 1; }" in styles
    assert client.get("/static/favicon.svg").status_code == 200
    assert "eval(" not in script and "new Function" not in script


def stylesheet() -> str:
    text = (Path(__file__).parents[1] / "src/home_pulse/static/styles.css").read_text()
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def test_type_sizes_stay_on_a_short_scale():
    styles = stylesheet()
    steps = dict(re.findall(r"(--t-[a-z]+):\s*(\d+px);", styles))
    assert sorted(steps.values(), key=lambda v: int(v[:-2])) == ["11px", "12px", "13px", "15px",
                                                                 "17px", "20px", "22px"]  # fmt: skip
    used = set(re.findall(r"font-size:\s*([^;}]+)", styles))
    assert used == {f"var({name})" for name in steps}  # nothing off the scale, nothing under 11px
    assert steps["--t-brand"] == "20px" and styles.count("var(--t-brand)") == 1  # the name alone


def _luminance(color: str) -> float:
    parts = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    parts = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in parts]
    return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]


def contrast(one: str, two: str) -> float:
    dark, light = sorted((_luminance(one), _luminance(two)))
    return (light + 0.05) / (dark + 0.05)


@pytest.mark.parametrize("theme", [":root", "html.dark"])
def test_quiet_text_is_still_readable(theme):
    """WCAG AA: at least 4.5 to 1 for the quietest text colours on every surface, and for the
    signal colours on their own tint."""
    block = re.search(re.escape(theme) + r"\s*\{(.*?)\}", stylesheet(), re.S).group(1)
    colors = dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6});", block))
    tints = {name: ([int(n) for n in rgb.split(",")], float(a)) for name, rgb, a in re.findall(
        r"--([a-z]+)-soft:\s*rgba\((\d+, \d+, \d+), ([\d.]+)\)", block)}  # fmt: skip
    for surface in ("canvas", "surface", "surface-2", "surface-hover"):
        for ink in ("ink", "ink-2", "ink-3"):
            assert contrast(colors[ink], colors[surface]) >= 4.5, (ink, surface)
    for name in ("ok", "warn", "err", "accent"):
        rgb, alpha = tints[name]
        for surface in ("surface", "surface-2"):
            under = [int(colors[surface][i:i + 2], 16) for i in (1, 3, 5)]
            tint = "#" + "".join(f"{round(c * alpha + u * (1 - alpha)):02x}"
                                 for c, u in zip(rgb, under, strict=True))  # fmt: skip
            assert contrast(colors[f"{name}-text"], tint) >= 4.5, (name, surface)
    assert contrast("#FFFFFF", colors["accent-fill"]) >= 4.5


def test_the_page_behaves_like_a_native_app():
    styles = stylesheet()
    assert re.search(r"html\s*\{[^}]*scrollbar-gutter:\s*stable", styles)
    assert re.search(r"\.hp-tbl th\.tbl-right\s*\{[^}]*text-align:\s*right", styles)
    for query in ("(prefers-reduced-motion: reduce)", "(hover: hover)", "(pointer: coarse)"):
        assert f"@media {query}" in styles, query
    assert ":focus-visible" in styles and "min-height: 44px" in styles
    assert "env(safe-area-inset-" in styles and "align-items: start" in styles
    lifts = [m.start() for m in re.finditer(r"translateY\(-\d", styles)]
    hover = styles.index("@media (hover: hover)")
    assert lifts and all(at > hover for at in lifts)  # cards lift only under a real pointer
    script = (Path(__file__).parents[1] / "src/home_pulse/static/app.js").read_text()
    assert not re.search(r"\b(confirm|alert|prompt)\(", script)  # no browser pop-ups


def test_the_shell_names_things_plainly(client):
    page = client.get("/").text
    assert re.search(r">\s*<span>Add device</span>", page)
    assert 'placeholder="Search IP, MAC, model"' in page and "viewport-fit=cover" in page
    for color, scheme in (("#ecece6", "light"), ("#111214", "dark")):
        assert (f'<meta name="theme-color" content="{color}" '
                f'media="(prefers-color-scheme: {scheme})">') in page  # fmt: skip


def test_demo_attention_shows_the_right_things(demo_client):
    data = state(demo_client)
    found = [item["title"] for item in data["attention"]]
    assert "Parents Home is unreachable" in found
    assert "Driveway Camera is offline" in found
    assert "Living Room TV is offline" not in found  # passive: never an alarm
    assert "Door Camera is offline" not in found  # its home is silent: unknown, not offline
    assert "Camera cloud storage" in found
    router = next(item for item in data["attention"] if item["title"] == "Main Router")
    assert router["kind"] == "firmware_update" and router["admin_url"].startswith("http://")
    main_id = next(h["id"] for h in data["households"] if h["name"] == "Main Home")
    assert "Parents Home is unreachable" not in titles(demo_client, main_id)


def test_demo_state_has_topology_history_and_checklists(demo_client):
    data = state(demo_client)
    devices = {device["id"]: device for device in data["devices"]}
    for device in devices.values():  # every upstream link stays inside its home, no loops
        seen, current = set(), device["parent_device_id"]
        while current is not None:
            assert current not in seen and devices[current]["household_id"] == device["household_id"]
            seen.add(current)
            current = devices[current]["parent_device_id"]
    by_name = {device["name"]: device for device in devices.values()}
    assert devices[by_name["Driveway Camera"]["parent_device_id"]]["name"] == "Camera Recorder (NVR)"
    assert by_name["Driveway Camera"]["hw_icon"] == "camera_bullet"
    assert by_name["Washing Machine"]["hw_icon"] == "generic"
    assert all(len(device["bars"]) == len(device["spark"]) == 24 for device in devices.values())
    assert {e["event_type"] for e in data["events"]} >= {"joined", "guest_seen", "offline"}
    assert len(data["hardening"]) == 12 and any(h["verified"] for h in data["hardening"])
    assert {x["state"] for x in data["discovered"]} == {"pending", "guest", "quarantined"}
    kinds = {a["kind"] for a in data["attachments"]}
    assert "firmware_copy" in kinds and all("stored_filename" not in a for a in data["attachments"])
    assert data["demo"] is True and data["summary"]["all"]["shield"]["score"] is not None


def test_demo_gate_shows_built_in_guesses_only(demo_client):
    """#14: the demo has service hints and a guess on every gate row, all from the built-in
    rules: nothing in the demo pretends a model was asked."""
    data = state(demo_client)
    assert data["discovered"] and all(x["deduced_label"] for x in data["discovered"])
    assert {x["deduced_source"] for x in data["discovered"]} == {"heuristic"}
    assert {"RTSP", "Printer", "Google Cast"} <= {x["service_hints"] for x in data["discovered"]}
    assert data["llm_enabled"] is False


def test_demo_data_is_synthetic(tmp_path):
    conn = db.open_db(tmp_path / "demo.db")
    demo.seed(conn, tmp_path / "uploads", NOW)
    macs = [r[0] for r in conn.execute("SELECT mac_address FROM devices WHERE mac_address NOT NULL")]
    assert macs and all(mac.startswith("00:00:5e:00:53:") for mac in macs)  # RFC 7042 range
    serials = [r[0] for r in conn.execute("SELECT serial_number FROM devices")]
    assert all(serial.startswith("DEMO-") for serial in serials)
    assert conn.execute("SELECT COUNT(*) FROM households WHERE probe_token_hash NOT NULL").fetchone()[0] == 0
    names = {r[0] for r in conn.execute("SELECT name FROM households")}
    assert names == {"Main Home", "Parents Home"}
    files = list((tmp_path / "uploads").iterdir())
    assert files and all(b"synthetic" in f.read_bytes().lower() for f in files)
    conn.close()


def test_demo_tick_keeps_main_home_live_without_touching_parents(tmp_path):
    conn = db.open_db(tmp_path / "demo.db")
    demo.seed(conn, tmp_path / "uploads", NOW)
    later = NOW.replace(minute=7)
    demo.tick(conn, later)
    seen = dict(conn.execute("SELECT name, last_seen_at FROM households"))
    assert seen["Main Home"] == db.iso(later) and seen["Parents Home"] != db.iso(later)
    camera = conn.execute("SELECT status FROM devices WHERE name = 'Driveway Camera'").fetchone()
    assert camera["status"] == "offline"
    conn.close()


def test_security_headers_on_every_response(client):
    for path in ["/", "/security", "/static/styles.css", "/api/ui/state", "/missing"]:
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        policy = headers["content-security-policy"]
        assert "script-src 'self'" in policy and "style-src 'self'" in policy
        assert "unsafe" not in policy and "http" not in policy  # no relaxations, no CDNs


def test_unknown_record_is_a_404_page(client):
    assert client.get("/devices/999").status_code == 404
    assert "does not exist" in client.get("/devices/999").text
    assert client.post("/discovered/999/promote").status_code == 404


# ---------------------------------------------------------------- probe API


def test_probe_endpoints_require_a_valid_bearer_token(client, token):
    for headers in ({}, bearer("wrong"), {"Authorization": token}, {"Authorization": "Basic x"},
                    {"Authorization": "Bearer "}):  # fmt: skip
        assert client.get("/api/probe/targets", headers=headers).status_code == 401
        response = client.post("/api/probe/report", json={}, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
    assert client.get("/api/probe/targets", headers=bearer(token)).status_code == 200


def test_unauthenticated_caller_gets_401_before_any_body_validation(client):
    response = client.post("/api/probe/report", json={"results": "not a list"})
    assert response.status_code == 401


def test_probe_sees_and_writes_only_its_own_household(client, app_conn, home, token):
    mine = add_device(app_conn, home)
    other_home = add_household(app_conn, "Other Home", subnet="198.51.100.0/24")
    theirs = add_device(app_conn, other_home, check_target="198.51.100.1")
    app_conn.commit()
    plan = client.get("/api/probe/targets", headers=bearer(token)).json()
    assert plan["household"]["id"] == home
    assert [t["device_id"] for t in plan["targets"]] == [mine]
    assert "probe_token_hash" not in str(plan)
    body = {"probe_version": "t", "results": [
        {"device_id": mine, "status": "online", "latency_ms": 3.0},
        {"device_id": theirs, "status": "offline"},
    ]}  # fmt: skip
    result = client.post("/api/probe/report", json=body, headers=bearer(token))
    assert result.json() == {"accepted": 1, "rejected": 1, "queued": 0}
    rows = {r["id"]: r for r in app_conn.execute("SELECT * FROM devices")}
    assert rows[mine]["status"] == "online" and rows[theirs]["status"] == "unknown"
    seen = dict(app_conn.execute("SELECT id, last_seen_at FROM households"))
    assert seen[home] == db.iso(NOW) and seen[other_home] is None


@pytest.mark.parametrize(
    "body",
    [
        {"results": [{"device_id": 1, "status": "exploded"}]},
        {"results": [{"device_id": 1, "status": "online", "latency_ms": -1}]},
        {"results": [{"device_id": 1, "status": "online", "detail": "x" * 301}]},
    ],
)
def test_malformed_probe_reports_are_rejected(client, token, body):
    assert client.post("/api/probe/report", json=body, headers=bearer(token)).status_code == 422


def test_oversized_probe_report_is_refused(client, token):
    huge = {"probe_version": "t", "results": [], "discovered": [], "pad": "x" * (1024 * 1024 + 10)}
    assert client.post("/api/probe/report", json=huge, headers=bearer(token)).status_code == 413


def test_probe_cycle_end_to_end_through_the_real_api(client, app_conn, home, token, monkeypatch):
    router = add_device(app_conn, home)
    app_conn.commit()
    monkeypatch.setattr(
        subprocess, "run",
        lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, stdout="time=2.0 ms" if argv[0] == "ping"
            else "? (192.0.2.80) at 0:0:5e:0:53:80 on en0\n? (203.0.113.5) at 0:0:5e:0:53:81 on en0\n"
        ),
    )  # fmt: skip
    client.headers.update(bearer(token))
    assert probe.run_cycle(client, use_arp=True) == {"checked": 1, "discovered": 1}
    row = app_conn.execute("SELECT status, latency_ms FROM devices WHERE id = ?", (router,)).fetchone()
    assert (row["status"], row["latency_ms"]) == ("online", 2.0)
    queued = app_conn.execute("SELECT ip_address, state FROM discovered_devices").fetchall()
    assert [tuple(q) for q in queued] == [("192.0.2.80", "pending")]


# ------------------------------------------------------------------- tokens


def test_token_is_shown_once_and_never_stored_or_put_in_a_url(client, app_conn, home):
    response = client.post(f"/households/{home}/token")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    token = re.search(r'id="probe-token">([^<]+)<', response.text).group(1)
    assert "--token-env HOME_PULSE_TOKEN" in response.text
    assert client.get("/api/probe/targets", headers=bearer(token)).status_code == 200
    assert token not in client.get("/api/ui/state").text
    assert token not in "\n".join(app_conn.iterdump())
    rotated = client.post(f"/households/{home}/token").text
    assert token not in rotated
    assert client.get("/api/probe/targets", headers=bearer(token)).status_code == 401


# ----------------------------------------------------------- forms and flows


def test_household_and_device_lifecycle_through_the_forms(client, app_conn):
    assert client.post("/households", data={"name": "Flat", "subnet_cidr": "192.0.2.7/24"}).status_code == 303
    home = app_conn.execute("SELECT * FROM households").fetchone()
    assert (home["subnet_cidr"], home["heartbeat_timeout_sec"]) == ("192.0.2.0/24", 180)
    assert client.post("/households", data={"name": "Flat"}).status_code == 400  # duplicate name
    created = client.post("/devices", data={
        "household_id": home["id"], "name": "Router", "category": "router",
        "role_mode": "always_on", "check_type": "ping", "ip_address": "192.0.2.1",
        "admin_url": "http://192.0.2.1/", "mac_address": "0:0:5E:0:53:1",
    })  # fmt: skip
    assert created.status_code == 303 and created.headers["location"] == "/devices/1?notice=saved"
    device = app_conn.execute("SELECT * FROM devices").fetchone()
    assert (device["check_target"], device["mac_address"]) == ("192.0.2.1", "00:00:5e:00:53:01")
    shown = state(client)["devices"][0]
    assert shown["admin_url"] == "http://192.0.2.1/" and shown["hw_icon"] == "router"
    assert client.get("/devices/1").status_code == 200
    assert client.post("/devices/1/archive", data={"archived": "1"}).status_code == 303
    after = state(client)
    assert after["devices"] == []  # archived: off the list
    assert [d["id"] for d in after["archived_devices"]] == [1]
    assert client.get("/api/probe/targets").status_code == 401


@pytest.mark.parametrize(
    "bad",
    [
        {"name": ""},
        {"category": "spaceship"},
        {"ip_address": "999.1.1.1"},
        {"mac_address": "nope"},
        {"admin_url": "javascript:alert(document.domain)"},
        {"check_type": "ping", "check_target": "-c 5 192.0.2.1"},
        {"check_type": "tcp", "check_target": "192.0.2.1"},
        {"household_id": "abc"},
    ],
)
def test_bad_device_input_is_rejected_with_a_friendly_page(client, app_conn, home, bad):
    data = {"household_id": home, "name": "X", "role_mode": "always_on", **bad}
    response = client.post("/devices", data=data)
    assert response.status_code == 422 and "Please fix the form" in response.text
    assert app_conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0


def test_unsafe_links_already_in_the_database_are_never_rendered(client, app_conn, home):
    device = add_device(app_conn, home)
    app_conn.execute("UPDATE devices SET admin_url = 'javascript:alert(1)', status = 'offline' "
                     "WHERE id = ?", (device,))  # fmt: skip
    app_conn.execute(
        "INSERT INTO firmware_records (device_id, update_status, release_url) "
        "VALUES (?, 'update_available', 'javascript:alert(2)')", (device,))  # fmt: skip
    app_conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (db.iso(NOW), home))
    app_conn.commit()
    text = client.get("/api/ui/state").text
    assert "javascript:" not in text.lower()
    data = state(client)
    assert data["devices"][0]["admin_url"] is None
    assert data["devices"][0]["firmware"]["release_url"] is None
    assert "Router is offline" in titles(client)


def test_stored_text_reaches_the_browser_as_json_data_not_markup(client, app_conn, home):
    """The API returns text as data (JSON). The page escapes it when drawing: see
    test_ui_escaping_helper for the escaping itself."""
    add_device(app_conn, home, name="<script>alert(1)</script>")
    app_conn.commit()
    response = client.get("/api/ui/state")
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["devices"][0]["name"] == "<script>alert(1)</script>"
    assert "<script>" not in client.get("/").text


def test_ui_escaping_helper(tmp_path):
    """Run the real html`` helper from app.js in node: every value is escaped unless it was
    wrapped in raw()."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    source = (Path(__file__).parents[1] / "src/home_pulse/static/app.js").read_text()
    block = source[source.index("  class Safe {"):source.index("  const setHTML")]
    script = tmp_path / "escape.js"
    script.write_text(block + """
const evil = '<img src=x onerror="alert(1)">\\'`&';
const out = html`<b title="${evil}">${evil}${[evil]}${null}${raw("<i>ok</i>")}</b>`.text;
process.stdout.write(JSON.stringify(out));
""")
    result = subprocess.run([node, str(script)], capture_output=True, text=True, check=True,
                            timeout=30)  # fmt: skip
    out = json.loads(result.stdout)
    assert "<img" not in out and 'onerror="' not in out and "`" not in out
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in out
    assert out.endswith("<i>ok</i></b>") and out.count("&lt;img") == 3


def run_node(tmp_path, code: str):
    """Run a snippet of the real app.js in node and return what it printed as JSON."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = tmp_path / "snippet.js"
    script.write_text(code)
    result = subprocess.run([node, str(script)], capture_output=True, text=True, check=True,
                            timeout=30)  # fmt: skip
    return json.loads(result.stdout)


def app_js_between(start: str, end: str) -> str:
    source = (Path(__file__).parents[1] / "src/home_pulse/static/app.js").read_text()
    return source[source.index(start):source.index(end)]


def test_passive_hours_without_an_answer_are_grey_not_red(tmp_path):
    """AGENTS.md rule 4: a passive device that does not answer is grey, never red. Runs the
    real 24-hour strip renderer from app.js."""
    code = app_js_between("  class Safe {", "  const setHTML") + app_js_between(
        "  function uptimeStrip(d) {", "  let sparkSeq") + """
const bars = [3, 3, 1, 2, null, ...Array(19).fill(1)];
const strip = (d) => uptimeStrip({ bars, effective_status: "offline", ...d }).text;
const count = (text, cls) => text.split(`"${cls}"`).length - 1;
const passive = strip({ role_mode: "passive" });
const alwaysOn = strip({ role_mode: "always_on" });
process.stdout.write(JSON.stringify({
  passive: [count(passive, "ub-err"), count(passive, "ub-none"), count(passive, "ub-ok")],
  alwaysOn: [count(alwaysOn, "ub-err"), count(alwaysOn, "ub-none"), count(alwaysOn, "ub-ok")],
}));
"""
    out = run_node(tmp_path, code)
    assert out["passive"] == [0, 3, 20]  # the two silent hours and the empty one are grey
    assert out["alwaysOn"] == [2, 1, 20]  # an always-on device that does not answer is red


def test_discovered_rows_show_ip_mac_and_the_vendor_hint_text(tmp_path):
    """The queue used to read any vendor hint as "randomised MAC"; now real vendor names
    arrive there, so the hint itself is shown. Runs the real line builder from app.js."""
    code = app_js_between("  function discoveredLine(x) {", "  function renderSecurityView() {") + """
process.stdout.write(JSON.stringify([
  discoveredLine({ ip_address: "192.0.2.60", mac_address: "d4:d6:df:00:00:01", vendor_hint: "TP-Link · Deco M5" }),
  discoveredLine({ ip_address: "192.0.2.61", mac_address: "da:a1:19:00:00:07", vendor_hint: "Randomised address (likely phone or tablet)" }),
  discoveredLine({ ip_address: "192.0.2.62", mac_address: "00:00:5e:00:53:62", vendor_hint: null }),
  discoveredLine({}),
]));
"""
    assert run_node(tmp_path, code) == [
        "192.0.2.60 · d4:d6:df:00:00:01 · TP-Link · Deco M5",
        "192.0.2.61 · da:a1:19:00:00:07 · Randomised address (likely phone or tablet)",
        "192.0.2.62 · 00:00:5e:00:53:62",
        "no IP · no MAC",
    ]
    line_builder = app_js_between("  function discoveredLine(x) {", "  // ---- what each waiting")
    assert "andomised MAC" not in line_builder
    # #14: the only mention is the hover explainer for a private (randomised) address
    source = (Path(__file__).parents[1] / "src/home_pulse/static/app.js").read_text()
    assert source.count("andomised MAC") == 1 and 'randomised: "Randomised MAC:' in source


def test_approving_a_device_opens_it_only_after_the_list_has_reloaded(tmp_path):
    """Approve & track used to open the new device's drawer on a timer before the refreshed
    snapshot arrived, so the drawer could not find it. Runs the real click handler."""
    handler = app_js_between("    discovered: ", "    hardening: ").strip().rstrip(",")
    code = """
let refreshed = false;
const opened = [];
const toasts = [];
async function act(button, method, url, body, success) {
  const result = { ok: true, action: body.action, device_id: body.action === "promote" ? 7 : null };
  const message = typeof success === "function" ? success(result) : success;
  if (message) toasts.push(message);
  await new Promise((resolve) => setTimeout(resolve, 20)); // the snapshot reload
  refreshed = true;
  return result;
}
function openDrawer(id) { opened.push([id, refreshed]); }
const ACTIONS = { HANDLER };
(async () => {
  await ACTIONS.discovered({ dataset: { id: "3", act: "promote" } });
  refreshed = false;
  await ACTIONS.discovered({ dataset: { id: "4", act: "guest" } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  process.stdout.write(JSON.stringify({ opened, toasts }));
})();
""".replace("HANDLER", handler)
    out = run_node(tmp_path, code)
    assert out["opened"] == [[7, True]]  # opened once, after the reload; a guest opens nothing
    assert out["toasts"] == ["Approved and now tracked.",
                             "Marked as a guest. Its visits will be logged."]  # fmt: skip


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("127.0.0.1:8790", True), ("localhost:8790", True), ("studio", True), ("[::1]:8790", True),
        ("100.64.0.7:8790", True), ("studio.tail1234.ts.net", True), ("nas.local", True),
        ("evil.example", False), ("rebind.attacker.example:8790", False), ("", False),
    ],
)  # fmt: skip
def test_only_private_host_names_are_answered(client, host, allowed):
    """DNS rebinding: a public site pointing its own name at this machine gets nothing."""
    response = client.get("/", headers={"Host": host})
    assert response.status_code == (200 if allowed else 403)


def test_cross_site_posts_are_blocked(client, home):
    data = {"name": "Evil Home"}
    assert client.post("/households", data=data, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/households", data=data, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/households", data=data, headers={"Sec-Fetch-Site": "same-origin"}).status_code == 303
    assert client.post("/households", data={"name": "Second"},
                       headers={"Origin": "http://testserver"}).status_code == 303  # fmt: skip


@pytest.mark.parametrize("target", ["//evil.example/x", "https://evil.example", "/\\evil", "evil"])
def test_redirects_stay_on_this_site(client, app_conn, home, target):
    device = add_device(app_conn, home)
    app_conn.commit()
    response = client.post(f"/devices/{device}/firmware/verify", data={"next": target})
    assert response.headers["location"] == f"/devices/{device}?notice=verified"


def test_one_click_actions_from_the_attention_page(client, app_conn, home):
    device = add_device(app_conn, home)
    app_conn.execute("INSERT INTO firmware_records (device_id, update_status, latest_version) "
                     "VALUES (?, 'update_available', '2.0')", (device,))  # fmt: skip
    today = services.today_local(NOW).isoformat()
    app_conn.execute(
        "INSERT INTO lifecycle_items (household_id, item_type, title, expiry_date, created_at, "
        "updated_at) VALUES (?, 'renewal', 'Broadband', ?, ?, ?)",
        (home, today, db.iso(NOW), db.iso(NOW)),
    )
    app_conn.commit()
    kinds = {item["kind"]: item for item in state(client)["attention"]}
    assert "Firmware update available" in kinds["firmware_update"]["detail"]
    assert "Broadband" in titles(client)
    done = client.post(f"/devices/{device}/firmware/verify", data={"next": "/"})
    assert done.headers["location"] == "/?notice=verified"
    assert client.post("/lifecycle/1/renew", data={"next": "/"}).status_code == 303
    assert state(client)["attention"] == []  # all calm
    assert 'data-notice="Marked as verified up to date."' in client.get("/?notice=verified").text
    assert 'data-notice=""' in client.get("/?notice=<b>").text  # only known notices


def sites(client, household_id: int | None = None) -> tuple[int, int, int]:
    """(reporting, silent, not monitored) homes, from the summary the UI draws."""
    summary = state(client)["summary"]
    part = summary["all"] if household_id is None else summary["households"][str(household_id)]
    return part["sites_ok"], part["sites_silent"], part["sites_unmonitored"]


def test_manual_home_without_a_probe_is_not_shown_as_reachable(client, app_conn, home):
    """P3-2: a home no probe has ever reported from is not monitored, so never green."""
    assert sites(client) == (0, 0, 1)
    shield = state(client)["summary"]["all"]["shield"]
    assert "no_probe" in {item["key"] for item in shield["deductions"]}
    assert shield["score"] < 100
    assert state(client)["households"][0]["probe_state"] == "never"


def test_no_homes_at_all_is_not_green_either(client):
    assert sites(client) == (0, 0, 0)
    shield = state(client)["summary"]["all"]["shield"]
    assert shield["score"] is None and shield["grade"] == "No homes yet"  # unknown, not 100


def test_homes_reachable_counts_only_homes_with_a_reporting_probe(client, app_conn, home):
    live = add_household(app_conn, "Live", subnet="198.51.100.0/24")
    silent = add_household(app_conn, "Silent", subnet="203.0.113.0/24")
    app_conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (db.iso(NOW), live))
    app_conn.commit()
    assert sites(client) == (1, 0, 2)
    app_conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?",
                     (db.iso(NOW - timedelta(hours=2)), silent))  # fmt: skip
    app_conn.commit()
    assert sites(client) == (1, 1, 1)
    assert sites(client, live) == (1, 0, 0)
    assert sites(client, silent) == (0, 1, 0)
    assert sites(client, home) == (0, 0, 1)
    assert state(client)["summary"]["households"][str(silent)]["shield"]["tone"] != "ok"


def test_discovered_queue_promote_and_ignore(client, app_conn, home, token):
    body = {"discovered": [{"ip_address": "192.0.2.50", "mac_address": "00:00:5e:00:53:50"},
                           {"ip_address": "192.0.2.51", "mac_address": "02:00:00:00:00:51"}]}  # fmt: skip
    assert client.post("/api/probe/report", json=body, headers=bearer(token)).json()["queued"] == 2
    assert "2 new devices seen on the network" in titles(client)
    assert app_conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0  # opt-in only
    queue = {x["ip_address"]: x for x in state(client)["discovered"]}
    assert set(queue) == {"192.0.2.50", "192.0.2.51"}
    assert "likely phone or tablet" in queue["192.0.2.51"]["vendor_hint"]
    promoted = client.post("/discovered/1/promote")
    assert promoted.headers["location"] == "/devices/1?notice=promoted"
    ignored = client.post("/discovered/2/ignore", data={"next": "/devices"})
    assert ignored.headers["location"] == "/devices?notice=ignored#discovered"
    states = [r[0] for r in app_conn.execute("SELECT state FROM discovered_devices ORDER BY id")]
    assert states == ["promoted", "ignored"]
    assert not any("new device" in title for title in titles(client))
    assert state(client)["discovered"] == []


def test_device_added_in_the_form_with_only_an_ip_does_not_get_a_twin(client, app_conn, home, token):
    """P3-1 r2, through the pages: probe sees it, the form adds it without a MAC, then Track
    ends on the one hand-made device. Since #10 a probe report alone never takes a row with a
    MAC out of the queue (it may be a stranger on that address), so the Lamp waits for Track."""
    body = {"discovered": [{"ip_address": "192.0.2.50", "mac_address": "00:00:5e:00:53:50"},
                           {"ip_address": "192.0.2.51", "mac_address": "00:00:5e:00:53:51"}]}  # fmt: skip
    assert client.post("/api/probe/report", json=body, headers=bearer(token)).json()["queued"] == 2
    for name, ip in [("TV", "192.0.2.50"), ("Lamp", "192.0.2.51")]:
        created = client.post("/devices", data={
            "household_id": home, "name": name, "role_mode": "passive", "check_type": "none",
            "ip_address": ip, "mac_address": "",  # the MAC box left empty, as a browser sends it
        })  # fmt: skip
        assert created.status_code == 303
    # Track on the first row lands on the TV; the next report leaves the Lamp's row waiting
    assert client.post("/discovered/1/promote").headers["location"] == "/devices/1?notice=promoted"
    assert client.post("/api/probe/report", json=body, headers=bearer(token)).json()["queued"] == 0
    rows = app_conn.execute("SELECT state, promoted_device_id FROM discovered_devices ORDER BY id")
    assert [tuple(r) for r in rows] == [("promoted", 1), ("pending", None)]
    assert client.post("/discovered/2/promote").headers["location"] == "/devices/2?notice=promoted"
    rows = app_conn.execute("SELECT state, promoted_device_id FROM discovered_devices ORDER BY id")
    assert [tuple(r) for r in rows] == [("promoted", 1), ("promoted", 2)]
    devices = app_conn.execute("SELECT name, mac_address FROM devices ORDER BY id").fetchall()
    assert [tuple(d) for d in devices] == [("TV", "00:00:5e:00:53:50"),
                                           ("Lamp", "00:00:5e:00:53:51")]  # fmt: skip
    assert not any("new device" in title for title in titles(client))


def test_eol_check_is_on_demand_and_failure_never_invents_a_status(client, app_conn, home, monkeypatch):
    device = add_device(app_conn, home)
    app_conn.execute("INSERT INTO firmware_records (device_id, tier, current_version, eol_product) "
                     "VALUES (?, 'auto', '15.1', 'macos')", (device,))  # fmt: skip
    app_conn.commit()

    def offline(product):
        raise OSError("no network")

    monkeypatch.setattr(services, "fetch_eol_cycles", offline)
    failed = client.post(f"/devices/{device}/firmware/eol-check")
    assert failed.headers["location"].endswith("notice=eol_failed")
    record = app_conn.execute("SELECT * FROM firmware_records").fetchone()
    assert (record["update_status"], record["latest_version"]) == ("unknown", None)
    monkeypatch.setattr(services, "fetch_eol_cycles",
                        lambda product: [{"cycle": "15", "latest": "15.7", "eol": False}])  # fmt: skip
    assert client.post(f"/devices/{device}/firmware/eol-check").headers["location"].endswith("eol_update")
    record = app_conn.execute("SELECT * FROM firmware_records").fetchone()
    assert (record["update_status"], record["latest_version"]) == ("update_available", "15.7")


# -------------------------------------------------------------- attachments


def upload(client, home, data=b"synthetic receipt", name="receipt.pdf", **fields):
    return client.post(
        "/attachments",
        data={"household_id": str(home), "kind": "receipt", "next": "/renewals", **fields},
        files={"file": (name, data, "text/html")},
    )


def test_attachment_upload_download_delete(client, app_conn, settings, home):
    assert upload(client, home, name="../../<b>evil</b>.html").status_code == 303
    row = app_conn.execute("SELECT * FROM attachments").fetchone()
    assert re.fullmatch(r"[0-9a-f]{32}", row["stored_filename"])
    assert row["original_filename"] == "b>.html"  # path parts removed; only a display name
    assert [p.name for p in settings.uploads_dir.iterdir()] == [row["stored_filename"]]
    response = client.get(f"/attachments/{row['id']}/download")
    assert response.content == b"synthetic receipt"
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-type"] == "application/octet-stream"  # never text/html
    assert client.post(f"/attachments/{row['id']}/delete", data={"next": "/renewals"}).status_code == 303
    assert list(settings.uploads_dir.iterdir()) == []
    assert client.get(f"/attachments/{row['id']}/download").status_code == 404


def test_upload_size_limit_is_enforced_while_streaming(client, app_conn, settings, home):
    limit = settings.max_upload_bytes
    assert upload(client, home, data=b"x" * limit).status_code == 303  # exactly at the limit
    assert upload(client, home, data=b"x" * (limit + 1)).status_code == 413  # file check
    assert upload(client, home, data=b"x" * (limit * 4)).status_code == 413  # request gate
    assert app_conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 1
    assert len(list(settings.uploads_dir.iterdir())) == 1


def test_size_limit_does_not_trust_the_content_length_header(client, settings):
    """A chunked upload has no Content-Length; the gate must still count the bytes."""

    def chunks():
        yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n"
        for _ in range(8):
            yield b"x" * settings.max_upload_bytes
        yield b"\r\n--b--\r\n"

    response = client.post("/attachments", content=chunks(),
                           headers={"Content-Type": "multipart/form-data; boundary=b"})  # fmt: skip
    assert response.status_code == 413
    assert list(settings.uploads_dir.iterdir()) == []


def test_download_refuses_a_tampered_stored_filename(client, app_conn, settings, home):
    upload(client, home)
    secret = settings.data_dir / "home-pulse.db"
    assert secret.is_file()
    app_conn.execute("UPDATE attachments SET stored_filename = '../home-pulse.db'")
    app_conn.commit()
    assert client.get("/attachments/1/download").status_code == 404


def test_upload_needs_a_file_and_a_known_owner(client, home):
    assert client.post("/attachments", data={"household_id": str(home)}).status_code == 400
    assert upload(client, 999).status_code == 404
    assert upload(client, home, kind="virus").status_code == 400
