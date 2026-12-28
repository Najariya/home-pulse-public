"""Secret-free debug snapshot: what it shows, what it never shows, and the copy button.
All data here is synthetic (documentation addresses, RFC 7042 MACs, made-up serials)."""

from __future__ import annotations

import io
from datetime import timedelta

import pytest

from home_pulse import services
from home_pulse.db import iso
from home_pulse.models import FirmwareIn, IdentityIn

from .conftest import NOW, add_device, add_household
from .test_app import app_js_between, run_node

SERIAL = "SN-TEST-0042"
OTHER_SERIAL = "SN-TEST-0077"
MAC = "00:00:5e:00:53:2c"
OTHER_MAC = "00:00:5e:00:53:99"
WIFI_MAC = "00:00:5e:00:53:e7"  # the router's second address
MASKED = "00:00:5e:••:••:••"
TYPED_IN = "SyntheticPass123!"  # made up: what someone might type into notes


def test_mask_mac_keeps_only_the_vendor_prefix():
    assert services.mask_mac("00:00:5E:00:53:2C") == MASKED
    assert services.mask_mac("0-0-5e-0-53-2c") == MASKED
    assert services.mask_mac(None) is None and services.mask_mac("") is None
    assert services.mask_mac("not a mac") is None


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("MAC:AA:BB:CC:DD:EE:FF", "MAC:aa:bb:cc:••:••:••"),
        ("host-aa-bb-cc-dd-ee-ff", "host-aa:bb:cc:••:••:••"),
        ("aa:bb:cc:dd:ee:ff: joined", "aa:bb:cc:••:••:••: joined"),
        ("AA:BB:CC:DD:EE:FF-guest", "aa:bb:cc:••:••:••-guest"),
        ("arp: ? (192.0.2.7) at a:b:c:d:e:f on en0", "arp: ? (192.0.2.7) at 0a:0b:0c:••:••:•• on en0"),
        ("Cisco AABB.CCDD.EEFF Gi0/1", "Cisco aa:bb:cc:••:••:•• Gi0/1"),
        ("bare aabbccddeeff, done", "bare aa:bb:cc:••:••:••, done"),
        ("host_aabbccddeeff", "host_aa:bb:cc:••:••:••"),
        ("xaa:bb:cc:dd:ee:ff", "xaa:bb:cc:••:••:••"),
        ("AA:BB:CC:DD:EE:FF-beta", "aa:bb:cc:••:••:••-beta"),
        # more parts than a MAC has: wherever the address starts, only three parts show
        ("ab:AA:BB:CC:DD:EE:FF", "ab:aa:bb:••:••:••:••"),
        ("AA:BB:CC:DD:EE:FF:01", "aa:bb:cc:••:••:••:••"),
    ],
)
def test_redact_text_masks_every_way_a_mac_is_written(text, shown):
    assert services.redact_text(text) == shown


@pytest.mark.parametrize(
    "text",
    [
        "IPv6 2001:db8::1 and fe80::1:2:3", "time 12:30:45 on 2024-01-02",
        "aa:bb:cc:dd:ee (five parts)", "hash 0123456789abcdef0123", "word deadbeefcafe1",
        "version 1.2.4 Build 20240101", "dotted aabb.ccdd", "id xaabbccddeeff",
    ],
)
def test_redact_text_leaves_what_is_not_a_mac(text):
    assert services.redact_text(text) == text


def test_redact_text_masks_macs_serials_and_given_secrets():
    text = (f"Seen {MAC.upper()} and 00-00-5e-00-53-99 near {SERIAL} ({SERIAL.lower()}). "
            "Code abcd1234 here. IPv6 2001:db8::1 and time 12:30:45 stay.")  # fmt: skip
    out = services.redact_text(text, serial=SERIAL, secrets=["abcd1234", "ab", ""])
    assert out.count(MASKED) == 2 and "53:2c" not in out.lower() and "53-99" not in out
    assert SERIAL not in out and SERIAL.lower() not in out and out.count("[redacted]") == 3
    assert "2001:db8::1" in out and "12:30:45" in out
    assert "Code [redacted] here" in out  # a too-short "secret" never shreds ordinary words
    assert services.redact_text(None) == ""


@pytest.fixture
def home(conn, tmp_path):
    """One home with a probe, an ONT, a router (full of things that must not leak) and a
    camera, plus history and a stored file."""
    household_id = add_household(conn, name="Test Home", subnet="192.0.2.0/24")
    services.rotate_probe_token(conn, household_id, NOW)
    conn.execute("UPDATE households SET last_seen_at = ?, last_probe_version = '0.3.0' "
                 "WHERE id = ?", (iso(NOW - timedelta(minutes=1)), household_id))  # fmt: skip
    ont = add_device(conn, household_id, name="ONT", category="modem_ont",
                     check_target="192.0.2.254")  # fmt: skip
    router = add_device(
        conn, household_id, name="Router | main", vendor="TP-Link", model="Archer C6",
        category="router", mac_address=MAC, serial_number=SERIAL, ip_address="192.0.2.1",
        notes="admin password hunter2", admin_url="http://192.0.2.1/?token=letmein",
        parent_device_id=ont, connection_type="wired", security_note="Default admin pin 9911",
        check_type="http", check_target="http://192.0.2.1/cgi?session=abc123",
    )  # fmt: skip
    services.add_identity(conn, router, IdentityIn(
        mac_address=WIFI_MAC, interface_label=f"Wi-Fi {WIFI_MAC[9:]} {SERIAL}"), NOW)  # fmt: skip
    camera = add_device(conn, household_id, name="Camera", category="camera",
                        mac_address=OTHER_MAC, serial_number=OTHER_SERIAL,
                        check_target="192.0.2.9")  # fmt: skip
    services.save_firmware(conn, router, FirmwareIn(
        tier="tracked", current_version="1.2.3", latest_version="1.2.4",
        release_url="https://www.tp-link.com/in/x",
        notes=f"2024-01-02 [www.tp-link.com via local-main]: Lists 1.2.4 for {OTHER_MAC} "
              f"(serial {OTHER_SERIAL}).\nReset admin password to {TYPED_IN} after flashing."
              f"\nSerial {SERIAL} on the box; camera {OTHER_SERIAL}; old MAC {OTHER_MAC}.",
    ))  # fmt: skip
    for n in range(1, 13):
        services.record_event(conn, household_id, "ip_changed",
                              f"Event {n:02d}: router seen with {MAC} (serial {SERIAL}).",
                              iso(NOW - timedelta(minutes=60 - n)), device_id=router,
                              mac_address=MAC, ip_address="192.0.2.7")  # fmt: skip
    services.record_event(conn, household_id, "joined", f"Camera joined with {OTHER_MAC}.",
                          iso(NOW), device_id=camera, mac_address=OTHER_MAC)  # fmt: skip
    attachment = services.store_attachment(
        conn, tmp_path / "uploads", io.BytesIO(b"config"), household_id=None, device_id=router,
        lifecycle_item_id=None, kind="config_backup", original_filename="router.cfg",
        content_type="text/plain", now=NOW,
    )  # fmt: skip
    hardening = conn.execute("SELECT id FROM hardening_checks WHERE household_id = ? ORDER BY id",
                             (household_id,)).fetchall()  # fmt: skip
    services.toggle_hardening(conn, hardening[0]["id"], NOW)  # plus the backup file: 2 of 6
    return {
        "id": household_id, "router": router, "camera": camera, "ont": ont,
        "stored": services.get_row(conn, "attachments", attachment)["stored_filename"],
        "token_hash": services.get_row(conn, "households", household_id)["probe_token_hash"],
    }  # fmt: skip


NEVER = [SERIAL, OTHER_SERIAL, MAC, OTHER_MAC, WIFI_MAC, "53:2c", "53:99", "53-2c", "53-99", "hunter2",
         "letmein", "abc123", "9911", TYPED_IN, "Reset admin password", "on the box"]  # fmt: skip


def assert_secret_free(markdown: str, home: dict) -> None:
    lowered = markdown.lower()
    for secret in [*NEVER, home["token_hash"], home["stored"]]:
        assert secret.lower() not in lowered, secret


def test_device_snapshot_has_what_helps_and_nothing_secret(conn, home):
    snapshot = services.build_device_debug_snapshot(conn, home["router"], NOW)
    assert snapshot["redacted"] is True
    markdown = snapshot["markdown"]
    for wanted in ["Test Home", "192.0.2.0/24", "0.3.0", "Router \\| main", "TP-Link",
                   "Archer C6", "Router", "ONT", "Wired", "Always on", "192.0.2.1", MASKED,
                   "1.2.3", "1.2.4", "Update available", "https://www.tp-link.com/in/x",
                   "Version tracked", "Event 12", "Event 03", f"Other MACs: {MASKED} (Wi-Fi",
                   "Safety checklist: 2 of 6 verified",
                   "- Notes (automated sync lines only):\n  > 2024-01-02 [www.tp-link.com via "
                   f"local-main]: Lists 1.2.4 for {MASKED} (serial [redacted])."]:  # fmt: skip
        assert wanted in markdown, wanted
    assert "Event 02" not in markdown and "Camera joined" not in markdown  # last 10, own only
    assert_secret_free(markdown, home)


def test_household_snapshot_redacts_every_device(conn, home):
    snapshot = services.build_household_debug_snapshot(conn, home["id"], NOW)
    assert snapshot["redacted"] is True
    markdown = snapshot["markdown"]
    for wanted in ["Test Home", "192.0.2.0/24", "0.3.0", "ONT", "Router \\| main", "Camera",
                   MASKED, "1.2.3 → 1.2.4", "Camera joined", "Safety checklist: 2 of 6 verified"]:  # fmt: skip
        assert wanted in markdown, wanted
    assert markdown.count(MASKED) >= 3  # both devices in the table and the camera event
    assert "Event 03" not in markdown  # only the household's newest ten events
    assert_secret_free(markdown, home)


def test_free_text_firmware_notes_never_reach_a_snapshot(conn, home):
    """Naveen's own notes can hold anything (a password typed after flashing): only the
    dated lines firmware sync writes are shown, and those redacted."""
    for _round in range(2):
        device = services.build_device_debug_snapshot(conn, home["router"], NOW)["markdown"]
        household = services.build_household_debug_snapshot(conn, home["id"], NOW)["markdown"]
        for markdown in (device, household):
            assert TYPED_IN not in markdown and "Reset admin password" not in markdown
            assert "after flashing" not in markdown
        conn.execute("UPDATE firmware_records SET notes = ? WHERE device_id = ?",
                     (f"Reset admin password to {TYPED_IN} after flashing", home["router"]))  # fmt: skip
    assert "Notes" not in device  # no sync lines: no notes at all


def test_macs_written_any_way_in_names_and_history_are_masked(conn):
    household_id = add_household(conn, name="Test Home", subnet="192.0.2.0/24")
    device = add_device(conn, household_id, name="host-00-00-5e-00-53-2c",
                        check_target="192.0.2.9")  # fmt: skip
    services.record_event(conn, household_id, "joined", "Seen as MAC:00:00:5E:00:53:99.",
                          iso(NOW), device_id=device)  # fmt: skip
    for markdown in (services.build_device_debug_snapshot(conn, device, NOW)["markdown"],
                     services.build_household_debug_snapshot(conn, household_id, NOW)["markdown"]):  # fmt: skip
        lowered = markdown.lower()
        assert "53-2c" not in lowered and "53:99" not in lowered and "53:2c" not in lowered
        assert f"host-{MASKED}" in markdown and f"MAC:{MASKED}" in markdown


def test_snapshots_of_missing_records_are_not_found(conn):
    with pytest.raises(services.NotFound):
        services.build_device_debug_snapshot(conn, 999, NOW)
    with pytest.raises(services.NotFound):
        services.build_household_debug_snapshot(conn, 999, NOW)


def test_snapshot_says_unknown_when_the_probe_is_silent(conn):
    household_id = add_household(conn)
    device = add_device(conn, household_id)
    conn.execute("UPDATE devices SET status = 'online' WHERE id = ?", (device,))
    markdown = services.build_device_debug_snapshot(conn, device, NOW)["markdown"]
    assert "never reported" in markdown and "Status: Unknown" in markdown


# --------------------------------------------------------------------- API


def test_snapshot_endpoints_answer_redacted_markdown(client, app_conn, settings):
    household_id = add_household(app_conn)
    router = add_device(app_conn, household_id, mac_address=MAC, serial_number=SERIAL)
    app_conn.commit()
    for url in (f"/api/ui/devices/{router}/debug-snapshot",
                f"/api/ui/households/{household_id}/debug-snapshot"):  # fmt: skip
        response = client.get(url)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        body = response.json()
        assert body["ok"] is True and body["redacted"] is True and "# Home Pulse" in body["markdown"]
        assert SERIAL not in response.text and MAC not in response.text
    assert client.get("/api/ui/devices/999/debug-snapshot").status_code == 404
    assert client.get("/api/ui/households/999/debug-snapshot").status_code == 404


# ------------------------------------------------------------------ the button


def test_activity_tab_has_the_copy_button():
    drawer = app_js_between("  function renderDrawer() {", "  function firmwareForm(")
    activity = drawer[drawer.index('tab === "activity"'):drawer.index("Firmware status")]
    assert 'data-action="copy-snapshot"' in activity and "Copy debug snapshot" in activity
    assert drawer.count('data-action="copy-snapshot"') == 1


def copy_handler_run(clipboard_works: bool) -> str:
    handler = app_js_between('    "copy-snapshot": ', "    archive: ").strip().rstrip(",")
    return """
const calls = [];
const toasts = [];
const copied = [];
const ui = { drawer: { id: 4, snapshot: null } };
let drawn = 0;
function renderDrawer() { drawn += 1; }
function setHTML() {}
function icon() { return ""; }
function html() { return ""; }
const $ = () => null;
async function api(method, url) { calls.push([method, url]); return { ok: true, markdown: "# Home Pulse debug snapshot", redacted: true }; }
function toast(message, isError = false) { toasts.push([message, isError]); }
Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: WORKS
  ? { writeText: async (text) => { copied.push(text); } }
  : { writeText: async () => { throw new Error("not allowed"); } } } });
const ACTIONS = { HANDLER };
(async () => {
  const button = { dataset: { id: "4" }, disabled: false };
  await ACTIONS["copy-snapshot"](button);
  process.stdout.write(JSON.stringify({ calls, toasts, copied, shown: ui.drawer.snapshot, drawn, disabled: button.disabled }));
})();
""".replace("HANDLER", handler).replace("WORKS", "true" if clipboard_works else "false")


def test_copy_button_copies_the_redacted_snapshot(tmp_path):
    out = run_node(tmp_path, copy_handler_run(True))
    assert out["calls"] == [["GET", "/api/ui/devices/4/debug-snapshot"]]
    assert out["copied"] == ["# Home Pulse debug snapshot"]
    assert out["toasts"] == [["Redacted debug snapshot copied.", False]]
    assert out["shown"] is None and out["disabled"] is False


def test_copy_button_shows_the_text_when_the_clipboard_is_blocked(tmp_path):
    """Over plain http on a Tailscale name the browser has no clipboard API: show the text
    selected instead, so Cmd+C still works."""
    out = run_node(tmp_path, copy_handler_run(False))
    assert out["copied"] == [] and out["shown"] == "# Home Pulse debug snapshot"
    assert out["drawn"] >= 1 and out["toasts"][0][1] is False and "Cmd+C" in out["toasts"][0][0]
