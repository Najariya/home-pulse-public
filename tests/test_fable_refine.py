"""The refinement pass on Flagship v3 (#40): files the browser may keep for good and a page that
notices an update, one card instead of a blank page when drawing fails, an address for Maintenance,
calm and honest words, and the rules that keep the top bar and the phone layout whole. The drawing
runs the real app.js in node, like the other UI tests; all data is synthetic."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest

from home_pulse import __version__, services
from home_pulse.app import ASSET_VERSION, asset_version
from home_pulse.models import ActionCaseIn, FirmwareIn

from .conftest import NOW, add_device, add_household
from .test_dashboard_pulse import build, click_ui, fleet, kpi, text_of  # noqa: F401
from .test_flagship_v3_ui import (  # noqa: F401
    SOURCE,
    STATIC,
    STYLES,
    TEMPLATE,
    block,
    calm,
    context,
    filtering,
    flag,
    harden,
    headline,
    inbox_of,
    mood_of,
    next_step,
    overview_of,
    rows_of,
    rule,
    titles,
    tone_of,
)
from .test_read_only import (  # noqa: F401  # the clients are fixtures
    FAMILY,
    OWNER,
    actions_in,
    data_dir,
    gated_client,
    ids,
    render_everything,
    ro_client,
    run_ui,
    who,
)
from .test_traffic_dns import asker, ingest

FOREVER = "public, max-age=31536000, immutable"
FILES = ("app.js", "styles.css", "theme.js", "hardware-icons.js", "favicon.svg")
DESK = STYLES[:STYLES.index("@media (hover: hover) {")]  # the rules for every screen
PHONE = block("max-width: 600px")
BAD_SITE = ("bad.example", 3, "malware")


# ------------------------------------------------- files the browser may keep


def assets_in(page: str) -> dict[str, str]:
    """The page's own files and the ``?v=`` each is asked for with."""
    return dict(re.findall(r'"/static/([\w.-]+)\?v=([^"]*)"', page))


def test_the_name_of_the_files_follows_their_content(tmp_path):
    folder = tmp_path / "static"
    (folder / "img").mkdir(parents=True)
    (folder / "a.js").write_text("one")
    (folder / "img" / "b.svg").write_text("two")
    first = asset_version(folder)
    assert re.fullmatch(r"[0-9a-f]{12}", first) and asset_version(folder) == first
    (folder / ".DS_Store").write_text("Finder was here")
    assert asset_version(folder) == first  # not one of the page's files
    seen = {first}
    for change in (lambda: (folder / "a.js").write_text("One"),
                   lambda: (folder / "img" / "b.svg").rename(folder / "img" / "c.svg"),
                   lambda: (folder / "new.css").write_text(""),
                   lambda: (folder / "a.js").unlink()):  # fmt: skip
        change()
        seen.add(asset_version(folder))
    assert len(seen) == 5  # changed, renamed, added, removed: each has a name of its own


def test_every_page_asks_for_its_files_by_their_content(client, app_conn):
    assert asset_version(STATIC) == ASSET_VERSION != __version__ == "0.2.0"
    home = add_household(app_conn)
    app_conn.commit()
    index, error = client.get("/"), client.get("/attachments/999/download")
    token = client.post(f"/households/{home}/token")
    assert (index.status_code, error.status_code, token.status_code) == (200, 404, 200)
    assert assets_in(index.text) == dict.fromkeys(FILES, ASSET_VERSION)
    for page in (error, token):
        assert assets_in(page.text) == dict.fromkeys(("theme.js", "favicon.svg", "styles.css"),
                                                     ASSET_VERSION)  # fmt: skip
    for page in (index, error, token):
        assert page.text.count("/static/") == len(assets_in(page.text))  # none without a name


def test_a_page_is_asked_for_again_and_a_token_is_never_kept(client, app_conn):
    home = add_household(app_conn)
    app_conn.commit()
    for path in ("/", "/devices", "/firmware", "/attachments/999/download"):  # the last one is an error page
        page = client.get(path)
        assert "<!doctype html>" in page.text.lower(), path
        assert page.headers["cache-control"] == "no-cache", path
    token = client.post(f"/households/{home}/token")
    assert 'id="probe-token"' in token.text and token.headers["cache-control"] == "no-store"
    assert client.get("/api/ui/state").headers["cache-control"] == "no-store"


@pytest.mark.parametrize("name", FILES)
def test_only_the_current_files_are_kept_for_good(client, name):
    current = client.get(f"/static/{name}?v={ASSET_VERSION}")
    assert current.status_code == 200 and current.headers["cache-control"] == FOREVER
    for query in ("", "?v=", "?v=0.2.0", "?v=000000000000", f"?w={ASSET_VERSION}",
                  f"?v={ASSET_VERSION}x", f"?v={ASSET_VERSION}&v=0.2.0"):  # fmt: skip
        other = client.get(f"/static/{name}{query}")
        assert other.status_code == 200 and other.content == current.content, query
        assert other.headers["cache-control"] == "no-cache", query
    # asked again, an unchanged file costs one short answer, and the rule stands on that too
    for query, rule_ in (("", "no-cache"), (f"?v={ASSET_VERSION}", FOREVER)):
        again = client.get(f"/static/{name}{query}",
                           headers={"If-None-Match": current.headers["etag"]})  # fmt: skip
        assert (again.status_code, again.headers["cache-control"]) == (304, rule_)
    assert client.head(f"/static/{name}?v={ASSET_VERSION}").headers["cache-control"] == FOREVER


def test_a_missing_file_is_never_kept_and_nothing_outside_is_served(client):
    for path in ("nope.js", "../app.py", "%2e%2e/app.py", "..%2fapp.py"):
        answer = client.get(f"/static/{path}?v={ASSET_VERSION}")
        assert answer.status_code == 404, path
        assert "immutable" not in answer.headers.get("cache-control", ""), path


# ------------------------------------------------- an address for Maintenance


def test_maintenance_has_an_address_for_owner_and_viewer(gated_client, ro_client):  # noqa: F811
    for client, headers in ((gated_client, who(OWNER)), (gated_client, who(FAMILY)),
                            (ro_client, {})):  # fmt: skip
        answer = client.get("/maintenance", headers=headers)
        assert (answer.status_code, answer.headers["location"]) == (302, "/firmware")
        assert client.get("/firmware", headers=headers).status_code == 200
    # one fixed way in, and nothing more for someone who may only look
    assert ro_client.get("/maintenance?next=https://example.com").headers["location"] == "/firmware"
    for path in ("/maintenance/1", "/maintenance/", "/traffic"):
        assert ro_client.get(path).status_code == 403, path
    assert ro_client.post("/maintenance").status_code == 403


# ------------------------------------------------- the page notices an update


def test_the_state_names_the_files_for_owner_and_viewer(gated_client, ro_client):  # noqa: F811
    for client, headers in ((gated_client, who(OWNER)), (gated_client, who(FAMILY)),
                            (ro_client, {})):  # fmt: skip
        state = client.get("/api/ui/state", headers=headers).json()
        assert state["asset_version"] == ASSET_VERSION and state["version"] == "0.2.0"
        assert ASSET_VERSION in client.get("/", headers=headers).text


HANDSHAKE = """
let reloads = 0;
window.location.reload = () => { reloads += 1; };
const bar = document.querySelector("#updateBar");
bar.hidden = true;
const poll = async () => { every30s(); await settle(); await settle(); };
STATE.asset_version = "aaaaaaaaaaaa";
await poll();
await poll();
const same = [reloads, bar.hidden];
STATE.asset_version = "bbbbbbbbbbbb"; // the server was updated
"""


def test_an_idle_page_loads_the_new_version_by_itself(conn, calm, tmp_path):  # noqa: F811
    out = click_ui(tmp_path, build(conn), HANDSHAKE + """
const before = ui.data;
await poll();
print({ same, reloads, hidden: bar.hidden, kept: ui.data === before });""")
    assert out["same"] == [0, True]  # nothing happens while the files are the same
    assert (out["reloads"], out["hidden"]) == (1, True)
    assert out["kept"]  # old code never draws the new server's data


def test_a_server_that_names_no_files_reloads_nothing(conn, calm, tmp_path):  # noqa: F811
    out = click_ui(tmp_path, build(conn), HANDSHAKE + """
for (const name of [null, undefined, ""]) { STATE.asset_version = name; await poll(); }
print([reloads, bar.hidden]);""")
    assert out == [0, True]


BUSY = {
    "typing": 'document.activeElement = { tagName: "TEXTAREA", id: "" };',
    "a form": 'ui.modal = { kind: "renewal", id: null, deviceId: null };',
    "an edit": 'ui.drawer.id = STATE.devices[0].id; ui.drawer.edit = true;',
    "a search": 'ui.search = "cam";',
    "the search box": 'document.activeElement = { tagName: "INPUT", id: "searchInput" };',
    "a new token": 'ui.token = { householdId: STATE.households[0].id, token: "SYNTHETIC", command: "x" };',
}  # fmt: skip


@pytest.mark.parametrize("what", BUSY)
def test_nothing_is_lost_when_the_update_comes_in_the_middle(conn, calm, tmp_path, what):  # noqa: F811
    """Someone started between the request and its answer, or another change was just saved: the
    page stays, and a quiet bar says that a newer version is ready."""
    out = click_ui(tmp_path, build(conn), HANDSHAKE + f"""
const online = globalThis.fetch;
globalThis.fetch = async (...asked) => {{ {BUSY[what]} return online(...asked); }};
await poll();
const [quiet, shown, words] = [reloads, !bar.hidden, bar.innerHTML];
await poll();
await refresh();
const still = reloads;
ACTIONS.reload();
print({{ quiet, shown, words, still, reloads }});""")
    assert out["quiet"] == out["still"] == 0 and out["shown"], what
    assert text_of(out["words"]) == "A newer version of Home Pulse is ready. Reload"
    assert actions_in(out["words"]) == {"reload"} and out["reloads"] == 1


def test_a_page_that_just_saved_something_only_offers_the_update(conn, calm, tmp_path):  # noqa: F811
    """The refresh after a change shows its answer ("Saved", or a token shown once)."""
    out = click_ui(tmp_path, build(conn), HANDSHAKE + """
await refresh();
const offered = [reloads, !bar.hidden];
await poll(); // half a minute later nobody is busy any more
print({ offered, reloads });""")
    assert out == {"offered": [0, True], "reloads": 1}


def test_the_bar_is_part_of_the_page_and_starts_hidden(gated_client, ro_client):  # noqa: F811
    for page in (gated_client.get("/", headers=who(OWNER)).text, ro_client.get("/").text):
        assert re.search(r'<div id="updateBar"[^>]*role="status"[^>]* hidden></div>', page)
        assert page.index('id="updateBar"') < page.index('class="topbar"')
        assert "newer version" not in page  # said only when it is so
    assert "[hidden] { display: none !important; }" in STYLES  # over .update-bar's display: flex


# ------------------------------------------------- a page that cannot be drawn


BROKEN = """
const said = [];
console.error = (...words) => said.push(words.map(String).join(" "));
"""


@pytest.mark.parametrize("read_only", [False, True])
def test_a_page_that_cannot_be_drawn_says_so(conn, fleet, tmp_path, read_only):  # noqa: F811
    """One broken record must not leave the page blank, or stuck on "Loading your homes"."""
    out = click_ui(tmp_path, build(conn, read_only=read_only), BROKEN + """
await refresh(true);
await settle();
await refresh(true); // drawn with its brief
const good = elements["#main"].innerHTML;
const devices = STATE.devices;
STATE.devices = [{ ...devices[0], name: { toString() { throw new Error("<img src=x> SECRET"); } } }];
await refresh(true);
const bad = elements["#main"].innerHTML;
STATE.devices = null; // not even a list
await refresh(true);
const worse = elements["#main"].innerHTML;
STATE.devices = devices;
await refresh(true);
print({ good, bad, worse, back: elements["#main"].innerHTML === good, offline: ui.offline, said });""")
    assert "Could not draw this page" not in out["good"] and 'class="card hero"' in out["good"]
    for page in (out["bad"], out["worse"]):
        assert text_of(re.search(r"<h3>(.*?)</h3>", page).group(1)) == "Could not draw this page"
        assert actions_in(page) == {"reload"} and page.count("<button") == 1
        assert "tries again by itself" in page
        assert "SECRET" not in page and "<img" not in page  # the reason is not for the page
    assert out["offline"] is False and out["back"]  # the next good answer draws the page again
    assert len(out["said"]) == 2 and all("could not draw" in line for line in out["said"])


@pytest.mark.parametrize("tab", ["overview", "devices", "traffic", "security", "firmware",
                                 "renewals", "households"])  # fmt: skip
def test_the_card_stands_on_every_page_and_the_places_still_work(conn, fleet, tmp_path, tab):  # noqa: F811
    renderer = re.search(rf"\b{tab}: (render\w+)", SOURCE).group(1)
    out = run_ui(tmp_path, build(conn), BROKEN + f"""
{renderer} = () => {{ throw new TypeError("x is undefined"); }};
const broken = main("{tab}"), places = elements["#navTabs"].innerHTML;
print([broken, places, main("{'devices' if tab != 'devices' else 'security'}")]);""")
    assert "Could not draw this page" in out[0] and "x is undefined" not in out[0]
    assert 'data-tab="overview"' in out[1]  # the way to another page
    assert "Could not draw this page" not in out[2]


# ------------------------------------------------- calm and honest words


def test_a_blocked_bad_site_is_calm(conn, calm, tmp_path):  # noqa: F811
    """AdGuard Home refused the lookup, so nothing is on fire: amber in the inbox, not the
    headline of the page."""
    harden(conn)
    filtering(conn, calm["home"], malware=[BAD_SITE])
    overview = overview_of(tmp_path, conn)
    assert titles(overview) == ["Blocked known bad site on Hall Lamp"]
    [row] = rows_of(overview)
    assert tone_of(row) == "warn"
    assert 'data-action="dns-show"' in row  # the names are still one press away
    assert "bad site" not in headline(overview).lower()
    assert mood_of(overview) == "warn"
    assert "A known bad site" not in SOURCE


def test_a_real_alert_stays_red_beside_a_blocked_site(conn, calm, tmp_path):  # noqa: F811
    filtering(conn, calm["home"], malware=[BAD_SITE])
    flag(conn, calm["home"], "192.0.2.70")
    overview = overview_of(tmp_path, conn)
    assert headline(overview) == "A flagged device was here today: Unidentified network device"
    assert "more urgent" not in context(overview) and 'data-tab="security"' in next_step(overview)
    assert titles(overview)[0].startswith("A flagged device")  # red goes first
    assert tone_of(rows_of(overview)[0]) == mood_of(overview) == "err"
    conn.execute("UPDATE devices SET security_level = 'err' WHERE id = ?", (calm["lamp"],))
    assert headline(overview_of(tmp_path, conn)) == "Hall Lamp has a security alert"


@pytest.mark.parametrize("days", [0, 3])
def test_the_case_about_a_blocked_site_is_as_calm_as_its_row(conn, calm, tmp_path, days):  # noqa: F811
    """Its finding is stored as high. Once the lookups are more than a day old the case stands by
    itself, and it does not turn red then."""
    harden(conn)
    filtering(conn, calm["home"], ago=timedelta(days=days, minutes=1), malware=[BAD_SITE])
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=calm["home"], device_id=calm["lamp"], title="Bad site on Hall Lamp",
        severity="high", issue_key=f"dns:{calm['home']}:192.0.2.9:malware_blocked",
        kind="dns_anomaly"), NOW)  # fmt: skip
    overview = overview_of(tmp_path, conn)
    assert [tone_of(row) for row in rows_of(overview)] == ["warn"]
    assert "dot err" not in inbox_of(overview) and mood_of(overview) != "err"
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=calm["home"], title="Someone else knows the Wi-Fi password",
        severity="high"), NOW)  # fmt: skip
    assert headline(overview_of(tmp_path, conn)) == "Someone else knows the Wi-Fi password"


def test_the_traffic_badge_is_a_hint_not_an_alarm(conn, calm, tmp_path):  # noqa: F811
    filtering(conn, calm["home"], malware=[BAD_SITE])
    page = render_everything(tmp_path, build(conn))["tabs"]["traffic"]
    [badge] = re.findall(r'data-tab="traffic".*?<span class="nav-count([^"]*)"', page, re.S)
    assert badge.strip() == "warn"


def test_the_firmware_page_says_what_it_does_not_know(conn, calm, tmp_path):  # noqa: F811
    fw0 = text_of(render_everything(tmp_path, build(conn))["tabs"]["firmware"])
    assert "Not set up" in fw0 and "Up to date" not in fw0
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.2", latest_version="1.2"))  # fmt: skip
    services.verify_firmware(conn, calm["router"], NOW)
    fw1 = text_of(render_everything(tmp_path, build(conn))["tabs"]["firmware"])
    assert "Up to date" in fw1
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.2", latest_version="1.3"))  # fmt: skip
    fw2 = text_of(render_everything(tmp_path, build(conn))["tabs"]["firmware"])
    assert "Update available" in fw2


def test_a_moment_ago_is_just_now(conn, tmp_path):
    seconds = [-3, 0, 1, 4, 5, 22, 59, 60, 7200]
    out = run_ui(tmp_path, build(conn), f"""
Date.now = () => ui.loadedAt; // no time passes while this runs
print({json.dumps(seconds)}.map((s) => ago(new Date(serverNow() - s * 1000).toISOString())).concat(ago(null)));""")
    assert out == ["just now"] * 4 + ["5s ago", "22s ago", "59s ago", "1 min ago", "2 h ago",
                                      "never"]  # fmt: skip


# ------------------------------------------------- the Guardian Brief stays


BRIEFS = """
let asked = 0, broken = false;
const online = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  if (url.startsWith("/api/ui/guardian/brief")) { asked += 1; if (broken) throw new Error("gone"); }
  return online(url, options);
};
const poll = async () => { every30s(); await settle(); await settle(); await settle(); };
"""


def test_the_brief_is_on_demand_and_not_polled_automatically(conn, calm, tmp_path):  # noqa: F811
    """Calm Home never auto-fetches AI briefs in the background; pressing Refresh fetches it."""
    filtering(conn, calm["home"])
    shown = build(conn)
    out = click_ui(tmp_path, shown, BRIEFS + """
await poll();
const idle = [asked, ui.guardian.brief];
const btn = { dataset: { action: "brief-refresh" }, tagName: "BUTTON", closest(s) { return s === "[data-action]" ? this : null; } };
await press(btn);
await settle();
const demanded = [asked, ui.guardian.brief !== null];
print({ idle, demanded });""")
    assert out["idle"] == [0, None]
    assert out["demanded"] == [1, True]
    refresh = SOURCE[SOURCE.index("async function refresh("):SOURCE.index("  /** After a change the")]
    assert "guardian" not in refresh


def test_a_brief_that_did_not_come_can_be_retried_on_demand(conn, calm, tmp_path):  # noqa: F811
    out = click_ui(tmp_path, build(conn), BRIEFS + """
const btn = { dataset: { action: "brief-refresh" }, tagName: "BUTTON", closest(s) { return s === "[data-action]" ? this : null; } };
broken = true;
await press(btn);
await settle();
const failed = [asked, ui.guardian.brief];
broken = false;
await press(btn);
await settle();
print({ failed, asked, brief: ui.guardian.brief !== null });""")
    assert out == {"failed": [1, None], "asked": 2, "brief": True}


def test_a_viewer_never_asks_for_a_brief(conn, calm, tmp_path):  # noqa: F811
    out = click_ui(tmp_path, build(conn, read_only=True), BRIEFS + """
await poll();
await poll();
print(asked);""")
    assert out == 0


# ------------------------------------------------- for a screen reader


def test_only_short_messages_are_read_aloud(gated_client, ro_client):  # noqa: F811
    """The whole page was read out every half minute."""
    for page in (gated_client.get("/", headers=who(OWNER)).text, ro_client.get("/").text):
        assert re.search(r"<main[^>]*>", page).group(0) == '<main id="main" class="page">'
        toast = re.search(r'<div id="toast"[^>]*>', page).group(0)
        assert 'role="status"' in toast and 'aria-live="polite"' in toast
        assert page.count("aria-live") == 1
        assert '<h1 id="pageTitle"' in page
        assert '<h1 id="pageTitle" class="sr-only">' in page
    # the rail shows where you are; the title is out of sight, not gone: the page keeps its heading
    assert "clip-path: inset(50%)" in rule(".sr-only", DESK)
    assert "display: none" not in rule(".sr-only")


# ------------------------------------------------- the topology strip


def test_arrows_join_the_spine_and_nothing_else(conn, tmp_path):
    home = add_household(conn)
    parent = None
    for name, category in (("ONT", "modem_ont"), ("Router", "router"), ("Switch", "switch")):
        parent = add_device(conn, home, name=name, category=category, parent_device_id=parent,
                            ip_address=f"192.0.2.{len(name)}")  # fmt: skip
    long = "dreame_vacuum_r9507b.lan <b>upstairs</b>"
    for number, name in enumerate(("Camera", "TV", long)):
        add_device(conn, home, name=name, category="iot", parent_device_id=parent,
                   ip_address=f"192.0.2.{20 + number}")  # fmt: skip
    overview = run_ui(tmp_path, build(conn), 'ui.open.add("compact-map"); print(main("overview"));')
    chain = overview[overview.index('class="topo-chain"'):]
    names = [text_of(n) for n in re.findall(r'class="tnode-name"[^>]*>(.*?)</span>', chain)]
    assert names[:3] == ["ONT", "Router", "Switch"] and set(names[3:]) == {"Camera", "TV", long}
    assert chain.count('class="topo-arrow"') == 2  # ONT to router, router to switch
    joined = re.findall(r'class="topo-step"><span class="topo-arrow".*?class="tnode-name"[^>]*>'
                        r'(.*?)</span>', chain, re.S)  # fmt: skip
    assert joined == ["Router", "Switch"]  # each arrow is in one piece with the box it leads to
    assert 'title="dreame_vacuum_r9507b.lan &lt;b&gt;upstairs&lt;/b&gt;"' in chain
    assert "<b>upstairs" not in chain


def test_a_long_name_ends_in_dots():
    name = rule(".tnode-name")
    for part in ("max-width: 170px", "overflow: hidden", "text-overflow: ellipsis",
                 "white-space: nowrap"):  # fmt: skip
        assert part in name
    assert "min-width: 0" in rule(".tnode-text")  # or the dots never come


# ------------------------------------------------- how it holds together


def test_the_inbox_filter_runs_across_the_card():
    """`.pill-group` further down made it as wide as its pills, and its line stopped halfway."""
    row = rule(".pill-group.inbox-filter")
    assert "display: flex" in row and "width: 100%" in row and "border-bottom" in row
    assert not rule(".inbox-filter")  # the plain name lost to .pill-group
    assert 'class="pill-group inbox-filter"' in SOURCE


def test_heads_and_rows_wrap_instead_of_squeezing():
    assert "flex-wrap: wrap" in rule(".group-head", DESK)
    assert "flex-wrap: wrap" in rule(".group-row", PHONE)
    assert "flex: 1 0 100%" in rule(".group-row > .gr-actions", PHONE)  # a line of their own


def test_firmware_and_lookups_are_cards_on_a_phone(conn, calm, tmp_path):  # noqa: F811
    assert "min-width: 760px" in rule("table.hp-tbl", DESK)  # what they have to undo
    assert "min-width: 0" in rule(".hp-tbl.fw-tbl, .hp-tbl.dns-tbl", PHONE)
    assert "display: grid" in rule(".fw-tbl tr, .dns-tbl tr", PHONE)
    assert "content: attr(data-label)" in rule(".fw-tbl td[data-label]::before", PHONE)
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.2", latest_version="1.3"))  # fmt: skip
    services.verify_firmware(conn, calm["router"], NOW)
    filtering(conn, calm["home"], malware=[BAD_SITE])
    ingest(conn, calm["home"], asker("192.0.2.1", 5, ("a.example", 5, "normal")), now=NOW)
    pages = render_everything(tmp_path, build(conn))["tabs"]
    firmware, traffic = pages["firmware"], pages["traffic"]
    assert 'class="hp-tbl fw-tbl"' in firmware and re.search(r'class="[^"]*dns-tbl', traffic)
    router = next(r for r in re.findall(r"<tr.*?</tr>", firmware, re.S) if ">Router<" in r)
    assert set(re.findall(r'data-label="([^"]+)"', router)) == {
        "Tracking", "Installed", "Latest known", "Owner verified", "State"}  # fmt: skip
    assert " blank" not in router  # everything about it is known
    lamp = next(r for r in re.findall(r"<tr.*?</tr>", firmware, re.S) if ">Hall Lamp<" in r)
    assert lamp.count(" blank") == 4 and 'data-label="State"' in lamp  # a card without dashes
    assert re.search(r'data-label="lookups">[\d,]+</td>', traffic)


def test_add_device_is_big_enough_for_a_finger():
    finger = block("pointer: coarse")
    for size in ("height", "width"):
        [names] = re.findall(rf"([^{{}}]*\.btn-compose[^{{}}]*)\{{ min-{size}: 44px; \}}", finger)
        assert re.search(r"\.btn-compose\s*(,|$)", names), size
    small = rule(".btn-compose", PHONE)
    assert "width: 44px" in small and "height: 44px" in small  # icon only...
    assert "clip-path: inset(50%)" in rule(".btn-compose span", PHONE)
    assert "display: none" not in rule(".btn-compose span", PHONE)  # ...with a name


def test_the_search_box_takes_the_room_that_is_left():
    search = rule(".search-wrap", DESK)
    assert "flex: 1 1 200px" in search and "max-width: 720px" in search
    assert "flex: 1 1 120px" in rule(".search-wrap", PHONE)
    assert "flex-shrink: 0" in rule(".top-buttons", DESK)  # the homes scroll before a button goes


def test_the_brand_stays_on_a_small_screen():
    tablet = block("max-width: 900px")
    hidden = ",".join(re.findall(r"([^{}]+)\{ display: none; \}", tablet + PHONE))
    assert not re.search(r"\.brand-(logo|name)\b", hidden)
    assert "min-width: 0" in rule(".rail-brand", tablet)  # it makes room for Add device


def test_changed_file_after_startup_is_never_served_immutable(tmp_path):
    """Fable r1 Finding 1: modifying a static file while running downgrades ?v=<old> to no-cache."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from home_pulse.app import ASK_AGAIN, HashedStaticFiles, asset_snapshot

    folder = tmp_path / "static"
    folder.mkdir()
    target = folder / "app.js"
    target.write_text("const v = 1;\n")
    ver, snap = asset_snapshot(folder)
    mini = FastAPI()
    mini.mount("/static", HashedStaticFiles(directory=str(folder), version=ver, snapshot=snap))
    tc = TestClient(mini)
    assert tc.get(f"/static/app.js?v={ver}").headers["cache-control"] == FOREVER
    assert tc.get("/static/app.js?v=stale").headers["cache-control"] == ASK_AGAIN
    target.write_text("const v = 2; // changed after startup\n")
    assert tc.get(f"/static/app.js?v={ver}").headers["cache-control"] == ASK_AGAIN


def test_expired_checklist_reason_and_unconnected_home_visible_without_hover(conn, calm, tmp_path):  # noqa: F811
    """Fable r1 Finding 2: expired backup reason and missing AdGuard home are visible inline."""
    from datetime import timedelta

    from .conftest import NOW

    old_day = (NOW - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        "UPDATE hardening_checks SET verified = 1, updated_at = ? "
        "WHERE household_id = ? AND check_key = 'config_backup'",
        (old_day, calm["home"]),
    )
    add_household(conn, name="Parents Home", subnet="198.51.100.0/24")
    filtering(conn, calm["home"], malware=[BAD_SITE])
    pages = render_everything(tmp_path, build(conn))["tabs"]
    assert "30-day limit" in pages["security"]
    assert "Without one: Parents Home" in pages["traffic"]


def test_blocked_malware_uses_calm_warn_tone_on_traffic(conn, calm, tmp_path):  # noqa: F811
    """Fable r1 Finding 4: blocked malware is handled amber on Traffic, not red err."""
    filtering(conn, calm["home"], malware=[BAD_SITE])
    traffic = render_everything(tmp_path, build(conn))["tabs"]["traffic"]
    assert 'class="sig warn">Known bad site blocked</span>' in traffic
    assert 'class="sig warn">Blocked malware</span>' in traffic
    assert 'class="sig err">Known bad site blocked</span>' not in traffic


def test_phone_nav_badge_stays_in_pill_layout():
    """Fable r2 F5: phone nav count sits in the pill grid instead of floating past its edge."""
    tab = rule(".nav-tab", PHONE)
    badge = rule(".nav-tab > .nav-count", PHONE)
    assert "display: grid" in tab and "grid-template-columns: 1fr auto 1fr" in tab
    assert "position: absolute" not in badge and "grid-area: 1 / 3" in badge
