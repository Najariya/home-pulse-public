"""Flagship v3, the calm two-column page (#38): the rail, the three blocks of Overview with one
inbox where every finding stands once, Maintenance and its three pages, the device table, the
device panel's three tabs, and the rules that hold whatever the page looks like (nothing private
for a viewer, no inline style or script, nothing from the internet). The drawing runs the real
app.js in node, like the other UI tests; all data is synthetic."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest

from home_pulse import guardian, services
from home_pulse.db import iso
from home_pulse.models import ActionCaseIn, ActionCasePatch, FirmwareIn

from .conftest import NOW, add_device, add_household
from .test_app import EMOJI, INLINE_HANDLER, INLINE_SCRIPT, app_js_between
from .test_dashboard_pulse import (  # noqa: F401
    build,
    click_ui,
    device_cards,
    fleet,
    hero_of,
    report,
    text_of,
)
from .test_read_only import (  # noqa: F401  # the clients are fixtures
    OWNER,
    WRITE_ACTIONS,
    actions_in,
    data_dir,
    gated_client,
    ids,
    populate,
    render_everything,
    ro_client,
    run_ui,
    who,
)
from .test_traffic_dns import STATIC, asker, ingest

STYLES = (STATIC / "styles.css").read_text()
SOURCE = (STATIC / "app.js").read_text()
TEMPLATE = (STATIC.parent / "templates" / "index.html").read_text()
RAIL = ["overview", "devices", "updates"]
UPDATES = ["traffic", "firmware", "renewals", "security", "households"]
MAINTENANCE = ["firmware", "renewals", "households"]


def rail(top: str) -> dict[str, str]:
    """What each entry of the rail says, by the page it opens, in order."""
    links = re.findall(r'<a class="nav-tab[^>]*data-tab="(\w+)"[^>]*>(.*?)</a>', top, re.S)
    return {tab: text_of(words) for tab, words in links}


def inbox_of(overview: str) -> str:
    start = overview.index('id="inbox"')
    return overview[start:overview.index("</section>", start)]


def rows_of(overview: str) -> list[str]:
    """The rows of the inbox, each as its own markup, those behind "more" included."""
    return re.split(r'<div class="inbox-row">', inbox_of(overview))[1:]


def tone_of(row: str) -> str:
    """How urgent a row of the inbox is: the colour of the one dot before its title, if any."""
    dots = re.findall(r'<div class="gr-title wrap"><span class="dot (\w+)"', row)
    assert len(dots) <= 1 and row.count('class="dot ') == len(dots)
    return dots[0] if dots else ""


def mood_of(overview: str) -> str:
    """The colour of the one dot beside the headline."""
    [mood] = re.findall(r'<span class="dot hero-dot (\w+)"></span>', overview)
    return mood


def titles(overview: str) -> list[str]:
    return [text_of(re.search(r'<div class="gr-title wrap">(.*?)</div>', row, re.S).group(1))
            for row in rows_of(overview)]  # fmt: skip


def headline(overview: str) -> str:
    return text_of(re.search(r"<h2>(.*?)</h2>", overview, re.S).group(1))


def context(overview: str) -> str:
    return text_of(re.search(r'<p class="brief">(.*?)</p>', overview, re.S).group(1))


def next_step(overview: str) -> str:
    """The tag of the one button under the headline, or nothing."""
    found = re.search(r'<button[^>]*brief-action[^>]*>', hero_of(overview))
    return found.group(0) if found else ""


def overview_of(tmp_path, conn, **options) -> str:
    return run_ui(tmp_path, build(conn, **options), 'print(main("overview"));')


def harden(conn) -> None:
    """Every safety check done, so nothing but the test's own finding costs points."""
    for (check,) in conn.execute("SELECT id FROM hardening_checks WHERE verified = 0").fetchall():
        services.toggle_hardening(conn, check, NOW)


def filtering(conn, home, *, ago=timedelta(minutes=1), on=True, malware=()) -> None:
    """AdGuard Home of this home reported ``ago``, with its protection on or off."""
    ingest(conn, home, asker("192.0.2.9", 40, ("a.example", 40, "normal"), *malware,
                             malware=sum(count for _, count, _ in malware)),
           now=NOW - ago, protection_enabled=on)  # fmt: skip


def flag(conn, home, ip, label="Unidentified network device") -> int:
    """A device the owner flagged that was here just now."""
    return conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, first_seen_at, "
        "last_seen_at, state, deduced_label, deduced_source) "
        "VALUES (?, ?, ?, ?, ?, 'quarantined', ?, 'heuristic')",
        (home, ip, f"00:00:5e:00:53:{int(ip.rsplit('.', 1)[1]):02x}", iso(NOW), iso(NOW), label),
    ).lastrowid  # fmt: skip


def findings(tmp_path, conn) -> dict[str, dict]:
    """What pressing Fix / Reply on each row of the inbox would send, by the row's key."""
    return run_ui(tmp_path, build(conn),
                  "print(Object.fromEntries(inboxRows().map((row) => [row.key, row.finding])));")  # fmt: skip


def with_brief(conn) -> str:
    """The page once the Guardian's own rules have answered (no model is asked)."""
    said = guardian.build_rules_brief(guardian.build_guardian_context(conn, NOW), NOW)
    assert len(said["items"]) >= 2
    brief = {**said, "source": "rules", "model_label": "Built-in rules", "latency_ms": None,
             "fell_back": False, "generated_at": iso(NOW)}  # fmt: skip
    return f"Object.assign(ui.guardian, {{ home: 'all', brief: {json.dumps(brief)} }});"


def with_note(conn) -> str:
    """The page with the Guardian's rules, however few things they found."""
    said = guardian.build_rules_brief(guardian.build_guardian_context(conn, NOW), NOW)
    assert "security advisory" in json.dumps(said["items"])
    brief = {**said, "source": "rules", "model_label": "Built-in rules", "latency_ms": None,
             "fell_back": False, "generated_at": iso(NOW)}  # fmt: skip
    return f"Object.assign(ui.guardian, {{ home: 'all', brief: {json.dumps(brief)} }});"


@pytest.fixture
def calm(conn) -> dict:
    """One small home where everything that was checked is fine."""
    home = add_household(conn, name="Main Home")
    router = add_device(conn, home, name="Router", category="router", ip_address="192.0.2.1")
    lamp = add_device(conn, home, name="Hall Lamp", category="iot", ip_address="192.0.2.9",
                      parent_device_id=router, check_target="192.0.2.9")  # fmt: skip
    report(conn, home, results=[(router, "online"), (lamp, "online")])
    return {"home": home, "router": router, "lamp": lamp}


# ------------------------------------------------------- the rail and the top bar


def test_the_rail_has_three_calm_places_and_hides_dns_for_a_viewer(conn, fleet, tmp_path):  # noqa: F811
    owner = rail(render_everything(tmp_path, build(conn))["top"])
    viewer = rail(render_everything(tmp_path, build(conn, read_only=True))["top"])
    assert list(owner) == list(viewer) == RAIL
    assert owner["overview"] == viewer["overview"] == "Home"
    assert owner["devices"] == "Devices 3"  # 3 waiting for owner review
    assert viewer["devices"] == "Devices 5"  # tracked devices for viewer (no owner review queue)
    assert owner["updates"].startswith("DNS & Updates")
    assert viewer["updates"].startswith("Updates") and "DNS" not in viewer["updates"]


def test_the_security_entry_has_no_badge_when_nothing_waits(conn, calm, tmp_path):
    sec_clean = render_everything(tmp_path, build(conn))["tabs"]["security"]
    assert re.search(r'<a class="subtab active"[^>]*data-tab="security"[^>]*>Safety</a>', sec_clean)
    conn.execute("INSERT INTO discovered_devices (household_id, ip_address, mac_address, "
                 "first_seen_at, last_seen_at, state) VALUES (?, '192.0.2.70', "
                 "'00:00:5e:00:53:70', ?, ?, 'pending')",
                 (calm["home"], iso(NOW), iso(NOW)))  # fmt: skip
    pages = render_everything(tmp_path, build(conn))
    assert rail(pages["top"])["devices"] == "Devices 1"
    assert re.search(r'data-tab="security"[^>]*>Safety<span class="nav-count warn">1</span>',
                     pages["tabs"]["security"])  # fmt: skip


def test_the_rail_marks_the_place_you_are_in(conn, calm, tmp_path):
    active = run_ui(tmp_path, build(conn), """
const active = {};
for (const tab of TABS) {
  main(tab);
  active[tab] = [...elements["#navTabs"].innerHTML.matchAll(/<a class="nav-tab active"[^>]*data-tab="(\\w+)"[^>]*aria-current="page"/g)].map((m) => m[1]);
}
print(active);""")  # fmt: skip
    expected = {
        "overview": ["overview"],
        "devices": ["devices"],
        "updates": ["updates"],
        "maintenance": ["updates"],
        **dict.fromkeys(UPDATES, ["updates"]),
    }
    assert active == expected


def test_every_page_has_its_title_and_no_line_under_it(
    conn, calm, tmp_path,
):  # fmt: skip
    script = """
const seen = {};
for (const tab of tabs()) { main(tab); seen[tab] = elements["#pageTitle"].textContent; }
print(seen);"""
    owner = run_ui(tmp_path, build(conn), script)
    viewer = run_ui(tmp_path, build(conn, read_only=True), script)
    assert [owner[tab] for tab in RAIL] == ["Home", "Devices", "DNS & Updates"]
    assert [viewer[tab] for tab in RAIL] == ["Home", "Devices", "Updates"]
    assert {owner[tab] for tab in UPDATES} == {"DNS & Updates"} and "traffic" not in viewer
    assert not re.search("DNS|AdGuard|lookups", json.dumps(viewer))
    assert "pageSub" not in SOURCE + TEMPLATE  # the rail says where you are; prose under it did not


def test_the_shell_is_a_rail_beside_the_workspace(gated_client, ro_client):  # noqa: F811
    owner = gated_client.get("/", headers=who(OWNER)).text
    viewer = ro_client.get("/").text
    assert gated_client.get("/updates", headers=who(OWNER)).status_code == 200
    assert ro_client.get("/updates").status_code == 200
    for page in (owner, viewer):
        assert page.index('class="shell"') < page.index('<aside class="rail"') \
            < page.index('id="navTabs"') < page.index('class="workspace"') \
            < page.index('id="pageTitle"') < page.index('id="searchInput"') \
            < page.index('id="homeSeg"') < page.index('<main id="main"')  # fmt: skip
        assert "Dynamic Presence" not in page and 'data-action="theme"' in page
        assert not EMOJI.search(page) and "style=" not in page and "http" not in page
        assert not INLINE_SCRIPT.search(page) and not INLINE_HANDLER.search(page)
    assert {"ai-settings", "ask-open", "add-device"} <= actions_in(owner)
    assert not actions_in(viewer) & WRITE_ACTIONS
    assert 'class="ro-badge"' in viewer and 'class="ro-badge"' not in owner
    assert not re.search("DNS|AdGuard|Ask AI|AI settings|Traffic", viewer)


# ------------------------------------------------- Overview: three blocks, each thing once


def test_overview_is_calm_home_layout(conn, fleet, tmp_path):  # noqa: F811
    for options in ({}, {"read_only": True}):
        overview = render_everything(tmp_path, build(conn, **options))["tabs"]["overview"]
        assert 'class="card hero"' in overview
        assert 'data-oled="cockpit"' in overview
        assert 'class="home-cards"' in overview
        assert 'id="inbox"' in overview
        assert 'class="card topo-card"' in overview
        assert len(re.findall(r'<button[^>]*class="kpi"', overview)) == 0


def test_a_healthy_home_reads_calm(conn, calm, tmp_path):
    """\"Protected\" is said only once the safety checks behind the Shield Score are done and
    AdGuard Home is filtering."""
    filtering(conn, calm["home"])
    unproven = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "<h2>Everything essential is online</h2>" in unproven and "protected" not in unproven
    assert "the Shield Score shows what would make your homes safer" in context(unproven)
    harden(conn)
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "<h2>Everything essential is online and protected</h2>" in overview
    assert "Nothing needs you right now." in overview and rows_of(overview) == []
    assert "2 / 2 Core online" in text_of(overview)


def test_an_outage_replaces_the_calm_headline(conn, calm, tmp_path):
    for minutes in (3, 2, 1):
        report(conn, calm["home"], results=[(calm["router"], "offline")],
               now=NOW - timedelta(minutes=minutes))  # fmt: skip
    conn.execute("UPDATE households SET last_seen_at = ?", (iso(NOW),))
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "<h2>Router is offline</h2>" in overview
    assert "Everything essential" not in overview and "protected" not in text_of(overview)[:200]


# What makes a row of the inbox red, besides gear that is down: what the headline says about it and
# where its button leads. (A home that is quiet and a device that is down have their own words, and
# a bad site that was blocked is amber since #40: test_fable_refine.py.)
RED_ROWS = {
    "flagged": ("A flagged device was here today: Unidentified network device",
                'data-action="tab" data-tab="security"'),
    "case": ("Someone else knows the Wi-Fi password", 'data-action="case-show"'),
    "alert": ("Hall Lamp has a security alert", 'data-action="open-device"'),
}  # fmt: skip


def redden(conn, calm, what) -> None:
    if what == "flagged":
        flag(conn, calm["home"], "192.0.2.70")
    elif what == "case":
        services.open_or_get_case(conn, ActionCaseIn(
            household_id=calm["home"], title=RED_ROWS["case"][0], severity="high"), NOW)  # fmt: skip
    else:
        conn.execute("UPDATE devices SET security_level = 'err' WHERE id = ?", (calm["lamp"],))


@pytest.mark.parametrize("what", RED_ROWS)
def test_the_headline_is_about_whatever_is_red(conn, calm, tmp_path, what):
    """#39 review, finding 1: a flagged intruder stood in the inbox while the page said
    "protected, with 1 small job in the inbox"."""
    harden(conn)
    filtering(conn, calm["home"])
    redden(conn, calm, what)
    overview = overview_of(tmp_path, conn)
    says, leads = RED_ROWS[what]
    assert headline(overview) == says and leads in next_step(overview)
    assert not re.search("protected|small job|Everything", text_of(hero_of(overview)))
    assert mood_of(overview) == "err"
    assert context(overview).startswith("Both always-on devices are answering, but this ")


def test_the_headline_counts_what_else_is_red(conn, calm, tmp_path):
    for ip in ("192.0.2.70", "192.0.2.71", "192.0.2.72"):
        flag(conn, calm["home"], ip)
    for options in ({}, {"read_only": True}):
        overview = overview_of(tmp_path, conn, **options)
        assert headline(overview).startswith("A flagged device was here today")
        assert "the inbox has 2 more urgent things" in context(overview)
    redden(conn, calm, "alert")
    assert headline(overview_of(tmp_path, conn)) == RED_ROWS["alert"][0]  # an alert goes first


ADGUARD = {  # how the one home's AdGuard Home is, then: the headline, the text, the pill
    "on": ({}, "Everything essential is online and protected", "nothing needs you right now",
           "AdGuard protection on"),
    "off": ({"on": False}, "Everything essential is online, but AdGuard protection is off",
            "AdGuard Home is not blocking known bad sites in Main Home", "AdGuard protection off"),
    "quiet": ({"ago": timedelta(hours=2)},
              "Everything essential is online, but AdGuard has gone quiet",
              "AdGuard Home in Main Home stopped reporting", "AdGuard gone quiet"),
    "quiet for days": ({"ago": timedelta(days=3)},
                       "Everything essential is online, but AdGuard has gone quiet",
                       "whether it still filters is unknown", "AdGuard gone quiet"),
    "absent": (None, "Everything essential is online", "nothing needs you right now",
               "AdGuard not connected"),
}  # fmt: skip


@pytest.mark.parametrize("state", ADGUARD)
def test_protected_is_said_only_while_adguard_filters(conn, calm, tmp_path, state):
    """#39 review, findings 2 and 11: with every safety check done (Shield 100/100), AdGuard
    being off, quiet or absent still read "protected", or sent the owner to that full score."""
    how, says, why, pill = ADGUARD[state]
    harden(conn)
    if how is not None:
        filtering(conn, calm["home"], **how)
    page = build(conn)
    assert page["summary"]["all"]["shield"]["score"] == 100
    overview = run_ui(tmp_path, page, 'print(main("overview"));')
    assert headline(overview) == says and why in context(overview)
    assert ("protected" in text_of(hero_of(overview))) is (state == "on")
    assert "Shield Score" not in context(overview)  # nothing to find there
    assert pill in text_of(hero_of(overview))
    lapsed = state not in ("on", "absent")
    assert ('data-action="tab" data-tab="traffic"' in next_step(overview)) is lapsed
    assert mood_of(overview) == {"off": "warn", "on": "ok", "absent": "ok"}.get(state, "muted")


def test_protected_needs_every_home_on_the_page(conn, calm, tmp_path):
    other = add_household(conn, name="Second Home", subnet="198.51.100.0/24")
    gate = add_device(conn, other, name="Second Router", check_target="198.51.100.1")
    report(conn, other, results=[(gate, "online")])
    harden(conn)
    filtering(conn, calm["home"])
    script = f"""
const said = {{}};
for (const home of ["all", "{calm["home"]}", "{other}"]) {{ ui.home = home; said[home] = main("overview"); }}
print(said);"""
    pages = run_ui(tmp_path, build(conn), script)
    assert {home: headline(page) for home, page in pages.items()} == {
        "all": "Everything essential is online",  # the second home has no AdGuard Home
        str(calm["home"]): "Everything essential is online and protected",
        str(other): "Everything essential is online"}  # fmt: skip
    filtering(conn, other, on=False)
    pages = run_ui(tmp_path, build(conn), script)
    assert headline(pages["all"]).endswith("but AdGuard protection is off")
    assert "in Second Home" in context(pages["all"])  # which one
    filtering(conn, other)
    assert "and protected" in headline(run_ui(tmp_path, build(conn), script)["all"])


def test_a_viewer_is_never_told_protected(conn, calm, tmp_path):
    """The viewer's page knows nothing about AdGuard Home, so it cannot vouch for it."""
    harden(conn)
    for on in (True, False):
        filtering(conn, calm["home"], on=on)
        overview = overview_of(tmp_path, conn, read_only=True)
        assert headline(overview) == "Everything essential is online"
        assert not re.search("protected|DNS|AdGuard|Traffic", text_of(overview))


def test_an_always_on_device_nobody_checked_is_not_called_answering(conn, calm, tmp_path):
    """#39 review, finding 14."""
    add_device(conn, calm["home"], name="Attic Camera", category="camera", check_type="none",
               check_target=None)  # fmt: skip
    overview = overview_of(tmp_path, conn)
    assert headline(overview) == "Everything checked so far is online"
    assert context(overview).startswith("2 of 3 always-on devices checked, both answering")
    assert "Both always-on" not in overview and "All 3" not in overview


def test_how_the_always_on_devices_are_put_into_words(conn, calm, tmp_path):
    numbers = [(3, 0, 0), (3, 1, 1), (3, 2, 2), (5, 4, 4), (5, 4, 3), (1, 1, 1), (2, 2, 2),
               (5, 5, 5), (5, 5, 3)]  # fmt: skip
    assert run_ui(tmp_path, build(conn), f"""
print({json.dumps(numbers)}.map(([core_total, core_known, core_online]) => coreText({{ core_total, core_known, core_online }})));
""") == [
        "No always-on device has been checked yet",
        "1 of 3 always-on devices checked, and it is answering",
        "2 of 3 always-on devices checked, both answering",
        "4 of 5 always-on devices checked, all answering",
        "4 of 5 always-on devices checked, 3 answering",
        "The always-on device is answering",
        "Both always-on devices are answering",
        "All 5 always-on devices are answering",
        "3 of 5 always-on devices are answering",
    ]  # fmt: skip


def test_a_lost_connection_marks_the_headline_as_old(conn, calm, tmp_path):
    """#39 review, finding 9: on a tablet or a phone nothing said that the page was old."""
    harden(conn)
    filtering(conn, calm["home"])
    live, lost, back = click_ui(tmp_path, build(conn), """
const online = globalThis.fetch, seen = [];
await refresh(true);
seen.push(elements["#main"].innerHTML);
globalThis.fetch = async () => { throw new Error("gone"); };
tick(180000);
await refresh(true);
seen.push(elements["#main"].innerHTML);
globalThis.fetch = online;
await refresh(true);
print([...seen, elements["#main"].innerHTML]);""")
    assert headline(live) == headline(back) == "Everything essential is online and protected"
    assert "hero-stale" not in live + back and mood_of(live) == "ok"
    assert headline(lost) == "Last known: Everything essential is online and protected"
    assert "Out of date: Home Pulse cannot be reached. This is how things were 3 min ago." \
        in text_of(hero_of(lost))  # fmt: skip
    assert mood_of(lost) == "muted"  # not a green dot


def test_home_cards_are_honest_across_unchecked_alerting_flagged_and_stale_dns(conn, calm, tmp_path):
    # 1. Silent probe -> Attention and "– / 2 Core online" (never "0 / 2"); viewer sees "– Online now"
    conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?",
                 (iso(NOW - timedelta(hours=2)), calm["home"]))  # fmt: skip
    silent = text_of(render_everything(tmp_path, build(conn))["tabs"]["overview"])
    assert "Attention" in silent and "– / 2 Core online" in silent and "Healthy" not in silent
    silent_viewer = text_of(render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"])
    assert "– Online now" in silent_viewer and "0 Online now" not in silent_viewer

    # 2. Fresh probe + stale AdGuard report -> "Stale AdGuard DNS", NOT "Paused"
    conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (iso(NOW), calm["home"]))
    filtering(conn, calm["home"], ago=timedelta(hours=2), on=True)
    stale = text_of(render_everything(tmp_path, build(conn))["tabs"]["overview"])
    assert "Stale AdGuard DNS" in stale and "Paused" not in stale

    # 3. Live AdGuard + flagged device -> Attention (never "Protected" or "Healthy")
    harden(conn)
    filtering(conn, calm["home"], ago=timedelta(minutes=1), on=True)
    flag(conn, calm["home"], "192.0.2.70")
    flagged_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    card_text = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', flagged_html, re.S).group(0))
    assert "Attention" in card_text and "Protected" not in card_text and "Healthy" not in card_text
    flagged_viewer_html = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    flagged_viewer_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', flagged_viewer_html, re.S).group(0))
    assert "Attention" in flagged_viewer_card and "1 To review" in flagged_viewer_card
    # Tooltip on DNS & Updates rail badge explains the flagged device too.
    top_flagged = render_everything(tmp_path, build(conn))["top"]
    assert "1 flagged device" in top_flagged

    # 4. Security alert on router -> Attention on home card
    conn.execute("UPDATE discovered_devices SET state = 'ignored'")
    conn.execute("UPDATE devices SET security_level = 'err' WHERE id = ?", (calm["router"],))
    alert_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    alert_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', alert_html, re.S).group(0))
    assert "Attention" in alert_card and "Protected" not in alert_card
    alert_viewer_html = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    alert_viewer_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', alert_viewer_html, re.S).group(0))
    assert "Attention" in alert_viewer_card and "1 To review" in alert_viewer_card

    # 5. Security advisory (warn) on router -> Review (never Protected/Healthy), and non-zero To review
    conn.execute("UPDATE devices SET security_level = 'warn' WHERE id = ?", (calm["router"],))
    warn_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    warn_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', warn_html, re.S).group(0))
    assert "Review" in warn_card and "Protected" not in warn_card and "Healthy" not in warn_card
    warn_viewer_html = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    warn_viewer_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', warn_viewer_html, re.S).group(0))
    assert "Review" in warn_viewer_card and "1 To review" in warn_viewer_card and "0 To review" not in warn_viewer_card

    # 6. Partial core checks (2 of 3 checked) -> Partial (never Protected/Healthy)
    conn.execute("UPDATE devices SET security_level = 'ok' WHERE id = ?", (calm["router"],))
    cam_id = add_device(conn, calm["home"], name="Unchecked Cam", role_mode="always_on", check_target="192.0.2.33")
    partial_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    partial_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', partial_html, re.S).group(0))
    assert "Partial" in partial_card and "2 / 3 Core online" in partial_card
    assert "Protected" not in partial_card and "Healthy" not in partial_card

    # 7. Hardened home with AdGuard ON + EOL router -> Review (never Protected/Healthy)
    conn.execute("UPDATE devices SET archived = 1 WHERE id = ?", (cam_id,))
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.0", latest_version="1.0", vendor_eol=True))  # fmt: skip
    eol_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    eol_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', eol_html, re.S).group(0))
    assert "Review" in eol_card and "Protected" not in eol_card and "Healthy" not in eol_card

    # 8. Old flagged device (30 days ago) does NOT keep the home red Attention once cleared
    conn.execute("DELETE FROM firmware_records WHERE device_id = ?", (calm["router"],))
    conn.execute(
        "UPDATE discovered_devices SET state = 'quarantined', last_seen_at = ?",
        (iso(NOW - timedelta(days=30)),),
    )
    old_flag_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    old_flag_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', old_flag_html, re.S).group(0))
    assert "Protected" in old_flag_card and "Attention" not in old_flag_card

    # 9. Paused AdGuard -> Review (not Healthy); offline always-on router -> Attention
    filtering(conn, calm["home"], ago=timedelta(minutes=1), on=False)
    paused_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    paused_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', paused_html, re.S).group(0))
    assert "Review" in paused_card and "Paused AdGuard DNS" in paused_card and "Healthy" not in paused_card
    for minutes in (3, 2, 1):
        report(conn, calm["home"], results=[(calm["router"], "offline")], now=NOW - timedelta(minutes=minutes))
    conn.execute("UPDATE households SET last_seen_at = ?", (iso(NOW),))
    down_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    down_card = text_of(re.search(r'<button[^>]*class="card home-card".*?</button>', down_html, re.S).group(0))
    assert "Attention" in down_card

    # 10. Home with 0 always-on devices and fresh probe -> Healthy, 0 / 0 Core online (not Not checked)
    empty_home = add_household(conn, name="Quiet Cabin", subnet="198.51.100.0/24")
    conn.execute("UPDATE households SET last_seen_at = ? WHERE id = ?", (iso(NOW), empty_home))
    cabin_html = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    cabin_card = next(
        text_of(c) for c in re.findall(r'<button[^>]*class="card home-card".*?</button>', cabin_html, re.S)
        if "Quiet Cabin" in c
    )
    assert "Healthy" in cabin_card and "0 / 0 Core online" in cabin_card and "Not checked" not in cabin_card

    # 11. Presence-only home with a passive phone seen on LAN -> viewer sees "1 Online now"
    phone_id = add_device(
        conn, empty_home, name="Family Phone", role_mode="passive",
        ip_address="198.51.100.40", check_type="none", check_target=None,
    )
    conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?", (iso(NOW), phone_id))
    cabin_viewer_html = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    cabin_viewer_card = next(
        text_of(c) for c in re.findall(r'<button[^>]*class="card home-card".*?</button>', cabin_viewer_html, re.S)
        if "Quiet Cabin" in c
    )
    assert "1 Online now" in cabin_viewer_card and "– Online now" not in cabin_viewer_card


def test_home_card_toggle_and_in_flight_brief_and_viewer_traffic_route(conn, calm, tmp_path):
    # Keyboard toggle keeps data-home stable and toggles selection on/off.
    toggled = click_ui(tmp_path, build(conn), f"""
const btn = {{ dataset: {{ action: "toggle-home", home: "{calm['home']}" }}, tagName: "BUTTON", closest(s) {{ return s === "[data-action]" ? this : null; }} }};
await press(btn);
const on = ui.home;
await press(btn);
const off = ui.home;
print({{ on, off }});
""")
    assert toggled == {"on": str(calm["home"]), "off": "all"}

    # Switching homes while a Guardian Brief is generating still saves the brief for its home.
    brief_kept = click_ui(tmp_path, build(conn), f"""
let resolveBrief;
globalThis.fetch = (url) => url.startsWith("/api/ui/guardian/brief")
  ? new Promise((resolve) => {{ resolveBrief = () => resolve({{ ok: true, json: async () => ({{ headline: "Saved brief", items: [], source: "rules", model_label: "Built-in rules", latency_ms: null, fell_back: false }}) }}); }})
  : Promise.resolve({{ ok: true, json: async () => STATE }});
const btn = {{ dataset: {{ action: "brief-refresh" }}, tagName: "BUTTON", closest(s) {{ return s === "[data-action]" ? this : null; }} }};
listeners.click({{ target: btn, preventDefault() {{}} }});
ui.home = "{calm['home']}";
render();
resolveBrief();
await settle();
await settle();
ui.home = "all";
render();
print({{ home: ui.guardian.home, headline: ui.guardian.brief && ui.guardian.brief.headline }});
""")
    assert brief_kept == {"home": "all", "headline": "Saved brief"}

    # Read-only viewer cold-booting /traffic resolves cleanly to overview with zero DNS.
    viewer_traffic = run_ui(tmp_path, build(conn, read_only=True), """
ui.data = null;
window.location.pathname = "/traffic";
readLocation();
ui.data = STATE;
render();
print({ tab: ui.tab, hasDns: /AdGuard|DNS/.test(elements["#main"].innerHTML + elements["#navTabs"].innerHTML) });
""")
    assert viewer_traffic == {"tab": "overview", "hasDns": False}


def test_waiting_device_on_home_opens_needs_review_for_owner_and_stays_read_only_for_viewer(
    conn, calm, tmp_path,
):  # fmt: skip
    harden(conn)
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname, "
        "first_seen_at, last_seen_at, state) VALUES (?, '192.0.2.70', '00:00:5e:00:53:70', "
        "'smart-plug', ?, ?, 'pending')",
        (calm["home"], iso(NOW), iso(NOW)),
    )
    owner_overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    viewer_overview = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    assert "[object Object]" not in owner_overview and "[object Object]" not in viewer_overview
    assert 'data-action="review-devices"' in owner_overview
    assert "Needs Review" not in viewer_overview and "review-devices" not in viewer_overview
    assert 'data-tab="security"' in viewer_overview
    # Pressing Review devices as owner switches to Devices -> Needs Review, clears any active
    # search, and shows the gate.
    clicked = click_ui(tmp_path, build(conn), """
ui.search = "Router";
elements["#searchInput"].value = "Router";
const btn = { dataset: { action: "review-devices" }, tagName: "BUTTON", closest(s) { return s === "[data-action]" ? this : null; } };
await press(btn);
print({ tab: ui.tab, status: ui.status, search: ui.search, box: elements["#searchInput"].value, hasGate: elements["#main"].innerHTML.includes("Unknown device gate") });
""")
    assert clicked == {"tab": "devices", "status": "review", "search": "", "box": "", "hasGate": True}


def test_needs_review_chip_click_and_global_search_reset(conn, fleet, tmp_path):  # noqa: F811
    out = click_ui(tmp_path, build(conn), """
setTab("devices");
const chip = { dataset: { action: "status-filter", status: "review" }, tagName: "BUTTON", closest(s) { return s === "[data-action]" ? this : null; } };
await press(chip);
const inReview = elements["#main"].innerHTML.includes("Unknown device gate");
elements["#searchInput"].on.input({ target: { value: "Router", focus() {} } });
print({ inReview, statusAfterSearch: ui.status, foundRouter: elements["#main"].innerHTML.includes("Router") });
""")
    assert out == {"inReview": True, "statusAfterSearch": "all", "foundRouter": True}


def test_home_cards_summarize_and_filter_each_home(conn, calm, tmp_path):
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert 'class="card home-card"' in overview
    assert "2 / 2 Core online" in text_of(overview)
    assert "0 To review" in text_of(overview)
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.0", latest_version="1.1"))  # fmt: skip
    overview2 = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "1 To review" in text_of(overview2)


@pytest.mark.parametrize("path", ["/", "/devices", "/firmware", "/security"])
def test_an_unknown_home_in_the_address_shows_every_home(conn, calm, tmp_path, path):
    """#39 review, finding 7: Back to ?home=99 crashed the page."""
    seen = run_ui(tmp_path, build(conn), f"""
const urls = [], asked = {{}};
window.history.replaceState = (state, title, url) => urls.push(url);
window.location.pathname = {json.dumps(path)};
for (const home of ["99", "0", "99999999999999999999", "{calm["home"]}", "0{calm["home"]}"]) {{
  window.location.search = `?home=${{home}}`;
  readLocation();
  render();
  asked[home] = [ui.home, elements["#pageTitle"].textContent !== "" && elements["#main"].innerHTML !== ""];
}}
print({{ asked, urls }});""")
    home = str(calm["home"])
    assert seen["asked"] == {"99": ["all", True], "0": ["all", True],
                             "99999999999999999999": ["all", True],
                             home: [home, True], f"0{home}": [home, True]}  # fmt: skip
    assert seen["urls"] == [path] * 3  # the address no longer names it


def test_the_score_breakdown_does_not_come_back(conn, calm, tmp_path):
    """#39 review, finding 12: closing it left its key behind, so the next redraw opened it."""
    shown = run_ui(tmp_path, build(conn), f"""
const open = (page) => /<details class="breakdown" data-keep="breakdown" open/.test(page);
const seen = [open(main("overview"))];
ui.open.add("breakdown");
seen.push(open(main("overview")));      // a refresh of the same page leaves it open
main("devices");
seen.push(open(main("overview")));      // another page and back
ui.open.add("breakdown");
ui.home = "{calm["home"]}";
seen.push(open(main("overview")));      // another home
print(seen);""")
    assert shown == [False, True, False, False]
    pressed = click_ui(tmp_path, build(conn), """
const menu = { dataset: { keep: "breakdown" }, open: true, contains: () => false, querySelector: () => ({ focus() {} }) };
document.querySelectorAll = (s) => (s.includes("details.breakdown[open]") && menu.open ? [menu] : []);
const state = () => [menu.open, ui.open.has("breakdown")];
render();
ui.open.add("breakdown");
const button = { dataset: { action: "case-filter" }, tagName: "BUTTON", closest(s) { return s === "[data-action]" ? this : null; } };
await press(button);                    // redraws the page before "toggle" could tell
const outside = state();
menu.open = true;
ui.open.add("breakdown");
document.activeElement = { tagName: "BODY", closest: () => null };
listeners.keydown({ key: "Escape" });
print([outside, state()]);""")
    assert pressed == [[False, False], [False, False]]


def test_the_search_key_waits_for_an_open_dialog_or_panel(conn, calm, tmp_path):
    assert click_ui(tmp_path, build(conn), f"""
let taken = 0;
const slash = () => {{ taken = 0; listeners.keydown({{ key: "/", preventDefault() {{ taken = 1; }} }}); return taken; }};
document.activeElement = {{ tagName: "BUTTON", closest: () => null }};
const seen = [slash()];
ui.modal = {{ kind: "device" }};
seen.push(slash());
ui.modal = null;
ui.drawer.id = {calm["lamp"]};
seen.push(slash());
print(seen);""") == [1, 0, 0]


def test_the_inbox_is_its_rows_and_nothing_after_them(conn, fleet, tmp_path):  # noqa: F811
    """A strip about colors once stood below them. The dot of a row says its own urgency instead,
    also to a screen reader."""
    overview = overview_of(tmp_path, conn)
    assert rows_of(overview) and "Color guide" not in text_of(inbox_of(overview))
    words = {"err": "Urgent", "warn": "Needs a look"}
    for row in rows_of(overview):
        if tone_of(row):
            assert f'role="img" aria-label="{words[tone_of(row)]}"' in row
    assert {tone_of(row) for row in rows_of(overview)} >= {"err", "warn"}
    after = rows_of(overview)[-1].split("Inspect</button>")[-1]  # the last button is the end
    assert "<div class" not in after and "<p" not in after


def test_a_security_advisory_is_an_amber_row(conn, calm, tmp_path):
    """#39 review, finding 10: only alerts were listed."""
    conn.execute("UPDATE devices SET security_level = 'warn', security_note = "
                 "'Old <b>admin</b> page' WHERE id = ?", (calm["lamp"],))  # fmt: skip
    harden(conn)
    for options in ({}, {"read_only": True}):
        overview = overview_of(tmp_path, conn, **options)
        [row] = rows_of(overview)
        assert titles(overview) == ["Hall Lamp has a security advisory"]
        assert tone_of(row) == "warn" and "Old &lt;b&gt;admin&lt;/b&gt; page" in row
        assert headline(overview) == "Everything essential is online"
        assert "1 security advisory" in context(overview)
        assert mood_of(overview) == "warn"
    said = run_ui(tmp_path, build(conn), with_note(conn) + 'print(main("overview"));')
    assert text_of(inbox_of(said)).count("has a security advisory") == 1  # nor again in the brief
    finding = findings(tmp_path, conn)[f"security:{calm['lamp']}"]
    assert (finding["issue_key"], finding["severity"]) == (f"security:{calm['lamp']}", "medium")
    case = services.open_or_get_case(conn, ActionCaseIn(**finding), NOW)
    [row] = rows_of(overview_of(tmp_path, conn))  # its case is on the row, not next to it
    assert f'data-action="case-show" data-id="{case["id"]}"' in row


@pytest.mark.parametrize("closed", ["resolved", "accepted"])
def test_a_closed_case_never_labels_a_live_alert(conn, calm, tmp_path, closed):
    """#39 review, finding 3: a router that was down right now was marked "Resolved"."""
    for minutes in (3, 2, 1):
        report(conn, calm["home"], results=[(calm["router"], "offline")],
               now=NOW - timedelta(minutes=minutes))  # fmt: skip
    conn.execute("UPDATE households SET last_seen_at = ?", (iso(NOW),))
    finding = findings(tmp_path, conn)[f"offline:{calm['router']}"]
    case = services.open_or_get_case(conn, ActionCaseIn(**finding), NOW)
    services.update_action_case(conn, case["id"], ActionCasePatch(status=closed), NOW)
    state = build(conn)
    [row] = rows_of(run_ui(tmp_path, state, 'print(main("overview"));'))
    assert text_of(row).startswith("Router is offline Earlier case")
    words = dict(state["vocab"]["case_statuses"])
    assert words[closed] not in text_of(row) and 'class="sig ok"' not in row
    assert f'data-action="case-show" data-id="{case["id"]}"' in row  # where Re-open is
    services.update_action_case(conn, case["id"], ActionCasePatch(status="open"), NOW)
    [row] = rows_of(overview_of(tmp_path, conn))
    assert words["open"] in text_of(row) and "Earlier case" not in row


def test_two_flagged_devices_have_a_case_each(conn, calm, tmp_path):
    """#39 review, finding 4: with the same guess for a name, the second opened the first's case."""
    ones = [flag(conn, calm["home"], ip) for ip in ("192.0.2.70", "192.0.2.71")]
    asked = findings(tmp_path, conn)
    assert {key: (f["issue_key"], f["discovered_id"], f["device_id"])
            for key, f in asked.items()} == {
        f"flagged:{one}": (f"flagged:{one}", one, None) for one in ones}  # fmt: skip
    assert "00:00:5e" not in json.dumps(asked)  # a case can be shown to a model: no MAC in it

    def on_row() -> dict[int, list[str]]:
        return {one: re.findall(r'data-action="case-show" data-id="(\d+)"', row)
                for row in rows_of(overview_of(tmp_path, conn)) for one in ones
                if f'data-row-key="flagged:{one}"' in row}  # fmt: skip

    first = services.open_or_get_case(conn, ActionCaseIn(**asked[f"flagged:{ones[0]}"]), NOW)
    assert on_row() == {ones[0]: [str(first["id"])], ones[1]: []}  # the other is still to do
    second = services.open_or_get_case(conn, ActionCaseIn(**asked[f"flagged:{ones[1]}"]), NOW)
    assert second["id"] != first["id"] and second["discovered_id"] == ones[1]
    assert on_row() == {ones[0]: [str(first["id"])], ones[1]: [str(second["id"])]}


def test_an_older_case_about_the_same_trouble_is_on_its_row(conn, calm, tmp_path):
    """#39 review, finding 5: cases have no ``kind``, so an older one never matched."""
    services.save_firmware(conn, calm["router"], FirmwareIn(
        tier="tracked", current_version="1.0", latest_version="1.2"))  # fmt: skip
    conn.execute("UPDATE devices SET service_hints = 'Telnet' WHERE id = ?", (calm["router"],))

    def case(device: str, key: str, title: str) -> int:
        return services.open_or_get_case(conn, ActionCaseIn(
            household_id=calm["home"], device_id=calm[device], title=title,
            issue_key=key), NOW)["id"]  # fmt: skip

    older = case("router", f"fw:{calm['router']}:1.1", "Update to 1.1")
    case("lamp", f"fw:{calm['lamp']}:1.1", "Another device's update")
    case("router", f"device:{calm['router']}", "Another trouble")
    case("router", f"brief:{calm['home']}-router-hums", "The Guardian's words")
    shown = run_ui(tmp_path, build(conn),
                   "print(Object.fromEntries(inboxRows().map((row) => [row.key, row.case ? row.case.id : null])));")  # fmt: skip
    assert shown[f"fw:{calm['router']}"] == older  # 1.1 then, 1.2 now: one update to do
    assert shown[f"telnet:{calm['router']}"] is None  # the same device, but not the same trouble
    assert sorted(key.split(":")[0] for key in shown) == ["case", "case", "case", "fw", "telnet"]
    # one being worked on goes before a closed one for this very version
    exact = case("router", f"fw:{calm['router']}:1.2", "Update to 1.2")
    services.update_action_case(conn, exact, ActionCasePatch(status="resolved"), NOW)
    row = run_ui(tmp_path, build(conn),
                 f"print(inboxRows().find((row) => row.key === 'fw:{calm['router']}').case.id);")  # fmt: skip
    assert row == older


def test_a_dns_case_matches_its_own_kind_of_finding(conn, calm, tmp_path):
    keys = ["dns:1:5:malware_blocked", "dns:1:d9:malware_blocked", "dns:1:fd00::5:malware_blocked",
            "dns:1:5:p2p_cloud", "telnet:5", "brief:1-x", None]  # fmt: skip
    assert run_ui(tmp_path, build(conn), f"print({json.dumps(keys)}.map(troubleOf));") == [
        *["dns:malware_blocked"] * 3, "dns:p2p_cloud", "telnet", "", ""]


def test_the_keyboard_goes_back_to_the_row_after_a_new_case(conn, calm, tmp_path):
    """#39 review, finding 8: the pressed Fix / Reply had become Open case, so nothing had the
    focus. The row keeps its key; without the row, the inbox takes it."""
    conn.execute("UPDATE devices SET service_hints = 'Telnet' WHERE id = ?", (calm["lamp"],))
    key = f"telnet:{calm['lamp']}"
    before = overview_of(tmp_path, conn)
    services.open_or_get_case(conn, ActionCaseIn(**findings(tmp_path, conn)[key]), NOW)
    after = overview_of(tmp_path, conn)
    for page, action in ((before, "case-inbox"), (after, "case-show")):
        [row] = rows_of(page)
        assert re.search(rf'data-row-key="{key}"><button[^>]*data-action="{action}"', row)
    assert run_ui(tmp_path, build(conn), f"""
globalThis.CSS = {{ escape: (text) => text }};
const focused = [], real = document.querySelector;
const back = (gone, connected = false) => {{
  document.querySelector = (s) => (s.startsWith("#main [data-action") ? null
    : s.startsWith("#main [data-row-key") ? (gone ? null : {{ focus() {{ focused.push(s); }} }})
      : s === "#inbox" ? {{ focus() {{ focused.push(s); }} }} : real(s));
  const row = {{ dataset: {{ rowKey: "{key}" }} }};
  openModal({{ kind: "device" }}, {{ isConnected: connected, dataset: {{ action: "case-inbox", key: "{key}" }}, focus() {{ focused.push("itself"); }},
    closest: (s) => ({{ "[data-row-key]": row, "#main": {{}}, "#inbox": {{}} }})[s] || null }});
  closeModal();
}};
back(false);
back(true);
back(false, true);
print(focused);""") == [f'#main [data-row-key="{key}"] button', "#inbox", "itself"]


def test_every_finding_stands_once_in_the_inbox(conn, fleet, tmp_path):  # noqa: F811
    overview = run_ui(tmp_path, build(conn), with_brief(conn) + 'print(main("overview"));')
    listed = titles(overview)
    assert len(listed) == len(set(listed))
    said = text_of(inbox_of(overview))
    assert len([title for title in listed if "NVR" in title and "offline" in title]) == 1
    assert len([title for title in listed if "to review" in title]) == 1  # one row for the gate
    assert len([title for title in listed if title.startswith("Firmware update for Switch")]) == 1
    # what the brief says about the same things is not said a second time
    notes = re.findall(r'<span class="guardian-title">(.*?)</span>', overview)
    for repeated in ("offline", "to review", "firmware update", "Camera AMC", "Fibre plan"):
        assert not [note for note in notes if repeated.lower() in note.lower()], (repeated, notes)
    assert said.count("NVR is offline") == 1  # its row; the brief's headline does not repeat it
    assert "guardian-headline" not in overview and not notes  # one line: nothing new to tell
    assert overview.count('id="guardianCard"') == 1 and "Guardian Brief" in said
    assert "Color guide" not in said and "most urgent first" not in said
    assert {"brief-refresh", "ask-open", "open-device", "tab", "case-inbox"} <= actions_in(
        inbox_of(overview))  # fmt: skip


def test_a_line_only_the_guardian_has_is_kept_with_its_button(conn, calm, tmp_path):
    own = {"headline": "One idea.", "source": "rules", "model_label": "Built-in rules",
           "latency_ms": None, "fell_back": False, "generated_at": iso(NOW),
           "items": [{"severity": "low", "title": "Give the <b>lamp</b> its own network",
                      "detail": "A smart lamp needs no way to your files.",
                      "household": "Main Home"}]}  # fmt: skip
    overview = run_ui(tmp_path, build(conn), f"""
Object.assign(ui.guardian, {{ home: "all", brief: {json.dumps(own)} }});
print(main("overview"));""")
    assert "Give the &lt;b&gt;lamp&lt;/b&gt; its own network" in overview
    assert '<p class="guardian-headline">One idea.</p>' in overview  # its own words stay
    assert "<b>lamp" not in overview and "case-brief" in actions_in(overview)
    assert "1 note" in text_of(inbox_of(overview))


def test_a_case_is_shown_on_the_row_it_is_about(conn, calm, tmp_path):
    device = calm["lamp"]
    conn.execute("UPDATE devices SET service_hints = 'Telnet' WHERE id = ?", (device,))
    before = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert [title for title in titles(before) if "Telnet" in title] == titles(before)
    assert len(titles(before)) == 1 and "case-inbox" in actions_in(before)
    case = services.open_or_get_case(conn, ActionCaseIn(
        household_id=calm["home"], device_id=device, kind="telnet_open",
        title="Telnet is open on Hall Lamp", issue_key=f"telnet:{device}"), NOW)  # fmt: skip
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=calm["home"], title="Label the patch panel"), NOW)  # fmt: skip
    after = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    rows = rows_of(after)
    assert len(rows) == 2  # the finding with its case, and the case about nothing else
    [telnet] = [row for row in rows if "Telnet" in row]
    assert f'data-action="case-show" data-id="{case["id"]}"' in telnet and "Open case" in telnet
    assert "case-inbox" not in actions_in(telnet)
    assert after.count(f'data-action="case-show" data-id="{case["id"]}"') == 1
    assert [row for row in rows if "Label the patch panel" in row]


def test_a_viewers_inbox_has_the_alerts_and_none_of_the_owners_tools(conn, fleet, tmp_path):  # noqa: F811
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=fleet["home"], title="Quieten the attic fan"), NOW)  # fmt: skip
    overview = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["overview"]
    assert [title for title in titles(overview) if "NVR" in title]
    assert "guardianCard" not in overview and "attic fan" not in overview
    assert not re.search("Guardian|Ask |Fix / Reply|DNS|AdGuard|lookups|Verify", text_of(overview))
    assert actions_in(overview) <= {"tab", "home", "toggle-home", "open-device", "toggle-open"}
    assert "Main Home" in text_of(overview) and "Online now" in text_of(overview)


def test_the_shield_score_opens_and_explains_each_point(conn, fleet, tmp_path):  # noqa: F811
    state = build(conn)
    overview = render_everything(tmp_path, state)["tabs"]["overview"]
    shield = state["summary"]["all"]["shield"]
    [pill] = re.findall(r'<details class="breakdown".*?</details>', overview, re.S)
    assert f"Shield {shield['score']}/100" in text_of(pill) and "<summary" in pill
    assert shield["deductions"]
    for lost in shield["deductions"]:
        assert f"−{lost['points']}" in text_of(pill) or f"-{lost['points']}" in text_of(pill)


def test_the_topology_strip_opens_each_device_and_the_full_map_is_one_press_away(
    conn, calm, tmp_path,
):  # fmt: skip
    for minutes in (3, 2, 1):
        report(conn, calm["home"], results=[(calm["router"], "online"), (calm["lamp"], "offline")],
               now=NOW - timedelta(minutes=minutes))  # fmt: skip
    state = build(conn)
    visual, compact = run_ui(tmp_path, state, """
const visual = main("overview");
ui.open.add("compact-map");
print([visual, main("overview")]);""")
    card = visual.split('class="card topo-card"')[1]
    opened = {int(d) for d in re.findall(r'data-action="open-device" data-id="(\d+)"', card)}
    assert opened == {calm["router"], calm["lamp"]}
    assert "dot ok" in card and "dot err" in card  # who is there, at a glance
    assert 'data-key="compact-map"' in card and "topo-grid" in card
    assert "topo-grid" not in compact.split('class="card topo-card"')[1]


# ------------------------------------------------------------------ Maintenance


def test_updates_houses_dns_firmware_renewals_safety_and_homes(conn, fleet, tmp_path):  # noqa: F811
    for options in ({}, {"read_only": True}):
        expected = [t for t in UPDATES if t != "traffic" or not options.get("read_only")]
        pages = render_everything(tmp_path, build(conn, **options))["tabs"]
        for tab, words in (("firmware", "Firmware"), ("renewals", "Fibre plan"),
                           ("security", "Safety checklist"), ("households", "Main Home")):  # fmt: skip
            page = pages[tab]
            assert words in text_of(page)
            links = re.findall(r'<a class="subtab( active)?" href="/(\w+)" data-action="tab" '
                               r'data-tab="(\w+)"', page)  # fmt: skip
            assert [name for _, name, _ in links] == [name for *_, name in links] == expected
            assert [name for active, name, _ in links if active] == [tab]
        for tab in ("overview", "devices"):
            assert 'class="subtab' not in pages[tab]


def test_the_old_names_open_maintenance_and_it_remembers_the_last_one(conn, calm, tmp_path):
    seen = run_ui(tmp_path, build(conn), """
const first = main("maintenance"), said = [ui.tab];
const same = { firmware: main("firmware") === first };
for (const tab of ["renewals", "households"]) {
  const page = main(tab);
  same[tab] = main("overview") !== page && main("maintenance") === page;
  said.push(ui.tab);
}
print({ same, said });""")
    assert seen == {"same": {"firmware": True, "renewals": True, "households": True},
                    "said": ["firmware", "renewals", "households"]}  # fmt: skip


@pytest.mark.parametrize(("path", "tab"), [("/firmware", "firmware"), ("/renewals", "renewals"),
                                           ("/households", "households"), ("/", "overview"),
                                           ("/devices", "devices"), ("/updates", "traffic")])  # fmt: skip
def test_saved_addresses_still_open_their_page(conn, calm, tmp_path, path, tab):
    assert run_ui(tmp_path, build(conn), f"""
window.location.pathname = {json.dumps(path)};
readLocation();
render();
print(ui.tab);""") == tab


def test_cold_boot_updates_lands_owner_on_dns_and_viewer_on_firmware(conn, calm, tmp_path):
    home = str(calm["home"])
    script = f"""
const replaced = [];
window.history.replaceState = (s, t, url) => {{
  replaced.push(url);
  const [p, q = ""] = url.split("?");
  window.location.pathname = p;
  window.location.search = q ? `?${{q}}` : "";
}};
ui.data = null;
window.location.pathname = "/updates";
window.location.search = "?home={home}";
readLocation();
const before = ui.tab;
ui.data = STATE;
render();
const after = ui.tab;
// Simulate clicking another sub-tab then pressing Back to the replaced URL.
main("renewals");
const [backPath, backSearch = ""] = (replaced[replaced.length - 1] || "").split("?");
window.location.pathname = backPath;
window.location.search = backSearch ? `?${{backSearch}}` : "";
readLocation();
render();
print({{ before, after, replaced, afterBack: ui.tab, homeAfterBack: ui.home, hasDns: /AdGuard|DNS/.test(elements["#main"].innerHTML + elements["#navTabs"].innerHTML) }});
"""
    owner = run_ui(tmp_path, build(conn), script)
    viewer = run_ui(tmp_path, build(conn, read_only=True), script)
    assert owner["before"] == "updates" and owner["after"] == "traffic"
    assert owner["replaced"] == [f"/traffic?home={home}"]
    assert owner["afterBack"] == "traffic" and owner["homeAfterBack"] == home
    assert viewer["before"] == "updates" and viewer["after"] == "firmware"
    assert viewer["replaced"] == [f"/firmware?home={home}"]
    assert viewer["afterBack"] == "firmware" and viewer["homeAfterBack"] == home
    assert viewer["hasDns"] is False


# ------------------------------------------------------------------ Devices


def test_devices_open_as_a_table_of_four_columns(conn, fleet, tmp_path):  # noqa: F811
    conn.execute("UPDATE devices SET ip_address = '192.0.2.5' WHERE id = ?", (fleet["tv"],))
    ingest(conn, fleet["home"], asker("192.0.2.5", 640, ("tv.example", 640, "normal")))
    owner = render_everything(tmp_path, build(conn))["tabs"]["devices"]
    viewer = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["devices"]
    heads = {who_: [text_of(cell) for cell in re.findall(r"<th[^>]*>(.*?)</th>", page)]
             for who_, page in (("owner", owner), ("viewer", viewer))}  # fmt: skip
    assert heads["owner"] == ["Device", "Home · IP", "Live Presence", "24h DNS · Uptime"]
    assert heads["viewer"] == ["Device", "Home · IP", "Live Presence", "24h Uptime"]
    for page in (owner, viewer):
        rows = re.findall(r'<tr data-action="open-device".*?</tr>', page, re.S)
        assert len(rows) == 5 and all(row.count("<td") == 4 for row in rows)
        assert all('data-hw="' in row and 'class="cell-name' in row for row in rows)
        assert "device-card" not in page
    assert "640 lookups" in text_of(owner)
    assert not re.search("DNS|lookups|AdGuard", text_of(viewer))
    assert [text_of(pill) for pill in re.findall(
        r'<button[^>]*data-action="status-filter"[^>]*>(.*?)</button>', owner)] == [
        "All 5", "Needs Review 3", "Live Online 2", "Offline 2", "Asleep / Unknown 1"]  # fmt: skip
    assert [text_of(pill) for pill in re.findall(
        r'<button[^>]*data-action="status-filter"[^>]*>(.*?)</button>', viewer)] == [
        "All 5", "Live Online 2", "Offline 2", "Asleep / Unknown 1"]  # fmt: skip
    # Clicking Needs Review inside Devices shows the discovered review queue directly.
    review_page = run_ui(tmp_path, build(conn), 'ui.status = "review"; print(main("devices"));')
    assert "Unknown device gate" in text_of(review_page) and "Dreame Robot Vacuum" in text_of(review_page)


def test_cards_are_one_press_away_and_the_choice_is_remembered(conn, calm, tmp_path):
    state = build(conn)
    script = 'print([ui.view, main("devices")]);'
    for stored, view in ((None, "table"), ({"hp-view": "table"}, "table"),
                         ({"hp-view": "cards"}, "cards"), ({"hp-view": "<b>"}, "table")):  # fmt: skip
        got, page = run_ui(tmp_path, state, script, stored)
        assert got == view
        assert ("<table" in page) is (view == "table")
        assert set(device_cards(page)) == ({"Router", "Hall Lamp"} if view == "cards" else set())
        pressed = re.findall(r'aria-pressed="(\w+)" data-action="view" data-view="(\w+)"', page)
        assert pressed == [("true" if name == view else "false", name) for name in ("table", "cards")]


# ------------------------------------------------------------------ the device panel


def test_the_panel_has_three_tabs_and_the_old_names_still_open(conn, fleet, tmp_path):  # noqa: F811
    pages = run_ui(tmp_path, build(conn), f"""
const out = {{}};
for (const tab of ["overview", "activity", "maint", "firmware", "renewals", "backups", "nonsense"]) out[tab] = drawer({fleet["router"]}, tab);
print(out);""")
    for tab, page in pages.items():
        assert re.findall(r'data-action="drawer-tab" data-tab="(\w+)"', page) == [
            "overview", "activity", "maint"], tab  # fmt: skip
        assert page.count('aria-selected="true"') == 1 and "close-drawer" in actions_in(page)
    assert [text_of(name) for name in re.findall(
        r'<button[^>]*data-action="drawer-tab"[^>]*>(.*?)</button>', pages["overview"])] == [
        "Health & Identity", "Live DNS & Activity", "Firmware & Warranty"]  # fmt: skip
    assert pages["firmware"] == pages["renewals"] == pages["backups"] == pages["maint"]
    assert pages["nonsense"] == pages["overview"]
    assert "Firmware" in pages["maint"] and "Warrant" in text_of(pages["maint"])
    assert 'data-form="upload"' in pages["maint"]  # receipts and backups live here
    assert {"edit-device", "check-now", "archive"} <= actions_in(pages["overview"])
    assert "copy-snapshot" in actions_in(pages["activity"])


def test_a_viewers_panel_shows_health_without_dns_or_controls(conn, fleet, tmp_path):  # noqa: F811
    conn.execute("UPDATE devices SET ip_address = '192.0.2.5' WHERE id = ?", (fleet["tv"],))
    ingest(conn, fleet["home"], asker("192.0.2.5", 640, ("tv.example", 640, "normal")))
    pages = render_everything(tmp_path, build(conn, read_only=True))["drawer"]
    assert len(pages) == 25
    for page in pages:
        assert not re.search("DNS|AdGuard|lookups|tv.example|snapshot", page)
        assert actions_in(page) <= {"drawer-tab", "close-drawer", "open-device", "tab"}
        assert "<form" not in page and "/attachments/" not in page
        assert page.count('data-action="drawer-tab"') == 3
    names = re.findall(r'<button[^>]*data-action="drawer-tab"[^>]*>(.*?)</button>', pages[0])
    assert [text_of(name) for name in names] == [
        "Health & Identity", "Activity", "Firmware & Warranty"]  # fmt: skip


# ------------------------------------------------------- rules that outlast any design


def test_a_viewer_gets_nothing_of_the_owners_on_any_page(conn, tmp_path):
    ids = populate(conn, tmp_path / "uploads")  # noqa: F811
    ingest(conn, ids["home"], asker("192.0.2.1", 75, ("cloud.example", 75, "normal")))
    services.open_or_get_case(conn, ActionCaseIn(
        household_id=ids["home"], title="Quieten the attic fan"), NOW)  # fmt: skip
    pages = render_everything(tmp_path, build(conn, read_only=True, llm_enabled=True))
    everything = "".join([pages["top"], *pages["tabs"].values(), *pages["drawer"]])
    assert not actions_in(everything) & WRITE_ACTIONS and "<form" not in everything
    # The one "DNS" left is the owner's checklist item about the router's own setting.
    assert not re.search("DNS|AdGuard|cloud.example|attic fan|Guardian|/attachments/| download",
                         everything.replace("Malware-blocking DNS (1.1.1.2)", ""))  # fmt: skip
    assert pages["tabs"]["traffic"] == pages["tabs"]["overview"]  # there is no such page


def test_names_from_the_network_are_shown_and_never_run(conn, calm, tmp_path):
    bad = '<img src=x onerror="go()">'
    conn.execute("UPDATE devices SET name = ?, vendor = ?, model = ?, security_level = 'err', "
                 "security_note = ?", (bad, bad, bad, bad))  # fmt: skip
    conn.execute("UPDATE households SET name = ?", (bad,))
    conn.execute("INSERT INTO discovered_devices (household_id, ip_address, mac_address, hostname,"
                 " vendor_hint, first_seen_at, last_seen_at, state) VALUES (?, '192.0.2.70', "
                 "'00:00:5e:00:53:70', ?, ?, ?, ?, 'pending')",
                 (calm["home"], bad, bad, iso(NOW), iso(NOW)))  # fmt: skip
    for options in ({}, {"read_only": True}):
        pages = render_everything(tmp_path, build(conn, **options))
        cards = run_ui(tmp_path, build(conn, **options),
                       'ui.view = "cards"; ui.open.add("full-map"); '
                       'print(main("devices") + main("overview"));')  # fmt: skip
        everything = "".join([pages["top"], *pages["tabs"].values(), *pages["drawer"], cards])
        assert "<img" not in everything and "&lt;img" in everything
        assert not re.search(r"<[^>]*\son\w+\s*=\s*[\"'][^>]*>", everything)


def test_drawn_pages_keep_the_strict_policy(conn, fleet, tmp_path):  # noqa: F811
    services.save_firmware(conn, fleet["switch"], FirmwareIn(
        tier="tracked", current_version="1.0", latest_version="1.1",
        release_url="https://vendor.example/notes"))  # fmt: skip
    pages = render_everything(tmp_path, build(conn, llm_enabled=True))
    everything = "".join([pages["top"], *pages["tabs"].values(), *pages["drawer"]])
    assert "style=" not in everything and "<style" not in everything
    assert "<script" not in everything and not re.search(r"<[^>]*\son\w+\s*=", everything)
    assert not EMOJI.search(everything) and "<img" not in everything
    assert not re.search(r'\bsrc\s*=|<link|<iframe|url\(', everything)
    # the one address elsewhere is the maker's own page, and it opens only when it is pressed
    for tag in re.findall(r'<[^>]*https?://[^>]*>', everything):
        assert tag.startswith("<a ") and "noopener" in tag or 'xmlns="' in tag, tag


def test_the_files_load_nothing_and_style_nothing_inline():
    icons = (STATIC / "hardware-icons.js").read_text() + (STATIC / "theme.js").read_text()
    for text in (SOURCE, icons, TEMPLATE):
        assert not re.search(r"""\sstyle\s*=\s*["'`$]""", text) and "<style" not in text
        assert ".style." not in text and "setProperty" not in text and "cssText" not in text
        assert not EMOJI.search(text)
    assert not INLINE_SCRIPT.search(TEMPLATE) and not INLINE_HANDLER.search(TEMPLATE)
    assert not re.search(r"https?:|//cdn|googleapis", TEMPLATE)
    assert not re.search(r"url\(|@import|@font-face|https?://", STYLES)
    assert not EMOJI.search(STYLES)
    assert SOURCE.count("innerHTML") == 1  # one door for markup, and it takes only html`...`


# ------------------------------------------------------------------ how it looks


def block(condition: str) -> str:
    """The rules inside ``@media (condition)``."""
    start = STYLES.index(f"@media ({condition}) {{")
    return STYLES[start:STYLES.index("\n}", start)]


def test_the_page_has_two_columns_and_becomes_one_on_a_small_screen():
    shell = re.search(r"\n\.shell \{(.*?)\}", STYLES, re.S).group(1)
    assert "grid-template-columns: 224px minmax(0, 1fr)" in shell
    rail_rules = re.search(r"\n\.rail \{(.*?)\}", STYLES, re.S).group(1)
    assert "position: sticky" in rail_rules
    tablet, phone = block("max-width: 900px"), block("max-width: 600px")
    assert "grid-template-columns: minmax(0, 1fr)" in tablet and "flex-direction: row" in tablet
    assert "rail-foot" not in STYLES and "overflow-x: auto" in tablet
    # the line that says whether the page is live stays in reach on every screen (finding 9)
    for rules in (tablet, phone, block("max-width: 720px"), block("max-width: 1100px")):
        hidden = ",".join(re.findall(r"([^{}]+)\{ display: none; \}", rules))
        assert not re.search(r"\.(rail|rail-brand|brand-text|rail-sub)\s*(,|$)", hidden), hidden
    assert "flex: 1 0 100%" in rule(".rail-nav", tablet)  # the places have a line of their own
    assert ".fleet-tbl tr { display: grid;" in phone  # no table to scroll sideways on a phone


def rule(selector: str, inside: str = STYLES) -> str:
    return "".join(re.findall(rf"(?:^|\n)\s*{re.escape(selector)} \{{(.*?)\}}", inside, re.S))


def test_the_top_bar_and_the_sub_tabs_never_cut_anything_off():
    """#39 review, finding 13, and #40: one row as long as it fits, and no button alone on a second
    one. Measured in a browser from 320 to 1440 px; these are the rules that hold it up."""
    desk = STYLES[:STYLES.index("@media (hover: hover) {")]
    bar = rule(".topbar", desk)
    assert "display: flex" in bar and "flex-wrap" not in bar
    homes = rule(".home-seg", desk)  # many homes scroll inside their own track
    assert "flex-shrink: 1" in homes and "min-width: 0" in homes
    narrow = block("max-width: 1100px")  # Ask AI gives up its words, not its name
    assert "clip-path: inset(50%)" in rule(".btn-ask span", narrow)
    assert "display: none" not in rule(".btn-ask span", narrow)
    both = rule(".home-seg, .subtabs")
    assert "max-width: 100%" in both and "overflow-x: auto" in both  # never wider than the page
    phone = block("max-width: 600px")
    for row in (".subtabs", ".home-seg"):
        assert "width: 100%" in rule(row, phone) and "flex-wrap: wrap" in rule(row, phone), row
    assert "flex-wrap: wrap" in rule(".topbar", phone)  # here the homes take their own line


def test_a_renewal_keeps_room_for_its_title(conn, fleet, tmp_path):  # noqa: F811
    page = render_everything(tmp_path, build(conn))["tabs"]["renewals"]
    assert page.count('class="group-row renewal-row"') == 3
    assert "flex-wrap: wrap" in rule(".renewal-row")
    phone = block("max-width: 600px")
    assert "flex-basis: 100%" in rule(".renewal-row > .gr-main", phone)
    assert "width: 100%" in rule(".renewal-row > .gr-actions", phone)


def test_the_panel_slides_over_460_pixels_or_the_whole_phone():
    panel = re.search(r"\n\.drawer \{(.*?)\}", STYLES, re.S).group(1)
    assert "460px" in panel and "position: fixed" in panel
    assert "max-width: 100vw" in block("max-width: 600px")


def test_light_and_dark_have_the_calm_colours():
    light = STYLES[STYLES.index(":root"):STYLES.index("}", STYLES.index(":root"))].lower()
    for token in ("--canvas: #ecece6", "--surface: #f7f7f2", "--border: #d5d5cc"):
        assert token in light, token
    assert "system-ui" in light or "-apple-system" in light
    assert "tabular-nums" in STYLES
    assert 'content="#ecece6"' in TEMPLATE  # the browser's own bar matches the page


def test_the_view_choice_is_written_where_it_is_read():
    """Pressing Cards must store what the next visit reads."""
    actions = app_js_between("  const ACTIONS = {", "  function storeFile(")
    assert 'writeStore("hp-view", ui.view)' in actions
    assert 'readStore("hp-view") === "cards"' in SOURCE


def test_security_badge_ignores_offline_devices(conn, tmp_path):
    """Neon review (r2 R2-2): an unrelated offline device never turns the Security badge red."""
    home = add_household(conn, name="Home", subnet="192.0.2.0/24")
    camera = add_device(conn, home, name="Camera", role_mode="always_on", check_target="192.0.2.20")
    for minutes in (2, 1, 0):  # three misses in a row marks an always-on device offline
        report(conn, home, results=[(camera, "offline")], now=NOW - timedelta(minutes=minutes))
    conn.execute(
        "INSERT INTO discovered_devices (household_id, ip_address, mac_address, state, "
        "deduced_action, first_seen_at, last_seen_at) VALUES (?, '192.0.2.30', '02:00:00:00:00:30', "
        "'pending', 'guest', ?, ?)",
        (home, iso(NOW), iso(NOW)),
    )
    state = build(conn)
    assert state["summary"]["all"]["offline"] == 1
    pages = render_everything(tmp_path, state)
    sec = re.search(r'<a[^>]*data-tab="security".*?</a>', pages["tabs"]["security"], re.S).group(0)
    assert 'class="nav-count warn"' in sec
    assert "offline" not in sec
    conn.execute(
        "UPDATE discovered_devices SET state = 'quarantined' WHERE ip_address = '192.0.2.30'",
    )
    pages_flagged = render_everything(tmp_path, build(conn))
    sec_flagged = re.search(
        r'<a[^>]*data-tab="security".*?</a>', pages_flagged["tabs"]["security"], re.S
    ).group(0)
    assert 'class="nav-count alert"' in sec_flagged
    conn.execute("UPDATE discovered_devices SET state = 'ignored'")
    add_device(conn, home, name="Lamp", role_mode="passive", check_type="none", check_target=None,
               security_level="err")
    pages_err = render_everything(tmp_path, build(conn))
    sec_err = re.search(
        r'<a[^>]*data-tab="security".*?</a>', pages_err["tabs"]["security"], re.S
    ).group(0)
    assert 'class="nav-count alert"' in sec_err


def test_passive_device_table_cell_omits_no_checks_yet(conn, tmp_path):
    """Neon review (r2 R2-1): passive devices show lookups cleanly or Passive; always-on with no
    check shows 'No check set', never 'Passive'."""
    home = add_household(conn, name="Home", subnet="192.0.2.0/24")
    add_device(conn, home, name="Smart TV", role_mode="passive", check_type="none",
               check_target=None, ip_address="192.0.2.50")
    add_device(conn, home, name="Air Purifier", role_mode="passive", check_type="none",
               check_target=None, ip_address="192.0.2.51")
    add_device(conn, home, name="Main Switch", role_mode="always_on", check_type="none",
               check_target=None, ip_address="192.0.2.52")
    ingest(conn, home, asker("192.0.2.50", 640, ("tv.example", 640, "normal")))
    owner = render_everything(tmp_path, build(conn))["tabs"]["devices"]
    rows = {
        re.search(r'class="cell-name[^"]*"[^>]*>([^<]+)</button>', row).group(1): text_of(row)
        for row in re.findall(r'<tr data-action="open-device".*?</tr>', owner, re.S)
    }
    assert "640 lookups" in rows["Smart TV"] and "No checks yet" not in rows["Smart TV"]
    assert "Passive" in rows["Air Purifier"] and "No checks yet" not in rows["Air Purifier"]
    assert "No check set" in rows["Main Switch"] and "Passive" not in rows["Main Switch"]
    viewer = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["devices"]
    assert not re.search("DNS|lookups|AdGuard", text_of(viewer))
    assert "No checks yet" not in text_of(viewer)
