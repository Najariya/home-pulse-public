"""The restrained Material 3 look after Gmail (#40): an open rail and a search pill straight on the
canvas, one white sheet beside them, outline icons that never stand in a coloured box, and no text
that says nothing new. The drawing runs the real app.js in node; all data is synthetic."""

from __future__ import annotations

import json
import re

import pytest

from home_pulse.db import iso

from .conftest import NOW
from .test_app import contrast
from .test_dashboard_pulse import build, card_for, fleet, gate, text_of  # noqa: F401
from .test_flagship_v3_ui import (  # noqa: F401
    SOURCE,
    STYLES,
    TEMPLATE,
    block,
    inbox_of,
    mood_of,
    rows_of,
    rule,
    tone_of,
    with_brief,
)
from .test_read_only import (  # noqa: F401  # the clients are fixtures
    OWNER,
    WRITE_ACTIONS,
    actions_in,
    data_dir,
    gated_client,
    ids,
    render_everything,
    ro_client,
    run_ui,
    who,
)

PLAIN_STYLES = re.sub(r"/\*.*?\*/", "", STYLES, flags=re.S)
BOXES = ("hero-mark", "pulse-tile", "ev-ico", "brand-mark")  # the tinted boxes of before
ICON_SLOTS = (".ic-box", ".hw-stage", ".deduce-icon")
XSS = "<img src=x onerror=alert(1)>"


def rules_for(name: str) -> list[tuple[str, str]]:
    """Every rule, in any media query, whose selector ends in this class, with or without more."""
    found = re.findall(r"([^{};]+)\{([^{}]*)\}", PLAIN_STYLES)
    ends = re.compile(rf"\.{re.escape(name)}(?:[.:][\w-]+(?:\([^)]*\))?)*\s*$")
    return [(one.strip(), body) for names, body in found for one in names.split(",")
            if ends.search(one)]  # fmt: skip


def pages_of(tmp_path, conn, **options) -> str:
    drawn = render_everything(tmp_path, build(conn, **options))
    return "".join([drawn["top"], *drawn["tabs"].values(), *drawn["drawer"]])


# ------------------------------------------------- no coloured or boxed icons


@pytest.mark.parametrize("name", [slot[1:] for slot in ICON_SLOTS])
def test_an_icon_slot_has_no_box_and_no_tint(name):
    rules = rules_for(name)
    assert rules
    for selector, body in rules:
        assert not re.search(r"background|box-shadow|border(?!-radius)", body), (selector, body)
        assert not re.search(r"--(ok|warn|err|accent)", body), (selector, body)
        assert not re.search(rf"\.{name}\.(ok|warn|err|info|muted|accent)", selector), selector
    assert "color: var(--ink-2)" in rule(".ic-box")


def test_the_tinted_boxes_are_gone(conn, fleet, tmp_path):  # noqa: F811
    drawn = pages_of(tmp_path, conn) + pages_of(tmp_path, conn, read_only=True)
    for box in BOXES:
        assert box not in STYLES + SOURCE + TEMPLATE + drawn, box
    slots = re.findall(r'class="(ic-box[^"]*)"', drawn)
    assert len(slots) > 10 and set(slots) == {"ic-box"}  # one plain slot, no tone on it


def test_every_icon_is_an_outline_in_the_colour_of_its_text():
    icons = SOURCE[SOURCE.index("const ICONS = {"):SOURCE.index("const icon = ")]
    drawings = re.findall(r"<svg[^>]*>", icons) + re.findall(r"<svg[^>]*>", TEMPLATE)
    assert len(drawings) > 30
    for svg in drawings:
        assert 'fill="none"' in svg and 'stroke="currentColor"' in svg, svg
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", icons)


def test_a_status_is_a_small_dot_and_never_a_fill(conn, fleet, tmp_path):  # noqa: F811
    assert "width: 7px; height: 7px" in rule(".dot")
    assert "width: 6px; height: 6px" in STYLES[STYLES.index(".sig:is(.ok, .warn, .err)::before"):][:260]
    for name in ("sig", "nav-count", "hero", "hero-pill", "kpi", "kpi-val", "guardian", "move-note",
                 "inbox-row", "group-row", "demo-banner", "topo-node", "tnode"):  # fmt: skip
        for selector, body in rules_for(name):
            fill = re.search(r"background:[^;]*--(ok|warn|err|accent)", body)
            assert not fill or "::" in selector, (selector, body)  # the dot itself is a ::before
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert mood_of(overview) == "err"  # the NVR is down
    assert {tone_of(row) for row in rows_of(overview)} <= {"err", "warn", ""}


# ------------------------------------------------- no filler

GONE = (
    "Color guide", "Dynamic Presence", "What it found is in the list", "What the colors mean</",
    "How your homes are doing right now", "New devices and safety checks",
    "DNS lookups in the last 24 hours", "Names only, never pages or content.</p>",
    "so nothing from there is counted", "The bars and names here cover", "No cases yet",
    "never straight in your device list",
)  # fmt: skip


def test_the_filler_is_gone(conn, fleet, tmp_path):  # noqa: F811
    for options in ({}, {"read_only": True}):
        drawn = pages_of(tmp_path, conn, **options)
        for words in GONE:
            assert words not in drawn + TEMPLATE + SOURCE, words
    for name in ("colorGuide", "colorKey", "PAGE_SUB", "pageSub", "trafficHead"):
        assert name not in SOURCE + TEMPLATE, name
    for name in ("rail-foot", "color-key", "inbox-hint", "view-note"):
        assert name not in STYLES + SOURCE + TEMPLATE, name


def test_the_guardian_is_one_line_until_it_knows_something_new(conn, fleet, tmp_path):  # noqa: F811
    told = run_ui(tmp_path, build(conn), with_brief(conn) + 'print(main("overview"));')
    [card] = re.findall(r'<div id="guardianCard".*?(?=<div class="(?:inbox-row|pill-group))', told, re.S)
    assert text_of(card) == "Guardian Brief Built-in rules just now Refresh Ask"
    assert {"brief-refresh", "ask-open"} == actions_in(card)
    own = {"headline": f"Look {XSS}", "source": "rules", "model_label": "Built-in rules",
           "latency_ms": None, "fell_back": False, "generated_at": build(conn)["now"],
           "items": [{"severity": "low", "title": "Move the lamp", "detail": XSS,
                      "household": "Main Home"}]}  # fmt: skip
    news = run_ui(tmp_path, build(conn), f"""
Object.assign(ui.guardian, {{ home: "all", brief: {json.dumps(own)} }});
print(main("overview"));""")
    assert "Move the lamp" in news and "guardian-headline" in news and "case-brief" in actions_in(news)
    assert "<img" not in news and news.count("&lt;img src=x onerror=alert(1)&gt;") == 2


def test_a_safety_check_is_one_line_with_the_rest_in_its_hint(conn, fleet, tmp_path):  # noqa: F811
    state = build(conn)
    for options, tag in (({}, "button"), ({"read_only": True}, "span")):
        security = render_everything(tmp_path, build(conn, **options))["tabs"]["security"]
        rows = re.findall(r'<div class="hardening-item">.*?</(?:button|span)></div>', security, re.S)
        assert len(rows) == len(state["hardening"]) == 6
        for check, row in zip(state["hardening"], rows, strict=True):
            assert re.search(r'<div class="gr-title" title="[^"]{20,}">', row)
            assert text_of(row).endswith(("Verified", "Not yet")) and "gr-sub" not in row
            assert len(text_of(row)) < 90 and f"<{tag}" in row
            assert text_of(row).startswith(text_of(check["label"].replace("&", "&amp;")))


# ------------------------------------------------- the shell and its colours


def tokens(theme: str) -> dict[str, str]:
    body = re.search(re.escape(theme) + r" \{(.*?)\n\}", PLAIN_STYLES, re.S).group(1)
    return {name: value.lower() for name, value in re.findall(r"--([\w-]+):\s*(#\w{6});", body)}


LIGHT = {"canvas": "#ecece6", "surface": "#f7f7f2", "surface-hover": "#efefe9", "border": "#d5d5cc",
         "ink": "#181818", "ink-2": "#3f3f3a", "search": "#e3e3dc", "nav-on": "#181818",
         "nav-on-ink": "#f7f7f2", "tonal": "#e4e4dc", "tonal-ink": "#181818"}  # fmt: skip
DARK = {"canvas": "#111214", "surface-hover": "#222529", "ink": "#eceeeb", "ink-2": "#c4c7c2",
        "search": "#23262b", "nav-on": "#eceeeb", "nav-on-ink": "#111214", "tonal": "#2a2e33",
        "tonal-ink": "#eceeeb"}  # fmt: skip


@pytest.mark.parametrize(("theme", "wanted"), [(":root", LIGHT), ("html.dark", DARK)])
def test_the_colours_are_those_of_gmail(theme, wanted):
    has = tokens(theme)
    assert {name: has[name] for name in wanted} == wanted
    for words, under in (("nav-on-ink", "nav-on"), ("tonal-ink", "tonal"), ("ink", "search"),
                         ("ink-2", "search"), ("ink", "neutral"), ("snack-ink", "snack")):  # fmt: skip
        assert contrast(has[words], has[under]) >= 4.5, (words, under)


def test_the_rail_is_open_on_the_canvas():
    assert "background: var(--canvas)" in rule("html, body")
    for selector, body in rules_for("rail"):
        assert not re.search(r"box-shadow|border(?!-radius)|--surface", body), (selector, body)
    assert "background" not in rule(".rail", STYLES[:STYLES.index("@media")])
    # on a small screen it is a bar the page scrolls under, in the colour of the canvas
    assert "background: var(--header-bg)" in rule(".rail", block("max-width: 900px"))
    assert "--header-bg: rgba(236, 236, 230," in STYLES and "--header-bg: rgba(17, 18, 20," in STYLES
    assert not re.search(r"background|border(?!-radius)|shadow", rule(".topbar") + rule(".rail-brand"))
    assert "font-size: var(--t-brand)" in rule(".brand-name") and "--t-brand: 20px" in STYLES
    for part in ("background: var(--nav-on)", "color: var(--nav-on-ink)"):
        assert part in rule(".nav-tab.active")
    assert "border-radius: 999px" in rule(".nav-tab") and "background" not in rule(".nav-count")


def test_the_page_is_one_white_sheet():
    sheet = rule(".workspace > .page")
    assert "background: var(--surface)" in sheet and "border-radius: 24px" in sheet
    assert "shadow" not in sheet and not re.search(r"border(?!-radius)", sheet)
    assert "border-top: 1px solid var(--border)" in rule(".workspace > .page > * + *")
    assert "background: none" in rule(".workspace > .page :is(.card, .group-panel, .tbl-wrap)")
    assert "tabular-nums" in rule(".kpi-sub") + rule(".cell-num") + rule(".tnum")


def test_search_is_a_pill_and_the_utilities_are_quiet():
    box = rule(".search-input")
    assert "background: var(--search)" in box and "border-radius: 28px" in box
    assert "background:" not in rule(".icon-btn") + rule(".btn-ask") + rule(".ro-badge")
    assert "background: var(--neutral)" in rule(".home-seg button.active, .view-seg button.active")


def test_add_device_stands_where_compose_does(gated_client, ro_client):  # noqa: F811
    owner, viewer = gated_client.get("/", headers=who(OWNER)).text, ro_client.get("/").text
    compose = rule(".btn-compose", STYLES[:STYLES.index("@media")])
    for part in ("background: var(--tonal)", "color: var(--tonal-ink)", "border-radius: 16px"):
        assert part in compose, part
    assert "box-shadow:" not in compose and "box-shadow" in rule(".btn-compose:hover")
    assert owner.index('class="rail-brand"') < owner.index('class="btn-compose"') \
        < owner.index('id="navTabs"') < owner.index('class="topbar"')  # fmt: skip
    assert owner.count('data-action="add-device"') == 1
    assert "btn-compose" not in viewer and "add-device" not in viewer and "Add device" not in viewer
    assert "btn-primary" not in owner + viewer  # nothing in the shell is filled


# ------------------------------------------------- the Security Gate


def outside(card: str) -> str:
    """What a row shows before its details are opened: all but what the fold holds."""
    return re.sub(r'<div class="gate-why">.*?</div>\s*</details>', "</details>", card, flags=re.S)


def test_a_waiting_device_is_one_line_and_its_reasons_are_folded(conn, fleet, tmp_path):  # noqa: F811
    security = render_everything(tmp_path, build(conn))["tabs"]["security"]
    card = card_for(security, "192.0.2.60")
    [fold] = re.findall(r'<details class="gate-fold"[^>]*>.*?</details>', card, re.S)
    assert re.match(r'<details class="gate-fold" data-keep="why-\d+"><summary>', fold)  # closed
    line = text_of(re.search(r"<summary>(.*?)</summary>", fold, re.S).group(1))
    assert re.fullmatch(r"192\.0\.2\.60 · Main Home · just now Details", line), line
    for words in ("Why: ", "High confidence", "first seen", "dreame_vacuum_r2228"):
        assert words in text_of(fold) and words not in text_of(outside(card)), words
    assert text_of(outside(card)).startswith("Dreame Robot Vacuum 192.0.2.60")
    assert not re.search(r"Why:|confidence|Maker:|Announces:|Services:", text_of(outside(gate(security))))


def test_every_action_of_the_gate_is_beside_the_line_not_inside_it(conn, fleet, tmp_path):  # noqa: F811
    security = render_everything(tmp_path, build(conn, llm_enabled=True, llm_label="Gemma 4"))["tabs"]["security"]
    waiting = [row for row in build(conn)["discovered"] if row["state"] == "pending"]
    assert len(waiting) == 3
    for row in waiting:
        card = outside(card_for(security, row["ip_address"]))
        buttons = re.findall(rf'data-action="([\w-]+)"(?: data-act="(\w+)")? data-id="{row["id"]}"', card)
        assert sorted(act for _, act in buttons if act) == ["guest", "ignore", "promote", "quarantine"]
        assert {action for action, _ in buttons} == {"discovered", "link-device", "deduce"}
        assert re.search(r">Link to existing…</button>", card) and ">More " in card
    assert "deduce-pending" in actions_in(gate(security))
    flagged_and_guest = {row["id"] for row in build(conn)["discovered"]} - {row["id"] for row in waiting}
    for one in flagged_and_guest:
        assert set(re.findall(rf'data-act="(\w+)" data-id="{one}"', security)) == {"promote", "ignore"}


def test_possible_matches_are_announced_on_the_line_and_picked_inside(conn, fleet, tmp_path):  # noqa: F811
    state = build(conn)
    row = next(x for x in state["discovered"] if x["ip_address"] == "192.0.2.62")
    row["candidate_matches"] = ["Air purifier", XSS]
    row["deduced_reason"] = XSS
    card = card_for(run_ui(tmp_path, state, 'print(main("security"));'), "192.0.2.62")
    assert "2 possible matches · Details" in text_of(outside(card))
    assert card.count('data-action="confirm-match"') == 2 and "confirm-match" not in outside(card)
    assert "<img" not in card and "&lt;img src=x" in card
    viewer = run_ui(tmp_path, state | {"read_only": True}, 'print(main("security"));')
    assert "possible match" not in viewer and "Details" in viewer
    assert not actions_in(viewer) & WRITE_ACTIONS and "<img" not in viewer


def test_open_details_stay_open_when_the_page_redraws(conn, fleet, tmp_path):  # noqa: F811
    state = build(conn)
    one = next(x["id"] for x in state["discovered"] if x["ip_address"] == "192.0.2.60")
    before, after = run_ui(tmp_path, state, f"""
const first = main("security");
ui.open.add("why-{one}");
print([first, main("security")]);""")
    assert f'data-keep="why-{one}">' in before and f'data-keep="why-{one}" open>' in after
    assert after.count('class="gate-fold"') == before.count('class="gate-fold"')
    assert len(re.findall(r'class="gate-fold" data-keep="why-\d+" open', after)) == 1


def test_a_stack_of_phones_folds_its_note_and_keeps_its_buttons(conn, fleet, tmp_path):  # noqa: F811
    for n in range(2):
        conn.execute(
            "INSERT INTO discovered_devices (household_id, ip_address, mac_address, first_seen_at, "
            "last_seen_at, state, deduced_label, deduced_category, deduced_action, deduced_source) "
            "VALUES (?, '192.0.2.80', ?, ?, ?, 'pending', 'Personal phone or tablet', 'other', "
            "'guest', 'heuristic')",
            (fleet["home"], f"02:00:00:00:00:8{n}", iso(NOW), iso(NOW)))  # fmt: skip
    security = run_ui(tmp_path, build(conn), 'print(main("security"));')
    card = re.search(r'<div class="stack-card">.*?(?=<div class="deduce-card)', security, re.S).group(0)
    assert "Usually family or visitors" in card and "2 rotated private addresses on" in card
    shown = text_of(outside(card))
    assert "Usually family" not in shown and "rotated" not in shown
    assert "Mark all 2 as guests" in shown and actions_in(outside(card)) == {"batch-guest", "toggle-open"}
