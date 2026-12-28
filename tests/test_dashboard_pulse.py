"""The Overview (its hero with four numbers, one headline and one button) and the deduction
cards in the Unknown Device Gate. The numbers are checked in Python; the drawing runs the real app.js
in node with a tiny fake DOM, like the read-only tests."""

from __future__ import annotations

import html
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from home_pulse import dashboard, oui, services
from home_pulse.db import iso
from home_pulse.models import FirmwareIn, LifecycleIn, ProbeNeighbour, ProbeReport, ProbeResult

from .conftest import NOW, add_device, add_household
from .test_app import app_js_between, run_node
from .test_read_only import actions_in, render_everything, run_ui

DREAME = "00:ae:f7:00:00:60"
CP_PLUS = "14:07:08:00:00:61"
UNKNOWN = "00:00:5e:00:53:62"
PHONE = "da:a1:19:00:00:63"


def report(conn, home, *, results=(), discovered=(), now=NOW):
    sent = ProbeReport(
        probe_version="test",
        results=[ProbeResult(device_id=d, status=s) for d, s in results],
        discovered=[ProbeNeighbour(ip_address=ip, mac_address=mac, hostname=name,
                                   service_hints=hints)
                    for ip, mac, name, hints in discovered],  # fmt: skip
    )
    household = conn.execute("SELECT * FROM households WHERE id = ?", (home,)).fetchone()
    services.ingest_report(conn, household, sent, now)


@pytest.fixture
def fleet(conn) -> dict:
    """One reporting home: four always-on devices (two up, one down, one never checked), a
    sleeping passive TV, firmware in every state, renewals near and far, and the gate holding
    a robot vacuum, a camera, a row from before v3, a guest phone and a flagged box."""
    home = add_household(conn, name="Main Home")
    router = add_device(conn, home, name="Router", category="router")
    switch = add_device(conn, home, name="Switch", category="switch", check_target="192.0.2.2")
    nvr = add_device(conn, home, name="NVR", category="nvr", check_target="192.0.2.3")
    add_device(conn, home, name="Porch Camera", category="camera", check_target="192.0.2.4")
    tv = add_device(conn, home, name="TV", category="tv", role_mode="passive",
                    check_target="192.0.2.5")  # fmt: skip
    for minutes in (2, 1):  # with the report below, three misses in a row: the NVR is down
        report(conn, home, results=[(nvr, "offline")], now=NOW - timedelta(minutes=minutes))
    report(conn, home, results=[(router, "online"), (switch, "online"), (nvr, "offline"),
                                (tv, "offline")],
           discovered=[("192.0.2.60", DREAME, "dreame_vacuum_r2228", None),
                       ("192.0.2.61", CP_PLUS, "front-gate", "RTSP")])  # fmt: skip
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", current_version="1.2.4",
                                                    latest_version="1.2.4"))  # fmt: skip
    services.verify_firmware(conn, router, NOW)
    services.save_firmware(conn, switch, FirmwareIn(tier="tracked", current_version="1.0",
                                                    latest_version="1.1"))  # fmt: skip
    services.save_firmware(conn, nvr, FirmwareIn(tier="checkin"))  # never verified: due
    services.save_firmware(conn, tv, FirmwareIn(tier="tracked", current_version="9.0"))  # unknown
    today = NOW.date()
    for title, days, cost in (("Fibre plan", 10, 1200.0), ("Camera AMC", -3, 300.0),
                              ("Router warranty", 200, 5000.0)):  # fmt: skip
        services.save_lifecycle(conn, LifecycleIn(
            household_id=home, item_type="renewal", title=title,
            expiry_date=today + timedelta(days=days), renewal_cost=cost,
        ), NOW)  # fmt: skip
    for ip, mac, state, label in (("192.0.2.62", UNKNOWN, "pending", None),
                                  ("192.0.2.63", PHONE, "guest", "Personal phone or tablet"),
                                  ("192.0.2.64", UNKNOWN.replace("62", "64"), "quarantined",
                                   "Unidentified network device")):  # fmt: skip
        conn.execute(
            "INSERT INTO discovered_devices (household_id, ip_address, mac_address, vendor_hint, "
            "first_seen_at, last_seen_at, state, deduced_label, deduced_category, "
            "deduced_action, deduced_confidence, deduced_reason, deduced_source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (home, ip, mac, oui.RANDOMISED_HINT if mac == PHONE else None,
             iso(NOW - timedelta(hours=2)), iso(NOW - timedelta(hours=2)), state, label,
             label and "other", label and "guest", label and "medium",
             label and "Synthetic reason.", label and "heuristic"),
        )  # fmt: skip
    return {"home": home, "router": router, "switch": switch, "nvr": nvr, "tv": tv}


def build(conn, **options) -> dict:
    return dashboard.build_state(conn, NOW, mode="live", version="t", **options)


# ------------------------------------------------------------- the numbers


def test_summary_carries_the_four_pulse_numbers(conn, fleet):
    summary = build(conn)["summary"]
    for scope in (summary["all"], summary["households"][str(fleet["home"])]):
        # always-on only; the sleeping passive TV is not an outage and the camera nobody has
        # checked yet is unknown, so it is left out of the percentage rather than counted down
        assert (scope["core_total"], scope["core_known"], scope["core_online"]) == (4, 3, 2)
        assert scope["core_uptime"] == 67
        # tracked with something to check against: up to date, update, due (the TV is unknown)
        assert (scope["firmware_tracked"], scope["firmware_current"]) == (3, 1)
        assert scope["firmware_pct"] == 33 and scope["firmware_unknown"] == 1
        assert scope["renewals_tracked"] == 3
        assert scope["renewals_due"] == 2 and scope["renewals_due_cost"] == {"INR": 1500.0}


def test_pulse_numbers_stay_unknown_when_there_is_nothing_to_measure(conn):
    summary = build(conn)["summary"]["all"]
    assert (summary["core_total"], summary["core_uptime"]) == (0, None)
    assert (summary["firmware_tracked"], summary["firmware_pct"]) == (0, None)
    assert summary["renewals_due_cost"] == {}
    assert (summary["renewals_tracked"], summary["firmware_unknown"]) == (0, 0)
    home = add_household(conn)
    add_device(conn, home)  # never checked: unknown is not 0 %
    assert build(conn)["summary"]["all"]["core_uptime"] is None


def test_every_deduction_says_whether_it_is_a_risk_or_a_chore(conn, fleet):
    groups = {d["key"]: d["group"] for d in build(conn)["summary"]["all"]["shield"]["deductions"]}
    assert groups["offline"] == groups["unknown_devices"] == groups["firmware_update"] == "risk"
    assert groups["hardening"] == groups["firmware_due"] == "setup"
    assert {rule[5] for rule in dashboard.SHIELD_RULES} == {"risk", "setup"}


def test_rows_from_before_v3_get_a_guess_in_the_state_without_writing(conn, fleet):
    shown = {x["ip_address"]: x for x in build(conn)["discovered"]}
    old = shown["192.0.2.62"]
    assert (old["deduced_label"], old["deduced_action"], old["deduced_source"]) == (
        "Unidentified network device", "quarantine", "heuristic")  # fmt: skip
    stored = conn.execute("SELECT deduced_source FROM discovered_devices "
                          "WHERE ip_address = '192.0.2.62'").fetchone()[0]  # fmt: skip
    assert stored is None  # building the page only reads
    assert shown["192.0.2.60"]["deduced_label"] == "Dreame Robot Vacuum"
    assert shown["192.0.2.61"]["service_hints"] == "RTSP"


def test_state_says_whether_the_model_is_on_only_for_an_admin(conn, fleet):
    assert build(conn)["llm_enabled"] is False and build(conn)["llm_label"] is None
    on = build(conn, llm_enabled=True, llm_label="Gemma 4")
    assert (on["llm_enabled"], on["llm_label"]) == (True, "Gemma 4")
    viewer = build(conn, llm_enabled=True, llm_label="Gemma 4", read_only=True)
    assert (viewer["llm_enabled"], viewer["llm_label"]) == (False, None)


# ------------------------------------------------------------ the Overview


def text_of(markup: str) -> str:
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", markup)).strip())


def hero_of(overview: str) -> str:
    return overview[overview.index('class="card hero"'):overview.index('id="inbox"')]


def kpi(overview: str, label: str) -> str:
    """The words on one of the four tiles of the hero."""
    tiles = re.findall(r'<button[^>]*class="kpi".*?</button>', hero_of(overview), re.S)
    assert len(tiles) == 4
    return next(text_of(tile) for tile in tiles if text_of(tile).startswith(label))


def test_overview_opens_with_calm_home_cards(conn, fleet, tmp_path):
    state = build(conn)
    overview = render_everything(tmp_path, state)["tabs"]["overview"]
    shield = state["summary"]["all"]["shield"]
    assert f"Shield {shield['score']}/100 · {shield['grade']}" in text_of(hero_of(overview))
    assert "2 / 4 Core online" in text_of(overview)
    assert "Not set up AdGuard DNS" in text_of(overview)
    assert 'class="card home-card"' in overview


def test_the_numbers_say_unknown_and_nothing_tracked_honestly(conn, tmp_path):
    home = add_household(conn)
    add_device(conn, home)
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    hero = text_of(hero_of(overview))
    assert "All up to date" not in hero and "₹" not in hero and "%" not in hero
    assert "protected" not in hero and "Everything essential" not in hero  # nothing was checked
    assert "– / 1 Core online" in text_of(overview)
    assert "Not checked" in text_of(overview)
    assert "Healthy" not in text_of(overview)


def test_the_counts_turn_green_only_when_something_was_checked(conn, tmp_path):
    home = add_household(conn)
    router = add_device(conn, home)
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", current_version="1.2",
                                                    latest_version="1.2"))  # fmt: skip
    services.verify_firmware(conn, router, NOW)
    services.save_lifecycle(conn, LifecycleIn(
        household_id=home, item_type="amc", title="UPS contract",
        expiry_date=NOW.date() + timedelta(days=200)), NOW)  # fmt: skip
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "0 To review" in text_of(overview)
    assert "Nothing needs you right now." in text_of(overview)


def test_pulse_brief_is_one_calm_sentence_and_one_button(conn, fleet, tmp_path):
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    match = re.search(r'<p class="brief">(.*?)</p>', overview, re.S)
    assert match, "no Pulse Brief"
    brief = text_of(match.group(1))
    assert len(re.findall(r"[.!?](?:\s|$)", brief)) == 1, brief
    headline = text_of(re.search(r"<h2>(.*?)</h2>", overview, re.S).group(1))
    assert "NVR" in headline  # the offline always-on device, by name
    assert len(re.findall(r'class="btn-primary brief-action"', overview)) == 1  # one top action
    action = re.search(r'<button[^>]*class="btn-primary brief-action"[^>]*>', overview).group(0)
    assert f'data-id="{fleet["nvr"]}"' in action and 'data-action="open-device"' in action


def test_overview_says_each_fact_once(conn, fleet, tmp_path):
    """The home switcher is in the top bar only and the probe line in the topology only, the
    score explains itself in a breakdown you open, and there is no how-to filler."""
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    assert "topo-home" not in actions_in(overview) and "topo-switch" not in overview
    assert 'class="probe-bar"' not in overview
    assert "Points off" not in overview and "Click any device" not in overview
    assert text_of(overview).count("Core Uptime") == 0
    for gone in ("pulse-strip", "hero-split", "defense-row", "Hardware fleet", "Firmware watch"):
        assert gone not in overview, gone  # the panels the three blocks replaced


def test_score_breakdown_lists_the_largest_deductions_first(conn, fleet, tmp_path):
    state = build(conn)
    overview = render_everything(tmp_path, state)["tabs"]["overview"]
    block = re.search(r'<details class="breakdown".*?</details>', overview, re.S).group(0)
    assert "Score breakdown" in text_of(block)
    risks, setup = block[block.index("Active risks"):].split("Setup &amp; hygiene")
    deductions = state["summary"]["all"]["shield"]["deductions"]
    for part, group in ((risks, "risk"), (setup, "setup")):
        points = [int(n) for n in re.findall(r"−(\d+)", part)]
        assert points == sorted(points, reverse=True)
        assert sorted(points) == sorted(d["points"] for d in deductions if d["group"] == group)
        assert all(d["label"] in text_of(part) for d in deductions if d["group"] == group)


def test_the_map_shows_whole_names_and_rounded_latencies(conn, fleet, tmp_path):
    conn.execute("UPDATE devices SET latency_ms = 47.963, parent_device_id = ? WHERE id = ?",
                 (fleet["router"], fleet["switch"]))  # fmt: skip
    conn.execute("UPDATE devices SET latency_ms = 0.42 WHERE id = ?", (fleet["router"],))
    conn.execute("UPDATE devices SET ip_address = '192.0.2.' || id")
    pages = render_everything(tmp_path, build(conn))
    strip = pages["tabs"]["overview"].split('class="card topo-card"')[1]
    assert "48 ms" in text_of(strip) and "<1 ms" in text_of(strip)
    full = run_ui(tmp_path, build(conn), 'ui.open.add("full-map"); print(main("overview"));')
    hero = full.split('class="card topo-card"')[1]
    assert "48 ms" in text_of(hero) and "<1 ms" in text_of(hero)
    everything = "".join([*pages["tabs"].values(), *pages["drawer"]])
    assert "47.963" not in everything and "0.42" not in everything
    assert "topo-tree" in hero  # visual link tree is shown directly
    assert "topo-node-name" in hero and "topo-node-ms" in hero


def test_pulse_brief_points_at_the_gate_when_nothing_is_down(conn, fleet, tmp_path):
    conn.execute("UPDATE devices SET status = 'online' WHERE id = ?", (fleet["nvr"],))
    overview = render_everything(tmp_path, build(conn))["tabs"]["overview"]
    action = re.search(r'<button[^>]*class="btn-primary brief-action"[^>]*>', overview).group(0)
    assert 'data-tab="security"' in action


def test_overview_explains_its_terms_in_hover_hints(conn, fleet, tmp_path):
    tabs = render_everything(tmp_path, build(conn))["tabs"]
    assert re.search(r'title="[^"]*Shield Score[^"]*"', tabs["overview"])
    assert re.search(r'title="[^"]*Randomised MAC[^"]*"', tabs["security"])
    assert "3 new devices to review" in text_of(tabs["overview"])  # one row for the whole gate
    assert text_of(tabs["overview"]).count("Dreame Robot Vacuum") == 1


# --------------------------------------------------------- the deduction cards


def gate(security: str) -> str:
    return security[security.index("Unknown device gate"):security.index("Network history")]


def card_for(security: str, ip: str) -> str:
    cards = re.split(r'(?=<div class="deduce-card)', gate(security))
    found = [c for c in cards if ip in c]
    assert len(found) == 1, ip
    return found[0]


def test_each_waiting_device_gets_a_deduction_card(conn, fleet, tmp_path):
    security = render_everything(tmp_path, build(conn))["tabs"]["security"]
    vacuum = card_for(security, "192.0.2.60")
    words = text_of(vacuum)
    assert 'data-hw="vacuum"' in vacuum
    assert "Dreame Robot Vacuum" in words and "High confidence" in words
    assert re.search(r'class="src-badge[^"]*"[^>]*>Auto<', vacuum)
    assert re.search(r"Why: \S", words)
    assert re.search(r'class="[^"]*mono[^"]*"', vacuum)
    for part in ("192.0.2.60", DREAME, "Dreame", "dreame_vacuum_r2228", "first seen"):
        assert part in words, part
    assert "Recommended" not in words
    rec = re.findall(r'<button[^>]*class="btn-rec[^"]*"[^>]*>[^<]*</button>', vacuum)
    assert len(rec) == 1 and rec[0].endswith(">Approve &amp; track</button>")
    assert 'data-act="promote"' in rec[0]
    shown, menu = vacuum.split('<details class="menu"')
    assert re.findall(r'class="btn-subtle[^"]*"[^>]*data-act="(\w+)"', shown) == ["quarantine"]
    assert set(re.findall(r'data-act="(\w+)"', menu)) == {"guest", "ignore"}  # under More
    assert 'class="sig muted"' in shown and 'class="sig ok"' not in shown  # confidence is calm
    camera = card_for(security, "192.0.2.61")
    assert 'data-hw="camera_dome"' in camera and "Services: RTSP" in text_of(camera)
    unknown = card_for(security, "192.0.2.62")
    assert "Unidentified network device" in text_of(unknown)
    assert "Low confidence" in text_of(unknown) and 'data-hw="generic"' in unknown
    assert re.search(r'class="btn-rec[^"]*"[^>]*data-act="quarantine"[^>]*>Flag<', unknown)
    assert unknown.count('data-act="quarantine"') == 1  # never the same button twice


def test_a_model_answer_shows_its_source(conn, fleet, tmp_path):
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4', deduced_label = "
                 "'CP Plus bullet camera' WHERE ip_address = '192.0.2.61'")  # fmt: skip
    security = render_everything(tmp_path, build(conn))["tabs"]["security"]
    camera = card_for(security, "192.0.2.61")
    assert re.search(r'class="src-badge[^"]*"[^>]*>Gemma<', camera)
    assert "CP Plus bullet camera" in text_of(camera)


def test_gemma_buttons_show_only_when_a_model_is_set_up(conn, fleet, tmp_path):
    off = gate(render_everything(tmp_path, build(conn))["tabs"]["security"])
    assert not {"deduce", "deduce-pending"} & actions_in(off)
    assert "Identify with Gemma 4" not in off
    on = gate(render_everything(tmp_path, build(conn, llm_enabled=True,
                                                 llm_label="Gemma 4"))["tabs"]["security"])  # fmt: skip
    assert "Identify with Gemma 4" in on and 'data-action="deduce-pending"' in on
    assert len(re.findall(r'data-action="deduce" data-id="\d+"', on)) == 3  # one per waiting row
    assert text_of(on).count("Re-analyze") == 3


def test_viewers_see_the_guess_but_no_controls(conn, fleet, tmp_path):
    viewer = build(conn, llm_enabled=True, llm_label="Gemma 4", read_only=True)
    security = gate(render_everything(tmp_path, viewer)["tabs"]["security"])
    assert "Dreame Robot Vacuum" in security and "Why:" in security
    assert "<button" not in security
    assert "Identify with Gemma 4" not in security and "Re-analyze" not in security


def test_guest_and_flagged_rows_use_the_deduced_label(conn, fleet, tmp_path):
    security = text_of(gate(render_everything(tmp_path, build(conn))["tabs"]["security"]))
    assert "Guest: Personal phone or tablet" in security
    assert "Flagged: Unidentified network device" in security


def test_gemma_button_rests_once_every_waiting_device_has_an_answer(conn, fleet, tmp_path):
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4', deduced_label = 'Box' "
                 "WHERE state = 'pending'")  # fmt: skip
    shown = gate(render_everything(tmp_path, build(conn, llm_enabled=True,
                                                   llm_label="Gemma 4"))["tabs"]["security"])  # fmt: skip
    button = re.search(r'<button[^>]*data-action="deduce-pending"', shown).group(0)
    assert 'class="btn-subtle"' in button and "all analyzed" in shown  # calm: nothing to press for
    assert "deduce" in actions_in(shown)  # one device can still be asked about again


def add_phone(conn, home: int, last: int, **fields) -> int:
    values = {"household_id": home, "ip_address": f"192.0.2.{last}",
              "mac_address": f"da:a1:19:00:01:{last:02x}", "vendor_hint": oui.RANDOMISED_HINT,
              "first_seen_at": iso(NOW), "last_seen_at": iso(NOW), "state": "pending",
              "deduced_label": "Personal phone or tablet", "deduced_category": "other",
              "deduced_action": "guest", "deduced_confidence": "high",
              "deduced_reason": "Synthetic reason.", "deduced_source": "heuristic",
              **fields}  # fmt: skip
    return conn.execute(
        f"INSERT INTO discovered_devices ({', '.join(values)}) "
        f"VALUES ({', '.join('?' for _ in values)})", tuple(values.values())).lastrowid


def test_private_phones_fold_into_one_stack_per_home(conn, fleet, tmp_path):
    other = add_household(conn, name="Second Home", subnet="198.51.100.0/24")
    ids = [add_phone(conn, fleet["home"], n) for n in (71, 72, 73)]
    lone = add_phone(conn, other, 81)
    laptop = add_phone(conn, fleet["home"], 74, hostname="work-laptop",
                       deduced_label="Laptop or computer", deduced_category="computer")
    doubtful = add_phone(conn, fleet["home"], 75, deduced_action="quarantine")
    state = build(conn)
    out = run_ui(tmp_path, state, f"""
const closed = main("security");
ui.open.add("stack-{fleet['home']}");
print({{ closed, open: main("security") }});
""")
    closed, opened = gate(out["closed"]), gate(out["open"])
    stacks = re.findall(r'<div class="stack-card.*?data-action="toggle-open"[^>]*>', closed, re.S)
    assert len(stacks) == 1  # one phone alone is just a card
    assert "3 phones or tablets (private Wi-Fi)" in text_of(closed)
    assert "Mark all 3 as guests" in text_of(closed) and 'data-hw="phone"' in stacks[0]
    batch = re.search(r'data-action="batch-guest" data-ids="([\d,]+)"', closed).group(1)
    assert sorted(int(n) for n in batch.split(",")) == sorted(ids)
    assert "192.0.2.71" in closed and "da:a1:19:00:01:47" not in closed  # folded: a summary
    assert 'aria-expanded="false"' in closed and 'aria-expanded="true"' in opened
    assert all(f'data-act="guest" data-id="{n}"' in opened for n in ids)
    for alone in (lone, laptop, doubtful):  # these keep their own card
        assert f'data-id="{alone}"' in closed


def test_a_viewer_can_open_a_stack_but_not_settle_it(conn, fleet, tmp_path):
    for n in (71, 72):
        add_phone(conn, fleet["home"], n)
    shown = gate(render_everything(tmp_path, build(conn, read_only=True))["tabs"]["security"])
    assert "2 phones or tablets (private Wi-Fi)" in text_of(shown)
    assert actions_in(shown) == {"toggle-open"} and "Mark all" not in shown


def test_history_lines_do_not_repeat_their_title(conn, fleet, tmp_path):
    security = render_everything(tmp_path, build(conn))["tabs"]["security"]
    history = security[security.index("Network history"):security.index("Attack surface")]
    rows = re.findall(r'<div class="gr-title wrap">(.*?)</div><div class="gr-sub">(.*?)</div>',
                      history, re.S)  # fmt: skip
    assert rows
    for title, sub in rows:
        assert "Main Home" in sub and not re.search(r"joined|Went offline|Flagged", text_of(sub))
        assert text_of(title)


@pytest.mark.parametrize(
    ("clues", "drawing"),
    [({"deduced_label": "Personal phone or tablet", "deduced_category": "other"}, "phone"),
     ({"mac_address": PHONE, "vendor_hint": oui.RANDOMISED_HINT}, "phone"),
     ({"deduced_label": "iPhone or iPad", "deduced_category": "other"}, "phone"),
     ({"deduced_label": "Laptop or computer", "deduced_category": "computer",
       "mac_address": PHONE}, "laptop"),
     ({"hostname": "Annas-MacBook-Air", "deduced_category": "computer"}, "laptop"),
     ({"deduced_label": "Apple Mac", "deduced_category": "computer",
       "service_hints": "AirPlay, NAS/Web"}, "mac_mini"),
     ({"deduced_label": "Network printer", "deduced_category": "other"}, "printer"),
     ({"service_hints": "NAS/Web, Printer", "deduced_category": "other"}, "printer"),
     ({"deduced_label": "Google Cast TV or speaker", "deduced_category": "tv",
       "service_hints": "Google Cast"}, "cast"),
     ({"deduced_label": "Amazon smart speaker", "deduced_category": "iot"}, "cast"),
     ({"deduced_label": "Samsung TV or streamer", "deduced_category": "tv"}, "tv"),
     ({"hostname": "zhimi-airpurifier-mb4", "deduced_category": "appliance"}, "air_purifier"),
     ({"deduced_label": "Water purifier", "deduced_category": "appliance"}, "generic"),
     ({"hostname": "dreame_vacuum_r2228", "deduced_category": "appliance"}, "vacuum"),
     ({"deduced_label": "TP-Link mesh Wi-Fi node", "deduced_category": "router"}, "mesh"),
     ({"deduced_label": "TP-Link router", "deduced_category": "router"}, "router"),
     ({"deduced_label": "Fibre modem (ONT)", "deduced_category": "modem_ont"}, "ont"),
     ({"deduced_label": "CP Plus camera", "deduced_category": "camera"}, "camera_dome"),
     ({"deduced_label": "CP Plus bullet camera", "deduced_category": "camera"}, "camera_bullet"),
     ({"deduced_label": "CP Plus NVR", "deduced_category": "nvr"}, "nvr"),
     ({"deduced_label": "Unidentified network device", "deduced_category": "other"}, "generic"),
     ({"hostname": "honest-tabletop", "deduced_category": "other"}, "generic"),
     ({}, "generic")],
)  # fmt: skip
def test_a_guess_gets_the_right_drawing(conn, tmp_path, clues, drawing):
    row = {"deduced_label": None, "deduced_category": None, "hostname": None,
           "vendor_hint": None, "service_hints": None, "mac_address": UNKNOWN, **clues}  # fmt: skip
    assert run_ui(tmp_path, build(conn) | {"row": row},
                  "print(discoveredIcon(STATE.row));") == drawing  # fmt: skip


STATIC = Path(__file__).parents[1] / "src/home_pulse/static"


def test_the_new_drawings_are_sculpted_and_follow_the_status_light(tmp_path):
    out = run_node(tmp_path, "globalThis.window = {};\n" + (STATIC / "hardware-icons.js").read_text() + """
const out = {};
for (const kind of ["phone", "printer", "cast", "air_purifier", "laptop", "nonsense"]) {
  out[kind] = ["online", "degraded", "offline", "unknown"].map((s) => window.HW_ICONS(kind, s, 40));
}
process.stdout.write(JSON.stringify(out));
""")
    generic = re.sub(r"-\d+", "", out.pop("nonsense")[0])
    for kind, (online, degraded, offline, unknown) in out.items():
        assert re.sub(r"-\d+", "", online) != generic, kind
        assert 'viewBox="0 0 64 64"' in online and "linearGradient" in online, kind
        for drawing, light in ((online, "#10B981"), (degraded, "#F59E0B"), (offline, "#EF4444"),
                               (unknown, "#94A3B8")):  # fmt: skip
            assert light in drawing, kind
        ids = re.findall(r'id="([^"]+)"', online + offline)
        assert len(ids) == len(set(ids)), kind  # gradients never clash on one page
        assert "style=" not in online and "http://www.w3.org/2000/svg" in online


# --------------------------------------------------------- top bar and devices


def test_latency_is_rounded_for_people(conn, tmp_path):
    out = run_ui(tmp_path, build(conn), "print([null, undefined, 0, 0.4, 1, 7.154, 47.963, 1234.5].map(fmtLatency));")
    assert out == ["", "", "<1 ms", "<1 ms", "1 ms", "7 ms", "48 ms", "1235 ms"]


def badge(top: str, tab: str) -> str:
    link = re.search(rf'<a[^>]*data-tab="{tab}".*?</a>', top, re.S).group(0)
    found = re.search(r'<span class="nav-count ?(\w*)"[^>]*>([^<]*)</span>', link)
    return (found.group(1), found.group(2)) if found else ("", "")


def test_security_badge_is_red_only_for_a_real_problem(conn, fleet, tmp_path):
    assert badge(render_everything(tmp_path, build(conn))["tabs"]["security"], "security")[0] == "alert"
    conn.execute("UPDATE devices SET status = 'online' WHERE id = ?", (fleet["nvr"],))
    assert badge(render_everything(tmp_path, build(conn))["tabs"]["security"], "security") == ("alert", "4")
    conn.execute("UPDATE discovered_devices SET state = 'ignored' WHERE state = 'quarantined'")
    assert badge(render_everything(tmp_path, build(conn))["tabs"]["security"], "security") == ("warn", "3")


def device_cards(page: str) -> dict[str, str]:
    cards = re.findall(r'<button[^>]*class="device-card.*?</button>', page, re.S)
    return {text_of(re.search(r'class="dc-name"[^>]*>(.*?)</span>', c, re.S).group(1)): c
            for c in cards}  # fmt: skip


def test_device_cards_keep_reachability_and_advisory_apart(conn, fleet, tmp_path):
    conn.execute("UPDATE devices SET security_level = 'warn', ip_address = '192.0.2.1', "
                 "vendor = 'Northwind', model = 'AX6000' WHERE id = ?", (fleet["router"],))  # fmt: skip
    second = add_household(conn, name="Second Home", subnet="198.51.100.0/24")
    add_device(conn, second, name="Far Router", check_target="198.51.100.1")
    page = run_ui(tmp_path, build(conn), 'ui.view = "cards"; print(main("devices"));')
    router = device_cards(page)["Router"]
    assert "Online" in text_of(router) and "Security advisory" in text_of(router)
    assert "192.0.2.1 · Northwind AX6000" in text_of(router)
    assert "dc-net" not in router and 'class="dot' not in router  # the light is in the drawing
    assert "Offline" in text_of(device_cards(page)["NVR"])
    heads = [text_of(h) for h in re.findall(r'<div class="home-head">(.*?)</div>', page, re.S)]
    assert len(heads) == 2 and heads[0].startswith("Main Home 5") and "Second Home 1" in heads[1]


def test_filter_pills_count_what_they_would_show(conn, fleet, tmp_path):
    page = run_ui(tmp_path, build(conn), """
const all = main("devices");
ui.cat = "networking";
print({ all, networking: main("devices") });
""")
    pills = lambda html_, kind: {  # noqa: E731
        name: int(count) for name, count in re.findall(
            rf'data-{kind}="(\w+)"[^>]*>[^<]*<span class="fpill-n[^"]*">(\d+)</span>', html_)}
    assert pills(page["all"], "cat") == {"all": 5, "networking": 2, "cameras": 2, "iot": 1,
                                         "computers": 0, "other": 0}  # fmt: skip
    assert pills(page["all"], "status") == {"all": 5, "review": 3, "online": 2, "offline": 2, "unknown": 1}
    assert pills(page["networking"], "status") == {"all": 2, "review": 3, "online": 2, "offline": 0,
                                                   "unknown": 0}  # fmt: skip


# ------------------------------------------------------------------ firmware


def test_firmware_tab_is_a_to_do_list(conn, fleet, tmp_path):
    conn.execute("UPDATE firmware_records SET current_version = '2021-03-03' WHERE device_id = ?",
                 (fleet["nvr"],))  # fmt: skip
    page = render_everything(tmp_path, build(conn))["tabs"]["firmware"]
    words = text_of(page)
    assert "1 update available · 1 to check · 1 unknown · 1 not set up" in words
    assert "Tier " not in words and "Version tracked" in words and "Check by hand" in words
    assert "2021-03-03 5 years old" in words
    assert re.search(r'class="sig warn">Check due<', page)  # amber, not a link colour
    order = re.findall(r'class="cell-name[^"]*"[^>]*>([^<]*)<', page)
    assert order == ["Switch", "NVR", "TV", "Router", "Porch Camera"]  # most urgent first
    heads = re.findall(r"<th[^>]*>([^<]*)</th>", page)
    assert "Latest known" in heads and "Owner verified" in heads


def test_firmware_tab_hides_columns_with_nothing_in_them(conn, tmp_path):
    home = add_household(conn)
    services.save_firmware(conn, add_device(conn, home), FirmwareIn(tier="checkin"))
    page = render_everything(tmp_path, build(conn))["tabs"]["firmware"]
    heads = re.findall(r"<th[^>]*>([^<]*)</th>", page)
    assert heads == ["Device", "Tracking", "Installed", "State", "Action"]
    row = re.search(r"<tbody>(.*?)</tbody>", page, re.S).group(1)
    assert row.count("<td") == len(heads)


def test_build_age_needs_a_real_date_two_years_back(conn, tmp_path):
    versions = ["2021-03-03", "V4.1 build 20190612", "1.0.9_2020.02.01", "2025-06-01", "15.1",
                "2021-13-40", "20210230", "4120210303", "2030-01-01", None]  # fmt: skip
    out = run_ui(tmp_path, build(conn) | {"versions": versions},
                 "print(STATE.versions.map(buildAge));")
    assert out == ["5 years old", "7 years old", "6 years old", "", "", "", "", "", "", ""]


# ------------------------------------------------------------------ renewals


def test_empty_renewals_invite_the_first_one(conn, tmp_path):
    home = add_household(conn)
    add_device(conn, home, name="Hall Router", category="router")
    state = build(conn)
    page = render_everything(tmp_path, state)["tabs"]["renewals"]
    assert "Nothing to renew yet" in page and "Add renewal" in page
    starters = re.findall(r'<button[^>]*data-action="add-renewal"[^>]*data-title="([^"]+)" '
                          r'data-type="(\w+)"', page)  # fmt: skip
    assert starters == [("Broadband plan", "renewal"), ("Camera AMC", "amc"),
                        ("Router warranty", "warranty")]  # fmt: skip
    out = run_ui(tmp_path, state, """
print([modal({ kind: "renewal", id: null, deviceId: null, preset: { title: "Camera AMC", item_type: "amc" } }),
       modal({ kind: "vault" })]);
""")
    assert 'name="title"' in out[0] and 'value="Camera AMC"' in out[0]
    assert re.search(r'<option value="amc" selected>', out[0])
    assert 'data-form="vault-upload"' in out[1] and "Hall Router" in out[1]
    assert re.search(r'<select name="device_id"', out[1]) and 'type="file"' in out[1]
    viewer = render_everything(tmp_path, build(conn, read_only=True))["tabs"]["renewals"]
    assert "Nothing to renew yet" in viewer and "<button" not in viewer


def test_vault_header_has_its_own_upload_button(conn, fleet, tmp_path):
    page = render_everything(tmp_path, build(conn))["tabs"]["renewals"]
    assert 'data-action="vault-upload"' in page and "Nothing to renew yet" not in page


# ---------------------------------------------------------- device inspector


def test_inspector_shows_this_devices_activity(conn, fleet, tmp_path):
    services.record_event(conn, fleet["home"], "offline", "NVR went <b>offline</b>.", iso(NOW),
                          device_id=fleet["nvr"])  # fmt: skip
    out = run_ui(tmp_path, build(conn), f"""
print([drawer({fleet['nvr']}, "activity"), drawer({fleet['tv']}, "activity")]);
""")
    assert out[0].count('data-action="drawer-tab"') == 3
    assert "NVR went &lt;b&gt;offline&lt;/b&gt;." in out[0]
    assert "No recorded events yet." in out[1]


def test_inspector_hours_explain_themselves(conn, fleet, tmp_path):
    for minutes, latency in ((10, 2.0), (70, 4.0), (130, 9.0)):
        conn.execute("INSERT INTO health_checks (device_id, status, latency_ms, checked_at) "
                     "VALUES (?, 'online', ?, ?)",
                     (fleet["router"], latency, iso(NOW - timedelta(minutes=minutes))))  # fmt: skip
    page = run_ui(tmp_path, build(conn), f'print(drawer({fleet["router"]}, "overview"));')
    tips = re.findall(r'<span class="ub-cell" title="([^"]*)"', page)
    assert len(tips) == 24
    assert tips[-1] == "10:30 to 11:30 IST · Answered · 2 ms"  # the last hour before 11:30 IST
    assert tips[0].endswith("No checks")
    assert "min 2 ms · avg 5 ms · max 9 ms" in text_of(page)


def test_inspector_edit_form_is_grouped_and_hides_checks_for_manual_gear(conn, fleet, tmp_path):
    manual = add_device(conn, fleet["home"], name="Fridge", role_mode="manual",
                        check_type="none", check_target=None)  # fmt: skip
    out = run_ui(tmp_path, build(conn), f"""
print([drawer({fleet['router']}, "overview", {{ edit: true }}), drawer({manual}, "overview", {{ edit: true }})]);
""")
    assert re.findall(r"<legend>(.*?)</legend>", out[0]) == [
        "Identity", "Network &amp; Check", "Security &amp; Notes"]  # fmt: skip
    group = r'<div class="form-grid2" data-when="checked"( hidden)?>'
    assert re.search(group, out[0]).group(1) is None
    assert re.search(group, out[1]).group(1) == " hidden"


def test_inspector_renewals_open_and_check_now_says_where_it_runs(conn, fleet, tmp_path):
    item = services.save_lifecycle(conn, LifecycleIn(
        household_id=fleet["home"], device_id=fleet["router"], item_type="warranty",
        title="Hall router warranty"), NOW)  # fmt: skip
    script = f'print([drawer({fleet["router"]}, "renewals"), drawer({fleet["router"]}, "overview")]);'
    renewals, overview = run_ui(tmp_path, build(conn), script)
    assert re.search(rf'<button[^>]*data-action="edit-renewal" data-id="{item}"', renewals)
    assert "remote LAN devices may time out" not in overview  # one home: nothing to warn about
    add_household(conn, name="Second Home", subnet="198.51.100.0/24")
    _, overview = run_ui(tmp_path, build(conn), script)
    assert "Checks from hub: remote LAN devices may time out" in text_of(overview)
    viewer, _ = run_ui(tmp_path, build(conn, read_only=True), script)
    assert "Hall router warranty" in viewer and "edit-renewal" not in viewer


# ------------------------------------------------------------ clicks (review r1 of PR #18)


def click_ui(tmp_path, state: dict, script: str):
    """Run ``script`` against the real app.js, click handling included. ``press`` sends a click
    through the page's own listener; like a browser it does nothing on a disabled button unless
    ``force`` is set. Time only moves with ``tick``, ``sent`` holds every change requested, and
    ``every30s`` is the page's own timer, which adds to ``loads`` when it fetches the state."""
    code = """
let now = 1_000_000;
Date.now = () => now;
let timers = [];
globalThis.setTimeout = (fn, wait = 0) => { const timer = { fn, at: now + wait }; timers.push(timer); return timer; };
globalThis.clearTimeout = (timer) => { timers = timers.filter((t) => t !== timer); };
let every30s;
globalThis.setInterval = (fn) => { every30s = fn; return 0; };
const tick = (ms) => {
  now += ms;
  const due = timers.filter((t) => t.at <= now);
  timers = timers.filter((t) => t.at > now);
  due.forEach((t) => t.fn());
};
const settle = () => new Promise((resolve) => setImmediate(resolve));
const elements = {};
const fake = (key) => elements[key] || (elements[key] = { innerHTML: "", hidden: false, textContent: "",
  on: {}, setAttribute() {}, addEventListener(name, fn) { this.on[name] = fn; }, focus() {}, select() {}, scrollIntoView() {},
  classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } } });
const listeners = {};
globalThis.window = { HW_ICONS: () => "<svg></svg>", localStorage: { getItem: () => null, setItem() {} },
  location: { pathname: "/", search: "" }, history: { pushState() {}, replaceState() {} }, scrollTo() {}, addEventListener() {} };
// Questions drawn into the page or a part of it; redrawing or emptying that part removes them.
const questions = [];
const openQuestion = () => questions.find((q) => !q.question.hidden && (!q.host || q.host.innerHTML === q.drawn)) || null;
globalThis.document = { querySelector: (s) => (s.includes(".confirm-ask:not([hidden])") ? openQuestion() : fake(s)),
  querySelectorAll: () => [], activeElement: null,
  addEventListener: (name, fn) => { listeners[name] = fn; },
  documentElement: { classList: { contains: () => false } } };
globalThis.requestAnimationFrame = (fn) => fn();
const sent = [];
let loads = 0;
let answer = async () => ({ ok: true, json: async () => ({ ok: true }) });
const BRIEF = { headline: "Calm", items: [], source: "rules", model_label: "Built-in rules", latency_ms: null, fell_back: false };
globalThis.fetch = async (url, options = {}) => {
  if (url.startsWith("/api/ui/guardian/brief")) return { ok: true, json: async () => BRIEF }; // not a reload of the page
  if ((options.method || "GET") === "GET") { loads += 1; return { ok: true, json: async () => STATE }; }
  sent.push(`${options.method} ${url}`);
  return answer();
};
""" + app_js_between("  class Safe {", "  const startDevice = readLocation();") + """
ui.data = STATE;
ui.loadedAt = Date.now();
const press = async (button, { force = false } = {}) => {
  if (button.disabled && !force) return;
  if (force) button.disabled = false;
  listeners.click({ target: button, preventDefault() {} });
  await settle();
};
// The buttons of a drawn "Delete" and its question, as objects the click listener can use.
const mount = (markup, host = null) => {
  const box = {}, question = { hidden: true };
  const buttons = [...markup.text.matchAll(/<button([^>]*)>([^<]*)/g)].map(([, attrs, text]) => {
    const button = { tagName: "BUTTON", hidden: false, disabled: /\\sdisabled(?=\\s|$)/.test(attrs), innerHTML: text,
      dataset: Object.fromEntries([...attrs.matchAll(/data-([a-z]+)="([^"]*)"/g)].map(([, key, value]) => [key, value])),
      focus() { document.activeElement = button; },
      closest: (selector) => ({ "[data-action]": button, ".confirm": box })[selector] || null };
    return button;
  });
  const [ask, yes, cancel] = buttons;
  box.querySelector = question.querySelector = (selector) => ({ ".confirm-ask": question, "[data-confirm]": yes,
    "[data-action=ask]": ask, "[data-action=ask-cancel]": cancel })[selector];
  questions.push({ question, host, drawn: host && host.innerHTML });
  return { ask, yes, cancel, question };
};
const drawerBody = () => elements["#drawerBody"].innerHTML;
const mountArchive = () => mount({ text: drawerBody().slice(drawerBody().indexOf('<span class="confirm">')) }, elements["#drawerBody"]);
const print = (value) => process.stdout.write(JSON.stringify(value));
(async () => {
""" + script + "\n})();\n"
    return run_node(tmp_path, f"const STATE = {json.dumps(state)};\n" + code)


CONFIRMED = {
    "delete-file": ("deleteFile({ id: 7 })", "DELETE /api/ui/attachments/7"),
    "token": ("confirmButton({ label: 'Rotate token', confirm: 'Confirm rotate',"
              " action: 'token', id: 3 })", "POST /api/ui/households/3/token"),
    "archive": ("confirmButton({ label: 'Archive', confirm: 'Confirm archive', action: 'archive',"
                " id: 5, extra: raw(' data-archived=\"1\"') })",
                "POST /api/ui/devices/5/archive"),
}  # fmt: skip


@pytest.mark.parametrize("action", CONFIRMED)
def test_a_double_click_never_confirms(conn, fleet, tmp_path, action):
    """The Confirm button can appear right under the pointer, so the second half of a double
    click used to delete the file. It now waits half a second, twice over: the button starts
    disabled, and a click that gets through anyway is ignored."""
    markup, request = CONFIRMED[action]
    out = click_ui(tmp_path, build(conn), f"""
const {{ ask, yes, question }} = mount({markup});
const start = [yes.dataset.action, yes.disabled, question.hidden];
await press(yes, {{ force: true }}); // never asked at all
yes.disabled = true;
await press(ask);
const asked = [yes.disabled, question.hidden];
await press(yes);                  // the second click of a double click
await press(yes, {{ force: true }}); // the same, had the button not been disabled
tick(499);
await press(yes, {{ force: true }});
const early = [...sent];
yes.disabled = true;               // as the page drew it, before the clock runs out
tick(1);
const ready = yes.disabled;
await press(yes);
print({{ start, asked, early, ready, sent }});
""")
    assert out["start"] == [action, True, True]
    assert out["asked"] == [True, False]  # the question shows, its button cannot be pressed yet
    assert out["early"] == []  # nothing was sent
    assert out["ready"] is False and out["sent"] == [request]  # a considered click still works


def test_each_question_runs_its_own_clock(conn, fleet, tmp_path):
    """Cancelling, asking again or asking about something else starts a fresh half second; an
    older timer must not open the new question early."""
    out = click_ui(tmp_path, build(conn), """
const a = mount(deleteFile({ id: 1 })), b = mount(deleteFile({ id: 2 }));
await press(a.ask);
tick(300);
await press(a.cancel);
const cancelled = [a.question.hidden, a.ask.hidden, document.activeElement === a.ask, timers.length];
await press(a.ask);
tick(200);                         // when the first timer would have gone off
const tooSoon = a.yes.disabled;
await press(b.ask);                // a different file: the first question folds away
const swapped = [a.question.hidden, a.ask.hidden, b.question.hidden, timers.length];
tick(500);
await press(a.yes, { force: true });
const stale = [...sent];
answer = async () => ({ ok: false, status: 500, json: async () => ({ error: "Disk is full" }) });
await press(b.yes);
const retry = b.yes.disabled;      // a failed delete can be tried again
await press(b.yes);
print({ cancelled, tooSoon, swapped, stale, retry, sent });
""")
    assert out["cancelled"] == [True, False, True, 0]  # folded, focus back, no timer left behind
    assert out["tooSoon"] is True
    assert out["swapped"] == [True, False, False, 1]
    assert out["stale"] == []
    assert out["retry"] is False and out["sent"] == ["DELETE /api/ui/attachments/2"] * 2


CLOSE_WITH_A_QUESTION_OPEN = {
    "close button": 'ACTIONS["close-drawer"]();',
    "archiving": """answer = async () => {
  STATE.devices = STATE.devices.filter((d) => d.id !== ROUTER); // as the server's next state has it
  return { ok: true, json: async () => ({ ok: true }) };
};
tick(500);
await press(archive.yes);""",
}


@pytest.mark.parametrize("how", CLOSE_WITH_A_QUESTION_OPEN)
def test_closing_the_panel_lets_the_page_refresh_again(conn, fleet, tmp_path, how):
    """The closed panel kept its open question in the page, so the page thought someone was
    still deciding and never refreshed itself again."""
    out = click_ui(tmp_path, build(conn), f"""
const ROUTER = {fleet["router"]};
openDrawer(ROUTER);
ACTIONS["edit-device"]();
const archive = mountArchive();
await press(archive.ask);
ui.drawer.edit = false;            // leave only the question to hold the refresh back
every30s();
await settle();
const deciding = [busy(), loads];
{CLOSE_WITH_A_QUESTION_OPEN[how]}
const closed = {{ drawer: ui.drawer.id, confirm: ui.confirm, body: drawerBody(), busy: busy() }};
const before = loads;
every30s();
await settle();
print({{ action: archive.yes.dataset.action, deciding, closed, refreshed: loads - before, sent }});
""")
    assert out["action"] == "archive"
    assert out["deciding"] == [True, 0]  # an open question does hold the refresh back
    assert out["closed"] == {"drawer": None, "confirm": None, "body": "", "busy": False}
    assert out["refreshed"] == 1
    archived = [f"POST /api/ui/devices/{fleet['router']}/archive"]
    assert out["sent"] == (archived if how == "archiving" else [])


def test_closing_the_panel_is_safe_whatever_else_is_open(conn, fleet, tmp_path):
    """No question open, one open elsewhere on the page, or one the page has since redrawn: the
    panel closes without an error, and opens again with its content."""
    out = click_ui(tmp_path, build(conn), f"""
closeDrawer();                     // nothing open at all
openDrawer({fleet["router"]});
closeDrawer();                     // no question asked
closeDrawer();
const plain = [ui.confirm, drawerBody(), busy()];
openDrawer({fleet["router"]});
const vault = mount(deleteFile({{ id: 1 }}));
await press(vault.ask);            // a question outside the panel
closeDrawer();
const outside = [ui.confirm, vault.question.hidden, vault.ask.hidden, timers.length, busy()];
const host = {{ innerHTML: "drawn" }};
const gone = mount(deleteFile({{ id: 2 }}), host);
await press(gone.ask);
host.innerHTML = "redrawn";        // its box is no longer in the page
closeDrawer();
const detached = [ui.confirm, timers.length, busy()];
openDrawer({fleet["router"]});
print({{ plain, outside, detached, reopened: drawerBody() }});
""")
    assert out["plain"] == [None, "", False]
    assert out["outside"] == [None, True, False, 0, False]  # folded back to its Delete button
    assert out["detached"] == [None, 0, False]
    assert "Router" in out["reopened"] and "check-now" in actions_in(out["reopened"])


EDIT_FORMS = {
    "edit": ("edit-device", 'data-form="device-edit"'),
    "fwEdit": ("fw-edit", 'data-form="firmware"'),
}


@pytest.mark.parametrize("form", EDIT_FORMS)
def test_check_now_never_throws_away_an_open_edit(conn, fleet, tmp_path, form):
    """Check now used to close the device or firmware form and drop whatever was typed in it."""
    toggle, drawn = EDIT_FORMS[form]
    add_household(conn, name="Second Home", subnet="198.51.100.0/24")
    out = click_ui(tmp_path, build(conn), f"""
const check = () => ({{ dataset: {{ action: "check-now", id: "{fleet["router"]}" }}, tagName: "BUTTON", disabled: false, closest() {{ return this; }} }});
const now_ = () => [ui.drawer.{form}, ui.drawer.tab, drawerBody()];
openDrawer({fleet["router"]});
const viewing = drawerBody();
ACTIONS["{toggle}"]();
const editing = drawerBody();
const tab = ui.drawer.tab;
elements["#drawerBody"].innerHTML = "HALF-TYPED EDIT"; // any redraw would replace this
await press(check());
const kept = [now_(), [...sent]];
ui.drawer.{form} = false;          // no form open: start a check, then open the form meanwhile
let finish;
answer = () => new Promise((resolve) => {{ finish = () => resolve({{ ok: true, json: async () => ({{ ok: true }}) }}); }});
await press(check());
const started = [...sent];
ACTIONS["{toggle}"]();
const reopened = ui.drawer.tab;
elements["#drawerBody"].innerHTML = "HALF-TYPED EDIT";
if (finish) finish();
await settle();
print({{ viewing, editing, tab, kept, started, reopened, late: now_() }});
""")
    note = "remote LAN devices may time out"
    assert "check-now" in actions_in(out["viewing"]) and note in out["viewing"]
    assert drawn in out["editing"]
    assert "check-now" not in actions_in(out["editing"]) and note not in out["editing"]
    assert out["kept"] == [[True, out["tab"], "HALF-TYPED EDIT"], []]  # a stray click: nothing
    assert out["started"] == [f"POST /api/ui/devices/{fleet['router']}/check-now"]
    assert out["late"] == [True, out["reopened"], "HALF-TYPED EDIT"]  # nor a late answer
