"""The automatic identification queue (#22): which waiting devices it asks about, how it backs
off, that it never wipes a guess, and that it starts, stops and stays off when it should. No
test here talks to a real model."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from home_pulse import app as app_module
from home_pulse import dashboard, db, device_deduce, services
from home_pulse.app import Settings, create_app
from home_pulse.db import iso
from home_pulse.models import ProbeNeighbour, ProbeReport

from .conftest import NOW, add_household

UI = {"X-Requested-With": "home-pulse"}
VACUUM = "00:ae:f7:00:00:70"
ANSWER = {"label": "Dreame L10s robot vacuum", "category": "appliance", "action": "promote",
          "confidence": "high", "reason": "Dreame makes robot vacuums.",
          "source": "llm"}  # fmt: skip


def sight(conn, home, *, now=NOW, ip="192.0.2.70", mac=VACUUM, hostname="dreame_vacuum", **said):
    """The site probe sees one device."""
    household = services.get_row(conn, "households", home)
    services.ingest_report(conn, household, ProbeReport(probe_version="test", discovered=[
        ProbeNeighbour(ip_address=ip, mac_address=mac, hostname=hostname, **said)]), now)  # fmt: skip
    conn.commit()


def waiting(conn, row_id=1) -> dict:
    return dict(services.get_row(conn, "discovered_devices", row_id))


def queued(conn, now=NOW, limit=3) -> list[int]:
    return [row["id"] for row in services.deduce_queue(conn, now, limit)]


@pytest.fixture
def home(conn) -> int:
    return add_household(conn)


# -------------------------------------------------------------------- the fingerprint


def test_the_hash_follows_the_clues_the_model_would_get(conn, home):
    sight(conn, home, mdns_hints="AirPlay")
    row = waiting(conn)
    known = device_deduce.evidence_hash(row)
    assert known == device_deduce.evidence_hash(dict(row)) and len(known) == 32
    same = row | {"last_seen_at": "later", "ip_address": "192.0.2.99", "deduced_label": "x"}
    assert device_deduce.evidence_hash(same) == known  # not a clue
    for change in ({"hostname": "other"}, {"vendor_hint": "other"}, {"service_hints": "SSH"},
                   {"mdns_hints": "AirPlay · Mac14,2"}, {"mac_address": "00:00:5e:00:53:01"}):
        assert device_deduce.evidence_hash(row | change) != known, change
    # only the maker part of the MAC is a clue, and a private address has none
    assert device_deduce.evidence_hash(row | {"mac_address": VACUUM[:-2] + "99"}) == known
    private = [row | {"mac_address": mac} for mac in ("da:a1:19:00:00:01", "da:a1:20:00:00:02")]
    assert len({device_deduce.evidence_hash(r) for r in private}) == 1
    assert "dreame" not in known and VACUUM not in known


# --------------------------------------------------------------------------- the queue


def test_a_new_device_is_queued_until_the_model_answers(conn, home):
    sight(conn, home)
    assert queued(conn) == [1]
    row = waiting(conn)
    assert services.save_deduction(conn, 1, ANSWER, NOW, expected=row) is True
    after = waiting(conn)
    assert after["deduced_evidence_hash"] == device_deduce.evidence_hash(row)
    assert (after["deduce_failures"], after["deduce_retry_after"]) == (0, None)
    assert queued(conn, NOW + timedelta(days=30)) == []  # same evidence: never asked again
    sight(conn, home, now=NOW + timedelta(minutes=5))  # seen again, nothing new
    assert queued(conn, NOW + timedelta(days=30)) == []


def test_new_evidence_puts_it_back_in_the_queue(conn, home):
    sight(conn, home)
    services.save_deduction(conn, 1, ANSWER, NOW, expected=waiting(conn))
    sight(conn, home, now=NOW + timedelta(minutes=5), mdns_hints="AirPlay · Speaker")
    assert queued(conn) == [1]
    # also when the guess itself is still the model's: the hash alone decides
    conn.execute("UPDATE discovered_devices SET deduced_source = 'llm'")
    assert queued(conn) == [1]


def test_an_answer_from_before_the_queue_existed_is_checked_once(conn, home):
    sight(conn, home)
    conn.execute("UPDATE discovered_devices SET deduced_source = 'gemma4'")  # as v5 left it
    assert queued(conn) == [1]
    services.save_deduction(conn, 1, ANSWER, NOW, expected=waiting(conn))
    assert queued(conn) == []


def test_a_built_in_guess_does_not_settle_it(conn, home):
    sight(conn, home)
    guess = services.guess_for(VACUUM, waiting(conn))
    services.save_deduction(conn, 1, guess, NOW, expected=waiting(conn))
    assert waiting(conn)["deduced_evidence_hash"] is None and queued(conn) == [1]


def test_only_waiting_devices_a_few_at_a_time_calm_ones_first(conn, home):
    for n in range(1, 7):
        sight(conn, home, ip=f"192.0.2.{n}", mac=f"00:ae:f7:00:00:0{n}",
              now=NOW + timedelta(minutes=n))  # fmt: skip
    for row_id, state in ((1, "guest"), (2, "ignored"), (3, "quarantined")):
        conn.execute("UPDATE discovered_devices SET state = ? WHERE id = ?", (state, row_id))
    assert queued(conn, limit=10) == [6, 5, 4]  # most recently seen first
    conn.execute("UPDATE discovered_devices SET deduce_failures = 2 WHERE id = 6")
    assert queued(conn, limit=2) == [5, 4]


def test_failures_back_off_longer_each_time_and_never_wipe_the_guess(conn, home):
    sight(conn, home)
    services.save_deduction(conn, 1, ANSWER, NOW, expected=waiting(conn))
    conn.execute("UPDATE discovered_devices SET mdns_hints = 'AirPlay'")  # something new
    before = waiting(conn)
    now = NOW
    for failures, minutes in enumerate((2, 10, 30, 120, 360, 360, 360), start=1):
        assert queued(conn, now) == [1]
        services.note_deduce_failure(conn, 1, now)
        row = waiting(conn)
        assert row["deduce_failures"] == failures
        assert row["deduce_retry_after"] == iso(now + timedelta(minutes=minutes))
        assert {k: v for k, v in row.items() if k.startswith("deduced_")} == {
            k: v for k, v in before.items() if k.startswith("deduced_")}  # fmt: skip
        assert queued(conn, now + timedelta(minutes=minutes, seconds=-1)) == []
        now += timedelta(minutes=minutes)
    assert services.save_deduction(conn, 1, ANSWER, now, expected=waiting(conn)) is True
    row = waiting(conn)
    assert (row["deduce_failures"], row["deduce_retry_after"]) == (0, None)


def test_new_evidence_does_not_cut_a_rest_short(conn, home):
    sight(conn, home)
    services.note_deduce_failure(conn, 1, NOW)
    sight(conn, home, now=NOW + timedelta(seconds=30), mdns_hints="AirPlay")
    assert queued(conn, NOW + timedelta(seconds=30)) == []  # a sleeping server still sleeps
    assert queued(conn, NOW + timedelta(minutes=2)) == [1]


def test_another_server_gets_a_fresh_start(conn, home):
    sight(conn, home)
    for _ in range(4):
        services.note_deduce_failure(conn, 1, NOW)
    services.forget_deduce_failures(conn)
    assert waiting(conn)["deduce_failures"] == 0 and queued(conn) == [1]


def test_the_queues_bookkeeping_stays_out_of_the_page(conn, home):
    sight(conn, home)
    services.note_deduce_failure(conn, 1, NOW)
    for read_only in (False, True):
        state = dashboard.build_state(conn, NOW, mode="live", version="t", read_only=read_only)
        assert not {"deduced_evidence_hash", "deduce_retry_after", "deduce_failures"} & set(
            state["discovered"][0])  # fmt: skip


# -------------------------------------------------------------- the background task


class Model:
    """Stands in for the active server. ``answer`` None means it is down."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.answer: dict | None = ANSWER
        self.block: threading.Event | None = None

    def __call__(self, **question):
        self.calls.append(question)
        if self.block:
            self.block.wait(10)
        return self.answer


@pytest.fixture
def model(monkeypatch) -> Model:
    fake = Model()
    monkeypatch.setattr(device_deduce, "deduce_with_llm", fake)
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_SECONDS", 0.02)
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_MAX_SECONDS", 0.04)
    for name in ("HOME_PULSE_LLM_KEY", "OMLX_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    return fake


def settings_with(tmp_path, devices=1, **options) -> Settings:
    settings = Settings(data_dir=tmp_path / "var", llm_url="http://127.0.0.1:8000/v1", **options)
    conn = db.open_db(settings.db_path)
    home = add_household(conn)
    for n in range(1, devices + 1):
        sight(conn, home, ip=f"192.0.2.{n}", mac=f"00:ae:f7:00:00:0{n}")
    conn.close()
    return settings


def rows(settings) -> list[dict]:
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM discovered_devices ORDER BY id")]
    finally:
        conn.close()


def until(condition, seconds=5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def running(settings) -> TestClient:
    return TestClient(create_app(settings, clock=lambda: NOW))


def test_waiting_devices_are_identified_without_a_click_and_only_once(tmp_path, model):
    settings = settings_with(tmp_path, devices=5)
    with running(settings):
        assert until(lambda: all(r["deduced_source"] == "llm" for r in rows(settings)))
        time.sleep(0.15)  # several more rounds: nothing is asked twice
    assert len(model.calls) == 5
    assert all(r["deduced_label"] == ANSWER["label"] and r["deduced_evidence_hash"]
               for r in rows(settings))  # fmt: skip


def test_a_server_that_is_down_is_asked_once_and_left_alone(tmp_path, model):
    settings = settings_with(tmp_path)
    before = rows(settings)[0]
    model.answer = None
    with running(settings):
        assert until(lambda: rows(settings)[0]["deduce_failures"] == 1)
        time.sleep(0.15)
    row = rows(settings)[0]
    assert len(model.calls) == 1  # the clock stands still, so the 2 minutes never pass
    assert row["deduce_retry_after"] == iso(NOW + timedelta(minutes=2))
    assert row["deduced_label"] == before["deduced_label"] and row["deduced_source"] == "heuristic"


def test_one_failure_ends_the_round(tmp_path, model, monkeypatch):
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_MAX_SECONDS", 60.0)
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_SECONDS", 0.3)
    settings = settings_with(tmp_path, devices=3)
    model.answer = None
    with running(settings):
        assert until(lambda: model.calls)
        time.sleep(0.1)
    assert len(model.calls) == 1  # not three timeouts in a row against a sleeping machine
    assert sum(r["deduce_failures"] for r in rows(settings)) == 1


def test_a_click_still_asks_at_once_and_clears_the_rest(tmp_path, model, monkeypatch):
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_SECONDS", 60.0)
    settings = settings_with(tmp_path)
    conn = db.connect(settings.db_path)
    for _ in range(5):
        services.note_deduce_failure(conn, 1, NOW)
    conn.commit()
    conn.close()
    with running(settings) as client:
        assert client.post("/api/ui/discovered/1/deduce", headers=UI).json()["source"] == "llm"
    row = rows(settings)[0]
    assert (row["deduce_failures"], row["deduce_retry_after"]) == (0, None)


def test_switching_servers_wakes_the_queue_and_forgets_old_failures(tmp_path, model, monkeypatch):
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_SECONDS", 60.0)  # only the switch can wake it
    monkeypatch.setattr(app_module, "AUTO_DEDUCE_MAX_SECONDS", 60.0)
    settings = settings_with(tmp_path)
    conn = db.connect(settings.db_path)
    services.note_deduce_failure(conn, 1, NOW)
    conn.commit()
    conn.close()
    with running(settings) as client:
        time.sleep(0.05)
        assert model.calls == []
        body = {"name": "Mini", "base_url": "http://test-mini:8000/v1", "model": "m",
                "set_active": True}  # fmt: skip
        assert client.post("/api/ui/ai/profiles", headers=UI, json=body).status_code == 200
        assert until(lambda: rows(settings)[0]["deduced_source"] == "llm")
    assert model.calls[0]["llm_url"] == "http://test-mini:8000/v1"


OLD = "http://old-mini:8000/v1"


@pytest.mark.parametrize("old_answer", [ANSWER, None], ids=["answers", "fails"])
@pytest.mark.parametrize("change", ["off", "startup", "delete", "model", "key"])
def test_a_change_mid_round_stops_it_after_the_device_in_flight(tmp_path, monkeypatch, model,
                                                                change, old_answer):  # fmt: skip
    """The old server gets the one question already on its way, not the other two, and its late
    failure is not held against whatever is active now."""
    settings = settings_with(tmp_path, devices=3)
    settings.ai_config_path.write_text(json.dumps({"active_id": "old", "profiles": [
        {"id": "old", "name": "Old", "base_url": OLD, "model": "m", "api_key": "k1"}]}))  # fmt: skip
    asked, release = [], threading.Event()

    def ask(**question):
        which = (question["llm_url"], question["llm_model"], question["api_key"])
        asked.append(which)
        if which != (OLD, "m", "k1"):
            return ANSWER
        release.wait(10)
        return old_answer

    monkeypatch.setattr(device_deduce, "deduce_with_llm", ask)
    method, path, body = {
        "off": ("POST", "active", {"profile_id": "off"}),
        "startup": ("POST", "active", {"profile_id": None}),
        "delete": ("DELETE", "profiles/old", None),
        "model": ("PATCH", "profiles/old", {"model": "other"}),
        "key": ("PATCH", "profiles/old", {"api_key": "k2"}),
    }[change]
    try:
        with running(settings) as client:
            assert until(lambda: asked)
            assert client.request(method, f"/api/ui/ai/{path}", headers=UI,
                                  json=body).status_code == 200  # fmt: skip
            release.set()
            if change != "off":  # the new server gets every device the old one did not settle
                assert until(lambda: all(r["deduced_source"] == "llm" for r in rows(settings)))
            time.sleep(0.15)
    finally:
        release.set()
    after = rows(settings)
    assert asked.count((OLD, "m", "k1")) == 1
    assert [(r["deduce_failures"], r["deduce_retry_after"]) for r in after] == [(0, None)] * 3
    settled = sum(r["deduced_source"] == "llm" for r in after)
    assert settled == (3 if change != "off" else int(old_answer is not None))
    assert len(asked) == (1 if change == "off" else 3 + (old_answer is None))


def test_no_ai_also_stops_a_click_on_identify(tmp_path, monkeypatch):
    settings = settings_with(tmp_path, devices=4, auto_deduce=False)
    asked = []

    def ask(**question):
        asked.append(question)
        settings.ai_config_path.write_text('{"active_id": "off", "profiles": []}')
        return ANSWER

    monkeypatch.setattr(device_deduce, "deduce_with_llm", ask)
    with running(settings) as client:
        done = client.post("/api/ui/discovered/deduce-pending", headers=UI).json()
    assert len(asked) == 1 and (done["deduced"], done["remaining"]) == (1, 3)


@pytest.mark.parametrize("why", ["read-only", "demo", "option", "off", "no-server"])
def test_it_stays_off_when_it_should(tmp_path, model, why):
    settings = settings_with(tmp_path)
    options = {"read-only": {"read_only": True}, "option": {"auto_deduce": False},
               "no-server": {"llm_url": None}, "demo": {"mode": "demo"}}.get(why, {})  # fmt: skip
    changed = Settings(**{"data_dir": settings.data_dir, "llm_url": settings.llm_url, **options})
    if why == "demo":
        conn = db.open_db(changed.db_path)
        sight(conn, add_household(conn))
        conn.close()
    if why == "off":
        changed.ai_config_path.write_text('{"active_id": "off", "profiles": []}')
    with running(changed):
        time.sleep(0.15)
    assert model.calls == []
    assert {r["deduced_source"] for r in rows(changed)} == {"heuristic"}


def test_a_broken_round_is_survived(tmp_path, model, monkeypatch, caplog):
    settings = settings_with(tmp_path)
    real, failed = services.deduce_queue, []

    def locked_once(*args):
        if not failed:
            failed.append(True)
            raise sqlite3.OperationalError("database is locked")
        return real(*args)

    monkeypatch.setattr(services, "deduce_queue", locked_once)
    with running(settings):
        assert until(lambda: rows(settings)[0]["deduced_source"] == "llm")
    assert "OperationalError" in caplog.text and "locked" not in caplog.text


def test_stopping_does_not_wait_for_a_question_in_flight(tmp_path, model):
    settings = settings_with(tmp_path)
    model.block = threading.Event()
    try:
        with running(settings):
            assert until(lambda: model.calls)
            started = time.monotonic()
        assert time.monotonic() - started < 2
    finally:
        model.block.set()
    assert rows(settings)[0]["deduced_source"] == "heuristic"


def test_python_itself_exits_while_a_question_is_in_flight():
    """The thread that waits for the server must not keep the process alive after a stop."""
    code = """
import asyncio, time
from home_pulse.app import in_daemon_thread
async def main():
    task = asyncio.create_task(in_daemon_thread(time.sleep, 30))
    await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
asyncio.run(main())
"""
    started = time.monotonic()
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20)
    assert done.returncode == 0 and done.stderr == ""
    assert time.monotonic() - started < 15
