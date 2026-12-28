"""AI settings (#22): the private file, what may be saved, the owner-only API, switching live,
"Test & load models", and above all that a key never leaves the hub except towards the server it
belongs to. Every address, name and key here is made up."""

from __future__ import annotations

import json
import logging
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest
from fastapi.testclient import TestClient

from home_pulse import ai_config, backup_bundle, cli, dashboard, db, device_deduce
from home_pulse import firmware_sync as fs
from home_pulse.app import Settings, create_app

from .conftest import NOW, add_device, add_household
from .test_read_only import (
    FAMILY,
    OWNER,
    UI,
    actions_in,
    assert_read_only_refusal,
    make_client,
    render_everything,
    run_ui,
    who,
)

KEY = "sk-synthetic-profile-key-1111"
OTHER_KEY = "sk-synthetic-other-key-2222"
STARTUP_KEY = "sk-synthetic-startup-key-3333"
STARTUP_URL = "http://127.0.0.1:8000/v1"
MINI_URL = "http://test-mini:8000/v1"
MINI = {"name": "Test mini", "base_url": MINI_URL, "model": "Qwen3.5-9B-MLX-4bit", "api_key": KEY}
AI_ROUTES = [
    ("GET", "/api/ui/ai/config"),
    ("POST", "/api/ui/ai/profiles"),
    ("PATCH", "/api/ui/ai/profiles/some-id"),
    ("DELETE", "/api/ui/ai/profiles/some-id"),
    ("POST", "/api/ui/ai/active"),
    ("POST", "/api/ui/ai/guardian"),
    ("POST", "/api/ui/ai/test"),
    ("GET", "/api/ui/ai/anything-new"),
]


@pytest.fixture(autouse=True)
def no_keys_from_this_machine(monkeypatch):
    for name in ("HOME_PULSE_LLM_KEY", "OMLX_API_KEY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def plain(tmp_path) -> Settings:
    """Home Pulse as it is started without any AI option."""
    return Settings(data_dir=tmp_path / "var", auto_deduce=False)


@pytest.fixture
def client(plain):
    with TestClient(create_app(plain, clock=lambda: NOW), follow_redirects=False) as test_client:
        yield test_client


@pytest.fixture
def started(tmp_path, monkeypatch) -> Settings:
    """Home Pulse started with --llm-url and a key in the environment."""
    monkeypatch.setenv("HOME_PULSE_LLM_KEY", STARTUP_KEY)
    return Settings(data_dir=tmp_path / "started", llm_url=STARTUP_URL, auto_deduce=False)


@pytest.fixture
def started_client(started):
    with TestClient(create_app(started, clock=lambda: NOW), follow_redirects=False) as test_client:
        yield test_client


def send(client, method, path, body=None, headers=UI):
    return client.request(method, path, headers=headers, json=body)


def ok(response) -> dict:
    assert response.status_code == 200, response.text
    return response.json()


def add(client, **changes) -> str:
    return ok(send(client, "POST", "/api/ui/ai/profiles", MINI | changes))["id"]


def config(client) -> dict:
    return ok(send(client, "GET", "/api/ui/ai/config"))


def serve_models(monkeypatch, handler) -> None:
    """Answer the "Test & load models" call from ``handler`` instead of the network."""
    real = httpx.Client

    def fake(**options):
        assert options["trust_env"] is False and options["follow_redirects"] is False
        return real(transport=httpx.MockTransport(handler), **options)

    monkeypatch.setattr(ai_config.httpx, "Client", fake)


# ------------------------------------------------------------------ the private file


def test_nothing_is_saved_until_something_is(client, plain):
    assert config(client) == {
        "active_id": None, "active_source": "off", "active_label": None, "active_model": None,
        "active_base_url": None, "startup_default": None, "profiles": [], "unreadable": False,
        "guardian_id": None, "guardian_name": None, "guardian_label": None, "guardian_model": None,
        "presets": [{"name": name, "base_url": url} for name, url in ai_config.PRESETS],
    }  # fmt: skip
    assert not plain.ai_config_path.exists()


def test_keys_are_only_in_the_private_file(client, plain):
    previous = os.umask(0)  # the loosest umask must not loosen the file
    try:
        first = add(client, set_active=True)
        add(client, name="Second", api_key=OTHER_KEY)
    finally:
        os.umask(previous)
    path = plain.ai_config_path
    assert path == plain.data_dir / "ai_config.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    saved = json.loads(path.read_text())
    assert saved["active_id"] == first
    assert [p["api_key"] for p in saved["profiles"]] == [KEY, OTHER_KEY]
    assert set(saved["profiles"][0]) == {"id", "name", "base_url", "model", "api_key"}
    others = [p for p in plain.data_dir.rglob("*") if p.is_file() and p != path]
    assert others and all(KEY.encode() not in p.read_bytes() for p in others)  # not in SQLite
    assert not list(plain.data_dir.glob(".ai_config*"))  # no half-written copy left


def test_a_file_opened_up_by_hand_is_closed_again(client, plain):
    add(client)
    plain.ai_config_path.chmod(0o644)
    config(client)
    assert stat.S_IMODE(plain.ai_config_path.stat().st_mode) == 0o600


def test_a_failed_write_keeps_the_old_file_and_says_nothing_secret(client, plain, monkeypatch):
    add(client)
    before = plain.ai_config_path.read_bytes()

    def full(*args):
        raise OSError(28, f"No space left, by the way {OTHER_KEY}")

    monkeypatch.setattr(ai_config.os, "replace", full)
    refused = send(client, "POST", "/api/ui/ai/profiles", MINI | {"api_key": OTHER_KEY})
    assert refused.status_code == 400 and OTHER_KEY not in refused.text
    assert plain.ai_config_path.read_bytes() == before
    assert not list(plain.data_dir.glob(".ai_config*"))


@pytest.mark.parametrize(
    "content",
    [b"", b"{not json", b"[]", b"null", b"\xff\xfe\x00", b'{"profiles": "all of them"}',
     b'{"profiles": [{"id": "a"}]}', b"[" * 100_000, b" " * (ai_config.FILE_MAX_BYTES + 1),
     json.dumps({"profiles": [MINI | {"id": "x", "base_url": "ftp://test-mini"}]}).encode()],
    ids=["empty", "cut", "list", "null", "binary", "wrong-type", "incomplete", "deep", "huge",
         "bad-address"],
)  # fmt: skip
def test_a_broken_file_never_stops_the_app_and_is_kept_aside(started, content):
    started.data_dir.mkdir()
    started.ai_config_path.write_bytes(content)
    with TestClient(create_app(started, clock=lambda: NOW)) as client:
        assert client.get("/api/ui/state").json()["llm_label"] == "Gemma 4"  # startup default
        found = config(client)
        assert found["unreadable"] is True and found["profiles"] == []
        assert started.ai_config_path.read_bytes() == content  # reading changes nothing
        add(client)
        assert config(client)["unreadable"] is False
    aside = started.data_dir / "ai_config.unreadable.json"
    assert aside.read_bytes() == content and stat.S_IMODE(aside.stat().st_mode) == 0o600


def test_backups_never_hold_the_file(client, plain, tmp_path):
    add(client, set_active=True)
    (plain.data_dir / "ai_config.unreadable.json").write_text(KEY)
    bundle = backup_bundle.create_backup_bundle(plain.db_path, plain.uploads_dir,
                                                tmp_path / "bundle")  # fmt: skip
    assert cli.main(["verify-backup", "--bundle", str(bundle)]) == 0
    copy = tmp_path / "copy.db"
    assert cli.main(["backup", "--data-dir", str(plain.data_dir), "--output", str(copy)]) == 0
    files = [p for p in bundle.rglob("*") if p.is_file()] + [copy]
    assert not [p.name for p in files if "ai_config" in p.name]
    assert all(KEY.encode() not in p.read_bytes() for p in files)
    # and one dropped in by hand is refused, like any other stray file
    (bundle / "ai_config.json").write_text("{}")
    assert cli.main(["verify-backup", "--bundle", str(bundle)]) != 0


def test_demo_mode_has_its_own_file(tmp_path):
    live, trial = (Settings(data_dir=tmp_path, mode=mode) for mode in ("live", "demo"))
    assert live.ai_config_path != trial.ai_config_path


# ------------------------------------------------------------------- what may be saved


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1:8000/v1", "http://localhost:8000/v1", "http://[::1]:8000/v1",
     "http://10.0.0.5/v1", "http://172.16.4.4:1234/v1", "http://192.168.50.30:8000/v1",
     "http://100.64.0.7:8000/v1", "http://test-mini:8000/v1", "http://test-mini.local:8000/v1",
     "http://studio.example-tailnet.ts.net/v1", "https://studio.example-tailnet.ts.net/v1",
     "https://api.example.com/v1", "https://203.0.113.9:8443/v1", "http://[fd7a:115c:a1e0::1]/v1"],
)  # fmt: skip
def test_home_tailscale_and_https_addresses_are_accepted(url):
    assert ai_config.validate_endpoint_url(url + "/") == url


@pytest.mark.parametrize(
    "url",
    ["", "test-mini:8000/v1", "ftp://test-mini/v1", "file:///etc/passwd", "javascript:alert(1)",
     "http:///v1", "http://user:pw@test-mini/v1", "http://user@test-mini/v1",
     "http://test-mini:99999/v1", "http://test-mini:port/v1", "http://test-mini:0/v1",
     "http://test mini/v1", "http://test-mini/\nv1", "http://[test-mini]/v1", "http://test-mini\\@evil/v1",
     "http://api.example.com/v1", "http://203.0.113.9/v1", "http://8.8.8.8/v1",
     "http://evil-ts.net/v1", "http://172.32.0.1/v1", "http://100.128.0.1/v1",
     "http://169.254.169.254/latest", "https://169.254.169.254/latest", "https://[fe80::1]/v1",
     "http://0.0.0.0:8000/v1", "https://[::]/v1", "https://224.0.0.1/v1",
     "http://2852039166/v1", "http://0x7f000001/v1", "https://169.254.43518/v1",
     "https://[::ffff:169.254.169.254]/v1", "https://caf\u00e9.example.com/v1",
     "https://test%2dmini.example.com/v1",
     f"https://api.example.com/v1?api_key={KEY}", f"https://api.example.com/v1#{KEY}"],
)  # fmt: skip
def test_every_other_address_is_refused_without_repeating_it(client, url):
    with pytest.raises(ValueError):
        ai_config.validate_endpoint_url(url)
    for path, body in (("/api/ui/ai/profiles", MINI | {"base_url": url}),
                       ("/api/ui/ai/test", {"base_url": url})):  # fmt: skip
        refused = send(client, "POST", path, body)
        assert refused.status_code == 422, refused.text
        assert KEY not in refused.text and (not url or url not in refused.text)


@pytest.mark.parametrize("key", ["with a space", "line\nbreak", "tab\tkey", "k\u00e9y", "x" * 501])
def test_a_key_that_cannot_travel_in_a_header_is_refused_without_repeating_it(client, key):
    body = MINI | {"api_key": key}
    refused = send(client, "POST", "/api/ui/ai/profiles", body)
    assert refused.status_code == 422 and "api key" in refused.text
    assert key not in refused.json()["error"] and json.dumps(key)[1:-1] not in refused.text


@pytest.mark.parametrize(
    "changes",
    [{"name": ""}, {"name": "x" * 61}, {"model": " "}, {"model": "x" * 201},
     {"name": "a\x1b[31mb"}, {"model": "a\x00b"}],
)  # fmt: skip
def test_names_and_models_are_plain_text_of_a_sane_length(client, changes):
    assert send(client, "POST", "/api/ui/ai/profiles", MINI | changes).status_code == 422
    assert config(client)["profiles"] == []


def test_there_is_a_limit_to_saved_servers(client):
    for index in range(ai_config.MAX_PROFILES):
        add(client, name=f"Server {index}")
    refused = send(client, "POST", "/api/ui/ai/profiles", MINI)
    assert refused.status_code == 400 and "Delete one" in refused.json()["error"]


# --------------------------------------------------------------- who may see any of it


@pytest.mark.parametrize(("method", "path"), AI_ROUTES)
def test_viewers_get_403_everywhere(tmp_path, method, path):
    data_dir = tmp_path / "var"
    with make_client(data_dir, admin_logins=(OWNER,), auto_deduce=False) as gated:
        profile = ok(send(gated, "POST", "/api/ui/ai/profiles", MINI | {"set_active": True},
                          UI | who(OWNER)))["id"]  # fmt: skip
        path = path.replace("some-id", profile)
        for headers in (UI | who(FAMILY), UI, who(FAMILY), {}):
            assert_read_only_refusal(send(gated, method, path, MINI, headers), path)
        assert ok(send(gated, "GET", "/api/ui/ai/config", None, UI | who(OWNER)))["profiles"]
    with make_client(data_dir, read_only=True, admin_logins=(OWNER,)) as shared:
        for headers in (UI | who(OWNER), UI, {}):
            assert_read_only_refusal(send(shared, method, path, MINI, headers), path)


def test_a_read_only_process_never_opens_or_creates_the_file(tmp_path, monkeypatch):
    data_dir = tmp_path / "var"
    with make_client(data_dir, auto_deduce=False) as writer:
        add(writer, set_active=True)
    path = data_dir / "ai_config.json"
    path.chmod(0o644)  # opening it would put this right, so it shows whether it was opened

    def explode(self):
        raise AssertionError("a read-only process must not read the AI settings")

    monkeypatch.setattr(ai_config.AiConfig, "_read", explode)
    with make_client(data_dir, read_only=True, llm_url=STARTUP_URL) as shared:
        data = shared.get("/api/ui/state").json()
        assert data["llm_enabled"] is False and data["llm_label"] is None
        for tab in ("/", "/security", "/firmware"):
            assert "AI settings" not in shared.get(tab).text
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    path.unlink()
    with make_client(data_dir, read_only=True) as shared:
        shared.get("/api/ui/state")
    assert not path.exists()


def test_a_family_login_learns_nothing_from_the_state(tmp_path):
    with make_client(tmp_path / "var", admin_logins=(OWNER,), auto_deduce=False) as gated:
        ok(send(gated, "POST", "/api/ui/ai/profiles", MINI | {"set_active": True}, UI | who(OWNER)))
        seen = gated.get("/api/ui/state", headers=who(FAMILY))
        assert seen.json()["llm_enabled"] is False and "Qwen" not in seen.text
        assert gated.get("/api/ui/state", headers=who(OWNER)).json()["llm_label"] == "Qwen3.5 9B"


@pytest.mark.parametrize(("method", "path"), AI_ROUTES)
def test_every_ai_route_reads_included_needs_the_page_itself(client, method, path):
    for headers in ({}, {"X-Requested-With": "other"}, UI | {"Sec-Fetch-Site": "cross-site"},
                    {"X-Requested-With": "home-pulse", "Origin": "https://evil.example.com"}):  # fmt: skip
        refused = send(client, method, path, MINI, headers)
        assert refused.status_code == 403 and "Cross-site" in refused.text


# ----------------------------------------------------------------------- the two roles

STUDIO = {"name": "Test studio", "base_url": "http://test-studio:8000/v1", "model": "local-main",
          "api_key": OTHER_KEY}  # fmt: skip


def candidates(settings) -> list[tuple]:
    return [(e.name, e.model, e.api_key) for e in
            ai_config.AiConfig(settings.ai_config_path, settings.startup_endpoint).guardian_candidates()]


def guard(client, profile_id) -> dict:
    return ok(send(client, "POST", "/api/ui/ai/guardian", {"profile_id": profile_id}))["config"]


def test_the_guardian_is_triage_until_it_gets_its_own_server_which_triage_backs_up(client, plain):
    assert candidates(plain) == []
    mini = add(client, set_active=True)
    studio = add(client, **STUDIO)
    triage, own = ("Test mini", MINI["model"], KEY), ("Test studio", "local-main", OTHER_KEY)
    assert candidates(plain) == [triage]
    seen = config(client)
    assert (seen["guardian_id"], seen["guardian_name"], seen["guardian_label"]) == (
        None, "Test mini", "Qwen3.5 9B")  # fmt: skip
    seen = guard(client, studio)
    assert (seen["active_id"], seen["guardian_id"], seen["guardian_name"], seen["guardian_model"]) == (
        mini, studio, "Test studio", "local-main")  # fmt: skip
    assert KEY not in json.dumps(seen) and OTHER_KEY not in json.dumps(seen)
    assert candidates(plain) == [own, triage]
    guard(client, mini)
    assert candidates(plain) == [triage]  # the same server in both roles is asked once
    guard(client, "off")
    assert candidates(plain) == [] and config(client)["guardian_label"] is None
    assert config(client)["active_id"] == mini  # Triage goes on
    guard(client, studio)
    ok(send(client, "POST", "/api/ui/ai/active", {"profile_id": "off"}))
    assert candidates(plain) == [own]
    guard(client, None)
    assert candidates(plain) == []  # the same as Triage, which is off


def test_two_saved_copies_of_one_server_are_asked_once_but_another_key_is_another_server(client, plain):
    add(client, set_active=True)
    guard(client, add(client, name="Copy"))
    assert [name for name, *_ in candidates(plain)] == ["Copy"]
    guard(client, add(client, name="Other key", api_key=OTHER_KEY))
    assert [name for name, *_ in candidates(plain)] == ["Other key", "Test mini"]


def test_deleting_the_guardians_server_leaves_no_dangling_id(client, plain):
    add(client, set_active=True)
    studio = add(client, **STUDIO)
    guard(client, studio)
    ok(send(client, "DELETE", f"/api/ui/ai/profiles/{studio}"))
    assert json.loads(plain.ai_config_path.read_text())["guardian_id"] is None
    assert [name for name, *_ in candidates(plain)] == ["Test mini"]
    assert send(client, "POST", "/api/ui/ai/guardian", {"profile_id": studio}).status_code == 404
    assert send(client, "POST", "/api/ui/ai/guardian", {}).status_code == 422


def test_a_file_from_before_the_guardian_or_with_a_lost_id_still_works(started_client, started):
    mini = add(started_client, set_active=True)
    path = started.ai_config_path
    saved = json.loads(path.read_text())
    del saved["guardian_id"]
    path.write_text(json.dumps(saved))
    assert candidates(started) == [("Test mini", MINI["model"], KEY)]
    path.write_text(json.dumps(saved | {"guardian_id": "gone"}))
    assert config(started_client)["guardian_id"] is None and config(started_client)["active_id"] == mini
    assert candidates(started) == [("Test mini", MINI["model"], KEY)]


def test_only_a_change_of_triage_wakes_the_queue(client):
    add(client, set_active=True)
    client.app.state.ai_changed.clear()
    guard(client, add(client, **STUDIO))
    assert not client.app.state.ai_changed.is_set()


# ------------------------------------------------------------------- the saved servers


def test_no_answer_ever_holds_a_key(started_client, started, monkeypatch, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    serve_models(monkeypatch, lambda request: httpx.Response(500, text=f"no: {KEY} {STARTUP_KEY}"))
    client, answers = started_client, []

    def note(method, path, body=None):
        answers.append(send(client, method, path, body))
        return answers[-1]

    first = note("POST", "/api/ui/ai/profiles", MINI | {"set_active": True}).json()["id"]
    note("PATCH", f"/api/ui/ai/profiles/{first}", {"api_key": OTHER_KEY})
    note("GET", "/api/ui/ai/config")
    note("POST", "/api/ui/ai/test", {"base_url": MINI_URL, "profile_id": first})
    note("POST", "/api/ui/ai/test", {"base_url": STARTUP_URL, "profile_id": "startup"})
    note("POST", "/api/ui/ai/test", {"base_url": MINI_URL, "api_key": KEY})
    note("POST", "/api/ui/ai/active", {"profile_id": None})
    note("POST", "/api/ui/ai/active", {"profile_id": KEY})
    note("DELETE", f"/api/ui/ai/profiles/{first}")
    note("GET", "/api/ui/state")
    conn = db.connect(started.db_path)
    home = add_household(conn)
    device = add_device(conn, home)
    conn.commit()
    conn.close()
    note("GET", f"/api/ui/devices/{device}/debug-snapshot")
    note("GET", f"/api/ui/households/{home}/debug-snapshot")
    printed = capsys.readouterr()
    everything = "".join(a.text + str(a.headers) for a in answers) + caplog.text + printed.out
    everything += printed.err
    for key in (KEY, OTHER_KEY, STARTUP_KEY):
        assert key not in everything
    assert "8000" not in answers[-1].text + answers[-2].text  # nor where the server is
    assert all(a.headers["cache-control"] == "no-store" for a in answers if a.status_code == 200
               and "/ai/" in str(a.url))  # fmt: skip


def test_a_key_shows_in_no_repr_of_what_carries_it():
    profile = ai_config.ProfileIn(**MINI)
    endpoint = ai_config.Endpoint("profile", "Mini", MINI_URL, "m", KEY)
    patch = ai_config.ProfilePatch(api_key=KEY)
    test = ai_config.TestIn(base_url=MINI_URL, api_key=KEY)
    assert KEY not in "".join(f"{x!r}{x!s}" for x in (profile, endpoint, patch, test))


def test_config_lists_servers_and_says_only_whether_there_is_a_key(started_client):
    first = add(started_client)
    second = add(started_client, name="Hosted", base_url="https://api.example.com/v1/",
                 model="gemma-4-12B-it", api_key="", set_active=True)  # fmt: skip
    found = config(started_client)
    assert found["profiles"] == [
        {"id": first, "name": "Test mini", "base_url": MINI_URL, "model": "Qwen3.5-9B-MLX-4bit",
         "label": "Qwen3.5 9B", "has_api_key": True},
        {"id": second, "name": "Hosted", "base_url": "https://api.example.com/v1",
         "model": "gemma-4-12B-it", "label": "Gemma 4", "has_api_key": False},
    ]  # fmt: skip
    assert found["startup_default"] == {"base_url": STARTUP_URL, "has_api_key": True,
                                        "model": device_deduce.DEFAULT_LLM_MODEL,
                                        "label": "Gemma 4"}  # fmt: skip
    assert (found["active_id"], found["active_source"]) == (second, "profile")
    assert found["active_base_url"] == "https://api.example.com/v1"


def test_an_edit_keeps_what_is_left_blank_the_key_too(client, plain):
    profile = add(client)

    def stored():
        return json.loads(plain.ai_config_path.read_text())["profiles"][0]

    path = f"/api/ui/ai/profiles/{profile}"
    ok(send(client, "PATCH", path, {"name": "Renamed", "model": "", "api_key": ""}))
    assert (stored()["name"], stored()["model"], stored()["api_key"]) == (
        "Renamed", MINI["model"], KEY)  # fmt: skip
    # the same server, written another way or with another path, is still the key's server
    for same in ("http://test-mini:8000/openai/v1", "HTTP://Test-Mini:8000/v1", MINI_URL):
        ok(send(client, "PATCH", path, {"base_url": same}))
        assert (stored()["base_url"], stored()["api_key"]) == (same, KEY)
    ok(send(client, "PATCH", path, {"api_key": OTHER_KEY, "clear_api_key": True}))
    assert stored()["api_key"] == OTHER_KEY  # a new key wins over "forget the old one"
    assert ok(send(client, "PATCH", path, {"clear_api_key": True}))["config"]["profiles"][0][
        "has_api_key"] is False  # fmt: skip
    assert stored()["api_key"] is None
    assert send(client, "PATCH", "/api/ui/ai/profiles/nope", {"name": "x"}).status_code == 404
    assert send(client, "DELETE", "/api/ui/ai/profiles/nope").status_code == 404


ELSEWHERE = ["http://other-mini:8000/v1", "http://test-mini:8001/v1",
             "https://test-mini:8000/v1", "https://collector.example.com/v1"]  # fmt: skip


@pytest.mark.parametrize("elsewhere", ELSEWHERE)
def test_a_saved_key_does_not_follow_an_edit_to_another_server(client, plain, elsewhere):
    profile = add(client, set_active=True)
    path = f"/api/ui/ai/profiles/{profile}"
    before = plain.ai_config_path.read_bytes()
    for blank in ({}, {"api_key": ""}, {"api_key": None, "name": "Renamed"},
                  {"clear_api_key": False}):  # fmt: skip
        refused = send(client, "PATCH", path, {"base_url": elsewhere} | blank)
        assert refused.status_code == 400, refused.text
        assert refused.json()["error"] == ("Server address changed. Enter the API key for the new "
                                           "server, or choose Clear saved key.")  # fmt: skip
        assert KEY not in refused.text
        assert plain.ai_config_path.read_bytes() == before  # nothing at all was saved

    def stored():
        saved = json.loads(plain.ai_config_path.read_text())["profiles"][0]
        return saved["base_url"], saved["api_key"]

    ok(send(client, "PATCH", path, {"base_url": elsewhere, "api_key": OTHER_KEY}))
    assert stored() == (elsewhere, OTHER_KEY)
    ok(send(client, "PATCH", path, {"base_url": MINI_URL, "clear_api_key": True}))
    assert stored() == (MINI_URL, None)
    ok(send(client, "PATCH", path, {"base_url": elsewhere}))  # no key, nothing to protect
    assert stored() == (elsewhere, None)


def test_the_default_port_is_the_same_server(client, plain):
    profile = add(client, base_url="http://test-mini/v1")
    ok(send(client, "PATCH", f"/api/ui/ai/profiles/{profile}",
            {"base_url": "http://test-mini:80/v1"}))  # fmt: skip
    assert json.loads(plain.ai_config_path.read_text())["profiles"][0]["api_key"] == KEY


def test_switching_is_live_and_deleting_falls_back(started_client, started):
    client = started_client

    def label():
        return client.get("/api/ui/state").json()["llm_label"]

    def activate(profile_id):
        return send(client, "POST", "/api/ui/ai/active", {"profile_id": profile_id})

    assert label() == "Gemma 4" and config(client)["active_source"] == "startup"
    first = add(client)
    assert label() == "Gemma 4"  # saving is not switching
    assert ok(activate(first))["config"]["active_label"] == "Qwen3.5 9B" == label()
    ok(send(client, "PATCH", f"/api/ui/ai/profiles/{first}", {"model": "local-main"}))
    assert label() == "local-main"
    ok(activate("off"))
    found = config(client)
    assert (found["active_id"], found["active_source"], label()) == ("off", "off", None)
    assert client.get("/api/ui/state").json()["llm_enabled"] is False
    ok(activate(None))
    assert config(client)["active_source"] == "startup" and label() == "Gemma 4"
    ok(activate(first))
    assert activate("nope").status_code == 404 and label() == "local-main"
    assert send(client, "POST", "/api/ui/ai/active", {}).status_code == 422  # say which
    ok(send(client, "DELETE", f"/api/ui/ai/profiles/{first}"))
    assert config(client)["active_id"] is None and label() == "Gemma 4"
    with TestClient(create_app(started, clock=lambda: NOW)) as again:  # and it is remembered
        assert config(again)["profiles"] == []


def test_a_question_goes_to_the_active_server_with_its_own_key(started_client, started,
                                                               monkeypatch):  # fmt: skip
    asked = []
    monkeypatch.setattr(device_deduce, "deduce_with_llm", lambda **q: asked.append(q))
    conn = db.connect(started.db_path)
    home = add_household(conn)
    conn.execute("INSERT INTO discovered_devices (id, household_id, ip_address, first_seen_at, "
                 "last_seen_at) VALUES (1, ?, '192.0.2.70', 'x', 'x')", (home,))  # fmt: skip
    conn.commit()
    conn.close()
    send(started_client, "POST", "/api/ui/discovered/1/deduce")
    add(started_client, set_active=True)
    body = ok(send(started_client, "POST", "/api/ui/discovered/1/deduce"))
    assert "Qwen3.5 9B" in body["notice"]
    send(started_client, "POST", "/api/ui/discovered/deduce-pending")
    assert [(q["llm_url"], q["llm_model"], q["api_key"]) for q in asked] == [
        (STARTUP_URL, device_deduce.DEFAULT_LLM_MODEL, STARTUP_KEY),
        (MINI_URL, MINI["model"], KEY), (MINI_URL, MINI["model"], KEY)]  # fmt: skip
    ok(send(started_client, "POST", "/api/ui/ai/active", {"profile_id": "off"}))
    assert ok(send(started_client, "POST", "/api/ui/discovered/1/deduce"))["source"] == "heuristic"
    refused = send(started_client, "POST", "/api/ui/discovered/deduce-pending")
    assert refused.status_code == 400 and "AI settings" in refused.json()["error"]
    assert len(asked) == 3


def test_an_unknown_active_id_means_the_startup_default(started, started_client):
    started.ai_config_path.write_text(json.dumps({"active_id": "gone", "profiles": []}))
    found = config(started_client)
    assert (found["active_id"], found["active_source"]) == (None, "startup")


# ------------------------------------------------------------------ test & load models


def models_reply(*ids) -> dict:
    return {"object": "list", "data": [{"id": x, "object": "model"} for x in ids]}


def test_the_test_call_lists_models_on_a_real_server(client):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers["Authorization"]))
            body = json.dumps(models_reply("local-main", "Gemma-4-12B", "local-main")).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/v1"
        result = ok(send(client, "POST", "/api/ui/ai/test", {"base_url": url, "api_key": KEY}))
    finally:
        server.shutdown()
        server.server_close()
    assert result["ok"] is True and result["error"] is None
    assert result["models"] == ["Gemma-4-12B", "local-main"]  # sorted, each once
    assert isinstance(result["latency_ms"], int) and result["latency_ms"] >= 0
    assert seen == [("/v1/models", f"Bearer {KEY}")]
    gone = ok(send(client, "POST", "/api/ui/ai/test", {"base_url": url}))  # switched off now
    assert gone["ok"] is False and "Could not connect" in gone["error"]
    assert config(client)["profiles"] == []  # testing saves nothing


def test_which_key_the_test_call_sends(started_client, monkeypatch):
    sent = []

    def handler(request):
        sent.append((str(request.url), request.headers.get("Authorization")))
        return httpx.Response(200, json=models_reply("m"))

    serve_models(monkeypatch, handler)
    profile = add(started_client)
    for body in ({"base_url": MINI_URL, "profile_id": profile},
                 {"base_url": MINI_URL + "/", "profile_id": profile, "api_key": " "},
                 {"base_url": MINI_URL, "profile_id": profile, "api_key": OTHER_KEY},
                 {"base_url": STARTUP_URL, "profile_id": "startup"},
                 {"base_url": MINI_URL}):  # fmt: skip
        assert ok(send(started_client, "POST", "/api/ui/ai/test", body))["ok"] is True
    assert sent == [
        (f"{MINI_URL}/models", f"Bearer {KEY}"), (f"{MINI_URL}/models", f"Bearer {KEY}"),
        (f"{MINI_URL}/models", f"Bearer {OTHER_KEY}"),
        (f"{STARTUP_URL}/models", f"Bearer {STARTUP_KEY}"), (f"{MINI_URL}/models", None),
    ]  # fmt: skip
    missing = send(started_client, "POST", "/api/ui/ai/test",
                   {"base_url": MINI_URL, "profile_id": "nope"})  # fmt: skip
    assert missing.status_code == 404


@pytest.mark.parametrize("owner", ["profile", "startup"])
@pytest.mark.parametrize("elsewhere", ELSEWHERE)
def test_a_saved_key_is_never_sent_to_another_address(started_client, monkeypatch, owner,
                                                      elsewhere):  # fmt: skip
    sent = []

    def handler(request):
        sent.append(dict(request.headers))
        return httpx.Response(401)

    serve_models(monkeypatch, handler)
    profile = add(started_client) if owner == "profile" else "startup"
    result = ok(send(started_client, "POST", "/api/ui/ai/test",
                     {"base_url": elsewhere, "profile_id": profile}))  # fmt: skip
    assert "authorization" not in sent[0]
    assert KEY not in str(sent) and STARTUP_KEY not in str(sent)
    assert result["ok"] is False and "type the key again" in result["error"]


@pytest.mark.parametrize(
    ("reply", "says"),
    [
        (lambda r: httpx.Response(401, text=KEY), "refused the API key"),
        (lambda r: httpx.Response(404), "/v1"),
        (lambda r: httpx.Response(500, text=KEY), "HTTP 500"),
        (lambda r: httpx.Response(302, headers={"Location": "http://169.254.169.254/"}),
         "not followed"),
        (lambda r: httpx.Response(200, text="<html>hello</html>"), "not with a list"),
        (lambda r: httpx.Response(200, json={"models": []}), "not with a list"),
        (lambda r: httpx.Response(200, json={"data": "x"}), "not with a list"),
        (lambda r: httpx.Response(200, content=b"[" * 200_000), "not with a list"),
        (lambda r: httpx.Response(200, content=b"x" * (ai_config.MODELS_MAX_BYTES + 1)),
         "too large"),
    ],
)  # fmt: skip
def test_a_failed_test_says_why_in_plain_words(client, monkeypatch, reply, says):
    calls = []

    def handler(request):
        calls.append(request.url)
        return reply(request)

    serve_models(monkeypatch, handler)
    result = ok(send(client, "POST", "/api/ui/ai/test", {"base_url": MINI_URL, "api_key": KEY}))
    assert result["ok"] is False and result["models"] == [] and says in result["error"]
    assert KEY not in json.dumps(result) and len(calls) == 1  # no redirect was followed


@pytest.mark.parametrize(
    "error", [httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ConnectError,
              httpx.RemoteProtocolError, RuntimeError, UnicodeError],
)  # fmt: skip
def test_no_exception_text_reaches_the_page(client, monkeypatch, error):
    def handler(request):
        raise error(f"while sending Bearer {KEY}")

    serve_models(monkeypatch, handler)
    result = ok(send(client, "POST", "/api/ui/ai/test", {"base_url": MINI_URL, "api_key": KEY}))
    assert result["ok"] is False and result["error"] and KEY not in json.dumps(result)


def test_a_slow_server_is_given_up_on_in_time(client, monkeypatch):
    monkeypatch.setattr(ai_config, "TEST_SECONDS", 0.05)
    release = threading.Event()
    monkeypatch.setattr(ai_config, "list_models", lambda *a, **k: release.wait(5))
    try:
        result = ok(send(client, "POST", "/api/ui/ai/test", {"base_url": MINI_URL}))
    finally:
        release.set()
    assert result["ok"] is False and result["error"] == ai_config.TOO_SLOW
    assert ai_config.__dict__["TOO_SLOW"].startswith("No answer within 5 seconds")


def test_model_ids_are_cleaned(monkeypatch):
    ids = ["good", " spaced ", "", "x" * 201, "bad\x1b[31m", f"echo-{KEY}", 7, None]
    body = json.dumps({"data": [*({"id": x} for x in ids), "text", {}]}).encode()
    assert ai_config._model_ids(body, KEY) == ["good", "spaced"]
    many = json.dumps(models_reply(*(f"m{n:04d}" for n in range(1000)))).encode()
    assert len(ai_config._model_ids(many, None)) == ai_config.MODELS_MAX


# ------------------------------------------------------------------------- the label


@pytest.mark.parametrize(
    ("model", "label"),
    [
        ("gemma-4-12B-it-oQ4e-mtp", "Gemma 4"), ("Qwen3.5-9B-MLX-4bit", "Qwen3.5 9B"),
        ("Qwen4-35B-A3B-oQ4e-mtp", "Qwen4 35B"), ("local-main", "local-main"),
        ("mlx-community/Qwen3.5-9B-MLX-4bit", "Qwen3.5 9B"), ("llama3.2:3b", "Llama3.2 3B"),
        ("gpt-5", "GPT 5"), ("gpt-4o-mini", "gpt-4o-mini"), ("openai/gpt-oss-120b", "gpt-oss-120b"),
        ("a\x00b\x1b[31m\u202ec", "a b [31m c"), ("x" * 40, "x" * 27 + "\u2026"),
        ("", "local AI"), (None, "local AI"), ("  /  ", "/"),
    ],
)  # fmt: skip
def test_a_model_id_becomes_a_short_readable_label(model, label):
    assert device_deduce.model_label(model) == label
    assert len(label) <= 28 and label.isprintable()


def test_a_long_versioned_name_stays_within_the_limit():
    assert len(device_deduce.model_label("a" * 60 + "-4-12B")) == 28


def test_firmware_sync_and_the_cli_share_the_private_host_rule():
    assert fs.is_private_host("test-mini") and fs.is_private_host("100.100.1.2")
    assert not fs.is_private_host("example.com") and not fs.is_private_host("169.254.169.254")


# ------------------------------------------------------------------------------ the page


def shown(client) -> dict:
    return config(client)


def modal(tmp_path, state, settings, form="null") -> str:
    """The AI settings dialog as app.js draws it."""
    return run_ui(tmp_path, state | {"ai": settings},
                  f"print(modal({{ kind: 'ai', config: STATE.ai, form: {form} }}));")  # fmt: skip


def test_the_dialog_lists_servers_and_marks_the_active_one(started_client, started, tmp_path):
    first = add(started_client, name="<b>Mini</b>")
    state = started_client.get("/api/ui/state").json()
    page = modal(tmp_path, state, shown(started_client))
    assert "&lt;b&gt;Mini&lt;/b&gt;" in page and "<b>Mini" not in page
    triage, guardian = ">Triage (24/7)<", ">Guardian (Brief &amp; Q&amp;A)<"
    assert page.count(triage) == page.count(guardian) == 1
    assert "Startup default" in page and "No AI" in page
    assert "Triage answers instead" in page  # what happens when the Guardian's Mac is asleep
    assert {"ai-use", "ai-edit", "ai-delete", "ask", "ask-cancel", "ai-add",
            "close-modal"} <= actions_in(page)  # fmt: skip
    assert (page.index("Startup default") < page.index(triage) < page.index("Same as Triage")
            < page.index(guardian))  # fmt: skip
    ok(send(started_client, "POST", "/api/ui/ai/active", {"profile_id": first}))
    ok(send(started_client, "POST", "/api/ui/ai/guardian", {"profile_id": first}))
    page = modal(tmp_path, state, shown(started_client))
    assert page.count(triage) == page.count(guardian) == 1
    assert page.index(triage) < page.index(guardian) < page.index("Startup default")  # one server, both
    ok(send(started_client, "POST", "/api/ui/ai/guardian", {"profile_id": "off"}))
    page = modal(tmp_path, state, shown(started_client))
    assert page.index("No AI") < page.index(guardian)


def test_the_form_prefills_presets_and_never_shows_a_key(client, tmp_path):
    state = client.get("/api/ui/state").json()
    page = modal(tmp_path, state, shown(client), "{}")
    assert 'name="set_active" checked' in page  # the first server is for Triage
    for preset, _ in ai_config.PRESETS:
        assert preset in page
    assert 'type="password"' in page and "Test &amp; load models" in page
    assert ("Stored privately on this Mac (mode 0600), never in backups. Leave blank to keep "
            "the saved key.") in page  # fmt: skip
    moving = "type its API key again or clear the saved one"
    assert "Clear saved key" not in page and moving not in page  # nothing to clear yet
    profile = add(client)
    page = modal(tmp_path, state, shown(client), "{}")
    assert 'name="set_active">' in page  # a second one, for the Guardian say, does not take over
    page = modal(tmp_path, state, shown(client), json.dumps({"id": profile}))
    assert "Clear saved key" in page and MINI_URL in page and MINI["model"] in page
    assert moving in page and KEY not in page and ai_config.PRESETS[0][0] not in page


def test_presets_are_generic_examples_that_can_be_saved():
    """No real machine is named in the source, so neither in the demo."""
    assert ai_config.PRESETS == (
        ("Local oMLX / Ollama on this Mac", "http://127.0.0.1:8000/v1"),
        ("LAN / Tailscale Mac mini (oMLX)", "http://mac-mini:8000/v1"),
        ("Tailscale Mac Studio (oMLX)", "https://mac-studio.ts.net/v1"),
        ("DeepSeek API (Optional Cloud)", "https://api.deepseek.com/v1"),
        ("Custom OpenAI-compatible API", ""),
    )
    for _, url in ai_config.PRESETS[:-1]:
        assert ai_config.validate_endpoint_url(url) == url


def test_a_broken_file_is_explained_in_the_dialog(started_client, started, tmp_path):
    started.ai_config_path.write_text("{oops")
    page = modal(tmp_path, started_client.get("/api/ui/state").json(), shown(started_client))
    assert "could not be read" in page


def test_ai_settings_can_be_opened_by_the_owner_only(client, plain, tmp_path):
    conn = db.connect(plain.db_path)
    add_household(conn)
    owner = render_everything(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t"))
    viewer = render_everything(tmp_path, dashboard.build_state(conn, NOW, mode="live", version="t",
                                                               read_only=True))  # fmt: skip
    conn.close()
    assert "ai-settings" in actions_in(owner["tabs"]["security"])
    assert "ai-settings" not in actions_in(owner["tabs"]["overview"])  # no clutter there
    assert not [a for tab in viewer["tabs"].values() for a in actions_in(tab) if "ai-" in a]
    assert 'data-action="ai-settings"' in client.get("/").text
