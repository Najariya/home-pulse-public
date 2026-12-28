"""Official vendor firmware intelligence: the official-domain allowlist, the safe page fetch,
the grounding check, the local-LLM extractor, the hub's sync endpoint and the firmware-sync
command. No real network: vendor pages and the LLM are mock transports, the hub is the app."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError

from home_pulse import cli, services
from home_pulse import firmware_sync as fs
from home_pulse.db import iso
from home_pulse.models import FirmwareIn, FirmwareSyncIn

from .conftest import NOW, add_device, add_household

UI = {"X-Requested-With": "home-pulse"}
KEY = "synthetic-omlx-key-not-real"
TP_URL = "https://www.tp-link.com/in/support/download/archer-c6/"
HTML = {"content-type": "text/html; charset=utf-8"}

# ---------------------------------------------------------- official URLs


@pytest.mark.parametrize(
    "url",
    [
        "https://endoflife.date/macos",
        TP_URL,
        "https://support.apple.com/en-in/100100",
        "https://support.tp-link.com/us/support/download/archer-c6/",
        "https://www.tp-link.com/in/",
        "https://www.linksys.com/support/",
        "https://WWW.Linksys.com/support/",
        "https://www.tp-link.com.:443/in/",
        "https://github.com/openwrt/openwrt/releases",
        "https://github.com/OpenWrt/openwrt/releases/tag/v23.05.5",
        "https://github.com/home-assistant/operating-system/releases",
        "https://github.com/openwrt/openwrt/tags",
        "https://github.com/openwrt/openwrt",  # the repository's own page
        "https://github.com/openwrt/openwrt/",  # one trailing slash is fine
        "https://github.com/openwrt/openwrt/releases/",
        "https://github.com/openwrt/openwrt/releases/tag/v23.05.5/",
    ],
)
def test_official_urls_pass(url):
    assert fs.validate_official_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://www.tp-link.com/in/",  # plain http
        "https://evil.example/tp-link.com",
        "https://tp-link.com.evil.example/",
        "https://eviltp-link.com/",
        "https://user:pw@www.tp-link.com/",
        "https://www.tp-link.com:8443/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://localhost/",
        "https://192.168.1.1/",
        "https://100.64.0.1/",
        "javascript:alert(1)",
        "ftp://tp-link.com/fw.bin",
        "https:///nohost",
        "https://www.tp-link.com/in/\nX-Header: 1",
        "https://evil.example\\@www.tp-link.com/",
        "https://www.tp-l\u0131nk.com/",  # dotless i
        "https://ex\u0430mple.tp-link.com/",  # Cyrillic a
    ],
)
def test_anything_else_is_refused(url):
    with pytest.raises(ValueError):
        fs.validate_official_url(url)


def test_the_allowlist_is_exactly_the_agreed_vendors():
    assert fs.OFFICIAL_VENDOR_DOMAINS == (
        "endoflife.date", "support.apple.com", "apple.com", "tp-link.com", "linksys.com",
        "cpplusworld.com", "syrotech.com", "ui.com", "mikrotik.com", "asus.com",
        "netgear.com", "dlink.com", "sony.com", "sony.co.in", "samsung.com", "lg.com",
        "synology.com", "qnap.com",
    )  # fmt: skip
    # Only GitHub organisations GitHub has verified as the project's own (github.com/mikrotik
    # is a personal account, not MikroTik's).
    assert fs.OFFICIAL_GITHUB_ORGS == ("openwrt", "home-assistant")


@pytest.mark.parametrize(
    "url",
    [
        "https://community.tp-link.com/en/home/forum/topic/1",
        "https://www.community.tp-link.com/en/",
        "https://discussions.apple.com/thread/1",
        "https://forums.netgear.com/t5/x",
        "https://forum.mikrotik.com/viewtopic.php?t=1",
        "https://answers.netgear.com/x",
        "https://community-in.linksys.com/x",
        "https://rog-forum.asus.com/t5/x",
        "https://wiki.mikrotik.com/wiki/Manual",
        "https://reddit.asus.com/x",
    ],
)
def test_community_and_forum_pages_are_not_official(url):
    with pytest.raises(ValueError, match="community|forum"):
        fs.validate_official_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/random/repo",
        "https://github.com/random/repo/releases",
        "https://github.com/mikrotik/routeros/releases",  # a personal account, not MikroTik
        "https://github.com/",
        "https://gist.github.com/openwrt/0123abcd",
        "https://www.github.com/openwrt/openwrt/releases",
        "https://github.com/openwrt/../random/repo",
        "https://github.com/openwrt/%2e%2e/random/repo",
        "https://github.com/openwrt%2F..%2Frandom/repo",
        "https://github.com/openwrt/openwrt/issues/1",  # anyone can write there
        "https://github.com/openwrt/openwrt/discussions/2",
        "https://github.com/openwrt/openwrt/pull/3",
        # #4: an empty segment must not stand in for "the repository's own page"
        "https://github.com/openwrt/openwrt//issues/1",
        "https://github.com/openwrt//openwrt/releases",
        "https://github.com//openwrt/openwrt/releases",
        "https://github.com/openwrt/openwrt/releases//",
        "https://github.com/openwrt/openwrt/releases//tag/v1",
        "https://github.com/openwrt/openwrt//",
    ],
)
def test_github_counts_only_for_release_pages_of_verified_vendor_organisations(url):
    with pytest.raises(ValueError):
        fs.validate_official_url(url)


# -------------------------------------------------------------- page fetch


def web(routes, seen, **client_options):
    """A vendor website: answers only the listed URLs and records every request."""

    def handler(request):
        seen.append(str(request.url))
        reply = routes.get(str(request.url))
        if reply is None:
            raise AssertionError(f"unexpected request to {request.url}")
        return reply

    return httpx.Client(transport=httpx.MockTransport(handler), **client_options)


PAGE = b"""<html><head><title>Archer C6 firmware</title><style>.x{color:red}</style>
<script>var latest = "9.9.9"; if (a < b) {}</script></head><body>
<noscript>Enable JavaScript 8.8.8</noscript>
<h1>Archer C6(EU)_V3.2_1.2.4 Build 20240101</h1><p>Fixes&nbsp;security   issues.</p>\x07
<table><tr><td>1.2.3</td><td>2023</td></tr></table></body></html>"""


def test_fetch_returns_clean_text_without_scripts_styles_or_noscript():
    seen = []
    client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, seen)
    final, text = fs.fetch_official_page(TP_URL, client=client)
    assert final == TP_URL and seen == [TP_URL]
    assert "Archer C6(EU)_V3.2_1.2.4 Build 20240101" in text
    assert "Fixes security issues." in text and "1.2.3 2023" in text
    for hidden in ("9.9.9", "8.8.8", "color:red", "<", "\x07"):
        assert hidden not in text


def test_fetch_follows_only_official_redirects():
    seen = []
    client = web({
        "https://tp-link.com/x": httpx.Response(301, headers={"location": "https://www.tp-link.com/in/x"}),
        "https://www.tp-link.com/in/x": httpx.Response(302, headers={"location": "/in/y"}),
        "https://www.tp-link.com/in/y": httpx.Response(200, text="v1.2.4", headers=HTML),
    }, seen)  # fmt: skip
    assert fs.fetch_official_page("https://tp-link.com/x", client=client) == (
        "https://www.tp-link.com/in/y", "v1.2.4",
    )  # fmt: skip
    assert len(seen) == 3


@pytest.mark.parametrize(
    "location",
    ["https://evil.example/x", "http://www.tp-link.com/x", "https://192.168.1.1/",
     "https://localhost/", "https://user:pw@www.tp-link.com/", "//evil.example/x",
     "https://169.254.169.254/latest/meta-data/"],
)  # fmt: skip
def test_fetch_checks_each_redirect_before_following_it(location):
    seen = []
    url = "https://www.tp-link.com/x"
    client = web({url: httpx.Response(302, headers={"location": location})}, seen,
                 follow_redirects=True)  # even a client that would follow on its own  # fmt: skip
    with pytest.raises(fs.FirmwareSyncError, match="redirect"):
        fs.fetch_official_page(url, client=client)
    assert seen == [url]  # the off-list address was never requested


def test_fetch_gives_up_after_five_redirects():
    seen = []
    routes = {f"https://www.tp-link.com/{n}": httpx.Response(302, headers={"location": f"/{n + 1}"})
              for n in range(10)}  # fmt: skip
    with pytest.raises(fs.FirmwareSyncError, match="redirect"):
        fs.fetch_official_page("https://www.tp-link.com/0", client=web(routes, seen))
    assert len(seen) == 6  # the page itself and five redirects


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(404, text="not found", headers=HTML),
        httpx.Response(200, content=b"%PDF-1.7", headers={"content-type": "application/pdf"}),
        httpx.Response(302),  # a redirect with nowhere to go
    ],
)
def test_fetch_failures_are_errors(reply):
    with pytest.raises(fs.FirmwareSyncError):
        fs.fetch_official_page(TP_URL, client=web({TP_URL: reply}, []))


def test_fetch_refuses_an_unofficial_starting_url_without_a_request():
    with pytest.raises(ValueError):
        fs.fetch_official_page("https://evil.example/", client=web({}, []))


def test_fetch_reads_at_most_one_megabyte_and_returns_at_most_40000_chars():
    assert (fs.PAGE_MAX_BYTES, fs.PAGE_TEXT_MAX_CHARS) == (1_048_576, 40_000)
    big = b"<script>" + b"x" * 900_000 + b"</script><p>TAIL 7.7.7</p>"  # a 287 KB page fits
    client = web({TP_URL: httpx.Response(200, content=big, headers=HTML)}, [])
    assert fs.fetch_official_page(TP_URL, client=client)[1] == "TAIL 7.7.7"
    huge = b"<script>" + b"x" * 1_100_000 + b"</script><p>TAIL 7.7.7</p>"
    client = web({TP_URL: httpx.Response(200, content=huge, headers=HTML)}, [])
    assert "7.7.7" not in fs.fetch_official_page(TP_URL, client=client)[1]  # never read
    wordy = b"<p>" + b"a " * 200_000 + b"</p><p>TAIL 7.7.7</p>"
    client = web({TP_URL: httpx.Response(200, content=wordy, headers=HTML)}, [])
    _, text = fs.fetch_official_page(TP_URL, client=client)
    assert "7.7.7" not in text and len(text) <= 40_000
    _, small = fs.fetch_official_page(TP_URL, client=client, max_bytes=1000)
    assert len(small) <= 1000


def tp_link_shaped_page() -> bytes:
    """Shaped like a real TP-Link download page: menus, a header and footer, a sidebar,
    inline SVG icons, scripts and over 15,000 characters of setup guide before the firmware
    table, so the firmware sits past character 14,000 of the readable text and past 262,144
    bytes of markup."""
    icon = '<svg viewBox="0 0 24 24"><title>Archer AX99 9.9.9</title><path d="M0 0h24v24H0z"/></svg>'
    menu = "".join(f'<li><a href="/in/p{n}/">Archer AX{n} V{n} 9.9.{n} {icon}</a></li>'
                   for n in range(400))  # fmt: skip
    guide = "".join(
        f"<p>Step {n}: open the Tether app, sign in with your TP-Link ID and follow the "
        f"quick setup guide for your Archer router. Check the cables and the LED {n}.</p>"
        for n in range(1, 121)
    )  # fmt: skip
    script = "<script>window.__DATA__ = " + json.dumps({"latest": "8.8.8", "pad": "x" * 200_000}) + "</script>"
    return (
        "<!doctype html><html><head><title>Download for Archer C6 | TP-Link India</title>"
        f"<style>.nav{{color:#000}}</style>{script}</head><body>"
        f"<header><div class='logo'>TP-Link Home Networking 7.7.7</div><nav><ul>{menu}</ul></nav></header>"
        f"<aside>Related: Archer C7 firmware 6.6.6 {icon}</aside>"
        f"<main><h1>Archer C6 V3 Setup Guide</h1>{guide}"
        "<h2>Firmware</h2><table><tr><th>Version</th><th>Published</th></tr>"
        "<tr><td>Archer C6(EU)_V3.2_1.2.6 Build 20240515</td><td>2024-05-15</td></tr>"
        "<tr><td>Archer C6(EU)_V3.2_1.2.4 Build 20240101</td><td>2024-01-01</td></tr>"
        "</table><p>Modifications and Bug Fixes: fixes security issues.</p></main>"
        f"<noscript>Please enable JavaScript 5.5.5</noscript>"
        f"<footer>Copyright TP-Link 4.4.4 {icon}<nav>Sitemap 3.3.3</nav></footer></body></html>"
    ).encode()


def test_a_real_sized_vendor_page_keeps_the_firmware_and_drops_the_chrome():
    page = tp_link_shaped_page()
    assert page.index(b"1.2.6 Build") > 262_144  # past the old byte limit
    client = web({TP_URL: httpx.Response(200, content=page, headers=HTML)}, [])
    _, text = fs.fetch_official_page(TP_URL, client=client)
    assert len(text) > 15_000 and text.index("1.2.6 Build 20240515") > 14_000
    assert "Modifications and Bug Fixes" in text and len(text) <= fs.PAGE_TEXT_MAX_CHARS
    for chrome in ("9.9.", "8.8.8", "7.7.7", "6.6.6", "5.5.5", "4.4.4", "3.3.3", "Sitemap",
                   "color:#000", "<"):  # fmt: skip
        assert chrome not in text, chrome
    assert fs.verify_version_grounded("1.2.6", text)
    reply = answer(latest_version="1.2.6", release_date="2024-05-15")
    found = fs.extract_firmware_with_llm(text, **ARGS, client=llm(reply, []))
    assert (found["grounded"], found["accepted_version"]) == (True, "1.2.6")


def test_fetch_client_ignores_proxies_and_never_follows_redirects(monkeypatch):
    made = []
    real_client = httpx.Client

    class Recording(real_client):
        def __init__(self, **kwargs):
            made.append(dict(kwargs))
            kwargs["transport"] = httpx.MockTransport(
                lambda request: httpx.Response(200, text="1.2.4", headers=HTML))
            super().__init__(**kwargs)

    monkeypatch.setattr(fs.httpx, "Client", Recording)
    assert fs.fetch_official_page(TP_URL)[1] == "1.2.4"
    (kwargs,) = made
    assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False


# ---------------------------------------------------------------- grounding


@pytest.mark.parametrize(
    ("version", "page", "grounded"),
    [
        ("1.2.4", "Firmware 1.2.4 Build 20240101", True),
        ("V1.2.4", "Firmware v1.2.4 released", True),
        ("v1.2.4", "Firmware V1.2.4 released", True),
        ("1.2.4", "Archer C6(EU)_V3.2_1.2.4 Build", True),
        ("1.2", "Version 1.2 is out.", True),
        ("1.2.4-rc1", "Notes for 1.2.4-RC1", True),
        ("3.0.1.208681", "Firmware Version: 3.0.1.208681", True),
        ("Version 3.0.1", "Firmware 3.0.1 (build 5)", True),  # same digits in the same order
        ("3.0.1", "Firmware 3-0-1", True),
        ("1.2", "only 11.20 here", False),
        ("1.2", "only 1.2.3 here", False),
        ("1.2", "only 0.1.2 here", False),
        ("3.0.1", "only 3.0.10 here", False),
        ("3.0.1", "only 13.0.1 here", False),
        ("1.2.4", "only 1.2.4.5 here", False),
        ("3.0.1", "steps 3, 0 and 1", False),
        ("1.2.5", "Firmware 1.2.4", False),
        ("beta", "beta", False),
        ("", "1.2.4", False),
        (None, "1.2.4", False),
        ("1.2.4", "", False),
        # a version needs at least two numbers: a lone 1 or 2 is on almost every page
        ("1", "Version 1 is out.", False),
        ("2", "Firmware 2", False),
        ("v2", "Firmware v2", False),
        ("Version 2", "Version 2", False),
        # the same numbers count only with one of . - _ between them, used throughout
        ("3.0.1", "Firmware 3_0_1", True),
        ("10.15.30", "Last checked 10:15:30", False),
        ("12.5.2024", "Published 12/5/2024", False),
        ("3.0.1", "Firmware 3.0-1", False),
        ("3.0.1", "Firmware 3 0 1", False),
        # a suffix the model adds must be on the page right there too
        ("1.2a", "Firmware 1.2 is out.", False),
        ("1.2a", "Firmware 1.2a is out.", True),
        ("V1.0.0 beta", "Firmware V1.0.0 is stable; a beta is coming.", False),
        ("V1.0.0 beta", "Firmware V1.0.0 Beta", True),
        ("1.2.4-rc1", "Firmware 1.2.4 is out.", False),
    ],
)
def test_version_must_appear_on_the_page(version, page, grounded):
    assert fs.verify_version_grounded(version, page) is grounded


@pytest.mark.parametrize(
    ("version", "page", "kept"),
    [
        ("1.2.4", "Firmware 1.2.4 Build 20240101", "1.2.4"),
        ("V1.2.4", "Firmware v1.2.4 released", "1.2.4"),
        ("Version 3.0.1", "Firmware 3.0.1 (build 5)", "3.0.1"),
        ("Firmware Version: 3.0.1", "Firmware 3.0.1 (build 5)", "3.0.1"),
        ("3.0.1", "Firmware 3-0-1", "3-0-1"),
        ("1.2.4-rc1", "Notes for 1.2.4-RC1", "1.2.4-RC1"),
        ("v1.0.0 BETA", "Firmware V1.0.0  Beta", "1.0.0 Beta"),
        ("1.2.5", "Firmware 1.2.4", None),
        ("1", "Version 1", None),
    ],
)
def test_the_version_kept_is_the_one_written_on_the_page(version, page, kept):
    assert fs.grounded_version(version, page) == kept


# ---------------------------------------------------------- LLM extractor

PAGE_TEXT = ("Archer C6 V3 firmware. Latest: 1.2.4 Build 20240101 released 2024-01-01. "
             "Fixes security issues. Older: 1.2.3.")  # fmt: skip
ARGS = {
    "vendor": "TP-Link", "device_model": "Archer C6", "current_version": "1.2.3",
    "official_url": TP_URL, "llm_url": "http://127.0.0.1:8000/v1", "llm_model": "local-main",
}  # fmt: skip


def answer(**fields) -> str:
    base = {"latest_version": "1.2.4", "release_date": "2024-01-01", "security_relevant": True,
            "summary": "Fixes security issues.", "confidence": "high"}  # fmt: skip
    return json.dumps(base | fields)


def llm(reply, seen, status=200):
    """An OpenAI-compatible chat server that always gives ``reply`` (or raises it)."""

    def handler(request):
        seen.append(request)
        if isinstance(reply, Exception):
            raise reply
        content = {"choices": [{"message": {"role": "assistant", "content": reply}}]}
        return httpx.Response(status, json=content)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_extractor_sends_only_secret_free_fields_and_accepts_a_grounded_answer():
    seen = []
    result = fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, api_key=KEY, client=llm(answer(), seen))
    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == "http://127.0.0.1:8000/v1/chat/completions"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(request.content)
    assert body["model"] == "local-main" and body["temperature"] == 0
    assert [message["role"] for message in body["messages"]] == ["system", "user"]
    sent = json.loads(body["messages"][1]["content"])
    assert sent == {"vendor": "TP-Link", "model": "Archer C6", "current_version": "1.2.3",
                    "official_url": TP_URL, "page_text": PAGE_TEXT}  # fmt: skip
    assert result == {
        "latest_version": "1.2.4", "release_date": "2024-01-01", "security_relevant": True,
        "summary": "Fixes security issues.", "confidence": "high", "grounded": True,
        "accepted_version": "1.2.4",
    }  # fmt: skip


def test_extractor_without_a_key_sends_no_authorization():
    seen = []
    fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, api_key=None, client=llm(answer(), seen))
    assert "authorization" not in seen[0].headers


@pytest.mark.parametrize(
    "reply",
    [
        "```json\n" + answer() + "\n```",
        "```\n" + answer() + "\n```",
        "<think>Maybe 9.9.9?</think>\n" + answer(),
        "Here you go: " + answer() + " Hope that helps.",
    ],
)
def test_extractor_reads_json_inside_fences_or_chatter(reply):
    result = fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, client=llm(reply, []))
    assert result["accepted_version"] == "1.2.4"


@pytest.mark.parametrize(
    ("fields", "latest", "confidence", "accepted"),
    [
        ({"latest_version": "1.2.5"}, None, "low", None),  # not on the page: thrown away
        ({"latest_version": None}, None, "low", None),
        ({"confidence": "low"}, "1.2.4", "low", None),  # on the page but unsure: not accepted
        ({"confidence": "medium"}, "1.2.4", "medium", "1.2.4"),
        ({"confidence": "very"}, "1.2.4", "low", None),
        ({"latest_version": 124}, None, "low", None),
    ],
)
def test_extractor_accepts_only_grounded_confident_versions(fields, latest, confidence, accepted):
    result = fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, client=llm(answer(**fields), []))
    assert (result["latest_version"], result["confidence"], result["accepted_version"]) == (
        latest, confidence, accepted,
    )  # fmt: skip
    assert result["grounded"] is (latest is not None)


@pytest.mark.parametrize(
    ("said", "kept"),
    [("V1.2.4", "1.2.4"), ("Version 1.2.4", "1.2.4"), ("1.2.4", "1.2.4")],
)
def test_extractor_keeps_the_version_as_the_page_writes_it(said, kept):
    result = fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS,
                                          client=llm(answer(latest_version=said), []))  # fmt: skip
    assert (result["latest_version"], result["accepted_version"]) == (kept, kept)
    page = PAGE_TEXT.replace("1.2.4 Build", "1.2.4-RC1 Build")
    result = fs.extract_firmware_with_llm(page, **ARGS,
                                          client=llm(answer(latest_version="1.2.4-rc1"), []))  # fmt: skip
    assert result["accepted_version"] == "1.2.4-RC1"


def test_extractor_cleans_odd_fields():
    reply = answer(security_relevant="yes", summary="Line one\nline\x00 two " + "x" * 600,
                   release_date=["2024"])  # fmt: skip
    result = fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, client=llm(reply, []))
    assert result["security_relevant"] is False and result["release_date"] is None
    assert result["summary"].startswith("Line one line two") and len(result["summary"]) <= 300
    assert "\n" not in result["summary"]


@pytest.mark.parametrize(
    ("reply", "status"),
    [
        ("I think it is 1.2.4", 200),
        ('["1.2.4"]', 200),
        (answer(), 500),
        (httpx.ConnectError("refused"), 200),
        (httpx.ReadTimeout("slow"), 200),
    ],
)
def test_extractor_failures_never_mention_the_key(reply, status):
    with pytest.raises(fs.FirmwareSyncError) as raised:
        fs.extract_firmware_with_llm(PAGE_TEXT, **ARGS, api_key=KEY,
                                     client=llm(reply, [], status=status))  # fmt: skip
    assert KEY not in str(raised.value) and KEY not in repr(raised.value)


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8000/v1", "https://llm.example.lan/v1/", "http://studio:8000/v1"]
)
def test_llm_base_url_accepts_http_and_https(url):
    assert fs.validate_llm_base_url(url) == url.rstrip("/")


@pytest.mark.parametrize(
    "url",
    ["", "ftp://studio/v1", "http://user:pw@127.0.0.1:8000/v1", "javascript:alert(1)",
     "http:///v1", "127.0.0.1:8000", "http://127.0.0.1:8000/v1 x"],
)  # fmt: skip
def test_llm_base_url_refuses_the_rest(url):
    with pytest.raises(ValueError):
        fs.validate_llm_base_url(url)


# ------------------------------------------------------------ sync input


def test_sync_input_is_checked():
    assert FirmwareSyncIn(release_url=TP_URL).release_url == TP_URL
    for bad in ("http://www.tp-link.com/x", "javascript:alert(1)", "ftp://tp-link.com/x"):
        with pytest.raises(ValidationError):
            FirmwareSyncIn(release_url=bad)
    assert FirmwareSyncIn(source=" tp\x00-link\n").source == "tp-link"
    assert FirmwareSyncIn(latest_version="1.2\x00.4").latest_version == "1.2.4"
    assert FirmwareSyncIn(latest_version="  ").latest_version is None
    assert FirmwareSyncIn().verified is False
    for field, size in (("source", 61), ("latest_version", 121), ("summary", 4001)):
        with pytest.raises(ValidationError):
            FirmwareSyncIn(**{field: "x" * size})


# --------------------------------------------------------- applying a sync


def sync(conn, device_id, now=NOW, **fields):
    return services.apply_firmware_sync(conn, device_id, FirmwareSyncIn(**fields), now)


def record(conn, device_id):
    return conn.execute(
        "SELECT * FROM firmware_records WHERE device_id = ?", (device_id,)
    ).fetchone()


@pytest.fixture
def router(conn):
    return add_device(conn, add_household(conn))


@pytest.mark.parametrize(
    ("current", "notice", "status"),
    [
        ("1.2.4", "sync_current", "up_to_date"),
        ("1.2.3", "sync_updated", "update_available"),
        ("20240101", "sync_latest_only", "unknown"),  # a build date says nothing about 1.2.4
        (None, "sync_latest_only", "unknown"),
    ],
)
def test_sync_compares_honestly(conn, router, current, notice, status):
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", current_version=current,
                                                    release_url=TP_URL))  # fmt: skip
    assert sync(conn, router, latest_version="1.2.4", source="tp-link.com via local-main",
                summary="Fixes security issues.", verified=True) == notice  # fmt: skip
    row = record(conn, router)
    assert (row["latest_version"], row["update_status"]) == ("1.2.4", status)
    assert (row["last_checked_at"], row["last_verified_at"]) == (iso(NOW), None)
    assert row["current_version"] == current and row["release_url"] == TP_URL
    assert row["notes"] == "2026-12-16 [tp-link.com via local-main]: Fixes security issues."


def test_sync_with_no_installed_version_never_claims_up_to_date(conn, router):
    services.verify_firmware(conn, router, NOW - timedelta(days=5))  # "I checked", no versions
    assert sync(conn, router, latest_version="1.2.4", verified=True) == "sync_latest_only"
    row = record(conn, router)
    assert row["update_status"] == "unknown" and row["latest_version"] == "1.2.4"
    assert row["last_verified_at"] == iso(NOW - timedelta(days=5))


def test_sync_on_a_device_without_a_record_starts_a_tracked_one(conn, router):
    assert sync(conn, router, latest_version="1.2.4", release_url=TP_URL,
                verified=True) == "sync_latest_only"  # fmt: skip
    row = record(conn, router)
    assert (row["tier"], row["latest_version"], row["release_url"], row["update_status"]) == (
        "tracked", "1.2.4", TP_URL, "unknown",
    )  # fmt: skip
    assert row["notes"] == "2026-12-16 [sync]: Latest version 1.2.4."


def test_sync_marks_a_version_it_was_not_told_was_verified(conn, router):
    sync(conn, router, latest_version="1.2.4", source="a script")
    assert record(conn, router)["notes"] == "2026-12-16 [a script]: Latest version 1.2.4. (unverified)"


def test_sync_without_a_version_never_overwrites_what_is_known(conn, router):
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", current_version="1.2.3",
                                                    latest_version="1.2.4"))  # fmt: skip
    assert sync(conn, router, summary="No version found on the page.",
                source="tp-link.com") == "sync_checked_no_version"  # fmt: skip
    row = record(conn, router)
    assert (row["latest_version"], row["update_status"]) == ("1.2.4", "update_available")
    assert row["notes"] == "2026-12-16 [tp-link.com]: No version found on the page."
    assert sync(conn, router) == "sync_checked_no_version"  # nothing to say: nothing written
    assert record(conn, router)["notes"] == row["notes"]


def test_sync_without_a_version_or_a_record_creates_nothing(conn, router):
    assert sync(conn, router, summary="No version found.") == "sync_checked_no_version"
    assert record(conn, router) is None


def test_sync_on_a_missing_device_is_not_found(conn):
    with pytest.raises(services.NotFound):
        sync(conn, 999, latest_version="1.2.4")


def test_sync_notes_keep_manual_notes_and_only_the_newest_sync_lines(conn, router):
    manual = "Bought locally.\nAsk the ISP before updating."
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", notes=manual))
    for day in range(10):
        sync(conn, router, now=NOW + timedelta(days=day), latest_version="1.2.4",
             source="tp-link.com", summary=f"Check {day} " + "x" * 250, verified=True)  # fmt: skip
    notes = record(conn, router)["notes"]
    assert notes.endswith(manual) and notes.startswith("2026-12-25 [tp-link.com]: Check 9 ")
    synced = [line for line in notes.splitlines() if line.startswith("2026-12-")]
    assert 1 < len(synced) < 10 and len("\n".join(synced)) <= 1000
    sync(conn, router, now=NOW + timedelta(days=9), latest_version="1.2.4", source="tp-link.com",
         summary="Again", verified=True)  # same day, same source: replaced, not repeated
    notes = record(conn, router)["notes"]
    assert notes.startswith("2026-12-25 [tp-link.com]: Again\n2026-12-24 [tp-link.com]: Check 8")
    assert notes.count("2026-12-25 [tp-link.com]") == 1 and notes.endswith(manual)


def test_sync_never_pushes_notes_past_the_form_limit(conn, router):
    manual = "m" * 3990
    services.save_firmware(conn, router, FirmwareIn(tier="tracked", notes=manual))
    sync(conn, router, latest_version="1.2.4", source="tp-link.com", summary="Fixed.",
         verified=True)  # fmt: skip
    row = record(conn, router)
    assert row["latest_version"] == "1.2.4" and row["notes"] == manual
    FirmwareIn(notes=row["notes"])  # still a valid form value


# -------------------------------------------------------------- hub endpoint


@pytest.fixture
def hub_router(app_conn):
    home = add_household(app_conn)
    device = add_device(app_conn, home, vendor="TP-Link", model="Archer C6")
    services.save_firmware(app_conn, device, FirmwareIn(tier="tracked", current_version="1.2.3",
                                                        release_url=TP_URL))  # fmt: skip
    app_conn.commit()
    return device


def test_sync_endpoint_is_guarded_and_answers_with_a_notice(client, app_conn, hub_router):
    url = f"/api/ui/devices/{hub_router}/firmware/sync"
    body = {"latest_version": "1.2.4", "source": "tp-link.com via local-main",
            "summary": "Fixes security issues.", "verified": True}  # fmt: skip
    assert client.post(url, json=body).status_code == 403  # no UI header
    assert client.post(url, json=body,
                       headers={**UI, "Origin": "https://evil.example"}).status_code == 403  # fmt: skip
    response = client.post(url, json=body, headers={**UI, "Origin": "http://testserver"})
    assert response.status_code == 200
    assert response.json() == {"ok": True, "notice": "sync_updated",
                               "message": "Official page: a newer version is available."}  # fmt: skip
    assert record(app_conn, hub_router)["latest_version"] == "1.2.4"
    assert client.post("/api/ui/devices/999/firmware/sync", json=body, headers=UI).status_code == 404
    bad = client.post(url, json={"release_url": "http://www.tp-link.com/"}, headers=UI)
    assert bad.status_code == 422


# ---------------------------------------------------------- firmware-sync run


@pytest.fixture
def fleet(app_conn):
    """Five devices: one on endoflife.date, one with an official page, one with a check-in
    reminder only, one with nothing, one whose page is not on an official site."""
    home = add_household(app_conn)
    ids = {}
    for name, target in (("Studio", "192.0.2.5"), ("Router", "192.0.2.1"),
                         ("Camera", "192.0.2.9"), ("Switch", "192.0.2.2"), ("NAS", "192.0.2.3")):
        ids[name] = add_device(app_conn, home, name=name, check_target=target,
                               vendor="TP-Link" if name == "Router" else None,
                               model="Archer C6" if name == "Router" else None)  # fmt: skip
    services.save_firmware(app_conn, ids["Studio"], FirmwareIn(tier="auto", current_version="26.3.1",
                                                               eol_product="macos"))  # fmt: skip
    services.save_firmware(app_conn, ids["Router"], FirmwareIn(tier="tracked", current_version="1.2.3",
                                                               release_url=TP_URL))  # fmt: skip
    services.save_firmware(app_conn, ids["Camera"], FirmwareIn(tier="checkin"))
    services.save_firmware(app_conn, ids["NAS"], FirmwareIn(
        tier="tracked", release_url="https://nas.example.com/firmware"))  # fmt: skip
    app_conn.commit()
    return ids


@pytest.fixture
def endoflife(monkeypatch):
    asked = []
    monkeypatch.setattr(services, "fetch_eol_cycles", lambda product: asked.append(product) or [
        {"cycle": "26", "latest": "26.3.1", "eol": False}])  # fmt: skip
    return asked


def explode_client():
    def handler(request):
        raise AssertionError(f"no request expected, got {request.url}")

    return httpx.Client(transport=httpx.MockTransport(handler))


def run_sync(client, *, web_client=None, llm_client=None, **options):
    return fs.run_firmware_sync(
        hub="http://testserver", llm_url="http://127.0.0.1:8000/v1", llm_model="local-main",
        api_key=KEY, hub_client=client, web_client=web_client or explode_client(),
        llm_client=llm_client or explode_client(), **options,
    )  # fmt: skip


def test_firmware_sync_end_to_end(client, app_conn, fleet, endoflife, capsys):
    web_client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, [])
    llm_seen = []
    summary = run_sync(client, web_client=web_client, llm_client=llm(answer(), llm_seen))
    assert summary == {"checked": 2, "updated": 2, "skipped": 3, "errors": 0}
    assert endoflife == ["macos"]
    router = record(app_conn, fleet["Router"])
    assert (router["latest_version"], router["update_status"]) == ("1.2.4", "update_available")
    assert router["notes"].startswith("2026-12-16 [www.tp-link.com via local-main]: ")
    assert record(app_conn, fleet["Studio"])["update_status"] == "up_to_date"
    sent = json.loads(json.loads(llm_seen[0].content)["messages"][1]["content"])
    assert sent["vendor"] == "TP-Link" and sent["model"] == "Archer C6"
    assert "192.0.2" not in llm_seen[0].content.decode()  # no addresses leave for the LLM
    out = capsys.readouterr()
    assert "checked=2 updated=2 skipped=3 errors=0" in out.out
    assert KEY not in out.out + out.err


def test_dry_run_reads_but_never_writes(client, app_conn, fleet, monkeypatch, capsys):
    monkeypatch.setattr(services, "fetch_eol_cycles", lambda product: pytest.fail("no eol call"))
    web_client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, [])
    summary = run_sync(client, web_client=web_client, llm_client=llm(answer(), []), dry_run=True)
    assert summary == {"checked": 2, "updated": 0, "skipped": 3, "errors": 0}
    assert record(app_conn, fleet["Router"])["latest_version"] is None
    assert record(app_conn, fleet["Studio"])["latest_version"] is None
    out = capsys.readouterr().out
    assert "dry run" in out and "1.2.4" in out


def test_no_llm_uses_only_endoflife_date(client, app_conn, fleet, endoflife):
    assert run_sync(client, use_llm=False) == {"checked": 1, "updated": 1, "skipped": 4, "errors": 0}
    assert record(app_conn, fleet["Router"])["latest_version"] is None


def test_one_device_only(client, app_conn, fleet, endoflife):
    web_client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, [])
    summary = run_sync(client, web_client=web_client, llm_client=llm(answer(), []),
                       device_id=fleet["Router"])  # fmt: skip
    assert summary == {"checked": 1, "updated": 1, "skipped": 0, "errors": 0}
    assert endoflife == []
    with pytest.raises(fs.FirmwareSyncError, match="999"):
        run_sync(client, device_id=999)


def test_ungrounded_answer_records_a_check_but_no_version(client, app_conn, fleet, endoflife):
    web_client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, [])
    summary = run_sync(client, web_client=web_client,
                       llm_client=llm(answer(latest_version="9.9.9", summary="Get 9.9.9!"), []))  # fmt: skip
    assert summary == {"checked": 2, "updated": 1, "skipped": 3, "errors": 0}
    router = record(app_conn, fleet["Router"])
    assert router["latest_version"] is None and router["update_status"] == "unknown"
    assert "9.9.9" not in router["notes"] and "no version" in router["notes"].lower()


def test_llm_failure_is_an_error_and_changes_nothing(client, app_conn, fleet, endoflife, capsys):
    web_client = web({TP_URL: httpx.Response(200, content=PAGE, headers=HTML)}, [])
    summary = run_sync(client, web_client=web_client, llm_client=llm(answer(), [], status=500))
    assert summary == {"checked": 2, "updated": 1, "skipped": 3, "errors": 1}
    assert record(app_conn, fleet["Router"])["latest_version"] is None
    out = capsys.readouterr()
    assert KEY not in out.out + out.err


def test_unreachable_hub_is_an_error_without_the_key():
    with pytest.raises(fs.FirmwareSyncError) as raised:
        fs.run_firmware_sync(hub="http://127.0.0.1:1", api_key=KEY, use_llm=False)
    assert KEY not in str(raised.value)


# ---------------------------------------------------------------------- CLI


def test_firmware_sync_cli_defaults(monkeypatch):
    monkeypatch.delenv("HOME_PULSE_LLM_URL", raising=False)
    monkeypatch.delenv("HOME_PULSE_LLM_MODEL", raising=False)
    args = cli.build_parser().parse_args(["firmware-sync"])
    assert (args.hub, args.llm_url, args.llm_model, args.llm_key_env, args.device_id,
            args.dry_run, args.no_llm) == (
        "http://127.0.0.1:8790", "http://127.0.0.1:8000/v1", "local-main", "OMLX_API_KEY",
        None, False, False,
    )  # fmt: skip


def test_firmware_sync_cli_reads_llm_defaults_from_the_environment(monkeypatch):
    monkeypatch.setenv("HOME_PULSE_LLM_URL", "http://studio:8000/v1")
    monkeypatch.setenv("HOME_PULSE_LLM_MODEL", "qwen-local")
    args = cli.build_parser().parse_args(["firmware-sync"])
    assert (args.llm_url, args.llm_model) == ("http://studio:8000/v1", "qwen-local")


def capture_sync(monkeypatch, summary=None):
    calls = []
    result = summary or {"checked": 0, "updated": 0, "skipped": 0, "errors": 0}
    monkeypatch.setattr(fs, "run_firmware_sync", lambda **kw: calls.append(kw) or result)
    return calls


def test_firmware_sync_cli_passes_options_and_reads_the_key_from_the_environment(monkeypatch):
    calls = capture_sync(monkeypatch)
    monkeypatch.setenv("MY_LLM_KEY", KEY)
    assert cli.main(["firmware-sync", "--llm-key-env", "MY_LLM_KEY", "--device-id", "7",
                     "--dry-run", "--no-llm", "--hub", "http://studio:8790"]) == 0  # fmt: skip
    (kwargs,) = calls
    assert (kwargs["api_key"], kwargs["device_id"], kwargs["dry_run"], kwargs["use_llm"],
            kwargs["hub"]) == (KEY, 7, True, False, "http://studio:8790")  # fmt: skip


def test_firmware_sync_cli_without_a_key_sends_none(monkeypatch):
    calls = capture_sync(monkeypatch)
    monkeypatch.delenv("OMLX_API_KEY", raising=False)
    cli.main(["firmware-sync"])
    assert calls[0]["api_key"] is None


def test_firmware_sync_cli_exit_codes(monkeypatch, capsys):
    capture_sync(monkeypatch, {"checked": 1, "updated": 0, "skipped": 0, "errors": 1})
    assert cli.main(["firmware-sync"]) == 1
    assert cli.main(["firmware-sync", "--llm-url", "ftp://studio/v1"]) == 2
    assert cli.main(["firmware-sync", "--hub", "javascript:alert(1)"]) == 2


def test_firmware_sync_cli_unreachable_hub_exits_2_without_printing_the_key(monkeypatch, capsys):
    monkeypatch.setenv("OMLX_API_KEY", KEY)
    assert cli.main(["firmware-sync", "--hub", "http://127.0.0.1:1", "--no-llm"]) == 2
    out = capsys.readouterr()
    assert "hub" in out.err and KEY not in out.out + out.err
