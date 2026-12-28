"""Unknown-device deduction (#14): the built-in guess and the optional local model.

Everything here is synthetic: real public 3-byte IEEE prefixes followed by made-up device
bytes, documentation addresses, invented names and a made-up API key."""

from __future__ import annotations

import itertools
import json
import re

import httpx
import pytest

from home_pulse import device_deduce as dd
from home_pulse import oui
from home_pulse.models import CATEGORIES, DISCOVERED_ACTIONS

DREAME = "00:ae:f7:00:00:01"
DREAME_2 = "70:c9:32:00:00:02"
ROBOROCK = "24:9e:7d:00:00:05"
TP_LINK = "d4:d6:df:00:00:01"
LINKSYS = "c8:d7:19:00:00:02"
UBIQUITI = "24:a4:3c:00:00:03"
MIKROTIK = "00:0c:42:00:00:04"
NETGEAR = "00:09:5b:00:00:05"
TUYA = "10:d5:61:00:00:06"
CP_PLUS = "14:07:08:00:00:03"
HIKVISION = "c0:56:e3:00:00:04"
APPLE = "1c:1d:d3:00:00:05"
CANON = "00:00:85:00:00:07"
SONY = "f8:4e:17:00:00:08"
DELL = "f8:db:88:00:00:09"
SYNOLOGY = "00:11:32:00:00:0a"
HON_HAI = "44:37:e6:00:00:0b"
UNKNOWN = "00:00:5e:00:53:0c"  # RFC 7042 documentation prefix: no maker
RANDOMISED = "da:a1:19:00:00:07"
KEY = "synthetic-llm-key-not-real"
LLM_URL = "http://127.0.0.1:8000/v1"
MODEL = "gemma-4-12B-it-oQ4e-mtp"


def guess(mac=None, hostname=None, hint=None, services=None, mdns=None) -> dict:
    """The built-in guess, with the vendor hint the hub would store for that MAC."""
    if hint is None and mac:
        hint = oui.RANDOMISED_HINT if oui.is_randomized_mac(mac) else oui.lookup_vendor(mac)
    return dd.deduce_heuristic(mac_address=mac, hostname=hostname, vendor_hint=hint,
                               service_hints=services, mdns_hints=mdns)  # fmt: skip


def short(found: dict) -> tuple[str, str, str, str]:
    return found["label"], found["category"], found["action"], found["confidence"]


# ------------------------------------------------------------ built-in guess


@pytest.mark.parametrize(
    ("clues", "expected"),
    [
        # a private Wi-Fi address: someone's phone or tablet
        ({"mac": RANDOMISED}, ("Personal phone or tablet", "other", "guest", "high")),
        ({"mac": RANDOMISED, "hostname": "Pixel-7"},
         ("Personal phone or tablet", "other", "guest", "high")),
        # robot vacuums, from the maker or the name
        ({"mac": DREAME}, ("Dreame Robot Vacuum", "appliance", "promote", "high")),
        ({"mac": DREAME_2, "hostname": "dreame_vacuum_r2228"},
         ("Dreame Robot Vacuum", "appliance", "promote", "high")),
        ({"mac": ROBOROCK}, ("Roborock Robot Vacuum", "appliance", "promote", "high")),
        ({"mac": UNKNOWN, "hostname": "robot-vacuum"},
         ("Robot Vacuum", "appliance", "promote", "high")),
        # network gear
        ({"mac": TP_LINK, "hostname": "Deco-M5"}, (None, "router", "promote", "high")),
        ({"mac": LINKSYS}, (None, "router", "promote", "high")),
        ({"mac": UBIQUITI}, (None, "router", "promote", "high")),
        ({"mac": MIKROTIK}, (None, "router", "promote", "high")),
        ({"mac": UNKNOWN, "hint": "Linksys Smart Wi-Fi"}, (None, "router", "promote", "high")),
        ({"mac": UNKNOWN, "hostname": "mesh-node-upstairs"}, (None, "router", "promote", "high")),
        ({"mac": TP_LINK, "hint": "TP-Link · Easy Smart Switch"},
         (None, "switch", "promote", None)),
        ({"mac": NETGEAR, "hostname": "GS308-switch"}, (None, "switch", "promote", None)),
        ({"mac": TUYA, "hostname": "smart-switch-hall"}, (None, "iot", "promote", None)),
        # cameras and recorders
        ({"mac": CP_PLUS, "services": "RTSP"}, (None, "camera", "promote", "high")),
        ({"mac": UNKNOWN, "services": "RTSP"}, (None, "camera", "promote", None)),
        ({"mac": HIKVISION, "hostname": "nvr01", "services": "RTSP"},
         (None, "nvr", "promote", None)),
        # personal Apple gear
        ({"mac": APPLE, "services": "iOS/iPadOS"}, ("iPhone or iPad", "other", "guest", "medium")),
        ({"mac": APPLE, "hostname": "Family-iPhone"},
         ("iPhone or iPad", "other", "guest", "medium")),
        ({"mac": UNKNOWN, "hostname": "Galaxy-S23"},
         ("Android phone or tablet", "other", "guest", "medium")),
        # printers
        ({"mac": CANON, "services": "Printer"}, (None, "other", "promote", None)),
        ({"mac": UNKNOWN, "services": "Printer"}, (None, "other", "promote", None)),
        # TVs and streaming
        ({"mac": UNKNOWN, "services": "Google Cast"}, (None, "tv", "promote", None)),
        ({"mac": SONY, "hostname": "BRAVIA-KD-55"}, (None, "tv", "promote", None)),
        # computers and storage
        ({"mac": APPLE, "hostname": "Naveens-MacBook-Pro"}, (None, "computer", "promote", None)),
        ({"mac": APPLE, "hostname": "studio.lan"}, (None, "computer", "promote", None)),
        ({"mac": UNKNOWN, "hostname": "mini.lan"}, (None, "computer", "promote", None)),
        ({"mac": UNKNOWN, "hostname": "macmini"}, (None, "computer", "promote", None)),
        ({"mac": DELL}, (None, "computer", "promote", None)),
        ({"mac": SYNOLOGY}, (None, "computer", "promote", None)),
        ({"mac": UNKNOWN, "services": "NAS/Web"}, (None, "computer", "promote", None)),
        # nothing recognisable: review before trusting
        ({"mac": UNKNOWN}, ("Unidentified network device", "other", "quarantine", "low")),
        ({"mac": None}, ("Unidentified network device", "other", "quarantine", "low")),
        ({"mac": UNKNOWN, "hostname": "box-7f3a"},
         ("Unidentified network device", "other", "quarantine", "low")),
    ],
)
def test_built_in_guess_names_common_home_gear(clues, expected):
    found = guess(**clues)
    for got, want in zip(short(found), expected, strict=True):
        if want is not None:
            assert got == want, (clues, found)
    assert found["source"] == "heuristic"
    assert found["reason"] and len(found["reason"]) <= 200


def test_private_address_reason_explains_what_it_means():
    reason = guess(RANDOMISED)["reason"].lower()
    assert "private" in reason and ("phone" in reason or "tablet" in reason)


def test_unidentified_device_says_to_review_before_trusting():
    found = guess(UNKNOWN)
    assert "trust" in found["reason"].lower()
    assert "Hon Hai" in guess(HON_HAI)["label"]  # a known maker is named, never guessed past
    assert short(guess(HON_HAI))[1:] == ("other", "quarantine", "low")


def test_labels_name_the_maker_when_known():
    assert "Linksys" in guess(LINKSYS)["label"]
    assert "CP Plus" in guess(CP_PLUS, services="RTSP")["label"]
    assert "Canon" in guess(CANON, services="Printer")["label"]
    assert "Synology" in guess(SYNOLOGY)["label"]


def test_every_guess_uses_the_real_vocabulary():
    macs = [None, DREAME, TP_LINK, LINKSYS, CP_PLUS, APPLE, CANON, SONY, DELL, SYNOLOGY,
            HON_HAI, UNKNOWN, RANDOMISED, TUYA]  # fmt: skip
    names = [None, "nvr", "camera", "ont", "deco", "smart switch", "macbook", "tv", "vacuum",
             "echo-dot", "plug", "printer", "studio.lan", "Nintendo-Switch"]  # fmt: skip
    services = [None, "RTSP", "iOS/iPadOS", "Google Cast, AirPlay", "Printer", "NAS/Web",
                "SSH, SMB", "AirPlay, NAS/Web"]  # fmt: skip
    for mac, name, open_ports in itertools.product(macs, names, services):
        found = guess(mac, name, None, open_ports)
        assert found["category"] in CATEGORIES, (mac, name, open_ports, found)
        assert found["action"] in DISCOVERED_ACTIONS, (mac, name, open_ports, found)
        assert found["confidence"] in ("high", "medium", "low")
        assert found["source"] == "heuristic"
        assert 0 < len(found["label"]) <= 60 and found["reason"]
        assert set(found) == {"label", "category", "action", "confidence", "reason", "source"}


@pytest.mark.parametrize("name", ["VoIP Adapter", "IP Address Manager", "VoIP-Adapter-2",
                                  "WiFi Phone", "IPAddressManager"])  # fmt: skip
def test_ip_inside_other_words_is_not_an_iphone_or_ipad(name):
    for clues in ({"hostname": name}, {"hint": name}):
        assert guess(UNKNOWN, **clues)["label"] == "Unidentified network device", (clues, name)


@pytest.mark.parametrize("name", ["Intelligent Home Hub", "intelligent-hub", "Model L200",
                                  "JBL SoundLink", "Pineapple"])  # fmt: skip
def test_a_makers_name_inside_other_words_is_not_that_maker(name):
    # Intelligent is not Intel, Model L200 not Dell, SoundLink not D-Link, Pineapple not Apple
    for clues in ({"hostname": name}, {"hint": name}):
        assert guess(UNKNOWN, **clues)["label"] == "Unidentified network device", (clues, name)


@pytest.mark.parametrize(
    ("clues", "expected"),
    [
        # what a device announces about itself (mDNS) names the exact model
        ({"mac": "30:05:5c:00:00:01", "mdns": "IPP Printer · Brother DCP-L2540DW series"},
         ("Brother DCP-L2540DW series printer", "other", "promote", "high")),
        ({"mac": SONY, "mdns": "Google Cast · BRAVIA VU2; AirPlay · BRAVIA VU2"},
         ("Sony BRAVIA VU2", "tv", "promote", "high")),
        # a TV may hide its address like a phone, but a phone offers no casting
        ({"mac": RANDOMISED, "mdns": "Google Cast · BRAVIA VU2"},
         ("BRAVIA VU2", "tv", "promote", "high")),
        ({"mac": UNKNOWN, "mdns": "Google Cast · Google Nest Mini"},
         ("Google Nest Mini", "iot", "promote", "high")),
        ({"mac": APPLE, "mdns": "AirPlay · AppleTV11,1"}, ("Apple TV", "tv", "promote", "high")),
        ({"mac": APPLE, "mdns": "AirPlay · AudioAccessory5,1"},
         ("Apple HomePod", "iot", "promote", "high")),
        ({"mac": APPLE, "mdns": "AirPlay · Mac14,2"}, ("Apple Mac", "computer", "promote", "medium")),
        ({"mac": UNKNOWN, "mdns": "HomeKit · BSB002"}, ("BSB002", "iot", "promote", "medium")),
        ({"mac": UNKNOWN, "mdns": "Google Cast"},
         ("Google Cast TV or speaker", "tv", "promote", "medium")),
        # a chip maker is not the product's brand
        ({"mac": TUYA, "mdns": "IPP Printer · Label Maker 9"},
         ("Label Maker 9 printer", "other", "promote", "high")),
    ],
)  # fmt: skip
def test_what_a_device_announces_names_it(clues, expected):
    assert short(guess(**clues)) == expected


@pytest.mark.parametrize("name", ["Nothing here yet", "Ring main unit", "With honor"])
def test_an_everyday_word_is_not_a_maker(name):
    assert guess(UNKNOWN, hint=name)["label"] == "Unidentified network device"


def test_telnet_alone_says_nothing_about_what_a_device_is():
    assert guess(UNKNOWN, services="Telnet") == guess(UNKNOWN)


def clues_in(request: str | bytes) -> dict:
    """What a request tells the model about a device: the hub's own facts, then the clues from
    inside the fence, which must be there exactly once."""
    message = json.loads(request)["messages"][1]["content"]
    facts, opened, clues, closed = message.split("\n")
    assert (opened, closed) == ("<untrusted_device_clues>", "</untrusted_device_clues>")
    return json.loads(facts) | json.loads(clues)


def test_mdns_hints_are_scrubbed_before_they_are_sent():
    seen = []
    mine = "00:ae:f7:12:34:56"
    ask(answer(), seen, mac=mine, serials=["SYN-SERIAL-77"], service_hints="Telnet",
        mdns_hints="Google Cast · TV 00AEF7123456 at 192.168.11.9 SYN-SERIAL-77")  # fmt: skip
    sent = seen[0].content.decode()
    clue = clues_in(sent)["mdns_hints"]
    assert clue == "Google Cast · TV [mac] at [ip] [redacted]"
    for secret in ("123456", "12:34:56", "192.168.11.9", "SYN-SERIAL-77"):
        assert secret not in sent, secret


def test_a_wifi_robot_is_not_an_irobot():
    assert "iRobot" not in guess(UNKNOWN, "Wi-Fi Robot")["label"]
    assert guess(UNKNOWN, "iRobot-Roomba")["label"] == "iRobot Robot Vacuum"
    assert guess(UNKNOWN, "RoborockS7")["label"] == "Roborock Robot Vacuum"


@pytest.mark.parametrize(
    ("clues", "label"),
    [
        ({"hostname": "iPad"}, "iPhone or iPad"),
        ({"hostname": "iPhone"}, "iPhone or iPad"),
        ({"hostname": "Family-iPad-2"}, "iPhone or iPad"),
        ({"hostname": "iPhone13"}, "iPhone or iPad"),
        ({"hint": "iPadOS"}, "iPhone or iPad"),
        ({"services": "iOS/iPadOS"}, "iPhone or iPad"),
        ({"hostname": "VoIP Adapter", "services": "iOS/iPadOS"}, "iPhone or iPad"),
        ({"hostname": "Intel"}, "Laptop or PC (Intel Wi-Fi)"),
        ({"hint": "Intel Corporation"}, "Laptop or PC (Intel Wi-Fi)"),
        ({"hostname": "intel_nuc"}, "Laptop or PC (Intel Wi-Fi)"),
        ({"hint": "TPLINK Archer"}, "TP-Link router"),  # however the maker is spelled
        ({"hint": "tp link archer"}, "TP-Link router"),
        ({"hint": "Raspberry-Pi 4"}, "Raspberry Pi"),
    ],
)
def test_whole_words_still_name_the_device(clues, label):
    assert guess(UNKNOWN, **clues)["label"] == label


# --------------------------------------------------------------- the model


def chat(reply, seen, status=200):
    """An OpenAI-compatible chat server that always gives ``reply`` (or raises it)."""

    def handler(request):
        seen.append(request)
        if isinstance(reply, Exception):
            raise reply
        return httpx.Response(status, json={"choices": [{"message": {"content": reply}}]})

    return httpx.Client(transport=httpx.MockTransport(handler))


def answer(**fields) -> str:
    base = {"label": "Dreame L10s robot vacuum", "category": "appliance",
            "recommended_action": "promote", "confidence": "high",
            "reason": "Dreame makes robot vacuums and the name says vacuum."}  # fmt: skip
    return json.dumps(base | fields)


def ask(reply, seen=None, *, mac=DREAME, model=MODEL, key=KEY, status=200, **clues):
    seen = [] if seen is None else seen
    values = {"hostname": "dreame_vacuum_r2228", "vendor_hint": "Dreame",
              "service_hints": None} | clues  # fmt: skip
    return dd.deduce_with_llm(mac_address=mac, llm_url=LLM_URL, llm_model=model, api_key=key,
                              client=chat(reply, seen, status), **values)  # fmt: skip


def test_model_gets_only_secret_free_clues_and_its_answer_is_kept():
    seen = []
    found = ask(answer(), seen, service_hints="SSH")
    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == f"{LLM_URL}/chat/completions"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(request.content)
    assert body["model"] == MODEL and body["temperature"] == 0
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    sent = clues_in(request.content)
    assert sent == {"oui_prefix": "00:ae:f7", "is_randomized_mac": False, "vendor_hint": "Dreame",
                    "hostname": "dreame_vacuum_r2228", "service_hints": "SSH",
                    "mdns_hints": None, "ssdp_hints": None, "tls_hints": None}  # fmt: skip
    assert DREAME not in request.content.decode()  # never the full MAC
    assert found == {"label": "Dreame L10s robot vacuum", "category": "appliance",
                     "action": "promote", "confidence": "high",
                     "reason": "Dreame makes robot vacuums and the name says vacuum.",
                     "source": "gemma4"}  # fmt: skip


def test_a_private_address_sends_no_prefix_and_no_key_sends_no_header():
    seen = []
    ask(answer(), seen, mac=RANDOMISED, key=None, vendor_hint=oui.RANDOMISED_HINT)
    (request,) = seen
    assert "authorization" not in request.headers
    sent = clues_in(request.content)
    assert sent["oui_prefix"] is None and sent["is_randomized_mac"] is True
    assert RANDOMISED[:8] not in request.content.decode()


PI = "b8:27:eb:12:34:56"  # a real maker prefix, a made-up device half


def question_sent(**clues) -> tuple[dict, str]:
    """The clues in the request, and the whole request squashed to letters and digits, so an
    address shows up however it was written."""
    seen = []
    ask(answer(), seen, **({"hostname": None, "vendor_hint": None} | clues))
    (request,) = seen
    body = request.content.decode()
    return clues_in(body), re.sub(r"[\W_]", "", body.lower())


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("BRWB827EB123456", "BRW[mac]"),  # a Brother printer's own default name
        ("brwb827eb123456", "brw[mac]"),
        ("cam-b8-27-eb-12-34-56.lan", "cam-[mac].lan"),
        ("cam_b8_27_eb_12_34_56", "cam_[mac]"),
        ("hub-B8:27:EB:12:34:56", "hub-[mac]"),
        ("hubb827.eb12.3456", "hub[mac]"),
        ("b827eb-123456", "[mac]"),
        ("ESP_123456", "ESP_[mac]"),  # the device half: with oui_prefix that is the full MAC
        ("plug-12-34-56", "plug-[mac]"),
    ],
)
def test_the_devices_own_mac_never_reaches_the_model(name, expected):
    for clue in ("hostname", "vendor_hint", "service_hints"):
        sent, squashed = question_sent(mac=PI, **{clue: name})
        assert sent[clue] == expected
        assert "b827eb123456" not in squashed and "123456" not in squashed
        assert sent["oui_prefix"] == "b8:27:eb"  # the maker prefix alone is still a clue


@pytest.mark.parametrize("clue", dd.CLUES)
def test_a_mac_cut_short_by_an_older_probe_never_reaches_the_model(clue):
    for name, expected in (("Sonos Arc - RINCON_347E5C12345", "Sonos Arc - RINCON_[mac]"),
                           ("BRN347E5C123", "BRN[mac]"), ("Hall 34-7e-5c-12-34", "Hall [mac]"),
                           ("34:7e:5c:12", "[mac]")):  # fmt: skip
        sent, squashed = question_sent(mac="34:7e:5c:12:34:56", **{clue: name})
        assert sent[clue] == expected
        assert "347e5c1" not in squashed and sent["oui_prefix"] == "34:7e:5c"


def test_a_private_address_in_a_name_does_not_give_away_its_prefix():
    sent, squashed = question_sent(mac=RANDOMISED, hostname="phone-DA-A1-19-00-00-07")
    assert sent["hostname"] == "phone-[mac]" and "daa119" not in squashed


def test_another_mac_in_a_name_never_reaches_the_model_in_full():
    # a printer's wired address in the name of its Wi-Fi side; and a row whose MAC is unknown
    for mac in (PI, None):
        sent, squashed = question_sent(mac=mac, hostname="BRNB827EB99AA57",
                                       vendor_hint="Node b8-27-eb-99-aa-58 up")  # fmt: skip
        assert sent["hostname"] == "BRN[mac]"
        assert "99aa57" not in squashed and "99aa58" not in squashed


@pytest.mark.parametrize("name", ["b8_27_eb_99_aa_57", "web8-27-eb-99-aa-57", "b827eb-99aa57"])
def test_a_mac_is_found_in_a_name_even_when_the_row_has_none(name):
    _, squashed = question_sent(mac=None, hostname=name)
    assert "99aa57" not in squashed


def test_a_page_title_with_a_mac_an_ip_and_a_serial_is_scrubbed_before_it_is_sent():
    title = "Cam B827.EB12.3456 at 192.168.50.20. Unit qx-7731-zz"
    sent, squashed = question_sent(mac=PI, vendor_hint=title, serials=["QX-7731-ZZ", None, ""])
    assert sent["vendor_hint"] == "Cam [mac] at [ip]. Unit [redacted]"
    for secret in ("b827eb123456", "123456", "1921685020", "qx7731zz"):
        assert secret not in squashed


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Setup 192.168.1.1", "Setup [ip]"),
        ("http://10.0.0.7:8080/login", "http://[ip]:8080/login"),
        ("ip-192-168-1-23.lan", "ip-[ip].lan"),
        ("cam1-192.168.1.20", "cam1-[ip]"),
        ("cam-2-192-168-1-20", "cam-[ip]"),
        ("v2.192.168.1.20.", "v[ip]."),
        ("LaserJet S/N VNB3K12345", "LaserJet S/N [redacted]"),  # no record of it, but labelled
        ("printer-SN98765432", "printer-SN[redacted]"),
        ("SN_VNB3K12345", "SN_[redacted]"),
        ("Serial Number: VNB3K12345", "Serial Number: [redacted]"),
        # ordinary clues are left alone
        ("dreame_vacuum_r2228", "dreame_vacuum_r2228"),
        ("Archer C6 v4.0.1", "Archer C6 v4.0.1"),
        ("RTSP, iOS/iPadOS, SSH", "RTSP, iOS/iPadOS, SSH"),
        ("Serial console server", "Serial console server"),
    ],
)
def test_addresses_and_serials_go_and_useful_clues_stay(text, expected):
    sent, _ = question_sent(mac=PI, vendor_hint=text)
    assert sent["vendor_hint"] == expected


def test_source_names_gemma_only_for_a_gemma_model():
    assert ask(answer())["source"] == "gemma4"
    assert ask(answer(), model="local-main")["source"] == "llm"


@pytest.mark.parametrize(
    "reply",
    [
        "```json\n" + answer() + "\n```",
        "Here you go:\n" + answer() + "\nHope that helps.",
        "<think>vacuum?</think>" + answer(),
    ],
)
def test_model_answer_is_read_inside_fences_or_chatter(reply):
    assert ask(reply)["label"] == "Dreame L10s robot vacuum"


def test_model_text_is_cleaned_and_capped():
    found = ask(answer(label="Robot\x00 vacuum " + "x" * 90, reason="Because\x1b " + "y" * 300,
                       confidence=" HIGH "))  # fmt: skip
    assert "\x00" not in found["label"] and len(found["label"]) <= 60
    assert found["label"].startswith("Robot vacuum")
    assert "\x1b" not in found["reason"] and len(found["reason"]) <= 160
    assert found["confidence"] == "high"


@pytest.mark.parametrize(
    "reply",
    [
        answer(category="spaceship"),
        answer(recommended_action="block"),
        answer(confidence="certain"),
        answer(label=""),
        answer(label=None),
        answer(reason=None),
        "not json at all",
        json.dumps(["a", "list"]),
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
    ],
)
def test_any_bad_answer_or_failure_gives_none(reply, capsys):
    assert ask(reply) is None
    out = capsys.readouterr()
    assert KEY not in out.out + out.err and out.out + out.err == ""  # nothing printed


@pytest.mark.parametrize("status", [401, 500])
def test_an_http_error_gives_none(status):
    assert ask(answer(), status=status) is None


@pytest.mark.parametrize("url", ["", "ftp://127.0.0.1/v1", "http://user:pw@127.0.0.1/v1"])
def test_a_bad_model_address_gives_none_without_a_request(url):
    seen = []
    result = dd.deduce_with_llm(mac_address=DREAME, hostname=None, vendor_hint=None,
                                service_hints=None, llm_url=url, llm_model=MODEL,
                                client=chat(answer(), seen))  # fmt: skip
    assert result is None and seen == []


def test_own_client_ignores_proxy_settings(monkeypatch):
    made = []
    real = httpx.Client

    def spy(**options):
        made.append(options)
        return real(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"choices": [{"message": {
                "content": answer()}}]})), **options)  # fmt: skip

    monkeypatch.setattr(dd.httpx, "Client", spy)
    found = dd.deduce_with_llm(mac_address=DREAME, hostname=None, vendor_hint="Dreame",
                               service_hints=None, llm_url=LLM_URL, llm_model=MODEL)  # fmt: skip
    assert found and found["source"] == "gemma4"
    assert made and made[0]["trust_env"] is False and made[0]["follow_redirects"] is False
