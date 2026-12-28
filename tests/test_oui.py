"""Offline vendor lookup and category guesses. MACs are synthetic: a real public 3-byte IEEE
prefix followed by made-up device bytes (00:00:0x)."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

from home_pulse import oui, oui_table
from home_pulse.models import CATEGORIES

TP_LINK = "d4:d6:df:00:00:01"
BELKIN = "e8:9f:80:00:00:02"
CP_PLUS = "14:07:08:00:00:03"
DAHUA = "08:ed:ed:00:00:04"
MXCHIP = "88:a6:8d:00:00:01"
ROBOROCK = "24:9e:7d:00:00:05"
ESPRESSIF = "08:3a:8d:00:00:06"
RANDOMISED = "da:a1:19:00:00:07"  # second-lowest bit of the first byte set: made up by the device


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("02:00:00:00:00:01", True),
        (RANDOMISED, True),
        ("DA-A1-19-00-00-07", True),
        ("2:0:0:0:0:1", True),
        (TP_LINK, False),
        ("00:00:5e:00:53:01", False),
        ("not-a-mac", False),
        ("", False),
        (None, False),
    ],
)
def test_is_randomized_mac(mac, expected):
    assert oui.is_randomized_mac(mac) is expected


@pytest.mark.parametrize(
    ("mac", "vendor"),
    [
        (TP_LINK, "TP-Link"),
        ("D4-D6-DF-00-00-01", "TP-Link"),
        ("d4:d6:df:0:0:1", "TP-Link"),
        (BELKIN, "Belkin / Linksys"),
        (CP_PLUS, "CP Plus"),
        (DAHUA, "Dahua"),
        (ROBOROCK, "Roborock"),
        (ESPRESSIF, "Espressif"),
        # #14: prefixes seen in real home scans, checked against the IEEE MA-L registry
        ("00:ae:f7:00:00:08", "Dreame"),
        ("70:c9:32:00:00:09", "Dreame"),
        ("1c:1d:d3:00:00:0a", "Apple"),
        ("44:37:e6:00:00:0b", "Hon Hai / Foxconn"),
        ("84:30:95:00:00:0c", "Hon Hai / Foxconn"),
        ("40:49:0f:00:00:0d", "Hon Hai / Foxconn"),
        # #21: checked against the IEEE registries of 2026-12-22
        (MXCHIP, "Shanghai MXCHIP"),
        ("30:05:5c:00:00:0e", "Brother"),
        ("38:94:e0:00:00:0f", "Syrotech"),
        ("8c:1f:64:00:00:10", None),  # a block the IEEE splits between many small makers
    ],
)
def test_lookup_vendor_finds_known_prefixes_in_any_spelling(mac, vendor):
    assert oui.lookup_vendor(mac) == vendor


@pytest.mark.parametrize(
    "mac", [None, "", "   ", "zz:zz", "d4:d6:df", "00:00:5e:00:53:01", RANDOMISED, "02:00:00:00:00:01"]
)
def test_lookup_vendor_is_none_for_blank_malformed_unknown_or_randomised(mac):
    assert oui.lookup_vendor(mac) is None


def test_table_covers_the_required_vendor_families():
    vendors = set(oui.OUI_VENDORS.values())
    required = {
        "Apple", "TP-Link", "Linksys", "Belkin / Linksys", "CP Plus", "Dahua", "Hikvision",
        "ZTE", "Huawei", "Nokia", "FiberHome", "Ubiquiti", "MikroTik", "ASUS", "Netgear",
        "D-Link", "Samsung", "LG", "Sony", "Google", "Amazon", "Raspberry Pi", "Espressif",
        "Tuya", "Xiaomi", "Roborock", "Sonos", "Synology", "QNAP", "Intel", "Realtek", "HP",
        "Canon", "Brother", "Dell", "Lenovo", "Dreame", "Hon Hai / Foxconn",
    }  # fmt: skip
    assert required <= vendors


def test_table_covers_the_makers_added_for_origin_labels():
    vendors = set(oui.OUI_VENDORS.values())
    assert {
        "Shanghai MXCHIP", "Philips / Signify", "Syrotech", "Epson", "OnePlus", "Motorola",
        "Vivo", "Oppo", "Realme", "Qualcomm", "Broadcom", "MediaTek", "AzureWave", "Lite-On",
        "Murata", "Shelly", "Microsoft", "Nintendo",
    } <= vendors  # fmt: skip


def test_table_holds_only_clean_globally_assigned_prefixes_and_says_how_many():
    prefixes = oui.OUI_VENDORS
    sizes = Counter(len(prefix.replace(":", "")) for prefix in prefixes)
    assert sizes == {6: 13490, 7: 29, 9: 19}  # MA-L, MA-M and MA-S blocks, as the header says
    assert "13538 prefixes for 98 makers: 13490 MA-L, 29 MA-M, 19 MA-S" in oui_table.__doc__
    assert sum(len(block.split()) for block in oui_table.PREFIXES.values()) == len(prefixes)
    for prefix in prefixes:
        assert re.fullmatch(r"([0-9a-f]{2}:){2}[0-9a-f]{2}(:[0-9a-f]|:[0-9a-f]{2}:[0-9a-f])?",
                            prefix), prefix  # fmt: skip
        assert not int(prefix[:2], 16) & 3, prefix  # never multicast, never self-assigned
    assert Path(oui_table.__file__).stat().st_size < 150_000  # compact: no raw registry


@pytest.mark.parametrize("digits", [7, 9])
def test_a_smaller_ieee_block_belongs_to_its_own_maker_only(digits):
    """MA-M and MA-S blocks split one three-byte prefix between makers: the neighbours of a
    listed block are strangers."""
    blocks = [p.replace(":", "") for p in oui.OUI_VENDORS if len(p.replace(":", "")) == digits]
    for block in blocks:
        vendor = oui.OUI_VENDORS[oui._prefix(block)]
        full = block + "0" * (12 - digits)
        assert oui.lookup_vendor(":".join(full[i:i + 2] for i in range(0, 12, 2))) == vendor
        assert oui._prefix(block[:6]) not in oui.OUI_VENDORS, block


def test_every_maker_has_a_role_and_a_country_unless_it_is_not_certain():
    assert set(oui.VENDOR_META) == set(oui.VENDOR_NAMES)
    assert set(oui._COUNTRY_OF) <= set(oui.VENDOR_NAMES) and oui.MODULE_MAKERS <= set(oui.VENDOR_NAMES)
    listed = [name for names in oui._COUNTRIES.values() for name in names]
    assert len(listed) == len(set(listed))  # one country each
    assert {meta["role"] for meta in oui.VENDOR_META.values()} == {"brand", "module_maker"}
    assert [n for n, meta in oui.VENDOR_META.items() if meta["country"] is None] == ["Syrotech"]


@pytest.mark.parametrize(
    ("mac", "info"),
    [
        (MXCHIP, {"vendor": "Shanghai MXCHIP", "country": "China", "role": "module_maker"}),
        (ESPRESSIF, {"vendor": "Espressif", "country": "China", "role": "module_maker"}),
        (CP_PLUS, {"vendor": "CP Plus", "country": "India", "role": "brand"}),
        ("38:94:e0:00:00:0f", {"vendor": "Syrotech", "country": None, "role": "brand"}),
        (RANDOMISED, None), ("00:00:5e:00:53:01", None), (None, None), ("junk", None),
    ],
)  # fmt: skip
def test_vendor_info_says_who_where_and_whether_only_the_module_is_theirs(mac, info):
    assert oui.vendor_info(mac) == info


def test_a_typed_vendor_counts_only_under_exactly_its_name():
    assert oui.named_vendor_info("tp link")["vendor"] == "TP-Link"
    assert oui.named_vendor_info("Apple") == {"vendor": "Apple", "country": "United States",
                                              "role": "brand"}  # fmt: skip
    for name in (None, "", "  ", "Applewood", "Northwind"):
        assert oui.named_vendor_info(name) is None


@pytest.mark.parametrize(
    ("hint", "page"),
    [
        ("TP-Link · Archer C6", "Archer C6"), ("Belkin / Linksys · Linksys Smart Wi-Fi",
                                               "Linksys Smart Wi-Fi"),
        ("Linksys Smart Wi-Fi Router", "Linksys Smart Wi-Fi Router"), ("Archer C6", "Archer C6"),
        ("Login · Home", "Login · Home"),  # the page's own title has a dot
        ("TP-Link", None), ("tp-link", None), (oui.RANDOMISED_HINT, None), (None, None), ("", None),
    ],
)  # fmt: skip
def test_banner_part_keeps_only_what_the_devices_own_page_says(hint, page):
    assert oui.banner_part(hint) == page


@pytest.mark.parametrize(
    ("vendor", "hostname", "hint", "category"),
    [
        ("CP Plus", "CPPLUS-NVR", None, "nvr"),
        ("Dahua", None, "DVR Login", "nvr"),
        ("Hikvision", "nvr01", None, "nvr"),
        ("CP Plus", None, None, "camera"),
        ("Dahua", "front-door", None, "camera"),
        (None, "ipcamera-gate", None, "camera"),
        (None, None, "GPON Home Gateway", "modem_ont"),
        (None, None, "Boa/0.94.14rc21", "other"),  # Boa also serves cheap cameras: not proof
        ("FiberHome", None, None, "modem_ont"),
        (None, None, "EPON ONU", "modem_ont"),
        (None, "syrotech-ont", None, "modem_ont"),
        ("TP-Link", "Deco-M5", None, "router"),
        ("Belkin / Linksys", None, None, "other"),  # Belkin also makes plugs and chargers
        ("Belkin", None, None, "other"),
        ("Belkin / Linksys", None, "Belkin / Linksys · Linksys Smart Wi-Fi", "router"),
        ("Belkin / Linksys", "Velop-Node", None, "router"),
        ("Linksys", None, None, "router"),
        ("Ubiquiti", None, None, "router"),
        ("MikroTik", None, None, "router"),
        (None, None, "Archer C6", "router"),
        ("Netgear", "GS308-switch", None, "switch"),
        (None, "smart-switch-hall", None, "iot"),  # a wall switch, not a network switch
        (None, "Smart Switch", None, "iot"),
        (None, "Bedroom light switch", None, "iot"),
        ("Tuya", "switch-2gang", None, "iot"),
        (None, "Sonoff-Switch", None, "iot"),
        ("Espressif", "ESP-switch", None, "iot"),
        # #4: a managed Ethernet switch's own page says "Smart Switch"; a wall switch does not
        ("TP-Link", None, "TP-Link · Easy Smart Switch", "switch"),
        ("TP-Link", None, "Smart Switch", "switch"),
        ("D-Link", None, "D-Link Smart Switch", "switch"),
        ("Netgear", "smart-switch", None, "switch"),
        (None, None, "Cisco Small Business Smart Switch", "switch"),
        ("Linksys", None, "Linksys Smart Switch LGS308", "switch"),
        ("MikroTik", "crs-switch", None, "switch"),
        ("Ubiquiti", None, "UniFi Switch", "switch"),
        ("Tuya", None, "Smart Switch", "iot"),
        ("Espressif", "smart-switch", None, "iot"),
        (None, "Sonoff smart switch", None, "iot"),
        ("Belkin / Linksys", None, "Wemo Smart Switch", "iot"),
        ("TP-Link", "Tapo-smart-switch", None, "iot"),
        ("TP-Link", None, "Smart Wi-Fi Light Switch", "iot"),
        (None, "power-strip", None, "iot"),
        (None, "desk-lamp", None, "iot"),
        (None, "door-sensor", None, "iot"),
        (None, "smart-socket", None, "iot"),
        ("Apple", "Naveens-MacBook-Pro", None, "computer"),
        ("Apple", "Mac-Studio", None, "computer"),
        ("Apple", "macmini", None, "computer"),
        ("Dell", None, None, "computer"),
        ("Lenovo", None, None, "computer"),
        ("Sony", "BRAVIA-KD-55", None, "tv"),
        ("Roku", None, None, "tv"),
        ("Amazon", "Living-Room-FireTV", None, "tv"),
        (None, "Bedroom-TV", None, "tv"),
        ("Roborock", None, None, "appliance"),
        (None, "robot-vacuum", None, "appliance"),
        ("Espressif", "ESP_1A2B3C", None, "iot"),
        ("Tuya", None, None, "iot"),
        ("Amazon", "echo-dot", None, "iot"),
        ("Apple", "HomePod-Kitchen", None, "iot"),
        ("Apple", "iPhone", None, "other"),  # Apple alone could be anything
        ("TP-Link", None, None, "other"),  # TP-Link also makes plugs and cameras
        (None, None, oui.RANDOMISED_HINT, "other"),
        (None, None, None, "other"),
        ("", "", "", "other"),
    ],
)
def test_suggest_category_is_conservative(vendor, hostname, hint, category):
    assert oui.suggest_category(vendor, hostname, hint) == category


def test_every_suggested_category_is_a_real_category():
    samples = [None, "nvr", "camera", "ont", "router", "switch", "mac", "tv", "vacuum", "echo"]
    for vendor in [None, *set(oui.OUI_VENDORS.values())]:
        for word in samples:
            assert oui.suggest_category(vendor, word, word) in CATEGORIES


@pytest.mark.parametrize(
    ("vendor", "detail", "expected"),
    [
        ("TP-Link", "Archer C6", "TP-Link · Archer C6"),
        ("TP-Link", None, "TP-Link"),
        (None, "Archer C6", "Archer C6"),
        (None, None, None),
        ("TP-Link", "TP-LINK", "TP-Link"),  # the page only repeats the vendor
        ("TP-Link", "TP-Link · Archer C6", "TP-Link · Archer C6"),  # already composed
        ("TP-Link", "x" * 200, ("TP-Link · " + "x" * 200)[:160]),
    ],
)
def test_compose_hint(vendor, detail, expected):
    assert oui.compose_hint(vendor, detail) == expected


@pytest.mark.parametrize(
    ("stored", "fresh", "kept"),
    [
        (None, "TP-Link", "TP-Link"),  # nothing stored yet: take it
        ("", "TP-Link", "TP-Link"),
        ("TP-Link · Archer C6", None, "TP-Link · Archer C6"),  # no news: keep
        ("TP-Link · Archer C6", "TP-Link", "TP-Link · Archer C6"),  # less detail: keep
        ("TP-Link", "TP-Link · Archer C6", "TP-Link · Archer C6"),  # more detail: upgrade
        ("Randomised address, likely a phone or tablet", oui.RANDOMISED_HINT, oui.RANDOMISED_HINT),
    ],
)
def test_pick_hint_never_loses_detail(stored, fresh, kept):
    assert oui.pick_hint(stored, fresh) == kept


def test_normalize_mac_lives_here_and_is_shared_with_the_probe():
    from home_pulse import probe

    assert probe.normalize_mac is oui.normalize_mac
    assert oui.normalize_mac("D4-D6-DF-0-0-1") == "d4:d6:df:00:00:01"
