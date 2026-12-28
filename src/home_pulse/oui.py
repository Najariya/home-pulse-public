"""Offline MAC vendor lookup and a cautious device-category guess. No network calls.

The first three bytes of a MAC address (the OUI) are assigned by the IEEE to one maker, so
``d4:d6:df:..`` is a TP-Link part. A MAC whose "locally administered" bit is set (value 2 in
the first byte) was made up by the device itself, usually a phone or tablet hiding its real
address; those never get a vendor because the prefix belongs to nobody.

The prefixes live in ``oui_table.py``, copied from the IEEE registries by
``scripts/build_oui_table.py`` for the makers common in Indian homes. The IEEE sells blocks in
three sizes (MA-L, MA-M, MA-S), so a longer prefix is looked up first. A prefix that is not
listed stays unknown rather than being guessed.

``VENDOR_META`` adds where each maker comes from and whether it makes whole products or only
the Wi-Fi part inside other brands' products.
"""

from __future__ import annotations

import re

from .oui_table import PREFIXES

RANDOMISED_HINT = "Randomised address (likely phone or tablet)"
MAX_HINT_LENGTH = 160

_MAC_RE = re.compile(r"^[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}$")


def normalize_mac(value: str) -> str:
    """Lower-case, colon-separated, zero-padded MAC (macOS prints ``a:b:c:d:e:f``)."""
    text = value.strip().lower()
    if not _MAC_RE.match(text):
        raise ValueError("MAC address must look like aa:bb:cc:dd:ee:ff")
    return ":".join(part.zfill(2) for part in re.split(r"[:-]", text))


def _normalized(mac: str | None) -> str | None:
    try:
        return normalize_mac(mac) if mac else None
    except ValueError:
        return None


def is_randomized_mac(mac: str | None) -> bool:
    """True for a self-assigned ("private Wi-Fi") address. False for blank or malformed."""
    mac = _normalized(mac)
    return mac is not None and bool(int(mac[:2], 16) & 2)


def is_group_mac(mac: str | None) -> bool:
    """True for a multicast or broadcast address, which never belongs to one device."""
    mac = _normalized(mac)
    return mac is not None and bool(int(mac[:2], 16) & 1)


def is_factory_mac(mac: str | None) -> bool:
    """True for an address a maker gave to one network part (neither self-assigned nor
    multicast), the only kind steady enough to follow a device by."""
    return _normalized(mac) is not None and not is_randomized_mac(mac) and not is_group_mac(mac)


def lookup_vendor(mac: str | None) -> str | None:
    """The maker that owns this MAC's prefix, or None when blank, malformed, randomised or
    not in the table."""
    mac = _normalized(mac)
    if mac is None or is_randomized_mac(mac):
        return None
    # aa:bb:cc:dd:e (MA-S, 36 bits), aa:bb:cc:d (MA-M, 28), then aa:bb:cc (MA-L, 24)
    return next((OUI_VENDORS[mac[:n]] for n in (13, 10, 8) if mac[:n] in OUI_VENDORS), None)


def vendor_info(mac: str | None) -> dict[str, str | None] | None:
    """The maker of this MAC's network part with its ``country`` (None when not certain) and
    ``role``, or None when the maker is unknown."""
    vendor = lookup_vendor(mac)
    return {"vendor": vendor, **VENDOR_META[vendor]} if vendor else None


def named_vendor_info(name: str | None) -> dict[str, str | None] | None:
    """The same for a maker typed in by hand, when it is one we know under exactly that name."""
    vendor = _LABELS.get(_squash(name or ""))
    return {"vendor": vendor, **VENDOR_META[vendor]} if vendor else None


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def compose_hint(vendor: str | None, detail: str | None) -> str | None:
    """``Vendor · detail`` (for example ``TP-Link · Archer C6``), skipping whichever half
    only repeats the other. At most 160 characters."""
    if vendor and detail:
        if _squash(detail) in _squash(vendor):
            detail = None
        elif _squash(vendor) in _squash(detail):
            vendor = None
    text = " · ".join(part for part in (vendor, detail) if part)
    return text[:MAX_HINT_LENGTH] or None


def pick_hint(stored: str | None, fresh: str | None) -> str | None:
    """The hint to keep for a device seen again: the fresh one, unless it adds nothing to
    what is stored (so a quiet round never wipes out a web-page title learned earlier)."""
    if stored and (not fresh or _squash(fresh) in _squash(stored)):
        return stored
    return fresh


def banner_part(hint: str | None) -> str | None:
    """The web-page title inside a vendor hint: ``TP-Link · Archer C6`` gives ``Archer C6``. None
    for a bare maker's name or the randomised-address note, which are not something the device
    said."""
    if not hint or hint == RANDOMISED_HINT or _squash(hint) in _LABELS:
        return None
    vendor, dot, detail = hint.partition(" · ")
    return detail if dot and _squash(vendor) in _LABELS else hint


# Checked in order; the first rule with a matching word wins. ``words`` must equal a whole
# word of the text; ``parts`` may sit inside a longer word (``NaveensMacBookPro``). The generic
# network ``switch`` comes last, after the smart-home words, so a smart wall switch is ``iot``.
_CATEGORY_RULES: tuple[tuple[str, frozenset[str], tuple[str, ...]], ...] = (
    ("nvr", frozenset({"nvr", "dvr", "xvr"}), ()),
    ("camera", frozenset({"cam", "ipc", "dome", "bullet", "dahua", "ezviz", "imou"}),
     ("camera", "ipcam", "webcam", "hikvision", "cpplus")),
    ("modem_ont", frozenset({"ont", "onu", "gpon", "epon", "xpon", "ftth", "modem", "fiberhome"}),
     ("syrotech", "fiberhome")),
    ("router", frozenset({"router", "deco", "archer", "gateway", "mesh", "velop", "linksys",
                          "ubiquiti", "unifi", "mikrotik", "routeros", "openwrt", "orbi", "eero"}),
     ("linksys", "mikrotik", "ubiquiti")),
    ("computer", frozenset({"mac", "imac", "macbook", "macmini", "macstudio", "macpro", "laptop",
                            "desktop", "thinkpad", "dell", "lenovo"}),
     ("macbook", "macmini", "macstudio")),
    ("tv", frozenset({"tv", "bravia", "roku", "firetv", "appletv", "androidtv", "smarttv",
                      "chromecast", "webos", "tizen"}), ("bravia", "firetv", "chromecast")),
    ("appliance", frozenset({"vacuum", "roborock", "roomba", "dreame", "ecovacs", "washer",
                             "dishwasher", "fridge", "refrigerator"}), ("roborock", "vacuum")),
    ("iot", frozenset({"espressif", "esp", "tuya", "echo", "alexa", "homepod", "tasmota",
                       "shelly", "sonoff", "wemo", "plug", "bulb", "lamp", "light", "sensor",
                       "strip", "socket"}),
     ("espressif", "homepod", "smartswitch", "smartplug")),
    ("switch", frozenset({"switch"}), ()),
)  # fmt: skip
# Belkin's own prefixes are labelled "Belkin / Linksys" because Linksys routers often carry
# them, but Belkin also makes plugs and chargers: that label alone is no sign of a router.
_BELKIN_LABEL = "belkin / linksys"
# "Smart Switch" means two different things. From a network maker (TP-Link's Easy Smart
# Switch, Netgear's smart managed switches) it is a network switch; from a smart-home maker,
# or with a light, plug or fan in the name, it is a wall switch.
_NETWORK_SWITCH_MAKERS = ("tplink", "dlink", "netgear", "ubiquiti", "unifi", "cisco",
                          "mikrotik", "linksys")  # fmt: skip
_SMART_HOME_MAKERS = ("tuya", "espressif", "sonoff", "wemo", "shelly", "tasmota", "tapo", "kasa")
_WALL_SWITCH_WORDS = frozenset({"light", "lamp", "bulb", "plug", "socket", "wall", "gang", "fan",
                                "dimmer"})  # fmt: skip


def _network_switch(words: set[str], squashed: str) -> bool:
    return (
        ("switch" in words or "smartswitch" in squashed)
        and any(maker in squashed for maker in _NETWORK_SWITCH_MAKERS)
        and not any(maker in squashed for maker in _SMART_HOME_MAKERS)
        and not words & _WALL_SWITCH_WORDS
    )


def suggest_category(vendor: str | None, hostname: str | None, hint: str | None) -> str:
    """A cautious first guess at the device category for a newly tracked device, from its
    vendor, hostname and web-page hint. Anything unclear is ``other``; Naveen can change it.
    Always returns a key of ``models.CATEGORIES``."""
    text = " ".join(part for part in (vendor, hostname, hint) if part).lower()
    text = text.replace(_BELKIN_LABEL, "belkin")
    if "nintendo" in text:
        return "other"  # a Nintendo Switch is not a network switch
    words = set(re.findall(r"[a-z]+", text))
    squashed = _squash(text)
    if _network_switch(words, squashed):
        return "switch"
    for category, exact, parts in _CATEGORY_RULES:
        if words & exact or any(part in squashed for part in parts):
            return category
    return "other"


# --------------------------------------------------------------------- the table


def _prefix(digits: str) -> str:
    """``70b3d5abc`` as the start of a MAC address: ``70:b3:d5:ab:c``."""
    return ":".join(digits[at:at + 2] for at in range(0, len(digits), 2))


OUI_VENDORS: dict[str, str] = {
    _prefix(digits): vendor for vendor, block in PREFIXES.items() for digits in block.split()
}
VENDOR_NAMES: tuple[str, ...] = tuple(PREFIXES)
_LABELS = {_squash(name): name for name in VENDOR_NAMES}

# Where the maker is from: the country its brand was built up in, not where a unit was made.
# Syrotech is left out: it sells as an Indian brand but registers its prefixes in Hong Kong.
_COUNTRIES: dict[str, tuple[str, ...]] = {
    "China": ("TP-Link", "Mercusys", "Tenda", "Huawei", "ZTE", "FiberHome", "Dahua", "Hikvision",
              "EZVIZ", "Uniview", "Reolink", "Xiaomi", "OnePlus", "Oppo", "Vivo", "Realme",
              "Honor", "Hisense", "TCL", "Skyworth", "Dreame", "Roborock", "Midea", "Haier",
              "Aqara", "Broadlink", "Lenovo", "Shanghai MXCHIP", "Espressif", "Tuya", "FN-Link",
              "AI-Link", "Gaoshengda", "Bilian"),
    "United States": ("Linksys", "Belkin / Linksys", "Ubiquiti", "Netgear", "Eero", "Cisco",
                      "Wyze", "Apple", "Google", "Amazon", "Ring", "Microsoft", "Motorola",
                      "Roku", "Sonos", "Bose", "iRobot", "Dell", "HP", "Qualcomm", "Broadcom",
                      "Intel", "Silicon Labs", "Texas Instruments"),
    "Taiwan": ("ASUS", "D-Link", "Sercomm", "Arcadyan", "Acer", "MSI", "Gigabyte", "Synology",
               "QNAP", "Hon Hai / Foxconn", "Realtek", "MediaTek", "AzureWave", "Lite-On", "USI",
               "AMPAK"),
    "Japan": ("Sony", "Nintendo", "Panasonic", "Daikin", "Canon", "Epson", "Brother", "Murata"),
    "South Korea": ("Samsung", "LG", "LG Innotek", "Samsung Electro-Mechanics"),
    "India": ("CP Plus", "Netlink", "Digisol"),
    "United Kingdom": ("Raspberry Pi", "Nothing", "Dyson"),
    "Netherlands": ("Philips / Signify", "Genexis"),
    "Finland": ("Nokia",),
    "Latvia": ("MikroTik",),
    "Bulgaria": ("Shelly",),
}  # fmt: skip
# These make the Wi-Fi or network part inside other companies' products, so their name alone
# does not say whose product it is.
MODULE_MAKERS = frozenset({
    "Shanghai MXCHIP", "Espressif", "Tuya", "Hon Hai / Foxconn", "Realtek", "Qualcomm",
    "Broadcom", "MediaTek", "AzureWave", "Lite-On", "Intel", "Murata", "USI", "AMPAK", "FN-Link",
    "AI-Link", "Gaoshengda", "Bilian", "Silicon Labs", "Texas Instruments", "LG Innotek",
    "Samsung Electro-Mechanics",
})  # fmt: skip
# Model identifiers Macs announce, by the name Apple gives them. Only what Apple's own "Identify
# your Mac" pages list (support.apple.com 102869, 108052, 102852, 102231 and 108054, read on
# 23 Dec 2026; models from 2020 on). One that is not here is shown as it is, never guessed.
_APPLE_MACS: dict[str, str] = {
    "MacBook Air (M1, 2020)": "MacBookAir10,1",
    "MacBook Air (Retina, 13-inch, 2020)": "MacBookAir9,1",
    "MacBook Air (M2, 2022)": "Mac14,2",
    "MacBook Air (15-inch, M2, 2023)": "Mac14,15",
    "MacBook Air (13-inch, M3, 2024)": "Mac15,12",
    "MacBook Air (15-inch, M3, 2024)": "Mac15,13",
    "MacBook Air (13-inch, M4, 2025)": "Mac16,12",
    "MacBook Air (15-inch, M4, 2025)": "Mac16,13",
    "MacBook Air (13-inch, M5)": "Mac17,3",
    "MacBook Air (15-inch, M5)": "Mac17,4",
    "MacBook Pro (13-inch, 2020)": "MacBookPro16,2 MacBookPro16,3",
    "MacBook Pro (13-inch, M1, 2020)": "MacBookPro17,1",
    "MacBook Pro (14-inch, 2021)": "MacBookPro18,3 MacBookPro18,4",
    "MacBook Pro (16-inch, 2021)": "MacBookPro18,1 MacBookPro18,2",
    "MacBook Pro (13-inch, M2, 2022)": "Mac14,7",
    "MacBook Pro (14-inch, 2023)": "Mac14,5 Mac14,9",
    "MacBook Pro (16-inch, 2023)": "Mac14,6 Mac14,10",
    "MacBook Pro (14-inch, Nov 2023)": "Mac15,3 Mac15,6 Mac15,8 Mac15,10",
    "MacBook Pro (16-inch, Nov 2023)": "Mac15,7 Mac15,9 Mac15,11",
    "MacBook Pro (14-inch, 2024)": "Mac16,1 Mac16,6 Mac16,8",
    "MacBook Pro (16-inch, 2024)": "Mac16,5 Mac16,7",
    "MacBook Pro (14-inch, M5)": "Mac17,2",
    "MacBook Pro (14-inch, M5 Pro or M5 Max)": "Mac17,7 Mac17,9",
    "MacBook Pro (16-inch, M5 Pro or M5 Max)": "Mac17,6 Mac17,8",
    "Mac mini (M1, 2020)": "Macmini9,1",
    "Mac mini (2023)": "Mac14,3 Mac14,12",
    "Mac mini (2024)": "Mac16,10 Mac16,11",
    "Mac mini (M5 Pro)": "Mac17,16",
    "Mac Studio (2022)": "Mac13,1 Mac13,2",
    "Mac Studio (2023)": "Mac14,13 Mac14,14",
    "Mac Studio (2025)": "Mac15,14 Mac16,9",
    "Mac Studio (M5 Max)": "Mac17,14",
    "Mac Studio (M5 Ultra)": "Mac17,15",
    "iMac (Retina 5K, 27-inch, 2020)": "iMac20,1 iMac20,2",
    "iMac (24-inch, M1, 2021)": "iMac21,1 iMac21,2",
    "iMac (24-inch, 2023)": "Mac15,4 Mac15,5",
    "iMac (24-inch, 2024)": "Mac16,2 Mac16,3",
}  # fmt: skip
APPLE_MODELS: dict[str, str] = {
    identifier: name for name, listed in _APPLE_MACS.items() for identifier in listed.split()
}
_COUNTRY_OF = {name: country for country, names in _COUNTRIES.items() for name in names}
VENDOR_META: dict[str, dict[str, str | None]] = {
    name: {"country": _COUNTRY_OF.get(name),
           "role": "module_maker" if name in MODULE_MAKERS else "brand"}
    for name in VENDOR_NAMES
}  # fmt: skip
