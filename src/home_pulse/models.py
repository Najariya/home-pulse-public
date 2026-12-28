"""Vocabulary and input validation. Every form and probe payload is checked here, once."""

from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from .oui import is_group_mac
from .probe import clean_domain, is_rfc1918, normalize_mac, validate_target

# value -> (label, Material Symbols icon)
CATEGORIES: dict[str, tuple[str, str]] = {
    "router": ("Router", "router"),
    "modem_ont": ("Modem / ONT", "settings_ethernet"),
    "switch": ("Switch", "hub"),
    "nvr": ("NVR", "video_library"),
    "camera": ("Camera", "videocam"),
    "tv": ("TV", "tv"),
    "computer": ("Computer", "computer"),
    "iot": ("Smart device", "sensors"),
    "appliance": ("Appliance", "kitchen"),
    "service": ("Service", "cloud"),
    "other": ("Other", "devices_other"),
}
ROLE_MODES: dict[str, tuple[str, str]] = {
    "always_on": ("Always on", "notifications_active"),
    "passive": ("Passive", "bedtime"),
    "manual": ("Manual", "edit_note"),
}
CHECK_TYPES: dict[str, str] = {
    "none": "No check",
    "ping": "Ping",
    "tcp": "TCP port",
    "http": "HTTP",
}
DEVICE_STATUSES: dict[str, tuple[str, str]] = {
    "online": ("Online", "check_circle"),
    "degraded": ("Degraded", "error"),
    "offline": ("Offline", "cancel"),
    "unknown": ("Unknown", "help"),
}
FIRMWARE_TIERS: dict[str, tuple[str, str]] = {
    "auto": ("Auto-checked", "autorenew"),
    "tracked": ("Version tracked", "sell"),
    "checkin": ("Check-in reminder", "event_repeat"),
}
FIRMWARE_STATES: dict[str, tuple[str, str]] = {
    "vendor_eol": ("Vendor EOL", "gpp_maybe"),
    "update_available": ("Update available", "system_update"),
    "check_due": ("Check due", "event_upcoming"),
    "up_to_date": ("Up to date", "verified"),
    "unknown": ("Unknown", "help"),
}
ITEM_TYPES: dict[str, tuple[str, str]] = {
    "warranty": ("Warranty", "verified_user"),
    "amc": ("AMC", "handyman"),
    "renewal": ("Renewal", "autorenew"),
    "insurance": ("Insurance", "shield"),
    "maintenance": ("Maintenance", "build"),
}
ITEM_STATUSES: dict[str, str] = {
    "active": "Active",
    "renewed": "Renewed",
    "expired": "Expired",
    "cancelled": "Cancelled",
}
ATTACHMENT_KINDS: dict[str, tuple[str, str]] = {
    "receipt": ("Receipt", "receipt_long"),
    "manual": ("Manual", "menu_book"),
    "config_backup": ("Config backup", "settings_backup_restore"),
    "firmware_copy": ("Firmware copy", "memory"),
    "other": ("Other", "attach_file"),
}
# Hardware drawings in static/hardware-icons.js. Blank means "pick from the category".
HW_ICONS: dict[str, str] = {
    "router": "Wi-Fi router / gateway",
    "mesh": "Mesh Wi-Fi node",
    "ont": "Fibre ONT / modem",
    "switch": "Network switch",
    "nvr": "Camera recorder (NVR)",
    "camera_dome": "Dome camera",
    "camera_bullet": "Bullet camera",
    "mac_studio": "Mac Studio / desktop",
    "mac_mini": "Mac mini / small computer",
    "tv": "Smart TV",
    "vacuum": "Robot vacuum / smart gadget",
    "generic": "Other device",
}
CATEGORY_HW_ICONS: dict[str, str] = {
    "router": "router", "modem_ont": "ont", "switch": "switch", "nvr": "nvr",
    "camera": "camera_dome", "tv": "tv", "computer": "mac_mini",
}  # fmt: skip
CONNECTION_TYPES: dict[str, str] = {
    "wired": "Wired",
    "wifi": "Wi-Fi",
    "poe": "PoE",
    "wan": "Internet (WAN)",
    "other": "Other",
}
SECURITY_LEVELS: dict[str, str] = {
    "ok": "Nothing flagged",
    "warn": "Advisory",
    "err": "Alert",
}
DISCOVERED_STATES: dict[str, str] = {
    "pending": "Waiting for review",
    "promoted": "Tracked",
    "guest": "Guest",
    "quarantined": "Flagged",
    "ignored": "Ignored",
}
DISCOVERED_ACTIONS = ("promote", "guest", "quarantine", "ignore")
EVENT_TYPES: dict[str, str] = {
    "joined": "New device joined",
    "guest_seen": "Guest back on the network",
    "offline": "Went offline",
    "online": "Back online",
    "quarantined": "Flagged as suspicious",
    "approved": "Approved and tracked",
    "ip_changed": "IP address changed",
}
# An action case: one finding, worked through until it is fixed or accepted.
CASE_STATUSES: dict[str, str] = {
    "open": "Open",
    "in_progress": "In progress",
    "resolved": "Resolved",
    "accepted": "Risk accepted",
}
CLOSED_CASES = ("resolved", "accepted")
CASE_SEVERITIES: dict[str, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "For information",
}
CASE_SOURCES: dict[str, str] = {
    "probe": "Site probe",
    "guardian": "Guardian Brief",
    "owner": "Opened by you",
}
CASE_EVENT_KINDS: dict[str, str] = {
    "created": "Case opened",
    "finding": "Your finding",
    "ai_analysis": "Analysis",
    "applied": "Changes applied",
    "status_changed": "Status changed",
    "attachment_added": "File attached",
    "reopened": "Re-opened",
}
# What stands out in a device's DNS lookups (the names it asked for), most serious first.
DNS_ANOMALY_KINDS: dict[str, str] = {
    "malware_blocked": "Known bad site blocked",
    "p2p_cloud": "Camera uses a cloud relay",
    "night_burst": "Busy in the night",
    "mystery_iot_clue": "Clue to what this device is",
}
DNS_DOMAIN_CATEGORIES: dict[str, str] = {
    "vendor_cloud": "Vendor cloud",
    "tracker": "Blocked tracker",
    "malware": "Blocked malware",
    "p2p": "P2P cloud",
    "normal": "Normal",
}
# The starter safety checklist every home gets. db.MIGRATIONS[1] holds a frozen copy used to
# backfill homes that existed before v2; change wording here only for new homes.
HARDENING_DEFAULTS: list[tuple[str, str, str]] = [
    ("malware_dns", "Malware-blocking DNS (1.1.1.2)",
     "The router hands out 1.1.1.2 / 1.0.0.2, so known bad sites are blocked."),
    ("ipv6_firewall", "IPv6 inbound firewall locked",
     "The router blocks unasked-for IPv6 traffic from the internet to cameras and the NVR."),
    ("unique_passwords", "Unique admin passwords on router, NVR and cameras",
     "No factory-default or shared admin passwords anywhere."),
    ("config_backup", "Router and NVR config backup saved (under 30 days old)",
     "A recent settings backup sits in the vault, ready if a device has to be reset."),
    ("upnp_off", "UPnP turned off on the router",
     "Devices cannot quietly open ports to the internet by themselves."),
    ("tailscale_only", "Admin pages reachable only over Tailscale",
     "No admin page or management port is open to the public internet."),
]  # fmt: skip

Category = Literal[
    "router", "modem_ont", "switch", "nvr", "camera", "tv", "computer", "iot",
    "appliance", "service", "other",
]  # fmt: skip
RoleMode = Literal["always_on", "passive", "manual"]
CheckType = Literal["ping", "tcp", "http", "none"]
DeviceStatus = Literal["online", "offline", "degraded", "unknown"]
DnsDomainCategory = Literal["vendor_cloud", "tracker", "malware", "p2p", "normal"]
FirmwareTier = Literal["auto", "tracked", "checkin"]
ItemType = Literal["warranty", "amc", "renewal", "insurance", "maintenance"]
ItemStatus = Literal["active", "renewed", "expired", "cancelled"]
AttachmentKind = Literal["receipt", "manual", "config_backup", "firmware_copy", "other"]
HwIcon = Literal[
    "", "ont", "mesh", "router", "switch", "nvr", "camera_dome", "camera_bullet", "mac_studio",
    "mac_mini", "tv", "vacuum", "generic",
]  # fmt: skip
ConnectionType = Literal["wired", "wifi", "poe", "wan", "other"]
SecurityLevel = Literal["ok", "warn", "err"]
DiscoveredAction = Literal["promote", "guest", "quarantine", "ignore"]
CaseStatus = Literal["open", "in_progress", "resolved", "accepted"]
CaseSeverity = Literal["high", "medium", "low", "info"]
CaseSource = Literal["probe", "guardian", "owner"]
CaseKind = Literal["telnet_open", "security_advisory", "firmware_update", "firmware_eol",
                   "discovered_pending", "dns_anomaly"]  # fmt: skip


def hw_icon_for(hw_icon: str | None, category: str) -> str:
    """The drawing to show: the chosen one, else one that fits the category."""
    return hw_icon or CATEGORY_HW_ICONS.get(category, "generic")

ShortText = Annotated[str, Field(max_length=120)]
Notes = Annotated[str, Field(max_length=4000)]

_EOL_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def http_url(value: str | None) -> str | None:
    """Return the URL only if it is a plain http(s) link. Blocks ``javascript:`` and friends.

    Used when saving, and again as a template filter before any link is rendered."""
    if not value:
        return None
    value = value.strip()
    if len(value) > 500 or _CONTROL_RE.search(value) or " " in value:
        return None
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return value


def _checked_url(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = http_url(value)
    if cleaned is None:
        raise ValueError("must be a link starting with http:// or https://")
    return cleaned


class _Form(BaseModel):
    """Base for HTML form input: trims text, treats blank fields as not given."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    @model_validator(mode="before")
    @classmethod
    def _drop_blanks(cls, data: Any) -> Any:
        return {
            key: value
            for key, value in dict(data).items()
            if not (isinstance(value, str) and not value.strip())
        }


class HouseholdIn(_Form):
    name: Annotated[str, Field(min_length=1, max_length=80)]
    subnet_cidr: str | None = None
    notes: Notes | None = None
    heartbeat_timeout_sec: Annotated[int, Field(ge=30, le=86400)] = 180

    @field_validator("subnet_cidr")
    @classmethod
    def _subnet(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as error:
            raise ValueError("must be a network such as 192.168.1.0/24") from error


class DeviceIn(_Form):
    household_id: int
    name: Annotated[str, Field(min_length=1, max_length=120)]
    category: Category = "other"
    role_mode: RoleMode = "manual"
    ip_address: str | None = None
    mac_address: str | None = None
    admin_url: str | None = None
    check_type: CheckType = "none"
    check_target: str | None = None
    vendor: ShortText | None = None
    model: ShortText | None = None
    serial_number: ShortText | None = None
    notes: Notes | None = None
    hw_icon: HwIcon = ""
    parent_device_id: int | None = None  # same home, no loops: checked in services
    connection_type: ConnectionType = "wired"
    security_level: SecurityLevel = "ok"
    security_note: Annotated[str, Field(max_length=300)] = ""

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as error:
            raise ValueError("must be an IP address such as 192.168.1.10") from error

    @field_validator("security_note")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return _CONTROL_RE.sub(" ", value).strip()

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, value: str | None) -> str | None:
        return normalize_mac(value) if value is not None else None

    @field_validator("admin_url")
    @classmethod
    def _admin_url(cls, value: str | None) -> str | None:
        return _checked_url(value)

    @model_validator(mode="after")
    def _check(self) -> DeviceIn:
        if self.role_mode == "manual" or self.check_type == "none":
            # Manual devices are never probed; a device without a check has no target.
            self.check_type, self.check_target = "none", None
            return self
        if self.check_target is None and self.check_type == "ping" and self.ip_address:
            self.check_target = self.ip_address
        self.check_target = validate_target(self.check_type, self.check_target or "")
        return self


class FirmwareIn(_Form):
    tier: FirmwareTier = "checkin"
    current_version: ShortText | None = None
    latest_version: ShortText | None = None
    release_url: str | None = None
    eol_product: str | None = None
    check_interval_days: Annotated[int, Field(ge=1, le=3650)] = 90
    notes: Notes | None = None

    @field_validator("release_url")
    @classmethod
    def _release_url(cls, value: str | None) -> str | None:
        return _checked_url(value)

    @field_validator("eol_product")
    @classmethod
    def _slug(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.lower()
        if not _EOL_SLUG_RE.match(value):
            raise ValueError("must be an endoflife.date product name such as mikrotik-routeros")
        return value


class FirmwareSyncIn(_Form):
    """What a firmware sync found on an official vendor page. ``verified`` means the sender
    confirmed ``latest_version`` appears on that page; the hub notes it when it does not."""

    latest_version: ShortText | None = None
    release_url: str | None = None
    summary: Notes | None = None
    source: Annotated[str, Field(max_length=60)] | None = None
    verified: bool = False

    @field_validator("latest_version", "source")
    @classmethod
    def _plain_text(cls, value: str | None) -> str | None:
        return _CONTROL_RE.sub("", value).strip() or None if value else None

    @field_validator("release_url")
    @classmethod
    def _https_url(cls, value: str | None) -> str | None:
        value = _checked_url(value)
        if value is not None and not value.lower().startswith("https://"):
            raise ValueError("must be an official https:// page")
        return value


class LifecycleIn(_Form):
    household_id: int
    device_id: int | None = None
    item_type: ItemType
    title: Annotated[str, Field(min_length=1, max_length=160)]
    provider: ShortText | None = None
    purchase_date: date | None = None
    expiry_date: date | None = None
    renewal_cost: Annotated[float, Field(ge=0, le=1e9)] | None = None
    currency: Annotated[str, Field(pattern=r"^[A-Za-z]{3}$")] = "INR"
    auto_renews: bool = False
    status: ItemStatus = "active"
    notes: Notes | None = None

    @field_validator("currency")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.upper()


class DiscoveredActionIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    action: DiscoveredAction


RowId = Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]  # never text or true/false
InterfaceLabel = Annotated[str, Field(max_length=40)]  # "Wi-Fi", "Ethernet"; "" when not given


def _one_line_label(value: str) -> str:
    return _CONTROL_RE.sub(" ", value).strip()


def _tidy_line(value: Any) -> Any:
    """Before a field's own checks: text on one line, so a blank one still counts as blank."""
    return _one_line_label(value) if isinstance(value, str) else value


class IdentityIn(_Form):
    """One more MAC address of a tracked device. A randomised one may be recorded (it is the
    user's call; the page says it can change), a multicast or broadcast one may not."""

    mac_address: str
    interface_label: InterfaceLabel = ""

    _label = field_validator("interface_label")(_one_line_label)

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, value: str) -> str:
        mac = normalize_mac(value)
        if is_group_mac(mac):
            raise ValueError("must be one device's own address, not a multicast or broadcast one")
        return mac


class DiscoveredLinkIn(_Form):
    """A waiting device that is really another connection of a device already tracked."""

    device_id: RowId
    interface_label: InterfaceLabel = ""

    _label = field_validator("interface_label")(_one_line_label)


class ConfirmMatchIn(_Form):
    """What a waiting device turned out to be, picked from its possible matches."""

    label: Annotated[str, Field(min_length=1, max_length=60)]
    category: Category | None = None  # worked out from the label when left out

    @field_validator("label")
    @classmethod
    def _plain(cls, value: str) -> str:
        text = " ".join(_CONTROL_RE.sub(" ", value).split())
        if not text:
            raise ValueError("must say what the device is")
        return text


class ApplyEnrichmentIn(BaseModel):
    """``hash`` names the suggestion that was on the screen, so a newer one is never applied
    unseen. Left out, whatever is waiting is applied."""

    model_config = ConfigDict(extra="ignore")
    hash: Annotated[str, Field(max_length=64)] | None = None


class BriefIn(BaseModel):
    """Which home to write the Guardian Brief for; null for all of them."""

    model_config = ConfigDict(extra="ignore")
    household_id: RowId | None = None


class AskTurn(_Form):
    role: Literal["user", "assistant"]
    content: Annotated[str, Field(min_length=1, max_length=1200)]


class AskIn(_Form):
    """A question for Ask Home Pulse, with the last few turns of the talk before it."""

    question: Annotated[str, Field(min_length=1, max_length=500)]
    household_id: RowId | None = None
    history: Annotated[list[AskTurn], Field(max_length=6)] = Field(default_factory=list)


CaseTitle = Annotated[str, Field(min_length=1, max_length=140)]
CaseSummary = Annotated[str, Field(max_length=600)]


class PlaybookStepIn(BaseModel):
    """One step of a case's checklist."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)
    title: Annotated[str, Field(min_length=1, max_length=120)]
    detail: Annotated[str, Field(max_length=300)] = ""
    done: Annotated[bool, Field(strict=True)] = False

    _line = field_validator("title", "detail", mode="before")(_tidy_line)


Playbook = Annotated[list[PlaybookStepIn], Field(max_length=12)]


class ActionCaseIn(_Form):
    """A finding to work on. ``issue_key`` names it ("telnet:12"), so asking again opens the same
    case; ``kind`` picks the built-in steps when no ``playbook`` is given."""

    household_id: RowId
    device_id: RowId | None = None
    discovered_id: RowId | None = None
    issue_key: Annotated[str, Field(max_length=160)] | None = None
    title: CaseTitle
    summary: CaseSummary = ""
    severity: CaseSeverity = "medium"
    source: CaseSource = "owner"
    playbook: Playbook | None = None
    kind: CaseKind | None = None

    _line = field_validator("issue_key", "title", "summary", mode="before")(_tidy_line)


class ActionCasePatch(BaseModel):
    """Only the fields sent change; a blank ``summary`` or ``resolution_note`` clears it."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)
    status: CaseStatus | None = None
    title: CaseTitle | None = None
    summary: CaseSummary | None = None
    playbook: Playbook | None = None
    resolution_note: Notes | None = None
    save_to_obsidian: Annotated[bool, Field(strict=True)] | None = None

    _line = field_validator("title", "summary", mode="before")(_tidy_line)


class FindingAnalyzeIn(BaseModel):
    """What the owner found out, or wants to ask, about a case."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)
    finding: Annotated[str, Field(min_length=1, max_length=1000)]


class _Proposed(BaseModel):
    """One change a finding may lead to. Strict on purpose: a language model writes these, so an
    unknown type or a field that does not belong refuses the whole action."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SetCaseStatus(_Proposed):
    type: Literal["set_case_status"]
    status: CaseStatus
    reason: Annotated[str, Field(max_length=300)] = ""

    _line = field_validator("reason", mode="before")(_tidy_line)


class SetDeviceSecurity(_Proposed):
    type: Literal["set_device_security"]
    device_id: RowId
    security_level: SecurityLevel
    security_note: Annotated[str, Field(max_length=300)] = ""

    _line = field_validator("security_note", mode="before")(_tidy_line)


class SetDeviceParent(_Proposed):
    type: Literal["set_device_parent"]
    device_id: RowId
    parent_device_id: RowId | None  # null: connected to nothing we track. Never left out.


class UpdateDeviceIdentity(_Proposed):
    type: Literal["update_device_identity"]
    device_id: RowId
    name: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    vendor: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    model: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    category: Category | None = None

    _line = field_validator("name", "vendor", "model", mode="before")(_tidy_line)

    def changes(self) -> dict[str, str]:
        return self.model_dump(include={"name", "vendor", "model", "category"},
                               exclude_none=True)  # fmt: skip

    @model_validator(mode="after")
    def _says_something(self) -> UpdateDeviceIdentity:
        if not self.changes():
            raise ValueError("must change the name, vendor, model or category")
        return self


class SetCaseNote(_Proposed):
    type: Literal["set_case_note"]
    resolution_note: Annotated[str, Field(min_length=1, max_length=4000)]


ProposedActionIn = Annotated[
    SetCaseStatus | SetDeviceSecurity | SetDeviceParent | UpdateDeviceIdentity | SetCaseNote,
    Field(discriminator="type"),
]


class CaseApplyIn(BaseModel):
    """The proposed changes the owner ticked and approved."""

    model_config = ConfigDict(extra="ignore")
    actions: Annotated[list[ProposedActionIn], Field(min_length=1, max_length=10)]


class ArchiveIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    archived: bool = True


class ProbeResult(BaseModel):
    device_id: int
    status: DeviceStatus
    latency_ms: Annotated[float, Field(ge=0, le=600_000)] | None = None
    detail: Annotated[str, Field(max_length=300)] | None = None
    installed_version: Annotated[str, Field(max_length=120)] | None = None  # from probe v0.3

    @field_validator("installed_version")
    @classmethod
    def _plain_version(cls, value: str | None) -> str | None:
        return _CONTROL_RE.sub("", value).strip() or None if value else None


class ProbeNeighbour(BaseModel):
    ip_address: str
    mac_address: str | None = None
    hostname: Annotated[str, Field(max_length=253)] | None = None
    vendor_hint: Annotated[str, Field(max_length=160)] | None = None  # from probe v0.2
    # "RTSP, SSH": which common service ports answered (probe v0.4). Labels only, no banners.
    service_hints: Annotated[str, Field(max_length=160)] | None = None
    # "Google Cast · BRAVIA VU2": what it announces about itself over mDNS (probe v0.5)
    mdns_hints: Annotated[str, Field(max_length=160)] | None = None
    # "Maker · Sony; Model · BRAVIA VU2": how it describes itself over UPnP (probe v0.6)
    ssdp_hints: Annotated[str, Field(max_length=160)] | None = None
    # "nas.example, files.example": the names on its HTTPS certificate (probe v0.6)
    tls_hints: Annotated[str, Field(max_length=160)] | None = None
    # Proof from the device that Telnet is off now, so an old Telnet warning may go (probe v0.5).
    # An older probe never says so; silence is not proof.
    telnet_closed: bool = False

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, value: str | None) -> str | None:
        return normalize_mac(value) if value else None

    @field_validator("hostname", "vendor_hint", "service_hints", "mdns_hints", "ssdp_hints",
                     "tls_hints")  # fmt: skip
    @classmethod
    def _plain_text(cls, value: str | None) -> str | None:
        return _CONTROL_RE.sub("", value).strip() or None if value else None


# A day of lookups in one home. The upper end only keeps a broken count out of the database.
DnsCount = Annotated[int, Field(ge=0, le=1_000_000_000)]
DnsHours = Annotated[list[DnsCount], Field(min_length=24, max_length=24)]  # oldest first


class ProbeDnsDomain(BaseModel):
    """One name a device looked up: the name alone, never a page address."""

    domain: Annotated[str, Field(max_length=300)]
    count: Annotated[int, Field(ge=1, le=1_000_000)]
    blocked: Annotated[int, Field(ge=0)] = 0
    category: DnsDomainCategory = "normal"

    @field_validator("domain")
    @classmethod
    def _name(cls, value: str) -> str:
        domain = clean_domain(value)
        if domain is None:
            raise ValueError("not a domain name")
        return domain

    @model_validator(mode="after")
    def _blocked_is_a_part(self) -> ProbeDnsDomain:
        if self.blocked > self.count:
            raise ValueError("more blocked than looked up")
        return self


class ProbeDnsClient(BaseModel):
    client_ip: Annotated[str, Field(max_length=64)]
    queries_24h: DnsCount = 0
    blocked_24h: DnsCount = 0
    malware_24h: DnsCount = 0
    top_domains: Annotated[list[ProbeDnsDomain], Field(max_length=12)] = []
    hourly: DnsHours = [0] * 24
    # Probe v0.7.2: when it last looked up a name, but not which. None: the probe cannot say.
    last_query_at: Annotated[str, Field(max_length=40)] | None = None

    @field_validator("client_ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("last_query_at", mode="before")
    @classmethod
    def _utc_time_or_unknown(cls, value: Any) -> str | None:
        """A time written any other way than the hub stores one is unknown. It is a detail, so it
        never costs the home the rest of its summary."""
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            return None
        return value


class ProbeDnsHealth(BaseModel):
    """AdGuard Home protection mode, filter-list freshness, and sanitized upstream servers
    (probe v0.7.1). Secrets, DoH URL paths/queries, and raw list URLs never travel here."""

    version: Annotated[str, Field(max_length=40)] | None = None
    safebrowsing_enabled: bool | None = None
    filtering_enabled: bool | None = None
    filter_lists_count: DnsCount | None = None
    filter_rules_count: DnsCount | None = None
    filter_refresh_hours: Annotated[int, Field(ge=0, le=8760)] | None = None
    lists_last_updated: Annotated[str, Field(max_length=40)] | None = None
    upstream_dns: Annotated[list[Annotated[str, Field(max_length=80)]], Field(max_length=8)] = []
    ratelimit: Annotated[int, Field(ge=0, le=1_000_000)] | None = None


class ProbeDnsHouseholdDomain(BaseModel):
    """One domain seen across the whole household in the last 24 hours (probe v0.7.4)."""

    domain: Annotated[str, Field(max_length=300)]
    count: Annotated[int, Field(ge=1, le=1_000_000)]
    blocked: Annotated[int, Field(ge=0)] = 0
    malware: Annotated[int, Field(ge=0)] = 0
    category: DnsDomainCategory = "normal"
    clients: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=16)] = []
    last_seen_at: Annotated[str, Field(max_length=40)] | None = None

    @field_validator("domain")
    @classmethod
    def _name(cls, value: str) -> str:
        domain = clean_domain(value)
        if domain is None:
            raise ValueError("not a domain name")
        return domain

    @field_validator("clients", mode="before")
    @classmethod
    def _clean_clients(cls, value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        kept: list[str] = []
        for item in value:
            try:
                ip = str(ipaddress.ip_address(item))
            except (TypeError, ValueError):
                continue
            if ip not in kept:
                kept.append(ip)
            if len(kept) >= 16:
                break
        return kept

    @field_validator("last_seen_at", mode="before")
    @classmethod
    def _utc_time_or_unknown(cls, value: Any) -> str | None:
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            return None
        return value

    @model_validator(mode="after")
    def _counts_ordered(self) -> ProbeDnsHouseholdDomain:
        if self.blocked > self.count or self.malware > self.blocked:
            raise ValueError("blocked/malware counts exceed lookups")
        return self


class ProbeDnsRecentQuery(BaseModel):
    """One recent DNS lookup for the live activity feed (probe v0.7.4)."""

    asked_at: Annotated[str, Field(max_length=40)]
    client_ip: Annotated[str, Field(max_length=64)]
    domain: Annotated[str, Field(max_length=300)]
    category: DnsDomainCategory = "normal"
    reason: Annotated[str, Field(max_length=64)] | None = None
    elapsed_ms: Annotated[float, Field(ge=0, le=60_000, allow_inf_nan=False)] | None = None

    @field_validator("asked_at")
    @classmethod
    def _asked_utc(cls, value: str) -> str:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return value

    @field_validator("client_ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("domain")
    @classmethod
    def _name(cls, value: str) -> str:
        domain = clean_domain(value)
        if domain is None:
            raise ValueError("not a domain name")
        return domain

    @field_validator("reason", mode="before")
    @classmethod
    def _clean_reason(cls, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", value).strip()
        return cleaned[:64] if cleaned else None


class ProbeDnsSummary(BaseModel):
    """What the home's DNS filter counted in the last 24 hours (probe v0.7). ``blocked`` counts
    include the malware ones. The filter's own login never comes along."""

    provider: Literal["adguard_home"] = "adguard_home"
    protection_enabled: bool
    total_queries_24h: DnsCount
    blocked_queries_24h: DnsCount
    malware_blocked_24h: DnsCount
    avg_processing_ms: Annotated[float, Field(ge=0, allow_inf_nan=False)] | None = None
    hourly_queries: DnsHours
    hourly_blocked: DnsHours
    hourly_malware: DnsHours
    clients: Annotated[list[ProbeDnsClient], Field(max_length=256)] = []
    health: ProbeDnsHealth | None = None
    domains: Annotated[list[ProbeDnsHouseholdDomain], Field(max_length=1500)] = []
    recent_queries: Annotated[list[ProbeDnsRecentQuery], Field(max_length=150)] = []

    @field_validator("health", mode="before")
    @classmethod
    def _keep_valid_health(cls, value: Any) -> ProbeDnsHealth | None:
        try:
            return None if value is None else ProbeDnsHealth.model_validate(value)
        except ValidationError:
            return None

    @field_validator("domains", mode="before")
    @classmethod
    def _keep_valid_domains(cls, value: Any) -> list[ProbeDnsHouseholdDomain]:
        if not isinstance(value, list):
            return []
        kept: list[ProbeDnsHouseholdDomain] = []
        for item in value:
            try:
                kept.append(ProbeDnsHouseholdDomain.model_validate(item))
            except ValidationError:
                continue
            if len(kept) >= 1500:
                break
        return kept

    @field_validator("recent_queries", mode="before")
    @classmethod
    def _keep_valid_recent(cls, value: Any) -> list[ProbeDnsRecentQuery]:
        if not isinstance(value, list):
            return []
        kept: list[ProbeDnsRecentQuery] = []
        for item in value:
            try:
                kept.append(ProbeDnsRecentQuery.model_validate(item))
            except ValidationError:
                continue
            if len(kept) >= 150:
                break
        return kept


class ProbeHostInfo(BaseModel):
    """The machine a report comes from, as it stands on the home network (probe v0.7.2).
    ``active_mac`` is there when the machine shows the network another MAC address than the one
    its maker gave it (Private Wi-Fi Address). It changes, so it never identifies the machine."""

    ip_address: Annotated[str, Field(max_length=64)]
    mac_address: str | None = None
    active_mac: str | None = None
    hostname: Annotated[str, Field(max_length=120)] | None = None

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, value: str) -> str:
        if not is_rfc1918(value):
            raise ValueError("must be a private IPv4 address")
        return str(ipaddress.ip_address(value))

    @field_validator("mac_address", "active_mac")
    @classmethod
    def _mac(cls, value: str | None) -> str | None:
        return normalize_mac(value) if value else None

    @field_validator("hostname")
    @classmethod
    def _plain_text(cls, value: str | None) -> str | None:
        return _CONTROL_RE.sub("", value).strip() or None if value else None


MAX_NEIGHBOURS = 1024  # per report, counted as sent; a /22, the largest home that is swept


class ProbeCommandResult(BaseModel):
    """Outcome of one queued command executed by the site probe (probe v0.7.5)."""

    id: Annotated[int, Field(ge=1, le=2**63 - 1)]
    status: Literal["applied", "failed"]
    detail: Annotated[str, Field(max_length=200)] | None = None

    @field_validator("detail", mode="before")
    @classmethod
    def _clean_detail(cls, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = _CONTROL_RE.sub("", value).strip()
        return cleaned[:200] if cleaned else None


class DnsCustomRuleIn(BaseModel):
    """Owner-added custom AdGuard block or allow rule."""

    household_id: Annotated[int | None, Field(ge=1, le=2**63 - 1)] = None
    mode: Literal["block", "allow"] = "block"
    domain: Annotated[str, Field(max_length=160)]
    category: Annotated[str, Field(max_length=40)] = "Trackers"
    note: Annotated[str | None, Field(max_length=160)] = None

    @field_validator("domain")
    @classmethod
    def _valid_domain(cls, value: str) -> str:
        raw = value.strip().lower()
        raw = re.sub(r"^https?://", "", raw).split("/", 1)[0]
        raw = raw.removeprefix("@@").removeprefix("||").removesuffix("^")
        cleaned = clean_domain(raw)
        if cleaned is None or "." not in cleaned or len(cleaned) > 120:
            raise ValueError("Enter a valid domain name like doubleclick.net")
        return cleaned

    @field_validator("category", mode="before")
    @classmethod
    def _clean_category(cls, value: Any) -> str:
        if not isinstance(value, str):
            return "Trackers"
        cleaned = _CONTROL_RE.sub("", value).strip()
        return cleaned[:40] if cleaned else "Trackers"

    @field_validator("note", mode="before")
    @classmethod
    def _clean_note(cls, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = _CONTROL_RE.sub("", value).strip()
        return cleaned[:160] if cleaned else None


class DnsControlIn(BaseModel):
    """Owner DNS control request queued for the site probe."""

    household_id: Annotated[int, Field(ge=1, le=2**63 - 1)]
    action: Literal["pause", "resume", "level"]
    minutes: Annotated[int, Field(ge=1, le=120)] = 15
    level: Literal[1, 2] = 2


class ProbeReport(BaseModel):
    """``results`` are strict: one bad entry refuses the report. ``discovered``, ``dns``,
    ``probe_host`` and ``command_results`` are a bonus, so a malformed one is left out and the
    heartbeat and health results still count."""

    probe_version: Annotated[str, Field(max_length=40)] = "unknown"
    results: Annotated[list[ProbeResult], Field(max_length=500)] = []
    discovered: list[ProbeNeighbour] = []
    dns: ProbeDnsSummary | None = None
    probe_host: ProbeHostInfo | None = None
    command_results: Annotated[list[ProbeCommandResult], Field(max_length=20)] = []

    @field_validator("command_results", mode="before")
    @classmethod
    def _keep_valid_command_results(cls, value: Any) -> list[ProbeCommandResult]:
        if not isinstance(value, list):
            return []
        kept: list[ProbeCommandResult] = []
        for entry in value[:20]:
            try:
                kept.append(ProbeCommandResult.model_validate(entry))
            except ValidationError:
                continue
        return kept

    @field_validator("probe_host", mode="before")
    @classmethod
    def _keep_a_valid_probe_host(cls, value: Any) -> ProbeHostInfo | None:
        try:
            return None if value is None else ProbeHostInfo.model_validate(value)
        except ValidationError:
            return None

    @field_validator("dns", mode="before")
    @classmethod
    def _keep_a_valid_dns_summary(cls, value: Any) -> ProbeDnsSummary | None:
        try:
            return None if value is None else ProbeDnsSummary.model_validate(value)
        except ValidationError:
            return None

    @field_validator("discovered", mode="before")
    @classmethod
    def _keep_valid_neighbours(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value  # refused by the field's own type
        kept = []
        for entry in value[:MAX_NEIGHBOURS]:  # the rest is ignored, never even looked at
            try:
                kept.append(ProbeNeighbour.model_validate(entry))
            except ValidationError:
                continue
        return kept
