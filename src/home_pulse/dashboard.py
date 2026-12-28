"""Read model for the browser: one JSON snapshot of everything the Flagship UI shows, plus
the Shield Score that sums up how each home looks. Only reads; nothing here writes.

The Shield Score starts at 100 and loses points for things you can act on, each kind capped
so one noisy kind cannot swamp the rest. Every deduction travels with the score, so the UI
can always say why the number is what it is. With no homes there is no score (unknown stays
unknown), and a home no probe has ever reported from costs points rather than counting as fine.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Any

from . import db, device_deduce, models, oui, services

EVENT_LIMIT = 300

# key, wording for one, wording for several, points each, most points this kind can take, and
# which half of the breakdown it belongs to: "risk" (something is wrong now) or "setup"
# (a check or a backup you have not done yet)
SHIELD_RULES: list[tuple[str, str, str, int, int, str]] = [
    ("site_silent", "home is not reporting (its site probe is silent)",
     "homes are not reporting (their site probes are silent)", 25, 50, "risk"),
    ("no_probe", "home has no site probe yet, so its device health is unknown",
     "homes have no site probe yet, so their device health is unknown", 10, 20, "setup"),
    ("offline", "always-on device is offline", "always-on devices are offline", 8, 32, "risk"),
    ("security_err", "device has a security alert", "devices have a security alert", 10, 30,
     "risk"),
    ("security_warn", "device has a security advisory", "devices have a security advisory",
     2, 6, "risk"),
    ("telnet_open", "device has unencrypted Telnet open", "devices have unencrypted Telnet open",
     4, 12, "risk"),
    ("firmware_eol", "device no longer gets security updates from its vendor",
     "devices no longer get security updates from their vendors", 5, 20, "risk"),
    ("firmware_update", "firmware update is available", "firmware updates are available",
     5, 20, "risk"),
    ("firmware_due", "firmware check is due", "firmware checks are due", 1, 8, "setup"),
    ("unknown_devices", "unknown device is waiting for review",
     "unknown devices are waiting for review", 2, 8, "risk"),
    ("flagged_present", "flagged device was on the network in the last 24 hours",
     "flagged devices were on the network in the last 24 hours", 6, 18, "risk"),
    ("hardening", "safety check is not verified yet", "safety checks are not verified yet",
     1, 6, "setup"),
    ("backup_expired", "config backup is over 30 days old",
     "config backups are over 30 days old", 3, 9, "setup"),
]  # fmt: skip


_ACTIVE_RISK_KEYS = frozenset({
    "site_silent", "offline", "security_err", "flagged_present", "firmware_eol", "telnet_open",
})


def shield_score(counts: Mapping[str, int], homes: int) -> dict[str, Any]:
    """Pure: the score, a plain-words grade and the list of deductions behind it."""
    if homes == 0:
        return {"score": None, "grade": "No homes yet", "tone": "muted", "deductions": []}
    deductions = []
    for key, one, many, each, cap, group in SHIELD_RULES:
        count = counts.get(key, 0)
        if count:
            deductions.append({
                "key": key, "group": group, "count": count, "points": min(count * each, cap),
                "label": f"{count} {one if count == 1 else many}",
            })  # fmt: skip
    score = max(0, 100 - sum(item["points"] for item in deductions))
    has_active_risk = any(counts.get(key, 0) > 0 for key in _ACTIVE_RISK_KEYS)
    if score >= 95:
        grade, tone = "Strong", "ok"
    elif score >= 85:
        grade, tone = "Good", "ok"
    elif score >= 60 or not has_active_risk:
        grade, tone = "Fair", "warn"
    else:
        grade, tone = "Needs work", "err"
    return {"score": score, "grade": grade, "tone": tone, "deductions": deductions}


def _summary(households: list[dict], devices: list[dict], discovered: list[dict],
             hardening: list[dict], lifecycle: list[dict], events: list[dict],
             attention: list[dict], now: datetime) -> dict[str, Any]:  # fmt: skip
    probes = [h["probe_state"] for h in households]
    day_ago = db.iso(now - timedelta(hours=24))
    offline = sum(d["role_mode"] == "always_on" and d["effective_status"] == "offline"
                  for d in devices)  # fmt: skip
    counts = {
        "site_silent": probes.count("unreachable"),
        "no_probe": probes.count("never"),
        # One outage costs points once: a dead switch, not also each camera behind it. How many
        # devices are down is still told in full ("offline" and core uptime below).
        "offline": sum(item["kind"] == "device_offline" for item in attention),
        "security_err": sum(d["security_level"] == "err" for d in devices),
        "security_warn": sum(d["security_level"] == "warn" for d in devices),
        "telnet_open": sum(d["telnet_open"] for d in devices),
        "firmware_eol": sum(d["firmware_state"] == "vendor_eol" for d in devices),
        "firmware_update": sum(d["firmware_state"] == "update_available" for d in devices),
        "firmware_due": sum(d["firmware_state"] == "check_due" for d in devices),
        "unknown_devices": sum(x["state"] == "pending" and not x["is_quiet"] for x in discovered),
        "flagged_present": sum(x["state"] == "quarantined" and x["last_seen_at"] >= day_ago
                               for x in discovered),
        "hardening": sum(not h["verified"] and not h["expired"] for h in hardening),
        "backup_expired": sum(h["expired"] for h in hardening),
    }  # fmt: skip
    # The Pulse Strip. Core uptime counts only always-on devices whose state is known: one
    # nobody has checked yet (or whose home is not reporting) is left out, never counted down.
    core = [d for d in devices if d["role_mode"] == "always_on"]
    core_known = [d for d in core if d["effective_status"] in ("online", "degraded", "offline")]
    core_online = sum(d["effective_status"] != "offline" for d in core_known)
    # Firmware counts devices with something to check against (unknown stays out).
    checkable = ("up_to_date", "update_available", "check_due", "vendor_eol")
    tracked = [d for d in devices if d["firmware_state"] in checkable]
    current = sum(d["firmware_state"] == "up_to_date" for d in tracked)
    due_cost: dict[str, float] = {}
    for item in lifecycle:
        if item["state"] in ("overdue", "expiring") and item["renewal_cost"]:
            due_cost[item["currency"]] = due_cost.get(item["currency"], 0.0) + item["renewal_cost"]
    return {
        "homes": len(households),
        "core_total": len(core),
        "core_known": len(core_known),
        "core_online": core_online,
        "core_uptime": round(100 * core_online / len(core_known)) if core_known else None,
        "firmware_tracked": len(tracked),
        "firmware_current": current,
        "firmware_pct": round(100 * current / len(tracked)) if tracked else None,
        "firmware_unknown": sum(d["firmware_state"] == "unknown" for d in devices),
        # Open items only: "nothing due" and "nothing tracked yet" are different answers.
        "renewals_tracked": sum(i["state"] != "closed" for i in lifecycle),
        "renewals_due_cost": due_cost,
        "sites_ok": probes.count("ok"),
        "sites_silent": counts["site_silent"],
        "sites_unmonitored": counts["no_probe"],
        "devices": len(devices),
        "online": sum(
            d["effective_status"] in ("online", "degraded")
            or (d["effective_status"] == "unknown" and d["presence_state"] == "online")
            for d in devices
        ),
        "offline": offline,
        "unknown": sum(
            d["effective_status"] == "unknown"
            and d["presence_state"] not in ("online", "asleep")
            for d in devices
        ),
        "pending": counts["unknown_devices"],
        "guests": sum(x["state"] == "guest" for x in discovered),
        "flagged": sum(x["state"] == "quarantined" for x in discovered),
        "firmware_eol": counts["firmware_eol"],
        "firmware_updates": counts["firmware_update"],
        "firmware_due": counts["firmware_due"],
        "renewals_due": sum(i["state"] in ("overdue", "expiring") for i in lifecycle),
        "spend_12m": services.annual_spend(lifecycle, services.today_local(now)),
        "hardening_verified": sum(bool(h["verified"]) for h in hardening),
        "hardening_total": len(hardening),
        "events_24h": sum(e["created_at"] >= day_ago for e in events),
        "shield": shield_score(counts, len(households)),
    }


_QUEUE_KEYS = ("deduced_evidence_hash", "deduce_retry_after", "deduce_failures")


def _with_guess(row: dict[str, Any]) -> dict[str, Any]:
    """A waiting row stored before v3 has no guess until the probe sees it again: show the
    built-in one now (computed, not stored; this module only reads). The automatic queue's own
    bookkeeping stays in the hub."""
    row = {key: value for key, value in row.items() if key not in _QUEUE_KEYS}
    if row["deduced_source"] is None:
        row |= services.deduction_fields(services.guess_for(row["mac_address"], row), None)
    return row | {"candidate_matches": services.candidates_of(row)}


def _maker(mac: str | None, vendor: str | None = None) -> dict[str, Any]:
    """Who made the network part of a device, where that maker is from and whether it makes
    whole products ("brand") or only the part ("module_maker"). From the MAC address, else from
    a vendor typed in by hand when it is a maker we know. All None when nothing says."""
    info = oui.vendor_info(mac) or oui.named_vendor_info(vendor) or {}
    return {"vendor_maker": info.get("vendor"), "vendor_origin": info.get("country"),
            "vendor_role": info.get("role")}  # fmt: skip


def _by(rows: Iterable[dict], key: str) -> dict[Any, list[dict]]:
    grouped: dict[Any, list[dict]] = {}
    for row in rows:
        if row.get(key) is not None:
            grouped.setdefault(row[key], []).append(row)
    return grouped


_FIRMWARE_KEYS = ("tier", "current_version", "latest_version", "update_status", "eol_product",
                  "check_interval_days", "last_verified_at", "eol_date")  # fmt: skip
_DEVICE_KEYS = (
    "id", "household_id", "household_name", "name", "category", "role_mode", "ip_address",
    "mac_address", "check_type", "check_target", "vendor", "model", "serial_number", "notes",
    "status", "effective_status", *services.PRESENCE_KEYS, "latency_ms", "last_seen_at",
    "last_checked_at",
    "parent_device_id", "connection_type", "security_level", "security_note", "uptime_24h",
    "firmware_state", "archived", "consecutive_failures", "previous_ip", "ip_auto_moved_at",
    "updated_at", *services.NO_EVIDENCE,
)  # fmt: skip
_IDENTITY_KEYS = ("mac_address", "interface_label", "first_seen_at", "last_seen_at")


def _device(view: dict, history: Mapping[int, tuple[list, list]], renewals: Mapping[int, list],
            files: Mapping[int, list], macs: Mapping[int, list]) -> dict[str, Any]:  # fmt: skip
    bars, spark = history.get(view["id"], ([None] * 24, [None] * 24))
    firmware = None
    if view["tier"]:
        firmware = {key: view[key] for key in _FIRMWARE_KEYS}
        firmware.update(state=view["firmware_state"], notes=view["firmware_notes"],
                        vendor_eol=bool(view["vendor_eol"]),
                        last_checked_at=view["firmware_checked_at"],
                        release_url=models.http_url(view["release_url"]))  # fmt: skip
    return {
        **{key: view[key] for key in _DEVICE_KEYS},
        **_maker(view["mac_address"], view["vendor"]),
        **services.enrichment_views(view),
        "telnet_open": services.has_telnet_open(view["service_hints"]),
        "hw_icon": models.hw_icon_for(view["hw_icon"], view["category"]),
        "hw_icon_chosen": view["hw_icon"],
        "admin_url": models.http_url(view["admin_url"]),  # never a javascript: link
        "bars": bars,
        "spark": spark,
        "firmware": firmware,
        "renewals": [item["id"] for item in renewals.get(view["id"], [])],
        "attachments": files.get(view["id"], []),
        # Every MAC it answers to, the main one (mac_address) included.
        "identities": [{key: row[key] for key in ("id", *_IDENTITY_KEYS)}
                       | {"is_main": row["mac_address"] == view["mac_address"]}
                       for row in macs.get(view["id"], [])],  # fmt: skip
    }


# What a viewer is told should a presence that came from DNS lookups ever get this far.
_NO_PRESENCE = dict(zip(services.PRESENCE_KEYS, ("unknown", "none", "Unknown"), strict=True))
_VIEWER_FILE_KEYS = ("id", "household_id", "device_id", "lifecycle_item_id", "kind",
                     "original_filename", "size_bytes", "uploaded_at")  # fmt: skip


def _for_viewer(state: dict[str, Any], serials: list[str],
                macs: Mapping[int, list[str]]) -> dict[str, Any]:  # fmt: skip
    """The snapshot for someone who may only look (the read-only family view): the same
    homes, devices, health, firmware, renewals and history, minus what only the owner needs.
    Notes, serial numbers, admin links, archived devices, probe-token state and download links
    are left out; a file shows only that it is on file. Every MAC address keeps only its
    vendor prefix, and free text that could carry one or a serial number (any device's,
    archived ones included) is redacted the same way as the debug snapshot. ``macs`` (every MAC
    address of each device) keeps a name like ``ESP_ABCDEF`` from giving away the half that the
    mask hides. What a device says about itself (its web page, mDNS, UPnP, certificate and open
    services) also loses any IP address. Presence never comes from DNS lookups: ``build_state``
    does not use them for a viewer, and one that did would be dropped here. A suggested name, the
    undo of one and possible matches are there to be acted on, so a viewer gets none of them."""

    def clean(text: str | None) -> str | None:
        return services.redact_text(text, secrets=serials) if text else text

    def named(text: str | None, own: Iterable[str | None]) -> str | None:
        return services.share_text(text, own, serials) if text else text

    def said(row: dict[str, Any], own: list[str | None], *keys: str) -> dict[str, str | None]:
        return {key: device_deduce.scrub(named(row[key], own), row["mac_address"], serials)
                for key in keys}  # fmt: skip

    device_of_item = {item["id"]: item["device_id"] for item in state["renewals"]}

    def file(row: dict[str, Any]) -> dict[str, Any]:
        # a receipt can hang on a renewal only: then its device is the renewal's
        owners = {row["device_id"], device_of_item.get(row["lifecycle_item_id"])}
        own = [mac for owner in owners for mac in macs.get(owner, ())]
        return {key: row[key] for key in _VIEWER_FILE_KEYS} | {
            "original_filename": services.share_exact(row["original_filename"], own, serials)}

    def identity(row: dict[str, Any], own: list[str]) -> dict[str, Any]:
        # no id: a viewer removes nothing
        return {key: row[key] for key in (*_IDENTITY_KEYS, "is_main")} | {
            "mac_address": services.mask_mac(row["mac_address"]),
            "interface_label": named(row["interface_label"], own)}  # fmt: skip

    def device(row: dict[str, Any]) -> dict[str, Any]:
        firmware = row["firmware"] and {
            **row["firmware"],
            "notes": "\n".join(services.synced_lines(row["firmware"]["notes"], serials)) or None,
        }  # fmt: skip
        own = macs.get(row["id"], [])
        target = services.shareable_target(row["check_type"], row["check_target"])
        return {
            **row, **(_NO_PRESENCE if row["presence_source"] == "dns" else {}),
            "name": named(row["name"], own), "vendor": named(row["vendor"], own),
            "model": named(row["model"], own),
            "mac_address": services.mask_mac(row["mac_address"]),
            "serial_number": None, "notes": None, "admin_url": None,
            "security_note": named(row["security_note"], own),
            "check_target": services.share_exact(target, own, serials) or None,
            **said(row, own, *services.NO_EVIDENCE),
            "enrichment_proposal": None, "enrichment_previous": None,  # a viewer changes nothing
            "firmware": firmware, "attachments": [file(f) for f in row["attachments"]],
            "identities": [identity(i, own) for i in row["identities"]],
            "previous_ip": None, "ip_auto_moved_at": None,  # only there to offer the Undo
            "updated_at": None,  # only there for the Edit form
        }  # fmt: skip

    return {
        **state,
        "households": [house | {"notes": None, "has_token": False}
                       for house in state["households"]],
        "devices": [device(row) for row in state["devices"]],
        "archived_devices": [],
        "discovered": [
            row | {"mac_address": services.mask_mac(row["mac_address"]),
                   "hostname": named(row["hostname"], [row["mac_address"]]),
                   **said(row, [row["mac_address"]], "vendor_hint", "service_hints",
                          "mdns_hints", "ssdp_hints", "tls_hints", "deduced_label",
                          "deduced_reason"),
                   "candidate_matches": []}  # only there to pick one from
            for row in state["discovered"]
        ],
        "llm_enabled": False,  # a viewer can ask nothing, so it need not know
        "llm_label": None,
        "renewals": [
            item | {"title": named(item["title"], macs.get(item["device_id"], ())),
                    "provider": clean(item["provider"]),
                    "device_name": named(item["device_name"], macs.get(item["device_id"], ())),
                    "notes": None,
                    "attachments": [file(f) for f in item["attachments"]]}
            for item in state["renewals"]
        ],
        "attachments": [file(row) for row in state["attachments"]],
        "events": [
            event | {"mac_address": services.mask_mac(event["mac_address"]),
                     **{key: named(event[key], [event["mac_address"],
                                                *macs.get(event["device_id"], ())])
                        for key in ("summary", "hostname", "device_name")}}
            for event in state["events"]
        ],
        "attention": [
            item | {key: named(item[key], macs.get(item["device_id"], ()))
                    for key in ("title", "detail")} | {"admin_url": None}
            for item in state["attention"]
        ],
    }  # fmt: skip


def build_state(
    conn: sqlite3.Connection,
    now: datetime,
    *,
    mode: str,
    version: str,
    max_upload_bytes: int = services.MAX_ATTACHMENT_BYTES,
    read_only: bool = False,
    llm_enabled: bool = False,
    llm_label: str | None = None,
    advisor_label: str | None = None,
    asset_version: str | None = None,
) -> dict[str, Any]:
    """The whole snapshot. ``read_only`` returns the scrubbed copy for a read-only viewer
    (and says so in ``read_only``, so the page hides every control that changes something).
    ``llm_enabled`` and ``llm_label`` ("Qwen3.5 9B") say whether the local model can be asked;
    never where it is or with which key. ``advisor_label`` is the model a finding is shown to, for
    the owner only. ``asset_version`` names the page's current files, so that a page left open
    notices an update; it says nothing about the homes, so a viewer gets it too."""
    households = [
        {key: value for key, value in house.items() if key != "probe_token_hash"}
        | {"has_token": bool(house["probe_token_hash"])}
        for house in services.list_households(conn, now)
    ]
    history = db.hourly_history(conn, now)
    # Action cases are between the owner and Home Pulse: a viewer sees neither them nor the files
    # that belong to one.
    attachments = [services.attachment_view(row) for row in services.list_attachments(conn)
                   if not (read_only and row["action_case_id"])]  # fmt: skip
    files_by_device = _by(attachments, "device_id")
    files_by_item = _by(attachments, "lifecycle_item_id")
    lifecycle = [
        {**item, "attachments": files_by_item.get(item["id"], [])}
        for item in services.lifecycle_views(conn, now)
    ]
    renewals_by_device = _by(lifecycle, "device_id")
    macs_by_device = _by(
        [dict(row) for row in conn.execute("SELECT * FROM device_identities ORDER BY id")],
        "device_id",
    )
    devices = [
        _device(view, history, renewals_by_device, files_by_device, macs_by_device)
        for view in services.device_views(conn, now, include_dns=not read_only)
    ]
    archived = [
        {key: view[key] for key in ("id", "household_id", "household_name", "name", "category",
                                    "ip_address", "updated_at")}  # fmt: skip
        | {"hw_icon": models.hw_icon_for(view["hw_icon"], view["category"])}
        for view in services.device_views(conn, now, archived=True, include_dns=not read_only)
    ]
    discovered = [
        _with_guess(dict(row)) | _maker(row["mac_address"])
        | {"telnet_open": services.has_telnet_open(row["service_hints"]),
           "is_quiet": services.is_quiet_discovered(row, now)}
        for row in conn.execute(
            "SELECT x.*, h.name AS household_name FROM discovered_devices x "
            "JOIN households h ON h.id = x.household_id "
            "WHERE x.state IN ('pending', 'guest', 'quarantined') "
            "ORDER BY x.state = 'pending' DESC, x.last_seen_at DESC, x.id"
        )
    ]
    hardening = services.checklist_views(conn, now)
    events = [
        {**dict(row), "label": models.EVENT_TYPES.get(row["event_type"], row["event_type"])}
        for row in conn.execute(
            "SELECT e.*, h.name AS household_name, d.name AS device_name "
            "FROM network_events e JOIN households h ON h.id = e.household_id "
            "LEFT JOIN devices d ON d.id = e.device_id "
            "ORDER BY e.created_at DESC, e.id DESC LIMIT ?",
            (EVENT_LIMIT,),
        )
    ]
    attention = [
        asdict(item) | {"admin_url": models.http_url(item.admin_url),
                        "release_url": models.http_url(item.release_url)}
        for item in services.load_attention(conn, now)
    ]  # fmt: skip

    def scoped(rows: list[dict], household_id: int) -> list[dict]:
        return [row for row in rows if row["household_id"] == household_id]

    summary = {
        "all": _summary(households, devices, discovered, hardening, lifecycle, events,
                        attention, now),
        "households": {
            str(house["id"]): _summary(
                [house], scoped(devices, house["id"]), scoped(discovered, house["id"]),
                scoped(hardening, house["id"]), scoped(lifecycle, house["id"]),
                scoped(events, house["id"]), scoped(attention, house["id"]), now,
            )
            for house in households
        },
    }  # fmt: skip
    state = {
        "mode": mode,
        "demo": mode == "demo",
        "read_only": read_only,
        "version": version,
        "asset_version": asset_version,
        "now": db.iso(now),
        "households": households,
        "devices": devices,
        "archived_devices": archived,
        "discovered": discovered,
        "renewals": lifecycle,
        "attachments": attachments,
        "events": events,
        "hardening": hardening,
        "attention": attention,
        "action_cases": [] if read_only else services.list_action_cases(conn),
        "traffic": None if read_only else services.traffic_summary(conn, now),
        "summary": summary,
        "vocab": VOCAB if read_only else {**VOCAB, **CASE_VOCAB, **DNS_VOCAB},
        "max_upload_bytes": max_upload_bytes,
        "llm_enabled": bool(llm_enabled),
        "llm_label": llm_label if llm_enabled else None,
        "advisor_label": None if read_only else advisor_label,
    }
    if not read_only:
        return state
    return _for_viewer(state, services.known_serials(conn), services.macs_by_device(conn))


def _choices(mapping: Mapping[str, Any]) -> list[list[str]]:
    return [
        [key, value[0] if isinstance(value, tuple) else value] for key, value in mapping.items()
    ]


VOCAB = {
    "categories": _choices(models.CATEGORIES),
    "roles": _choices(models.ROLE_MODES),
    "check_types": _choices(models.CHECK_TYPES),
    "hw_icons": _choices(models.HW_ICONS),
    "category_hw_icons": models.CATEGORY_HW_ICONS,
    "connection_types": _choices(models.CONNECTION_TYPES),
    "security_levels": _choices(models.SECURITY_LEVELS),
    "firmware_tiers": _choices(models.FIRMWARE_TIERS),
    "firmware_states": _choices(models.FIRMWARE_STATES),
    "item_types": _choices(models.ITEM_TYPES),
    "attachment_kinds": _choices(models.ATTACHMENT_KINDS),
    "event_types": _choices(models.EVENT_TYPES),
    "discovered_states": _choices(models.DISCOVERED_STATES),
}
CASE_VOCAB = {  # for the owner only, like the cases themselves
    "case_statuses": _choices(models.CASE_STATUSES),
    "case_severities": _choices(models.CASE_SEVERITIES),
    "case_sources": _choices(models.CASE_SOURCES),
    "case_event_kinds": _choices(models.CASE_EVENT_KINDS),
}
DNS_VOCAB = {  # for the owner only: which names a device looks up is nobody else's business
    "dns_anomaly_kinds": _choices(models.DNS_ANOMALY_KINDS),
    "dns_domain_categories": _choices(models.DNS_DOMAIN_CATEGORIES),
}
