"""Server-side HaGeZi Multi LIGHT blocklist cache, search, and O(1) domain checker.

Keeps the ~100,900-rule plain-text list outside SQLite (under ``data_dir/hagezi-light.txt``)
so the database stays tiny while server-side searches and domain checks run in milliseconds.
Demo mode and offline tests use a built-in synthetic sample list and never touch the network.
"""

from __future__ import annotations

import os
import re
import tempfile
import threading
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .probe import clean_domain

HAGEZI_LIGHT_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"
CACHE_FILENAME = "hagezi-light.txt"
MAX_BYTES = 10 * 1024 * 1024  # 10 MB hard ceiling
MIN_REFRESH_RULES = 1000
_RULE_RE = re.compile(r"^\|\|([A-Za-z0-9](?:[A-Za-z0-9.-]{0,118}[A-Za-z0-9])?)\^$")

DEMO_DOMAINS: tuple[str, ...] = (
    "doubleclick.net",
    "googlesyndication.com",
    "pagead2.googlesyndication.com",
    "adservice.google.com",
    "googleadservices.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "pubmatic.com",
    "rubiconproject.com",
    "scorecardresearch.com",
    "quantserve.com",
    "moatads.com",
    "openx.net",
    "adnxs.com",
    "casalemedia.com",
    "amazon-adsystem.com",
    "smetrics.samsung.com",
    "log-ingestion.samsungcloudsolution.com",
    "ngfts.lge.com",
    "metrics.roku.com",
    "tracking.miui.com",
    "telemetry.nvidia.com",
    "analytics.s3.amazonaws.com",
    "log-ingestion.tiktokv.com",
    "app-measurement.com",
    "events.data.microsoft.com",
    "amplitude.com",
    "mixpanel.com",
    "branch.io",
    "adjust.com",
    "appsflyer.com",
    "sentry.io",
    "pixel.facebook.com",
    "an.facebook.com",
    "ads.linkedin.com",
    "snap.licdn.com",
    "ads-api.twitter.com",
    "tr.snapchat.com",
    "ct.pinterest.com",
    "beacon.ads.example",
    "metrics.ads.example",
    "telemetry.smart-tv.example",
    "log.iot-hub.example",
    "phish-login-verify.example",
    "fake-bank-kyc.example",
    "dropper-payload.example",
    "cryptominer-pool.example",
    "fake-update-alert.example",
    "c2-beacon-node.example",
    "bad.malware.example",
    "evil-tracker.example",
)

_LOCK = threading.Lock()
_CACHE: dict[Path, tuple[int, int, tuple[str, ...], frozenset[str], str]] = {}


def cache_path(data_dir: Path) -> Path:
    return Path(data_dir) / CACHE_FILENAME


def _parse_text(text: str) -> tuple[tuple[str, ...], frozenset[str]]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            continue
        m = _RULE_RE.match(line)
        if not m:
            continue
        dom = m.group(1).lower()
        if "." not in dom or dom in seen:
            continue
        seen.add(dom)
        ordered.append(dom)
    return tuple(ordered), frozenset(seen)


def _load_index(
    data_dir: Path, *, demo: bool = False
) -> tuple[tuple[str, ...], frozenset[str], str, bool, str | None]:
    """Return (ordered_domains, domain_set, source_label, is_cached, updated_at_iso)."""
    if demo:
        return (
            DEMO_DOMAINS,
            frozenset(DEMO_DOMAINS),
            "HaGeZi Multi LIGHT (demo subset)",
            False,
            None,
        )
    path = cache_path(data_dir)
    try:
        st = path.stat()
    except OSError:
        return (
            DEMO_DOMAINS,
            frozenset(DEMO_DOMAINS),
            "HaGeZi Multi LIGHT (starter preview — click Refresh list for full 100k+ index)",
            False,
            None,
        )
    with _LOCK:
        cached = _CACHE.get(path)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2], cached[3], "HaGeZi Multi LIGHT", True, cached[4]
    text = path.read_text(encoding="utf-8", errors="ignore")
    ordered, dom_set = _parse_text(text)
    updated_iso = datetime.fromtimestamp(st.st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _LOCK:
        _CACHE[path] = (st.st_mtime_ns, st.st_size, ordered, dom_set, updated_iso)
    return ordered, dom_set, "HaGeZi Multi LIGHT", True, updated_iso


def search_rules(
    data_dir: Path,
    *,
    q: str = "",
    limit: int = 50,
    offset: int = 0,
    demo: bool = False,
) -> dict[str, Any]:
    """Fast server-side search and pagination over the cached HaGeZi Multi LIGHT list."""
    ordered, _, source, is_cached, updated_at = _load_index(data_dir, demo=demo)
    needle = q.strip().lower().removeprefix("||").removesuffix("^")
    safe_limit = max(1, min(int(limit), 200))
    safe_offset = max(0, int(offset))

    if not needle:
        matched_total = len(ordered)
        page_domains = ordered[safe_offset: safe_offset + safe_limit]
    else:
        matched = [dom for dom in ordered if needle in dom]
        matched_total = len(matched)
        page_domains = matched[safe_offset: safe_offset + safe_limit]

    return {
        "total_rules": len(ordered),
        "matched": matched_total,
        "limit": safe_limit,
        "offset": safe_offset,
        "source": source,
        "cached": is_cached,
        "updated_at": updated_at,
        "items": [{"domain": dom, "rule": f"||{dom}^"} for dom in page_domains],
    }


def _suffixes(domain: str) -> list[str]:
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def check_domain(
    data_dir: Path,
    raw_domain: str,
    custom_rules: Iterable[Mapping[str, Any]],
    *,
    demo: bool = False,
) -> dict[str, Any]:
    """Check whether a domain is blocked or allowed by Custom Rules or HaGeZi Multi LIGHT."""
    cleaned = raw_domain.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned).split("/", 1)[0]
    cleaned = cleaned.removeprefix("@@").removeprefix("||").removesuffix("^")
    domain = clean_domain(cleaned)
    if domain is None or "." not in domain:
        raise ValueError("Enter a valid domain name like doubleclick.net")

    chain = _suffixes(domain)
    by_dom: dict[str, dict[str, str]] = {}
    for row in custom_rules:
        rdom = str(row.get("domain", "")).lower()
        mode = str(row.get("mode", ""))
        if not rdom or mode not in ("block", "allow"):
            continue
        # Allow wins on exact same domain if both somehow existed.
        if rdom not in by_dom or mode == "allow":
            by_dom[rdom] = {"mode": mode, "domain": rdom}

    for candidate in chain:
        hit = by_dom.get(candidate)
        if hit:
            if hit["mode"] == "allow":
                return {
                    "domain": domain,
                    "verdict": "allowed",
                    "source": "custom_allow",
                    "matched_rule": f"@@||{candidate}^",
                }
            return {
                "domain": domain,
                "verdict": "blocked",
                "source": "custom_block",
                "matched_rule": f"||{candidate}^",
            }

    _, dom_set, source, is_cached, _ = _load_index(data_dir, demo=demo)
    for candidate in chain:
        if candidate in dom_set:
            return {
                "domain": domain,
                "verdict": "blocked",
                "source": "hagezi_light",
                "matched_rule": f"||{candidate}^",
                "list_source": source,
                "cached": is_cached,
            }

    return {
        "domain": domain,
        "verdict": "allowed",
        "source": "clean",
        "matched_rule": None,
        "list_source": source,
        "cached": is_cached,
    }


def refresh_cache(
    data_dir: Path,
    *,
    url: str = HAGEZI_LIGHT_URL,
    client: httpx.Client | None = None,
    min_rules: int = MIN_REFRESH_RULES,
) -> dict[str, Any]:
    """Download HaGeZi Multi LIGHT atomically into ``data_dir/hagezi-light.txt``."""
    own = client is None
    http = client or httpx.Client(timeout=15.0, follow_redirects=False)
    body = bytearray()
    try:
        with http.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
            if response.status_code != 200:
                raise RuntimeError(f"HaGeZi download returned HTTP {response.status_code}")
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise RuntimeError("HaGeZi blocklist exceeded 10 MB safety cap")
    finally:
        if own:
            http.close()

    text = body.decode("utf-8", errors="ignore")
    ordered, dom_set = _parse_text(text)
    if len(ordered) < min_rules:
        raise RuntimeError(
            f"Downloaded blocklist has only {len(ordered)} rules (expected at least {min_rules})"
        )

    dest = cache_path(data_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".hagezi-", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(bytes(body))
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    st = dest.stat()
    updated_iso = datetime.fromtimestamp(st.st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _LOCK:
        _CACHE[dest] = (st.st_mtime_ns, st.st_size, ordered, dom_set, updated_iso)
    return {"total_rules": len(ordered), "updated_at": updated_iso}
