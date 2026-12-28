"""Official vendor firmware intelligence: ``home-pulse firmware-sync``.

For each tracked device the hub knows, find the newest firmware from an official source:

1. A device with an endoflife.date product name asks the hub to check endoflife.date (the
   same button as in the UI).
2. Otherwise, a device whose release page is an official vendor HTTPS page has that page
   fetched (only the vendors in OFFICIAL_VENDOR_DOMAINS, never their community or forum
   sites, plus release pages of the GitHub organisations in OFFICIAL_GITHUB_ORGS; every
   redirect is checked the same way before it is followed), stripped to plain text, and read
   by a local OpenAI-compatible model (oMLX on the Mac Studio by default). The model's answer
   counts only if the version it names appears word for word on the page itself, and only
   when it is sure of it; anything else is recorded as "checked, nothing confirmed".

The model is sent only the vendor, model, installed version, page address and page text:
never an IP address, MAC address, serial number, note or household name. The API key is
read from the environment and is never printed, logged or returned.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack
from html.parser import HTMLParser
from typing import Any, TextIO
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from . import __version__
from .probe import is_ip

OFFICIAL_VENDOR_DOMAINS = (
    "endoflife.date", "support.apple.com", "apple.com", "tp-link.com", "linksys.com",
    "cpplusworld.com", "syrotech.com", "ui.com", "mikrotik.com", "asus.com", "netgear.com",
    "dlink.com", "sony.com", "sony.co.in", "samsung.com", "lg.com", "synology.com", "qnap.com",
)  # fmt: skip
# Anyone can publish on GitHub, so only the release pages of organisations GitHub has
# verified as the project's own count (github.com/mikrotik, for one, is a personal account).
OFFICIAL_GITHUB_ORGS = ("openwrt", "home-assistant")
GITHUB_PAGES = ("", "releases", "tags")  # what may follow /<org>/<repo>/
# Anyone can post on a vendor's community, forum, answers or wiki site: never official.
COMMUNITY_WORDS = ("community", "forum", "forums", "discussions", "answers", "reddit", "wiki")
DEFAULT_HUB = "http://127.0.0.1:8790"
DEFAULT_LLM_URL = "http://127.0.0.1:8000/v1"
DEFAULT_LLM_MODEL = "local-main"
MAX_REDIRECTS = 5
PAGE_TIMEOUT = 15.0
PAGE_MAX_BYTES = 1_048_576  # real vendor pages run to 300 KB of markup
PAGE_TEXT_MAX_CHARS = 40_000  # TP-Link's firmware table sits past character 14,000
PAGE_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
LLM_TIMEOUT = 60.0
LLM_REPLY_MAX_BYTES = 262_144
SUMMARY_MAX_CHARS = 300
SOURCE_MAX_CHARS = 60
CONFIDENCES = ("high", "medium", "low")
USER_AGENT = f"home-pulse-firmware-sync/{__version__}"
UI_HEADERS = {"X-Requested-With": "home-pulse", "Accept": "application/json"}

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_THINK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_FENCE_RE = re.compile(r"^```[a-zA-Z]*\s*(.*?)\s*```$", re.DOTALL)
_REDIRECTS = (301, 302, 303, 307, 308)

SYSTEM_PROMPT = """\
You read one official vendor web page and report the newest firmware or software release it \
lists for the given device model. Use only the page text you are given; never guess or use \
outside knowledge. Answer with one JSON object and nothing else:
{"latest_version": string or null, "release_date": string or null, \
"security_relevant": true or false, "summary": string, "confidence": "high" or "medium" or "low"}
- latest_version: copied exactly as the page writes it, or null if the page shows none for \
this model.
- release_date: as the page writes it, or null.
- security_relevant: true only if the page says that release fixes security issues.
- summary: one short plain sentence about that release (under 200 characters).
- confidence: high only if the page clearly names this model and that version as the newest."""


class FirmwareSyncError(RuntimeError):
    """A check that could not be done. The message is safe to print: it never holds the API
    key or page contents."""


# ------------------------------------------------------------------ addresses


def _host_of(url: str, schemes: tuple[str, ...]) -> tuple[str, Any]:
    """The lower-case host of a plain URL with one of ``schemes`` and no username or
    password. Raises ValueError otherwise."""
    if not isinstance(url, str) or not url or len(url) > 2000:
        raise ValueError("missing or too long")
    if _CONTROL_RE.search(url) or any(ch.isspace() for ch in url) or "\\" in url:
        raise ValueError("contains spaces, backslashes or control characters")
    try:
        parts = urlsplit(url)
    except ValueError:  # its own message repeats part of the address
        raise ValueError("has an invalid host") from None
    if parts.scheme.lower() not in schemes:
        raise ValueError(f"must start with {' or '.join(s + '://' for s in schemes)}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("must not contain a username or password")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError("has no host")
    if not host.isascii():  # no look-alike letters: every trusted name is plain ASCII
        raise ValueError("must have a plain ASCII host name")
    try:
        _ = parts.port
    except ValueError:  # the same
        raise ValueError("has an invalid port") from None
    return host, parts


_HOME_NETWORKS = tuple(ipaddress.ip_network(block) for block in (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10",  # Tailscale
    "fc00::/7",  # private IPv6, Tailscale's included
))  # fmt: skip


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_private_host(host: str) -> bool:
    """This machine, a home network or Tailscale address, or a bare or local machine name."""
    address = _address(host)
    if address is not None:
        return any(address in block for block in _HOME_NETWORKS)
    return "." not in host or host.endswith((".ts.net", ".local", ".lan", ".localhost"))


def is_reserved_host(host: str) -> bool:
    """An address no model server has: link-local (where cloud machines keep their secrets),
    multicast, unspecified, or a number that only some programs read as an address."""
    address = _address(host)
    if address is None:
        return re.fullmatch(r"\d+|0x[0-9a-f]*", host.rpartition(".")[2]) is not None
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_link_local or address.is_multicast or address.is_unspecified


def validate_official_url(url: str) -> str:
    """The URL, if it is an HTTPS page on an official vendor site: the host is one of
    OFFICIAL_VENDOR_DOMAINS or a subdomain of one that is not a community, forum, answers or
    wiki site, or it is a repository or release page of a GitHub organisation in
    OFFICIAL_GITHUB_ORGS. Never an IP address, localhost or a private, carrier-grade NAT or
    other internal address, with no username or password and the standard port. Raises
    ValueError otherwise."""
    host, parts = _host_of(url, ("https",))
    if host == "localhost" or host.endswith(".localhost") or is_ip(host):
        raise ValueError("must be a vendor's site, not a local or numeric address")
    if parts.port not in (None, 443):
        raise ValueError("must use the standard HTTPS port")
    if host == "github.com":
        segments = parts.path.split("/")[1:]
        if segments and segments[-1] == "":
            segments.pop()  # one trailing slash is fine; an empty segment anywhere else is not
        if (len(segments) < 2 or "" in segments
                or segments[0].lower() not in OFFICIAL_GITHUB_ORGS
                or (segments[2] if len(segments) > 2 else "") not in GITHUB_PAGES
                or any(unquote(segment) in (".", "..") for segment in segments)):  # fmt: skip
            raise ValueError("is not a release page of a GitHub organisation Home Pulse trusts")
        return url
    domain = next((domain for domain in OFFICIAL_VENDOR_DOMAINS
                   if host == domain or host.endswith("." + domain)), None)  # fmt: skip
    if domain is None:
        raise ValueError("is not on an official vendor site Home Pulse trusts")
    if any(word.startswith(COMMUNITY_WORDS) for word in re.split(r"[.-]", host[: -len(domain)])):
        raise ValueError("is a community or forum page, not the vendor's own")
    return url


def validate_llm_base_url(url: str) -> str:
    """The base address of an OpenAI-compatible server (``http://127.0.0.1:8000/v1``),
    without a trailing slash. http or https, a host, no username or password."""
    _host_of(url, ("http", "https"))
    return url.rstrip("/")


def validate_hub_url(url: str) -> str:
    """The hub's address (``http://127.0.0.1:8790``): the same rules as the model server."""
    return validate_llm_base_url(url)


# ------------------------------------------------------------------- the page


class _TextOnly(HTMLParser):
    """The readable text of a page: scripts, styles, noscript, templates, drawings and the
    site's own menus, header, footer and sidebars dropped (they hold other products' names
    and versions), block elements kept apart by a space, character references decoded."""

    SKIP = {"script", "style", "noscript", "template", "svg", "nav", "header", "footer", "aside"}
    BLOCKS = {
        "address", "article", "blockquote", "br", "dd", "div", "dl", "dt", "form", "h1", "h2",
        "h3", "h4", "h5", "h6", "head", "hr", "li", "main", "ol", "option", "p", "pre",
        "section", "table", "tbody", "td", "th", "thead", "title", "tr", "ul",
    }  # fmt: skip

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skipping = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in self.SKIP:
            self.skipping += 1
        if tag in self.SKIP or tag in self.BLOCKS:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP:
            self.skipping = max(0, self.skipping - 1)
        if tag in self.SKIP or tag in self.BLOCKS:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.skipping:
            self.parts.append(data)


def html_to_text(body: str, *, markup: bool = True, limit: int = PAGE_TEXT_MAX_CHARS) -> str:
    """Plain one-line text from a page (or from plain text when ``markup`` is False): no
    tags, control characters or runs of spaces, at most ``limit`` characters."""
    if markup:
        parser = _TextOnly()
        try:
            parser.feed(body)
            parser.close()
        except (AssertionError, ValueError):  # very broken markup: keep what was read
            pass
        body = "".join(parser.parts)
    return " ".join(_CONTROL_RE.sub(" ", body).split())[:limit]


def _read_capped(response: httpx.Response, max_bytes: int,
                 deadline: float | None = None) -> bytes:  # fmt: skip
    body = b""
    for chunk in response.iter_bytes():
        if deadline is not None and time.monotonic() > deadline:
            raise FirmwareSyncError("the answer took too long")
        body += chunk
        if len(body) >= max_bytes:
            return body[:max_bytes]
    return body


def _decode(body: bytes, charset: str | None) -> str:
    try:
        return body.decode(charset or "utf-8", errors="replace")
    except LookupError:  # a charset Python does not know
        return body.decode("utf-8", errors="replace")


def fetch_official_page(url: str, *, timeout: float = PAGE_TIMEOUT,
                        max_bytes: int = PAGE_MAX_BYTES,
                        client: httpx.Client | None = None) -> tuple[str, str]:  # fmt: skip
    """``(final URL, clean text)`` of an official vendor page. Redirects are followed by
    hand, at most five, and each new address must pass validate_official_url before it is
    requested. No proxy settings from the environment, at most ``max_bytes`` read (1 MB),
    at most 40,000 characters of text returned. Raises ValueError for an unofficial URL and
    FirmwareSyncError when the page cannot be read."""
    current = validate_official_url(url)
    with ExitStack() as stack:
        if client is None:
            client = stack.enter_context(httpx.Client(
                timeout=timeout, follow_redirects=False, trust_env=False,
                headers={"User-Agent": USER_AGENT, "Accept": ", ".join(PAGE_TYPES)},
            ))  # fmt: skip
        for _hop in range(MAX_REDIRECTS + 1):
            try:
                with client.stream("GET", current, follow_redirects=False,
                                   timeout=timeout) as response:  # fmt: skip
                    if response.status_code in _REDIRECTS:
                        location = response.headers.get("location")
                        if not location:
                            raise FirmwareSyncError("the page redirected without an address")
                        try:
                            current = validate_official_url(urljoin(current, location))
                        except ValueError as error:
                            raise FirmwareSyncError(
                                "refused a redirect to an address that is not an official "
                                f"vendor page ({error})"
                            ) from None
                        continue
                    if response.status_code != 200:
                        raise FirmwareSyncError(f"the page answered HTTP {response.status_code}")
                    kind = response.headers.get("content-type", "text/html").split(";")[0]
                    if kind.strip().lower() not in PAGE_TYPES:
                        raise FirmwareSyncError(f"the page is not a web page ({kind[:40]})")
                    body = _read_capped(response, max_bytes)
                    text = html_to_text(_decode(body, response.charset_encoding),
                                        markup=kind.strip().lower() != "text/plain",
                                        limit=min(PAGE_TEXT_MAX_CHARS, max_bytes))  # fmt: skip
                    return current, text
            except httpx.HTTPError as error:
                kind = type(error).__name__
                raise FirmwareSyncError(f"could not read the page ({kind})") from None
        raise FirmwareSyncError(f"the page redirected more than {MAX_REDIRECTS} times")


# ---------------------------------------------------------------- grounding

_EDGE_BEFORE = r"(?<![0-9a-z])(?<!\d\.)"  # not the tail of a longer word or number
_EDGE_AFTER = r"(?![0-9a-z])(?!\.\d)"  # not the head of one either (1.2 is not 1.2.3)


_LABEL_RE = re.compile(  # "Firmware Version: 1.2" names the version 1.2
    r"^(?:(?:firmware|software|version|ver|fw|release)\.?(?:\s*:\s*|\s+))+", re.IGNORECASE
)
_NUMBERS_RE = re.compile(r"\d+([._-])\d+(?:\1\d+)*")  # 1.2.3, 1-2-3 or 1_2_3, nothing else


def grounded_version(version: str | None, page_text: str) -> str | None:
    """The version exactly as the page writes it (without a leading v), or None when it is
    not really on the page.

    A leading label (``Version``, ``Firmware:``) and a leading v are set aside; what is left
    needs at least two numbers (a lone 1 or 2 is on every page). Plain numbers may be joined
    on the page by any one of ``.``, ``-`` or ``_`` used throughout (1.2.3 is found as 1-2-3,
    never as 1:2:3, 1/2/3 or 1.2-3); anything else, a suffix such as ``a`` or ``beta``
    included, must be on the page as written, in any letter case. Never inside a longer
    number: 1.2 is not found in 11.20 or 1.2.3."""
    if not isinstance(version, str) or not isinstance(page_text, str):
        return None
    wanted = re.sub(r"^v+(?=\d)", "", _LABEL_RE.sub("", " ".join(version.split())),
                    flags=re.IGNORECASE)  # fmt: skip
    numbers = re.findall(r"\d+", wanted)
    if len(numbers) < 2:
        return None
    if _NUMBERS_RE.fullmatch(wanted):
        core = "|".join(mark.join(numbers) for mark in (r"\.", "-", "_"))
    else:
        core = re.escape(wanted)
    found = re.search(_EDGE_BEFORE + "v?(" + core + ")" + _EDGE_AFTER, " ".join(page_text.split()),
                      re.IGNORECASE)  # fmt: skip
    return found.group(1) if found else None


def verify_version_grounded(version: str | None, page_text: str) -> bool:
    """True only when ``version`` is really on the page (see grounded_version)."""
    return grounded_version(version, page_text) is not None


# ------------------------------------------------------------------ the model


def chat_payload(model: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    """A chat completion request that gives the same answer each time. A reasoning model
    ("deepseek-reasoner") takes no temperature, so none is sent to one."""
    steady = {} if "reasoner" in model.lower() else {"temperature": 0}
    return {"model": model, **steady, "messages": messages}


def _json_object(content: str) -> dict[str, Any]:
    """The JSON object in a model's reply, allowing a thinking block, code fences or a
    sentence around it."""
    text = _THINK_RE.sub("", content).strip()
    fenced = _FENCE_RE.match(text)
    if fenced:
        text = fenced.group(1)
    try:
        found = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise FirmwareSyncError("the model did not answer with JSON") from None
        try:
            found = json.loads(text[start:end + 1])
        except ValueError:
            raise FirmwareSyncError("the model did not answer with JSON") from None
    if not isinstance(found, dict):
        raise FirmwareSyncError("the model did not answer with a JSON object")
    return found


def _short(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    text = " ".join(_CONTROL_RE.sub(" ", value).split())
    return text[:limit] or None


def _version(value: Any) -> str | None:
    """A version as the model wrote it: one line, at most 120 characters (longer is not a
    version, so it is refused rather than cut)."""
    text = _short(value, 10_000)
    return text if text and len(text) <= 120 else None


def extract_firmware_with_llm(page_text: str, *, vendor: str | None, device_model: str | None,
                              current_version: str | None, official_url: str, llm_url: str,
                              llm_model: str, api_key: str | None = None,
                              client: httpx.Client | None = None,
                              timeout: float = LLM_TIMEOUT) -> dict[str, Any]:  # fmt: skip
    """Ask the local model what the newest release on the page is.

    Returns ``latest_version``, ``release_date``, ``security_relevant``, ``summary``,
    ``confidence``, ``grounded`` and ``accepted_version``. A version that is not on the page
    word for word is thrown away (``latest_version`` None, confidence low); one that is, is
    kept as the page writes it. ``accepted_version`` is set only for a grounded version the
    model is highly or fairly sure of. Raises FirmwareSyncError when the model cannot be
    asked or answers nonsense; the API key is never part of any message."""
    question = {
        "vendor": vendor, "model": device_model, "current_version": current_version,
        "official_url": official_url, "page_text": page_text,
    }  # fmt: skip
    payload = chat_payload(llm_model, [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(question, ensure_ascii=False)},
    ])  # fmt: skip
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    endpoint = validate_llm_base_url(llm_url) + "/chat/completions"
    with ExitStack() as stack:
        if client is None:
            client = stack.enter_context(httpx.Client(timeout=timeout, follow_redirects=False,
                                                      trust_env=False))  # fmt: skip
        try:
            with client.stream("POST", endpoint, json=payload, headers=headers,
                               timeout=timeout, follow_redirects=False) as response:  # fmt: skip
                if response.status_code != 200:
                    code = response.status_code
                    raise FirmwareSyncError(f"the model server answered HTTP {code}")
                body = _read_capped(response, LLM_REPLY_MAX_BYTES + 1)
        except httpx.HTTPError as error:
            raise FirmwareSyncError(
                f"could not reach the model server ({type(error).__name__})") from None
    if len(body) > LLM_REPLY_MAX_BYTES:
        raise FirmwareSyncError("the model server's answer is too large")
    try:
        content = json.loads(body)["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        raise FirmwareSyncError("the model server's answer is not a chat completion") from None
    if not isinstance(content, str):
        raise FirmwareSyncError("the model server's answer is not a chat completion")
    answer = _json_object(content)
    latest = _version(answer.get("latest_version"))
    said = answer.get("confidence")
    confidence = said.strip().lower() if isinstance(said, str) else "low"
    confidence = confidence if confidence in CONFIDENCES else "low"
    latest = grounded_version(latest, page_text)
    grounded = latest is not None
    if not grounded:
        confidence = "low"
    return {
        "latest_version": latest,
        "release_date": _short(answer.get("release_date"), 40),
        "security_relevant": answer.get("security_relevant") is True,
        "summary": _short(answer.get("summary"), SUMMARY_MAX_CHARS) or "",
        "confidence": confidence,
        "grounded": grounded,
        "accepted_version": latest if grounded and confidence in ("high", "medium") else None,
    }


# ------------------------------------------------------------------ the run


def _devices(state: dict[str, Any], device_id: int | None) -> Iterator[dict[str, Any]]:
    devices = state.get("devices") if isinstance(state, dict) else None
    if not isinstance(devices, list):
        raise FirmwareSyncError("the hub's answer has no device list")
    chosen = [d for d in devices if isinstance(d, dict)
              and (device_id is None or d.get("id") == device_id)]  # fmt: skip
    if device_id is not None and not chosen:
        raise FirmwareSyncError(f"device {device_id} is not an active device on this hub")
    yield from chosen


def _source(final_url: str, llm_model: str) -> str:
    host = urlsplit(final_url).hostname or "official page"
    return f"{host} via {llm_model}"[:SOURCE_MAX_CHARS]


def run_firmware_sync(*, hub: str = DEFAULT_HUB, llm_url: str = DEFAULT_LLM_URL,
                      llm_model: str = DEFAULT_LLM_MODEL, api_key: str | None = None,
                      device_id: int | None = None, dry_run: bool = False, use_llm: bool = True,
                      hub_client: httpx.Client | None = None,
                      web_client: httpx.Client | None = None,
                      llm_client: httpx.Client | None = None,
                      out: TextIO | None = None) -> dict[str, int]:  # fmt: skip
    """Check every tracked device on the hub (or just ``device_id``) against its official
    source and record what was found. ``dry_run`` reads pages and asks the model but writes
    nothing; ``use_llm=False`` uses endoflife.date only. Prints one line per device and a
    summary, and returns the counts. Raises FirmwareSyncError when the hub cannot be read.
    (The three clients exist for tests.)"""
    out = out or sys.stdout
    try:
        hub = validate_hub_url(hub)
    except ValueError as error:
        raise FirmwareSyncError(f"--hub {error}") from None
    hub_url = httpx.URL(hub)
    origin = f"{hub_url.scheme}://{hub_url.netloc.decode('ascii')}"
    headers = {**UI_HEADERS, "Origin": origin, "User-Agent": USER_AGENT}
    counts = {"checked": 0, "updated": 0, "skipped": 0, "errors": 0}

    def say(device: dict[str, Any], text: str) -> None:
        name = " ".join(_CONTROL_RE.sub(" ", str(device.get("name") or "")).split())[:80]
        print(f"#{device.get('id')} {name}: {text}", file=out)

    with ExitStack() as stack:
        if hub_client is None:
            hub_client = stack.enter_context(httpx.Client(base_url=hub, timeout=30,
                                                          trust_env=False))  # fmt: skip
        try:
            response = hub_client.get("/api/ui/state", headers=headers)
            response.raise_for_status()
            state = response.json()
        except httpx.HTTPStatusError as error:
            raise FirmwareSyncError(
                f"the hub at {origin} answered HTTP {error.response.status_code}") from None
        except (httpx.HTTPError, ValueError) as error:
            raise FirmwareSyncError(
                f"cannot read the hub at {origin} ({type(error).__name__})") from None
        if state.get("read_only") and not dry_run:
            raise FirmwareSyncError(
                f"the hub at {origin} gives this tool read-only access, so nothing could be "
                "saved. Point --hub at a hub address with full access (see Read-only family "
                "view in the README), or use --dry-run to only look."
            )
        if dry_run:
            print("dry run: reading only; nothing will be saved.", file=out)

        def post(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
            reply = hub_client.post(path, json=body, headers=headers)
            data = reply.json() if reply.headers.get("content-type", "").startswith(
                "application/json") else {}  # fmt: skip
            if reply.status_code != 200:
                said = data.get("error") or f"hub answered HTTP {reply.status_code}"
                raise FirmwareSyncError(str(said))
            return data

        for device in _devices(state, device_id):
            firmware = device.get("firmware") or {}
            release_url = firmware.get("release_url")
            if firmware.get("eol_product"):
                counts["checked"] += 1
                if dry_run:
                    say(device, f"would ask endoflife.date about {firmware['eol_product']}.")
                    continue
                try:
                    result = post(f"/api/ui/devices/{int(device['id'])}/firmware/eol")
                except (FirmwareSyncError, httpx.HTTPError, ValueError) as error:
                    counts["errors"] += 1
                    say(device, f"error: {_safe(error)}")
                    continue
                counts["updated" if result.get("ok") else "errors"] += 1
                say(device, str(result.get("message") or result.get("notice")))
                continue
            if not release_url:
                counts["skipped"] += 1
                say(device, "skipped: no endoflife.date product or release page.")
                continue
            try:
                validate_official_url(release_url)
            except ValueError:
                counts["skipped"] += 1
                say(device, "skipped: the release page is not an official vendor HTTPS page.")
                continue
            if not use_llm:
                counts["skipped"] += 1
                say(device, "skipped: reading vendor pages is turned off (--no-llm).")
                continue
            counts["checked"] += 1
            try:
                final_url, text = fetch_official_page(release_url, client=web_client)
                found = extract_firmware_with_llm(
                    text, vendor=device.get("vendor"), device_model=device.get("model"),
                    current_version=firmware.get("current_version"), official_url=final_url,
                    llm_url=llm_url, llm_model=llm_model, api_key=api_key, client=llm_client,
                )  # fmt: skip
            except (FirmwareSyncError, ValueError) as error:
                counts["errors"] += 1
                say(device, f"error: {_safe(error)}")
                continue
            accepted = found["accepted_version"]
            if dry_run:
                said = found["latest_version"] or "nothing usable"
                say(device, f"would record latest {accepted}." if accepted else
                    f"no version confirmed on the page (model said {said}, "
                    f"{found['confidence']} confidence).")  # fmt: skip
                continue
            body: dict[str, Any] = {"source": _source(final_url, llm_model),
                                    "verified": bool(accepted)}  # fmt: skip
            if accepted:
                body.update(latest_version=accepted, summary=found["summary"] or None)
            else:
                body["summary"] = "Checked the official page; no version could be confirmed on it."
            try:
                result = post(f"/api/ui/devices/{int(device['id'])}/firmware/sync", body)
            except (FirmwareSyncError, httpx.HTTPError, ValueError) as error:
                counts["errors"] += 1
                say(device, f"error: {_safe(error)}")
                continue
            if result.get("notice") != "sync_checked_no_version":
                counts["updated"] += 1
            say(device, str(result.get("message") or result.get("notice")))
    print("firmware-sync: " + " ".join(f"{key}={value}" for key, value in counts.items()),
          file=out)  # fmt: skip
    return counts


def _safe(error: Exception) -> str:
    """An error as one short line. Our own errors carry safe messages; anything else is
    reduced to its type, so nothing from a request (such as a header) is ever printed."""
    if isinstance(error, (FirmwareSyncError, ValueError)):
        return " ".join(str(error).split())[:200]
    return type(error).__name__
