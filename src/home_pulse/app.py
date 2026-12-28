"""Web app: the Flagship single-page UI and its JSON API (``/api/ui/*``), the two probe API
endpoints, the vault download, and the original form routes (kept so old bookmarks, scripts
and redirects still work)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, Headers, MutableHeaders, QueryParams, UploadFile

from . import (
    __version__,
    ai_config,
    blocklist,
    dashboard,
    db,
    demo,
    device_deduce,
    guardian,
    models,
    probe,
    services,
)
from .models import (
    ActionCaseIn,
    ActionCasePatch,
    ApplyEnrichmentIn,
    ArchiveIn,
    AskIn,
    BriefIn,
    CaseApplyIn,
    CaseStatus,
    ConfirmMatchIn,
    DeviceIn,
    DiscoveredActionIn,
    DiscoveredLinkIn,
    DnsControlIn,
    DnsCustomRuleIn,
    FindingAnalyzeIn,
    FirmwareIn,
    FirmwareSyncIn,
    HouseholdIn,
    IdentityIn,
    LifecycleIn,
    ProbeReport,
)

log = logging.getLogger("home_pulse")
PACKAGE_DIR = Path(__file__).parent


def asset_snapshot(folder: Path) -> tuple[str, dict[str, tuple[int, int]]]:
    """A short name for exactly these files, plus each file's size and modification time so
    ``HashedStaticFiles`` only marks a file immutable while its bytes match the startup hash."""
    digest = hashlib.sha256()
    stats: dict[str, tuple[int, int]] = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file() and not path.name.startswith("."):  # not Finder's .DS_Store
            st = path.stat()
            content = path.read_bytes()
            stats[os.path.realpath(path)] = (st.st_size, st.st_mtime_ns)
            digest.update(f"{path.relative_to(folder).as_posix()}\0{len(content)}\0".encode())
            digest.update(content)
    return digest.hexdigest()[:12], stats


def asset_version(folder: Path) -> str:
    """A short name for exactly these files: it changes when any of them does, and only then.
    The size goes in too, so bytes cannot move from one file to the next unnoticed."""
    return asset_snapshot(folder)[0]


# Read once, at startup. It is in the address of every script and stylesheet, so a browser may
# keep them for good and still gets the new ones after an update.
ASSET_VERSION, ASSET_STATS = asset_snapshot(PACKAGE_DIR / "static")
ASSET_FOREVER = "public, max-age=31536000, immutable"
ASK_AGAIN = "no-cache"  # keep a copy, but ask before using it
SMALL_BODY_LIMIT = 1024 * 1024  # forms, JSON and probe reports
MULTIPART_OVERHEAD = 64 * 1024

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    # Everything comes from this app: no fonts, scripts or styles from anywhere else, no
    # inline scripts, no inline style attributes.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; object-src 'none'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
}
# The browser UI sends this header on every change. A page on another site cannot add a
# custom header to a cross-site request without the browser asking this app first (a CORS
# preflight), which this app never allows. A second lock next to the Origin check.
UI_HEADER = "x-requested-with"
UI_HEADER_VALUE = "home-pulse"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Where the AI servers are, what the Guardian makes of the homes, what is being done about it and
# which names each device looks up: guarded like a change, reads too.
OWNER_PATHS = ("/api/ui/ai/", "/api/ui/guardian/", "/api/ui/cases", "/api/ui/traffic")
_UPLOAD_PATH = re.compile(r"^/(?:attachments|api/ui/(?:devices|renewals|cases)/\d+/attachments)$")
# "maintenance" is only a way in: its address leads to the first of its three pages.
SPA_TABS = ("devices", "security", "maintenance", "updates", "firmware", "renewals", "households")
OWNER_TABS = ("traffic",)  # not in _VIEWER_PATH, so its address answers 403 to a viewer too
DEDUCE_BATCH = 10  # "Identify with ..." asks about at most this many waiting devices
DEDUCE_BUDGET = 60.0  # seconds; no new question starts after this, the rest wait a click
# The automatic queue asks about a few waiting devices at a time. When the model gives no
# answer it stops at once and waits twice as long before the next round, up to the maximum.
AUTO_DEDUCE_SECONDS = 50.0
AUTO_DEDUCE_BATCH = 3
AUTO_DEDUCE_MAX_SECONDS = 15 * 60.0
BRIEF_FRESH = timedelta(hours=24)  # an older Guardian Brief is yesterday's news: rules again
GATE_BATCH = 100  # "Mark all as guests" settles at most this many waiting devices per request
LLM_KEY_FALLBACK_ENV = "OMLX_API_KEY"
DEMO_TICK_SECONDS = 30

# Read-only access. `tailscale serve` puts the Tailnet login of whoever opened the page in this
# header (and drops any copy the browser sent). It is only trustworthy when nothing but
# `tailscale serve` can reach the app, which is why the CLI insists on a loopback address.
IDENTITY_HEADER = "tailscale-user-login"
READ_ONLY_TEXT = "Read-only access."
VIEWER_SCOPE_KEY = "home_pulse.viewer"  # the Guard's decision, for the page and the state
# All a read-only viewer may open (GET or HEAD only): the page at each of its addresses, its
# static files and the scrubbed state. Anything else, including any route added later, is
# refused until it is added here on purpose. Downloads, debug snapshots and the probe API are
# deliberately absent.
_VIEWER_PATH = re.compile(
    rf"/(?:{'|'.join(SPA_TABS)}|devices/[0-9]+|api/ui/state|static/.+)?", re.ASCII
)

NOTICES = {
    "saved": "Saved.",
    "verified": "Marked as verified up to date.",
    "renewed": "Marked renewed. The next term is now active; check its dates.",
    "expired": "Marked as expired.",
    "archived": "Device archived. It no longer alerts or gets probed.",
    "restored": "Device restored.",
    "promoted": "Now tracked. Give it a name, a category and (if you want alerts) a check.",
    "ignored": "Ignored. It will not be suggested again.",
    "uploaded": "File attached.",
    "deleted": "File deleted.",
    "eol_current": "endoflife.date: this device is on the latest version.",
    "eol_update": "endoflife.date: a newer version is available.",
    "eol_latest_only": "endoflife.date: latest version saved. Enter the current version "
    "to compare.",
    "eol_ended": "endoflife.date: the vendor no longer supports this release.",
    "eol_empty": "endoflife.date returned no versions for that product name.",
    "eol_failed": "Could not reach endoflife.date, or the product name is not known there.",
    "eol_no_product": "Add an endoflife.date product name to this device first.",
    "sync_current": "Official page: this device is on the latest version.",
    "sync_updated": "Official page: a newer version is available.",
    "sync_latest_only": "Official page: latest version saved. Enter the installed version to "
    "compare.",
    "sync_checked_no_version": "Official page checked; no version could be confirmed, so "
    "nothing known was changed.",
}


class DiscoveredBatchIn(BaseModel):
    """Many waiting devices settled at once. Only the two harmless answers: tracking or
    flagging a device stays a one-by-one decision. Ids are real integers within SQLite's
    range, never text or true/false."""

    model_config = ConfigDict(extra="ignore")
    ids: Annotated[list[Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]],
                   Field(min_length=1, max_length=GATE_BATCH)]  # fmt: skip
    action: Literal["guest", "ignore"]


class SavedBrief(NamedTuple):
    """The latest Guardian Brief, kept in memory only."""

    asked: list[ai_config.Endpoint]  # who could be asked for it: another choice, another brief
    at: datetime
    done: float  # time.monotonic
    brief: dict[str, Any]


def normalize_logins(values: str | Iterable[str]) -> tuple[str, ...]:
    """Tailscale logins as they are compared: trimmed, lower case, blanks dropped, each once.
    A string is read as a comma-separated list (the HOME_PULSE_ADMIN_LOGINS variable)."""
    if isinstance(values, str):
        values = values.split(",")
    return tuple(dict.fromkeys(value.strip().lower() for value in values if value.strip()))


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    mode: str = "live"  # live | demo
    max_upload_bytes: int = services.MAX_ATTACHMENT_BYTES
    # The whole process only shows: no writes, no probe API, no downloads (the family viewer).
    read_only: bool = False
    # When set, only these Tailscale logins may change things; everyone else only looks.
    admin_logins: tuple[str, ...] = ()
    # The startup default for the OpenAI-compatible model that identifies unknown devices
    # (none when None); a server saved in AI settings wins over it. The key is read from the
    # environment variable named here when it is needed, never stored.
    llm_url: str | None = None
    llm_model: str = device_deduce.DEFAULT_LLM_MODEL
    llm_key_env: str = "HOME_PULSE_LLM_KEY"
    # Ask the active model about new waiting devices without a click (never in demo mode or in
    # a read-only process, whatever this says).
    auto_deduce: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "admin_logins", normalize_logins(self.admin_logins))

    @property
    def demo(self) -> bool:
        return self.mode == "demo"

    def llm_key(self) -> str | None:
        """The model's API key from the environment, or None. Never logged or returned."""
        return os.environ.get(self.llm_key_env) or os.environ.get(LLM_KEY_FALLBACK_ENV) or None

    def startup_endpoint(self) -> ai_config.Endpoint | None:
        """The model server given with ``--llm-url``, or None."""
        if not self.llm_url:
            return None
        return ai_config.Endpoint("startup", "Startup default", self.llm_url, self.llm_model,
                                  self.llm_key())  # fmt: skip

    @property
    def ai_config_path(self) -> Path:
        """The saved AI servers and their keys. Demo mode has its own file, like its own
        database, so trying things out there never touches the real one."""
        return self.data_dir / ("demo-ai_config.json" if self.demo else "ai_config.json")

    @property
    def db_path(self) -> Path:
        return self.data_dir / ("demo.db" if self.demo else "home-pulse.db")

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / ("demo-uploads" if self.demo else "uploads")


_PRIVATE_SUFFIXES = (".ts.net", ".local", ".lan", ".home.arpa", ".internal")


def _private_host(headers: Headers) -> bool:
    """Only answer when the browser asked for this machine by a private name: an IP address,
    localhost, a bare machine name or a Tailscale/LAN name. This stops DNS rebinding, where a
    public website points its own domain at 127.0.0.1 to read a local app that has no login."""
    host = headers.get("host", "")
    host = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
    host = host.lower().rstrip(".")
    if not host or "." not in host or host.endswith(_PRIVATE_SUFFIXES):
        return bool(host)
    return probe.is_ip(host)


def _same_origin(headers: Headers) -> bool:
    """Browsers label where a request came from. Block changes that another website started
    (cross-site request forgery). Tools without these headers (curl, the probe) pass."""
    site = headers.get("sec-fetch-site")
    if site is not None:
        return site in ("same-origin", "none")
    origin = headers.get("origin")
    if origin is not None:
        return urlsplit(origin).netloc == headers.get("host")
    return True


def is_viewer(settings: Settings, path: str, headers: Headers) -> bool:
    """Whether this request may only look. In a read-only process: always. With admin logins
    set: unless its Tailscale login is on the list, so a request with no login at all only
    looks too, and so does one with more than one login header (tailscale serve sends exactly
    one; a second means something added it on the way). The probe API is the exception: probes
    prove who they are with their token, not a login."""
    if settings.read_only:
        return True
    if not settings.admin_logins or path.startswith("/api/probe/"):
        return False
    logins = headers.getlist(IDENTITY_HEADER)
    return len(logins) != 1 or logins[0].strip().lower() not in settings.admin_logins


def viewer(request: Request) -> bool:
    """The Guard's decision for this request (read-only if it is somehow missing)."""
    return request.scope.get(VIEWER_SCOPE_KEY, True)


class Guard:
    """One small gate in front of every request: private-host check, the read-only check
    (a viewer only reaches the page, its static files and the scrubbed state), cross-site
    change check (every method that changes something, except the token-protected probe API,
    and everything under OWNER_PATHS),
    a streaming request size limit (counted as bytes arrive, not trusted from a header) and
    security headers."""

    def __init__(self, app: Any, settings: Settings) -> None:
        self.app = app
        self.settings = settings
        self.upload_limit = settings.max_upload_bytes + MULTIPART_OVERHEAD

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        path, method = scope["path"], scope["method"]

        async def send_with_headers(message: dict) -> None:
            if message["type"] == "http.response.start":
                out = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    out[name] = value
            await send(message)

        async def refuse(status: int, text: str) -> None:
            await PlainTextResponse(text, status_code=status)(scope, receive, send_with_headers)

        if not _private_host(headers):
            await refuse(403, "Home Pulse only answers on a private address.")
            return
        scope[VIEWER_SCOPE_KEY] = looking = is_viewer(self.settings, path, headers)
        if looking and not (method in SAFE_METHODS and _VIEWER_PATH.fullmatch(path)):
            if path.startswith("/api/"):
                await JSONResponse({"detail": READ_ONLY_TEXT}, status_code=403,
                                   headers={"Cache-Control": "no-store"},
                                   )(scope, receive, send_with_headers)  # fmt: skip
            else:
                await refuse(403, READ_ONLY_TEXT)
            return
        changes = method not in SAFE_METHODS and not path.startswith("/api/probe/")
        if changes or path.startswith(OWNER_PATHS):
            if not _same_origin(headers):
                await refuse(403, "Cross-site request blocked.")
                return
            if path.startswith("/api/ui/") and headers.get(UI_HEADER) != UI_HEADER_VALUE:
                await refuse(403, "Cross-site request blocked.")
                return
        limit = self.upload_limit if _UPLOAD_PATH.match(path) else SMALL_BODY_LIMIT
        declared = headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            await refuse(413, "Request is too large.")
            return
        received = 0

        async def limited_receive() -> dict:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(413, "Request is too large.")
            return message

        await self.app(scope, limited_receive, send_with_headers)


class HashedStaticFiles(StaticFiles):
    """The page's own files. Asked for by the name of their current content (``?v=``) they never
    change, so the browser keeps them — only while the file on disk still matches the startup
    size and mtime snapshot. Any other address or changed file has to ask again each time."""

    def __init__(self, *args: Any, version: str = ASSET_VERSION,
                 snapshot: dict[str, tuple[int, int]] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.version = version
        self.snapshot = ASSET_STATS if snapshot is None else snapshot

    def file_response(self, full_path: Any, stat_result: os.stat_result, scope: Any,
                      status_code: int = 200) -> Response:  # fmt: skip
        response = super().file_response(full_path, stat_result, scope, status_code)
        expected = self.snapshot.get(os.path.realpath(full_path))
        actual = (stat_result.st_size, stat_result.st_mtime_ns)
        unchanged = expected is not None and expected == actual
        current = QueryParams(scope["query_string"]).get("v") == self.version and unchanged
        response.headers["Cache-Control"] = ASSET_FOREVER if current else ASK_AGAIN
        return response


def _local_path(value: str | None, default: str) -> str:
    """Only allow redirects to a path on this site."""
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        if all(ch.isprintable() for ch in value):
            return value
    return default


def _redirect(target: str, notice: str | None = None) -> RedirectResponse:
    path, _, fragment = target.partition("#")
    if notice:
        path += ("&" if "?" in path else "?") + f"notice={notice}"
    return RedirectResponse(path + (f"#{fragment}" if fragment else ""), status_code=303)


def _form_number(form: FormData, name: str) -> int | None:
    value = str(form.get(name) or "")
    return int(value) if value.isascii() and value.isdigit() else None


def _upload_parts(form: FormData) -> tuple[UploadFile, str]:
    """The file and its kind from a multipart form, both checked."""
    upload = form.get("file")
    if not isinstance(upload, UploadFile) or not upload.filename:
        raise services.Rejected("Choose a file to attach.")
    kind = str(form.get("kind") or "other")
    if kind not in models.ATTACHMENT_KINDS:
        raise services.Rejected("Unknown attachment kind.")
    return upload, kind


def _issues(error: ValidationError) -> list[str]:
    return [
        f"{' '.join(str(part) for part in issue['loc']).replace('_', ' ') or 'Form'}: "
        f"{issue['msg'].removeprefix('Value error, ')}"
        for issue in error.errors()
    ]


def ask_model(endpoint: ai_config.Endpoint, row: dict[str, Any],
              serials: list[str]) -> dict[str, str] | None:  # fmt: skip
    """The model's guess for one waiting device (runs in a worker thread, with no database
    connection open), or None. ``serials`` never reach the model. Never raises."""
    try:
        return device_deduce.deduce_with_llm(
            mac_address=row["mac_address"], hostname=row["hostname"],
            vendor_hint=row["vendor_hint"], service_hints=row["service_hints"],
            mdns_hints=row["mdns_hints"], ssdp_hints=row["ssdp_hints"],
            tls_hints=row["tls_hints"],
            llm_url=endpoint.base_url, llm_model=endpoint.model,
            api_key=endpoint.api_key, serials=serials,
        )  # fmt: skip
    except Exception:  # a failed model call must never break the gate; nothing is logged
        return None


async def in_daemon_thread[T](work: Callable[..., T], *args: Any) -> T:
    """Wait for a slow network call without holding up a shutdown: when the wait is cancelled,
    the thread is left to finish by itself, and Python does not wait for it at exit (it would
    for a thread of the shared pool). ``work`` must not raise and must not touch the
    database."""
    loop = asyncio.get_running_loop()
    done: asyncio.Future[T] = loop.create_future()

    def deliver(result: T) -> None:
        if not done.done():
            done.set_result(result)

    def run() -> None:
        result = work(*args)
        with suppress(RuntimeError):  # the server stopped meanwhile: nobody is waiting
            loop.call_soon_threadsafe(deliver, result)

    threading.Thread(target=run, name="home-pulse-ai", daemon=True).start()
    return await done


def create_app(settings: Settings, clock: Any = db.utcnow) -> FastAPI:
    templates = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))
    templates.env.globals.update(VERSION=__version__, ASSET_VERSION=ASSET_VERSION)

    @contextmanager
    def tx() -> Iterator[sqlite3.Connection]:
        """One connection per request; commit on success, roll back on any error. A
        read-only process opens the database read-only, so SQLite refuses any write."""
        conn = db.connect(settings.db_path, read_only=settings.read_only)
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    ai = ai_config.AiConfig(settings.ai_config_path, settings.startup_endpoint)

    async def identify_round() -> bool:
        """Ask the active model about a few waiting devices. False when it gave no usable
        answer: that device rests, and the others wait for the next round. When the owner
        switches server or turns AI off meanwhile, nothing more goes to the old server, and a
        late failure there is not held against the new one."""
        endpoint = ai.active()
        if endpoint is None:
            return True
        with tx() as conn:
            queue = [dict(row) for row in services.deduce_queue(conn, clock(), AUTO_DEDUCE_BATCH)]
            serials = services.known_serials(conn) if queue else []
        for row in queue:
            if ai.active() != endpoint:
                break
            guess = await in_daemon_thread(ask_model, endpoint, row, serials)
            if guess is None and ai.active() != endpoint:
                break
            with tx() as conn:
                if guess is None:
                    services.note_deduce_failure(conn, row["id"], clock())
                    return False
                services.save_deduction(conn, row["id"], guess, clock(), expected=row)
        return True

    async def identifier(ai_changed: asyncio.Event) -> None:
        misses = 0
        while True:
            pause = min(AUTO_DEDUCE_SECONDS * 2**misses, AUTO_DEDUCE_MAX_SECONDS)
            with suppress(TimeoutError):
                async with asyncio.timeout(pause):
                    await ai_changed.wait()
                misses = 0
            ai_changed.clear()
            try:
                answered = await identify_round()
            except Exception as error:  # a busy database, say; the next round tries again
                log.warning("Automatic identification skipped a round: %s", type(error).__name__)
                answered = False
            misses = 0 if answered else min(misses + 1, 10)

    async def demo_ticker() -> None:
        while True:
            await asyncio.sleep(DEMO_TICK_SECONDS)
            with tx() as conn:
                demo.tick(conn, clock())

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        tasks: list[asyncio.Task] = []
        if settings.read_only:
            # Shares the main hub's database: never creates, upgrades or changes it.
            db.check_read_only_ready(settings.db_path)
        else:
            settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            settings.uploads_dir.mkdir(mode=0o700, exist_ok=True)
            db.open_db(settings.db_path).close()
            if settings.demo:
                tasks.append(asyncio.create_task(demo_ticker()))
            elif settings.auto_deduce:
                app.state.ai_changed = asyncio.Event()
                tasks.append(asyncio.create_task(identifier(app.state.ai_changed)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    app = FastAPI(title="Home Pulse", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)  # fmt: skip
    app.state.ai_changed = asyncio.Event()  # set when another model or server is active
    app.add_middleware(Guard, settings=settings)
    app.mount("/static", HashedStaticFiles(directory=str(PACKAGE_DIR / "static")), name="static")

    def render(request: Request, name: str, status_code: int = 200, **context: Any):
        """A page is asked for again each time, so after an update it names the new files."""
        return templates.TemplateResponse(
            request, name, {"demo": settings.demo, "read_only": viewer(request), **context},
            status_code=status_code, headers={"Cache-Control": ASK_AGAIN},
        )

    def problem(status: int, messages: list[str]) -> JSONResponse:
        return JSONResponse({"ok": False, "error": messages[0], "messages": messages},
                            status_code=status, headers={"Cache-Control": "no-store"})  # fmt: skip

    def is_api(request: Request) -> bool:
        return request.url.path.startswith("/api/")

    async def form_fields(request: Request) -> dict[str, str]:
        form = await request.form()
        return {key: value for key, value in form.items() if isinstance(value, str)}

    async def json_body(request: Request, *, optional: bool = False) -> dict[str, Any]:
        raw = await request.body()
        if optional and not raw.strip():
            return {}
        try:
            data = await request.json()
        except ValueError as error:
            raise services.Rejected("Send the form as JSON.") from error
        if not isinstance(data, dict):
            raise services.Rejected("Send the form as a JSON object.")
        return data

    def unique_name(conn: sqlite3.Connection, name: str, household_id: int | None) -> None:
        clash = conn.execute(
            "SELECT 1 FROM households WHERE name = ? AND id IS NOT ?", (name, household_id)
        ).fetchone()
        if clash:
            raise services.Rejected(f"A household named {name} already exists.")

    # ------------------------------------------------------------ error pages

    @app.exception_handler(services.NotFound)
    async def not_found(request: Request, _: services.NotFound):
        message = "That record does not exist any more."
        if is_api(request):
            return problem(404, [message])
        return render(request, "error.html", 404, title="Not found", messages=[message])

    @app.exception_handler(ValidationError)
    async def invalid_form(request: Request, error: ValidationError):
        if is_api(request):
            return problem(422, _issues(error))
        return render(request, "error.html", 422, title="Please fix the form",
                      messages=_issues(error))  # fmt: skip

    @app.exception_handler(services.Rejected)
    async def rejected(request: Request, error: services.Rejected):
        status = {services.AttachmentTooLarge: 413, services.Conflict: 409}.get(type(error), 400)
        if is_api(request):
            return problem(status, [str(error)])
        return render(request, "error.html", status, title="That did not work",
                      messages=[str(error)])  # fmt: skip

    # ------------------------------------------------------- single-page shell

    async def shell(request: Request):
        """The Flagship UI. Every tab has its own address so refresh and bookmarks work; the
        page itself carries no data (the browser asks /api/ui/state)."""
        notice = NOTICES.get(request.query_params.get("notice", ""), "")
        return render(request, "index.html", notice=notice)

    async def maintenance():
        return RedirectResponse("/firmware", status_code=302)

    app.add_api_route("/", shell, methods=["GET"], include_in_schema=False)
    for tab in (*SPA_TABS, *OWNER_TABS):
        app.add_api_route(f"/{tab}", maintenance if tab == "maintenance" else shell,
                          methods=["GET"], include_in_schema=False)  # fmt: skip

    @app.get("/devices/{device_id}")
    async def device_page(request: Request, device_id: int):
        with tx() as conn:
            services.get_row(conn, "devices", device_id)
        return await shell(request)

    # ------------------------------------------------------------ JSON UI API

    @app.get("/api/ui/state")
    async def ui_state(request: Request):
        """Everything the page draws. A read-only viewer gets the scrubbed copy, and the AI
        settings are not even read for one."""
        looking = viewer(request)
        endpoint = None if looking else ai.active()
        advisors = [] if looking else ai.guardian_candidates()
        with tx() as conn:
            state = dashboard.build_state(conn, clock(), mode=settings.mode,
                                          version=__version__,
                                          max_upload_bytes=settings.max_upload_bytes,
                                          read_only=looking,
                                          llm_enabled=endpoint is not None,
                                          llm_label=endpoint.label if endpoint else None,
                                          advisor_label=advisors[0].label if advisors else None,
                                          asset_version=ASSET_VERSION,
                                          )  # fmt: skip
        return JSONResponse(state, headers={"Cache-Control": "no-store"})

    @app.post("/api/ui/households")
    async def ui_household_create(request: Request):
        data = HouseholdIn.model_validate(await json_body(request))
        with tx() as conn:
            unique_name(conn, data.name, None)
            household_id = services.save_household(conn, data, clock())
        clear_briefs(household_id)
        return {"ok": True, "id": household_id}

    @app.patch("/api/ui/households/{household_id}")
    async def ui_household_update(request: Request, household_id: int):
        changes = await json_body(request)
        with tx() as conn:
            row = services.get_row(conn, "households", household_id)
            current = {name: row[name] for name in HouseholdIn.model_fields}
            data = HouseholdIn.model_validate({**current, **changes})
            unique_name(conn, data.name, household_id)
            services.save_household(conn, data, clock(), household_id)
        clear_briefs(household_id)
        return {"ok": True, "id": household_id}

    @app.post("/api/ui/households/{household_id}/token")
    async def ui_household_token(request: Request, household_id: int):
        """Create or rotate the probe token. The raw value is in this one response only
        (never stored, never in a URL, never in /api/ui/state)."""
        with tx() as conn:
            token = services.rotate_probe_token(conn, household_id, clock())
        hub = str(request.base_url).rstrip("/")
        return JSONResponse(
            {"ok": True, "household_id": household_id, "token": token, "hub": hub,
             "command": f"uv run home-pulse probe --hub {hub} --token-env HOME_PULSE_TOKEN"},
            headers={"Cache-Control": "no-store"},
        )  # fmt: skip

    @app.post("/api/ui/devices")
    async def ui_device_create(request: Request):
        data = DeviceIn.model_validate(await json_body(request))
        with tx() as conn:
            device_id = services.save_device(conn, data, clock())
        clear_briefs(data.household_id)
        return {"ok": True, "id": device_id}

    @app.patch("/api/ui/devices/{device_id}")
    async def ui_device_update(request: Request, device_id: int):
        changes = await json_body(request)
        seen = changes.get("expected_updated_at")
        with editing("devices", device_id) as conn:
            row = services.get_row(conn, "devices", device_id)
            services.save_device(conn, services.device_input(row, changes), clock(), device_id,
                                 expected_updated_at=seen)  # fmt: skip
        return {"ok": True, "id": device_id}

    @app.post("/api/ui/devices/{device_id}/archive")
    async def ui_device_archive(request: Request, device_id: int):
        data = ArchiveIn.model_validate(await json_body(request, optional=True))
        with editing("devices", device_id) as conn:
            services.set_archived(conn, device_id, data.archived, clock())
        return {"ok": True, "archived": data.archived}

    @app.post("/api/ui/devices/{device_id}/identities")
    async def ui_identity_add(request: Request, device_id: int):
        """Record another MAC address this device answers to (its Wi-Fi next to its Ethernet)."""
        data = IdentityIn.model_validate(await json_body(request))
        with editing("devices", device_id) as conn:
            identity_id = services.add_identity(conn, device_id, data, clock())
        return {"ok": True, "id": identity_id}

    @app.delete("/api/ui/devices/{device_id}/identities/{identity_id}")
    async def ui_identity_remove(device_id: int, identity_id: int):
        with editing("devices", device_id) as conn:
            services.remove_identity(conn, device_id, identity_id, clock())
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/undo-ip-move")
    async def ui_undo_ip_move(device_id: int):
        with editing("devices", device_id) as conn:
            services.undo_ip_move(conn, device_id, clock())
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/apply-enrichment")
    async def ui_apply_enrichment(request: Request, device_id: int):
        """Take the suggested name, vendor, model and category."""
        data = ApplyEnrichmentIn.model_validate(await json_body(request, optional=True))
        with editing("devices", device_id) as conn:
            services.apply_enrichment(conn, device_id, clock(), data.hash)
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/undo-enrichment")
    async def ui_undo_enrichment(device_id: int):
        with editing("devices", device_id) as conn:
            services.undo_enrichment(conn, device_id, clock())
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/dismiss-enrichment")
    async def ui_dismiss_enrichment(device_id: int):
        with editing("devices", device_id) as conn:
            services.dismiss_enrichment(conn, device_id)
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/check-now")
    async def ui_check_now(device_id: int):
        """Run the device's own check once, from this hub, and return the answer. It is not
        stored: the home's site probe stays the source of truth for status and history (the
        hub may not be able to reach a device in another home at all)."""
        with tx() as conn:
            row = services.get_row(conn, "devices", device_id)
        if settings.demo:
            # Demo addresses are made up but look like a real home network; never probe them.
            raise services.Rejected("This is the synthetic demo: its devices are made up, so "
                                    "Check now does not touch your network.")  # fmt: skip
        if row["archived"] or row["role_mode"] == "manual" or row["check_type"] == "none":
            raise services.Rejected("This device has no check set up. Edit it and choose "
                                    "ping, TCP or HTTP.")  # fmt: skip
        result = await run_in_threadpool(probe.run_check, row["check_type"],
                                         row["check_target"] or "")  # fmt: skip
        return {"ok": True, "status": result.status, "latency_ms": result.latency_ms,
                "detail": result.detail, "check_type": row["check_type"],
                "target": row["check_target"], "checked_at": db.iso(clock())}  # fmt: skip

    @app.post("/api/ui/devices/{device_id}/firmware")
    async def ui_firmware_save(request: Request, device_id: int):
        data = FirmwareIn.model_validate(await json_body(request))
        with editing("devices", device_id) as conn:
            services.save_firmware(conn, device_id, data)
        return {"ok": True}

    @app.post("/api/ui/devices/{device_id}/firmware/verify")
    async def ui_firmware_verify(device_id: int):
        with editing("devices", device_id) as conn:
            services.verify_firmware(conn, device_id, clock())
        return {"ok": True, "message": NOTICES["verified"]}

    async def eol_check(device_id: int) -> str:
        """Ask endoflife.date for the device's product. Returns a NOTICES code."""
        with tx() as conn:
            services.get_row(conn, "devices", device_id)
            record = conn.execute(
                "SELECT eol_product FROM firmware_records WHERE device_id = ?", (device_id,)
            ).fetchone()
        if record is None or not record["eol_product"]:
            return "eol_no_product"
        try:  # network call to a public site: the one place a failure is expected
            cycles = await run_in_threadpool(services.fetch_eol_cycles, record["eol_product"])
        except Exception:  # noqa: BLE001 - any failure means "could not check", never a guess
            return "eol_failed"
        with editing("devices", device_id) as conn:
            return services.apply_eol_cycles(conn, device_id, cycles, clock())

    @app.post("/api/ui/devices/{device_id}/firmware/eol")
    async def ui_firmware_eol(device_id: int):
        notice = await eol_check(device_id)
        good = notice in ("eol_current", "eol_update", "eol_latest_only", "eol_ended")
        return {"ok": good, "notice": notice, "message": NOTICES[notice]}

    @app.post("/api/ui/devices/{device_id}/firmware/sync")
    async def ui_firmware_sync(request: Request, device_id: int):
        """What ``home-pulse firmware-sync`` found on the device's official vendor page."""
        data = FirmwareSyncIn.model_validate(await json_body(request))
        with editing("devices", device_id) as conn:
            notice = services.apply_firmware_sync(conn, device_id, data, clock())
        return {"ok": True, "notice": notice, "message": NOTICES[notice]}

    @app.get("/api/ui/devices/{device_id}/debug-snapshot")
    async def ui_device_snapshot(device_id: int):
        with tx() as conn:
            snapshot = services.build_device_debug_snapshot(conn, device_id, clock())
        return JSONResponse({"ok": True, **snapshot}, headers={"Cache-Control": "no-store"})

    @app.get("/api/ui/households/{household_id}/debug-snapshot")
    async def ui_household_snapshot(household_id: int):
        with tx() as conn:
            snapshot = services.build_household_debug_snapshot(conn, household_id, clock())
        return JSONResponse({"ok": True, **snapshot}, headers={"Cache-Control": "no-store"})

    async def ui_upload(request: Request, *, device_id: int | None = None,
                        lifecycle_item_id: int | None = None,
                        action_case_id: int | None = None) -> dict[str, Any]:  # fmt: skip
        form = await request.form()
        upload, kind = _upload_parts(form)
        if device_id is not None:
            lifecycle_item_id = _form_number(form, "lifecycle_item_id")
        with tx() as conn:
            attachment_id = services.store_attachment(
                conn, settings.uploads_dir, upload.file, household_id=None,
                device_id=device_id, lifecycle_item_id=lifecycle_item_id,
                action_case_id=action_case_id, kind=kind,
                original_filename=upload.filename, content_type=upload.content_type,
                now=clock(), max_bytes=settings.max_upload_bytes,
            )  # fmt: skip
        return {"ok": True, "id": attachment_id}

    @app.post("/api/ui/devices/{device_id}/attachments")
    async def ui_device_upload(request: Request, device_id: int):
        return await ui_upload(request, device_id=device_id)

    @app.post("/api/ui/renewals/{item_id}/attachments")
    async def ui_renewal_upload(request: Request, item_id: int):
        return await ui_upload(request, lifecycle_item_id=item_id)

    @app.delete("/api/ui/attachments/{attachment_id}")
    async def ui_attachment_delete(attachment_id: int):
        with tx() as conn:
            services.delete_attachment(conn, settings.uploads_dir, attachment_id)
        return {"ok": True}

    @app.post("/api/ui/renewals")
    async def ui_renewal_create(request: Request):
        data = LifecycleIn.model_validate(await json_body(request))
        with tx() as conn:
            item_id = services.save_lifecycle(conn, data, clock())
        clear_briefs(data.household_id)
        return {"ok": True, "id": item_id}

    @app.patch("/api/ui/renewals/{item_id}")
    async def ui_renewal_update(request: Request, item_id: int):
        changes = await json_body(request)
        with editing("lifecycle_items", item_id) as conn:
            row = services.get_row(conn, "lifecycle_items", item_id)
            current = {name: row[name] for name in LifecycleIn.model_fields}
            data = LifecycleIn.model_validate({**current, **changes})
            services.save_lifecycle(conn, data, clock(), item_id)
        return {"ok": True, "id": item_id}

    @app.post("/api/ui/renewals/{item_id}/renew")
    async def ui_renewal_renew(item_id: int):
        with editing("lifecycle_items", item_id) as conn:
            new_id = services.renew_lifecycle(conn, item_id, clock())
        return {"ok": True, "id": new_id, "message": NOTICES["renewed"]}

    @app.post("/api/ui/renewals/{item_id}/expire")
    async def ui_renewal_expire(item_id: int):
        with editing("lifecycle_items", item_id) as conn:
            services.expire_lifecycle(conn, item_id, clock())
        return {"ok": True, "message": NOTICES["expired"]}

    @app.post("/api/ui/discovered/{discovered_id}/action")
    async def ui_discovered_action(request: Request, discovered_id: int):
        data = DiscoveredActionIn.model_validate(await json_body(request))
        with editing("discovered_devices", discovered_id) as conn:
            device_id = services.act_on_discovered(conn, discovered_id, data.action, clock())
        return {"ok": True, "action": data.action, "device_id": device_id}

    @app.post("/api/ui/discovered/{discovered_id}/link")
    async def ui_discovered_link(request: Request, discovered_id: int):
        """This waiting device is another connection of one already tracked in the same home."""
        data = DiscoveredLinkIn.model_validate(await json_body(request))
        with editing("discovered_devices", discovered_id) as conn:
            services.link_discovered(conn, discovered_id, data, clock())
        return {"ok": True, "device_id": data.device_id}

    @app.post("/api/ui/discovered/{discovered_id}/confirm-match")
    async def ui_confirm_match(request: Request, discovered_id: int):
        """Track a waiting device as the possible match Naveen picked."""
        data = ConfirmMatchIn.model_validate(await json_body(request))
        with editing("discovered_devices", discovered_id) as conn:
            device_id = services.confirm_match(conn, discovered_id, data, clock())
        return {"ok": True, "device_id": device_id}

    @app.post("/api/ui/discovered/batch-action")
    async def ui_discovered_batch_action(request: Request):
        """Settle many waiting devices with one answer, in one transaction (all or nothing).
        Rows that are gone, tracked, flagged or already settled that way are skipped, so a
        page that is a little out of date can neither fail the rest nor un-flag a device."""
        data = DiscoveredBatchIn.model_validate(await json_body(request))
        settled = {"guest": "guest", "ignore": "ignored"}[data.action]
        updated = skipped = 0
        with tx() as conn:
            for discovered_id in dict.fromkeys(data.ids):
                row = conn.execute(
                    "SELECT state FROM discovered_devices WHERE id = ?", (discovered_id,)
                ).fetchone()
                if row is None or row["state"] in ("promoted", "quarantined", settled):
                    skipped += 1
                    continue
                services.act_on_discovered(conn, discovered_id, data.action, clock())
                updated += 1
        clear_briefs()
        return {"ok": True, "updated": updated, "skipped": skipped, "action": data.action}

    # -- AI settings (owner only: the Guard refuses every one of these to a viewer)

    def no_store(content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(content, headers={"Cache-Control": "no-store"})

    def ai_saved(before: ai_config.Endpoint | None, **extra: Any) -> JSONResponse:
        """The answer to a change: the settings as they are now. When another model or server
        is active because of it, devices that were resting may be tried again right away."""
        if ai.active() != before:
            with tx() as conn:
                services.forget_deduce_failures(conn)
            app.state.ai_changed.set()  # wakes the automatic queue
        return no_store({"ok": True, **extra, "config": ai.public()})

    @app.get("/api/ui/ai/config")
    async def ui_ai_config():
        """The saved servers and which one is active. Says whether a key is saved, never
        which."""
        return no_store(ai.public())

    @app.post("/api/ui/ai/profiles")
    async def ui_ai_profile_create(request: Request):
        data = ai_config.ProfileIn.model_validate(await json_body(request))
        before = ai.active()
        return ai_saved(before, id=ai.create(data))

    @app.patch("/api/ui/ai/profiles/{profile_id}")
    async def ui_ai_profile_update(request: Request, profile_id: str):
        data = ai_config.ProfilePatch.model_validate(await json_body(request))
        before = ai.active()
        ai.update(profile_id, data)
        return ai_saved(before)

    @app.delete("/api/ui/ai/profiles/{profile_id}")
    async def ui_ai_profile_delete(profile_id: str):
        before = ai.active()
        ai.delete(profile_id)
        return ai_saved(before)

    @app.post("/api/ui/ai/active")
    async def ui_ai_activate(request: Request):
        """Switch to a saved server, the startup default (null) or no AI ("off"), live."""
        data = ai_config.ActiveIn.model_validate(await json_body(request))
        before = ai.active()
        ai.activate(data.profile_id)
        return ai_saved(before)

    @app.post("/api/ui/ai/guardian")
    async def ui_ai_guardian(request: Request):
        """Who writes the brief and answers questions: a saved server, the same as Triage (null)
        or no AI ("off"), live."""
        data = ai_config.GuardianIn.model_validate(await json_body(request))
        before = ai.active()
        ai.set_guardian(data.profile_id)
        return ai_saved(before)

    @app.post("/api/ui/ai/test")
    async def ui_ai_test(request: Request):
        """Does this server answer, and which models does it have? Saves nothing."""
        data = ai_config.TestIn.model_validate(await json_body(request))
        base_url, api_key, held_back = ai.test_target(data)

        def ask() -> dict[str, Any]:
            return ai_config.list_models(base_url, api_key, key_held_back=held_back)

        try:
            async with asyncio.timeout(ai_config.TEST_SECONDS):
                return no_store(await in_daemon_thread(ask))
        except TimeoutError:  # a slow name lookup or a trickling answer: never longer than this
            return no_store({"ok": False, "models": [], "error": ai_config.TOO_SLOW,
                             "latency_ms": round(ai_config.TEST_SECONDS * 1000)})  # fmt: skip

    # -- the Guardian (owner only, like AI settings): it reads and advises, and changes nothing

    briefs: dict[int | None, SavedBrief] = {}  # by home; None is all of them
    brief_lock = asyncio.Lock()
    brief_edits = 0  # how often one went out of date: a brief being written then is not kept

    def clear_briefs(household_id: int | None = None) -> None:
        """The owner changed something, so what a model wrote about that home, and about all of
        them together, is out of date. None is any home."""
        nonlocal brief_edits
        brief_edits += 1
        if household_id is None:
            briefs.clear()
        briefs.pop(None, None)
        briefs.pop(household_id, None)

    @contextmanager
    def editing(table: str, row_id: int) -> Iterator[sqlite3.Connection]:
        """``tx`` for the owner's change to one row. Once it is saved the briefs of its home are
        cleared: of both homes when it moved."""
        with tx() as conn:
            homes = {services.get_row(conn, table, row_id)["household_id"]}
            yield conn
            homes.add(services.get_row(conn, table, row_id)["household_id"])
        for household_id in homes:
            clear_briefs(household_id)

    def still_chosen(endpoint: ai_config.Endpoint) -> bool:
        return endpoint in ai.guardian_candidates()

    def known_home(conn: sqlite3.Connection, household_id: int | None) -> None:
        if household_id is not None:
            services.get_row(conn, "households", household_id)

    @app.get("/api/ui/guardian/brief")
    async def ui_guardian_brief(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ):
        """The latest brief, at once: no model is asked here. Until there is one, and when it is a
        day old or the owner chose another model since, it is the built-in rules' view of right
        now. A brief that came from the rules is always worked out afresh too."""
        saved = briefs.get(household_id)
        if saved and (clock() - saved.at > BRIEF_FRESH or saved.asked != ai.guardian_candidates()):
            saved = None
        if saved and saved.brief["source"] == "llm":
            return no_store({"ok": True, **saved.brief})
        with tx() as conn:
            known_home(conn, household_id)
            context = guardian.build_guardian_context(conn, clock(), household_id=household_id)
        brief = guardian.build_rules_brief(context, clock())
        if saved:
            brief["model_label"] = saved.brief["model_label"]
        return no_store({"ok": True, **brief})

    @app.post("/api/ui/guardian/brief")
    async def ui_guardian_brief_write(request: Request):
        """Write a new brief: the Guardian, else Triage, else the built-in rules. One at a time:
        a click that had to wait gets the brief it waited for."""
        home = BriefIn.model_validate(await json_body(request, optional=True)).household_id
        clicked = time.monotonic()
        async with brief_lock:
            candidates = ai.guardian_candidates()
            saved = briefs.get(home)
            if saved is None or saved.done < clicked or saved.asked != candidates:
                edits = brief_edits
                with tx() as conn:
                    known_home(conn, home)
                    draft = guardian.prepare_brief(conn, clock(), candidates, household_id=home)
                try:
                    async with asyncio.timeout(guardian.TOTAL_SECONDS):
                        brief = await in_daemon_thread(guardian.write_brief, draft, still_chosen)
                except TimeoutError:
                    brief = guardian.rules_only(draft)
                if edits == brief_edits:
                    saved = SavedBrief(candidates, draft.now, time.monotonic(), brief)
                    briefs[home] = saved
                else:
                    # Something changed while this brief was written: return fresh built-in
                    # rules instead of stale text (and leave the cache clear for the next refresh).
                    with tx() as conn:
                        fresh = guardian.build_guardian_context(conn, clock(), household_id=home)
                    saved = SavedBrief(
                        candidates, clock(), time.monotonic(),
                        guardian.build_rules_brief(fresh, clock()),
                    )  # fmt: skip
        return no_store({"ok": True, **saved.brief})

    @app.post("/api/ui/guardian/ask")
    async def ui_guardian_ask(request: Request):
        """Answer a question about the homes from their live state. Nothing is stored."""
        data = AskIn.model_validate(await json_body(request))
        candidates = ai.guardian_candidates()
        if not candidates:
            raise services.Rejected("Ask Home Pulse needs an AI model, and none is chosen for "
                                    "the Guardian. Pick one in AI settings.")  # fmt: skip
        with tx() as conn:
            known_home(conn, data.household_id)
            asked = guardian.prepare_answer(
                conn, clock(), candidates, data.question, household_id=data.household_id,
                history=[turn.model_dump() for turn in data.history],
            )  # fmt: skip
        answer = None
        with suppress(TimeoutError):
            async with asyncio.timeout(guardian.TOTAL_SECONDS):
                answer = await in_daemon_thread(guardian.answer, asked, still_chosen)
        if answer is None:
            return problem(503, ["No AI server gave an answer. Check that one is awake, then try "
                                 "again."])  # fmt: skip
        return no_store({"ok": True, **answer})

    @app.get("/api/ui/traffic")
    async def ui_traffic(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ):
        """Owner only: the last 24 hours of DNS lookups, of one home or of all."""
        with tx() as conn:
            known_home(conn, household_id)
            traffic = services.traffic_summary(conn, clock(), household_id=household_id)
        return no_store({"ok": True, **traffic})

    @app.get("/api/ui/traffic/domains")
    async def ui_traffic_domains(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        status: Literal["all", "blocked", "allowed", "malware"] = "all",
        q: Annotated[str, Query(max_length=120)] = "",
        device: Annotated[str, Query(max_length=64)] = "",
        sort: Literal["count", "blocked", "recent", "alpha"] = "count",
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0, le=50_000)] = 0,
    ):
        """Owner only: complete searchable household DNS domain ledger."""
        with tx() as conn:
            known_home(conn, household_id)
            data = services.traffic_domains(
                conn, clock(), household_id=household_id, status=status,
                q=q, device=device, sort=sort, limit=limit, offset=offset,
            )
        return no_store({"ok": True, **data})

    @app.get("/api/ui/traffic/recent")
    async def ui_traffic_recent(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        status: Literal["all", "blocked", "allowed", "malware"] = "all",
        q: Annotated[str, Query(max_length=120)] = "",
        device: Annotated[str, Query(max_length=64)] = "",
        limit: Annotated[int, Query(ge=1, le=150)] = 100,
    ):
        """Owner only: chronological recent DNS query feed."""
        with tx() as conn:
            known_home(conn, household_id)
            data = services.traffic_recent(
                conn, clock(), household_id=household_id, status=status,
                q=q, device=device, limit=limit,
            )
        return no_store({"ok": True, **data})

    @app.get("/api/ui/traffic/domains.csv")
    async def ui_traffic_domains_csv(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        status: Literal["all", "blocked", "allowed", "malware"] = "all",
        q: Annotated[str, Query(max_length=120)] = "",
        device: Annotated[str, Query(max_length=64)] = "",
        sort: Literal["count", "blocked", "recent", "alpha"] = "count",
    ):
        """Owner only: formula-safe CSV export of the filtered DNS domain ledger."""
        with tx() as conn:
            known_home(conn, household_id)
            csv_text = services.traffic_domains_csv(
                conn, clock(), household_id=household_id, status=status,
                q=q, device=device, sort=sort,
            )
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="home-pulse-dns-domains.csv"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/ui/traffic/blocklist")
    async def ui_traffic_blocklist(
        q: Annotated[str, Query(max_length=120)] = "",
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0, le=500_000)] = 0,
    ):
        """Owner only: server-side searchable HaGeZi Multi LIGHT blocklist browser."""
        data = await run_in_threadpool(
            blocklist.search_rules,
            settings.data_dir,
            q=q,
            limit=limit,
            offset=offset,
            demo=settings.demo,
        )
        return no_store({"ok": True, **data})

    @app.post("/api/ui/traffic/blocklist/refresh")
    async def ui_traffic_blocklist_refresh():
        """Owner only: download/refresh local HaGeZi Multi LIGHT cache (live mode only)."""
        if settings.demo:
            return no_store({
                "ok": True,
                "total_rules": len(blocklist.DEMO_DOMAINS),
                "updated_at": db.iso(clock()),
                "notice": "Demo mode uses the built-in offline sample list.",
            })
        try:
            info = await run_in_threadpool(blocklist.refresh_cache, settings.data_dir)
        except Exception as error:  # noqa: BLE001
            return problem(502, [f"Could not refresh HaGeZi list: {error}"])
        return no_store({"ok": True, **info})

    @app.get("/api/ui/traffic/check")
    async def ui_traffic_check(
        domain: Annotated[str, Query(min_length=1, max_length=200)],
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ):
        """Owner only: check a domain against custom rules + cached HaGeZi Multi LIGHT."""
        with tx() as conn:
            known_home(conn, household_id)
            custom = services.list_custom_rules(conn, household_id=household_id)
        try:
            result = await run_in_threadpool(
                blocklist.check_domain,
                settings.data_dir,
                domain,
                custom,
                demo=settings.demo,
            )
        except ValueError as error:
            return problem(422, [str(error)])
        return no_store({"ok": True, **result})

    @app.get("/api/ui/traffic/rules")
    async def ui_traffic_rules(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ):
        """Owner only: list custom DNS rules and recent probe sync commands."""
        with tx() as conn:
            known_home(conn, household_id)
            rules = services.list_custom_rules(conn, household_id=household_id)
            commands = services.list_recent_commands(conn, clock(), household_id=household_id)
        return no_store({"ok": True, "rules": rules, "commands": commands})

    @app.post("/api/ui/traffic/rules")
    async def ui_traffic_rule_add(request: Request):
        """Owner only: add or update a custom block/allow rule and queue probe sync."""
        data = DnsCustomRuleIn.model_validate(await json_body(request))
        with tx() as conn:
            known_home(conn, data.household_id)
            rule = services.save_custom_rule(conn, data, clock(), mark_applied=settings.demo)
            rules = services.list_custom_rules(conn, household_id=data.household_id)
            commands = services.list_recent_commands(conn, clock(), household_id=data.household_id)
        return no_store({"ok": True, "rule": rule, "rules": rules, "commands": commands})

    @app.delete("/api/ui/traffic/rules/{rule_id}")
    async def ui_traffic_rule_delete(rule_id: int):
        """Owner only: delete a custom block/allow rule and queue probe sync."""
        with tx() as conn:
            deleted = services.delete_custom_rule(
                conn, rule_id, clock(), mark_applied=settings.demo
            )
            if not deleted:
                raise HTTPException(404, "Custom rule not found.")
            rules = services.list_custom_rules(conn)
            commands = services.list_recent_commands(conn, clock())
        return no_store({"ok": True, "rules": rules, "commands": commands})

    @app.get("/api/ui/traffic/custom-blocklist.txt")
    async def ui_traffic_custom_blocklist_txt(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    ):
        """Owner only: download custom rules in AdGuard Home subscribeable format."""
        with tx() as conn:
            known_home(conn, household_id)
            text = services.custom_blocklist_txt(conn, clock(), household_id=household_id)
        return Response(
            content=text,
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="custom-blocklist.txt"',
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/ui/traffic/control")
    async def ui_traffic_control(request: Request):
        """Owner only: queue pause, resume, or Level 1/2 switch for a household's probe."""
        data = DnsControlIn.model_validate(await json_body(request))
        with tx() as conn:
            known_home(conn, data.household_id)
            cmd = services.queue_dns_control(conn, data, clock(), demo_apply=settings.demo)
            commands = services.list_recent_commands(conn, clock(), household_id=data.household_id)
        return no_store({"ok": True, "command": cmd, "commands": commands})

    # -- action cases (owner only): a finding worked through until it is fixed or accepted

    @app.get("/api/ui/cases")
    async def ui_cases(
        household_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        device_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        status: CaseStatus | None = None,
    ):
        with tx() as conn:
            cases = services.list_action_cases(conn, household_id=household_id,
                                               device_id=device_id, status=status)  # fmt: skip
        return no_store({"ok": True, "cases": cases})

    @app.post("/api/ui/cases")
    async def ui_case_open(request: Request):
        """Open a case for a finding, or the one it already has."""
        data = ActionCaseIn.model_validate(await json_body(request))
        with tx() as conn:
            case = services.open_or_get_case(conn, data, clock())
            opened = conn.total_changes > 0
        if opened:  # looking at one that was there already changes nothing
            clear_briefs(case["household_id"])
        return no_store({"ok": True, "id": case["id"], "case": case})

    @app.get("/api/ui/cases/{case_id}")
    async def ui_case(case_id: int):
        with tx() as conn:
            return no_store({"ok": True, "case": services.get_action_case(conn, case_id)})

    @app.patch("/api/ui/cases/{case_id}")
    async def ui_case_update(request: Request, case_id: int):
        data = ActionCasePatch.model_validate(await json_body(request))
        with editing("action_cases", case_id) as conn:
            case = services.update_action_case(conn, case_id, data, clock())
        return no_store({"ok": True, "case": case})

    @app.post("/api/ui/cases/{case_id}/analyze")
    async def ui_case_analyze(request: Request, case_id: int):
        """What the owner's finding means and which changes would follow from it: from the
        Guardian, else Triage, else the built-in rules. Only the case's history grows here; every
        change waits for ``apply``."""
        finding = FindingAnalyzeIn.model_validate(await json_body(request)).finding
        with tx() as conn:
            draft = guardian.prepare_finding_analysis(conn, clock(), ai.guardian_candidates(),
                                                      case_id, finding)  # fmt: skip
        try:
            async with asyncio.timeout(guardian.TOTAL_SECONDS):
                analysis = await in_daemon_thread(guardian.analyze_finding, draft, still_chosen)
        except TimeoutError:
            analysis = guardian.finding_rules(draft)
        with tx() as conn:
            services.log_case_event(conn, case_id, "finding", finding, clock())
            services.log_case_event(conn, case_id, "ai_analysis",
                                    f"{analysis['model_label']}: {analysis['explanation']}",
                                    clock())  # fmt: skip
            case = services.get_action_case(conn, case_id)
        return no_store({"ok": True, "analysis": analysis, "case": case})

    @app.post("/api/ui/cases/{case_id}/apply")
    async def ui_case_apply(request: Request, case_id: int):
        """Make the proposed changes the owner approved, all of them or none."""
        data = CaseApplyIn.model_validate(await json_body(request))
        with editing("action_cases", case_id) as conn:
            case = services.apply_case_actions(conn, case_id, data, clock())
        return no_store({"ok": True, "applied_count": case.pop("applied_count"), "case": case})

    @app.post("/api/ui/cases/{case_id}/attachments")
    async def ui_case_upload(request: Request, case_id: int):
        return await ui_upload(request, action_case_id=case_id)

    @app.post("/api/ui/discovered/deduce-pending")
    async def ui_discovered_deduce_pending():
        """Ask the active model about the waiting devices it has not answered for yet, newest
        first, at most DEDUCE_BATCH per click and within DEDUCE_BUDGET seconds. Stops when the
        owner switches server or turns AI off meanwhile."""
        endpoint = ai.active()
        if endpoint is None:
            raise services.Rejected("No AI model is active. Choose one in AI settings, or start "
                                    "Home Pulse with --llm-url.")  # fmt: skip
        with tx() as conn:
            waiting = [dict(row) for row in services.pending_for_deduction(conn, limit=None)]
            serials = services.known_serials(conn)
        # deduced: the model answered; fallback: it did not, so the built-in guess was stored;
        # kept: it did not, but Re-analyze had stored a model's answer meanwhile, which stays;
        # errors: not stored, because the probe learned something new about it meanwhile.
        counts = {"deduced": 0, "fallback": 0, "kept": 0, "errors": 0}
        started, reached = time.monotonic(), 0
        for row in waiting[:DEDUCE_BATCH]:
            if time.monotonic() - started > DEDUCE_BUDGET or ai.active() != endpoint:
                break  # out of time, or the owner switched server or turned AI off
            reached += 1
            guess = await run_in_threadpool(ask_model, endpoint, row, serials)
            with tx() as conn:
                if guess is not None:
                    saved = services.save_deduction(conn, row["id"], guess, clock(), expected=row)
                    kind = "deduced" if saved else "errors"
                else:
                    source = services.save_fallback(conn, row, clock())
                    kind = {None: "errors", "heuristic": "fallback"}.get(source, "kept")
            counts[kind] += 1
        if counts["deduced"] or counts["fallback"]:
            clear_briefs()
        return {"ok": True, **counts, "remaining": len(waiting) - reached}

    @app.post("/api/ui/discovered/{discovered_id}/deduce")
    async def ui_discovered_deduce(discovered_id: int):
        """Identify one waiting device again: the active model when there is one, else the
        built-in guess. When the model gives no usable answer, its earlier one stays; without
        an earlier one it is the built-in guess."""
        with tx() as conn:
            row = dict(services.get_row(conn, "discovered_devices", discovered_id))
            serials = services.known_serials(conn)
        if row["state"] == "promoted":
            raise services.Rejected("This device is already tracked.")
        endpoint = ai.active()
        label = endpoint.label if endpoint else ""
        if endpoint:
            guess = await run_in_threadpool(ask_model, endpoint, row, serials)
            notice = f"{label} identified it: {guess['label']}." if guess else ""
        else:
            guess = services.guess_for(row["mac_address"], row)
            notice = "Built-in guess refreshed."
        with tx() as conn:
            if guess is None:
                source = services.save_fallback(conn, row, clock())
                notice = (f"{label} did not answer; kept its earlier guess."
                          if source in services.MODEL_SOURCES else
                          f"{label} gave no usable answer, so this is the built-in guess.")
            else:
                saved = services.save_deduction(conn, discovered_id, guess, clock(), expected=row)
                source = guess["source"] if saved else None
        if source is None:
            raise services.Rejected("The probe learned something new about this device "
                                    "meanwhile. Try again.")  # fmt: skip
        clear_briefs(row["household_id"])
        return {"ok": True, "source": source, "notice": notice}

    @app.post("/api/ui/hardening/{check_id}/toggle")
    async def ui_hardening_toggle(check_id: int):
        with editing("hardening_checks", check_id) as conn:
            verified = services.toggle_hardening(conn, check_id, clock())
        return {"ok": True, "verified": verified}

    # ------------------------------------- original form routes (kept working)

    @app.post("/devices")
    async def device_create(request: Request):
        data = DeviceIn.model_validate(await form_fields(request))
        with tx() as conn:
            device_id = services.save_device(conn, data, clock())
        clear_briefs(data.household_id)
        return _redirect(f"/devices/{device_id}", "saved")

    @app.post("/devices/{device_id}")
    async def device_update(request: Request, device_id: int):
        fields = await form_fields(request)
        seen = fields.get("expected_updated_at")
        with editing("devices", device_id) as conn:
            row = services.get_row(conn, "devices", device_id)
            services.save_device(conn, services.device_input(row, fields), clock(), device_id,
                                 expected_updated_at=seen)  # fmt: skip
        return _redirect(f"/devices/{device_id}", "saved")

    @app.post("/devices/{device_id}/archive")
    async def device_archive(request: Request, device_id: int):
        archived = (await form_fields(request)).get("archived") == "1"
        with editing("devices", device_id) as conn:
            services.set_archived(conn, device_id, archived, clock())
        return _redirect(f"/devices/{device_id}", "archived" if archived else "restored")

    @app.post("/discovered/{discovered_id}/promote")
    async def discovered_promote(discovered_id: int):
        with editing("discovered_devices", discovered_id) as conn:
            device_id = services.act_on_discovered(conn, discovered_id, "promote", clock())
        return _redirect(f"/devices/{device_id}", "promoted")

    @app.post("/discovered/{discovered_id}/ignore")
    async def discovered_ignore(request: Request, discovered_id: int):
        fields = await form_fields(request)
        with editing("discovered_devices", discovered_id) as conn:
            services.ignore_discovered(conn, discovered_id)
        return _redirect(_local_path(fields.get("next"), "/devices") + "#discovered", "ignored")

    @app.post("/devices/{device_id}/firmware")
    async def firmware_save(request: Request, device_id: int):
        data = FirmwareIn.model_validate(await form_fields(request))
        with editing("devices", device_id) as conn:
            services.save_firmware(conn, device_id, data)
        return _redirect(f"/devices/{device_id}#firmware", "saved")

    @app.post("/devices/{device_id}/firmware/verify")
    async def firmware_verify(request: Request, device_id: int):
        fields = await form_fields(request)
        with editing("devices", device_id) as conn:
            services.verify_firmware(conn, device_id, clock())
        return _redirect(_local_path(fields.get("next"), f"/devices/{device_id}"), "verified")

    @app.post("/devices/{device_id}/firmware/eol-check")
    async def firmware_eol_check(request: Request, device_id: int):
        target = _local_path((await form_fields(request)).get("next"), f"/devices/{device_id}")
        return _redirect(target, await eol_check(device_id))

    @app.post("/lifecycle")
    async def lifecycle_create(request: Request):
        fields = await form_fields(request)
        data = LifecycleIn.model_validate(fields)
        with tx() as conn:
            services.save_lifecycle(conn, data, clock())
        clear_briefs(data.household_id)
        return _redirect(_local_path(fields.get("next"), "/renewals"), "saved")

    @app.post("/lifecycle/{item_id}")
    async def lifecycle_update(request: Request, item_id: int):
        fields = await form_fields(request)
        data = LifecycleIn.model_validate(fields)
        with editing("lifecycle_items", item_id) as conn:
            services.save_lifecycle(conn, data, clock(), item_id)
        return _redirect(_local_path(fields.get("next"), "/renewals"), "saved")

    @app.post("/lifecycle/{item_id}/renew")
    async def lifecycle_renew(request: Request, item_id: int):
        fields = await form_fields(request)
        with editing("lifecycle_items", item_id) as conn:
            services.renew_lifecycle(conn, item_id, clock())
        return _redirect(_local_path(fields.get("next"), "/renewals"), "renewed")

    @app.post("/lifecycle/{item_id}/expire")
    async def lifecycle_expire(request: Request, item_id: int):
        fields = await form_fields(request)
        with editing("lifecycle_items", item_id) as conn:
            services.expire_lifecycle(conn, item_id, clock())
        return _redirect(_local_path(fields.get("next"), "/renewals"), "expired")

    @app.post("/attachments")
    async def attachment_upload(request: Request):
        form = await request.form()
        upload, kind = _upload_parts(form)
        with tx() as conn:
            services.store_attachment(
                conn, settings.uploads_dir, upload.file,
                household_id=_form_number(form, "household_id"),
                device_id=_form_number(form, "device_id"),
                lifecycle_item_id=_form_number(form, "lifecycle_item_id"), kind=kind,
                original_filename=upload.filename, content_type=upload.content_type,
                now=clock(), max_bytes=settings.max_upload_bytes,
            )  # fmt: skip
        return _redirect(_local_path(str(form.get("next") or ""), "/renewals"), "uploaded")

    @app.get("/attachments/{attachment_id}/download")
    async def attachment_download(attachment_id: int):
        with tx() as conn:
            row = services.get_row(conn, "attachments", attachment_id)
        path = services.attachment_path(settings.uploads_dir, row["stored_filename"])
        if not path.is_file():
            raise services.NotFound("attachment file")
        # Always a download, never rendered in the browser, whatever the file claims to be.
        return FileResponse(
            path, media_type="application/octet-stream", filename=row["original_filename"],
            content_disposition_type="attachment",
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store"},
        )  # fmt: skip

    @app.post("/attachments/{attachment_id}/delete")
    async def attachment_delete(request: Request, attachment_id: int):
        fields = await form_fields(request)
        with tx() as conn:
            services.delete_attachment(conn, settings.uploads_dir, attachment_id)
        return _redirect(_local_path(fields.get("next"), "/renewals"), "deleted")

    @app.post("/households")
    async def household_create(request: Request):
        data = HouseholdIn.model_validate(await form_fields(request))
        with tx() as conn:
            unique_name(conn, data.name, None)
            services.save_household(conn, data, clock())
        clear_briefs()
        return _redirect("/households", "saved")

    @app.post("/households/{household_id}")
    async def household_update(request: Request, household_id: int):
        data = HouseholdIn.model_validate(await form_fields(request))
        with tx() as conn:
            unique_name(conn, data.name, household_id)
            services.save_household(conn, data, clock(), household_id)
        clear_briefs(household_id)
        return _redirect("/households", "saved")

    @app.post("/households/{household_id}/token")
    async def household_token(request: Request, household_id: int):
        """Create or rotate the probe token. The raw value is rendered into this one response
        (never a URL, never stored), so leaving the page loses it for good."""
        with tx() as conn:
            token = services.rotate_probe_token(conn, household_id, clock())
            name = services.get_row(conn, "households", household_id)["name"]
        page = render(request, "token.html", token=token, household=name,
                      hub=str(request.base_url).rstrip("/"))  # fmt: skip
        page.headers["Cache-Control"] = "no-store"
        return page

    # -------------------------------------------------------------- probe API

    async def probe_household(request: Request) -> dict[str, Any]:
        """Bearer-token gate. Runs before the body is read; the household it returns is the
        only one the request may touch."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        row = None
        if scheme.lower() == "bearer" and token.strip():
            with tx() as conn:
                row = services.household_for_token(conn, token.strip())
        if row is None:
            raise HTTPException(401, "Missing or invalid probe token.",
                                headers={"WWW-Authenticate": "Bearer"})  # fmt: skip
        return dict(row)

    @app.get("/api/probe/targets")
    async def api_probe_targets(household: dict = Depends(probe_household)):  # noqa: B008
        with tx() as conn:
            targets = services.probe_targets(conn, household["id"])
            commands = services.pending_probe_commands(conn, household["id"], now=clock())
        return {
            "household": {key: household[key] for key in ("id", "name", "subnet_cidr")},
            "targets": targets,
            "commands": commands,
        }

    @app.post("/api/probe/report")
    async def api_probe_report(report: ProbeReport,
                               household: dict = Depends(probe_household)):  # noqa: B008
        home = household["id"]
        with tx() as conn:
            before = services.dns_malware_count(conn, home)
            counts = services.ingest_report(conn, household, report, clock())
            changed = services.dns_malware_count(conn, home) != before
        if changed:  # only then: a report comes every minute and is no reason to ask again
            clear_briefs(home)
        return counts

    return app
