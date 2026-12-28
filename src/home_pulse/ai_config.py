"""Which AI models Home Pulse asks: saved OpenAI-compatible servers and the two roles they fill.

The owner's choices live in one private JSON file next to the database (``ai_config.json``,
mode 0600), because it can hold API keys. It is never in SQLite, so never in a backup, a bundle
or a debug snapshot, and a read-only process never opens it. The file is read whenever it is
needed, so a switch takes effect at once, without a restart.

``active_id`` is the Triage role, which names new devices around the clock:

* the id of a saved profile: that server and model
* null (or no file): the startup default, the server given with ``--llm-url``; AI is off when
  there is none
* ``"off"``: no model at all, even when there is a startup default

``guardian_id`` is the Guardian role, which writes the brief and answers questions
(``guardian``), and may be a bigger model on a machine that sleeps:

* the id of a saved profile: that one first, and Triage when it does not answer
* null (or not in the file): the same as Triage
* ``"off"``: no model; the built-in rules write the brief and questions are not answered

A key leaves this module only inside an :class:`Endpoint`, which is used to call the server the
key belongs to. No message, ``repr`` or public view here contains one.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, Field, ValidationError, field_validator

from . import __version__
from . import firmware_sync as fs
from .device_deduce import model_label
from .models import _Form
from .services import NotFound, Rejected

OFF = "off"
STARTUP = "startup"
MAX_PROFILES = 20
FILE_MAX_BYTES = 256 * 1024
TEST_SECONDS = 5.0  # the whole "Test & load models" call, from connecting to the last byte
MODELS_MAX_BYTES = 256 * 1024
MODELS_MAX = 300
MODEL_ID_MAX = 200
USER_AGENT = f"home-pulse-ai-test/{__version__}"

# Starting points for a new server: made-up names to change, never a real machine's.
PRESETS = (
    ("Local oMLX / Ollama on this Mac", "http://127.0.0.1:8000/v1"),
    ("LAN / Tailscale Mac mini (oMLX)", "http://mac-mini:8000/v1"),
    ("Tailscale Mac Studio (oMLX)", "https://mac-studio.ts.net/v1"),
    # Only a shortcut for filling in the form: nothing is sent there unless the owner saves it
    # with a key and picks it.
    ("DeepSeek API (Optional Cloud)", "https://api.deepseek.com/v1"),
    ("Custom OpenAI-compatible API", ""),
)

_HOST_RE = re.compile(r"[A-Za-z0-9._-]+|[0-9A-Fa-f:.]+")  # a name or IPv4, or IPv6
_KEY_RE = re.compile(r"[\x21-\x7e]{1,500}")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Endpoint:
    """A server to ask, and the model to ask there."""

    source: Literal["profile", "startup"]
    name: str
    base_url: str
    model: str
    api_key: str | None = field(default=None, repr=False)
    profile_id: str | None = None

    @property
    def label(self) -> str:
        return model_label(self.model)


# ------------------------------------------------------------------ what may be saved


def validate_endpoint_url(url: str) -> str:
    """A server address the settings page may save or test, without a trailing slash. On top of
    ``validate_llm_base_url``: plain http stays on this machine, the home network or Tailscale,
    and there is no query or fragment, because this address is shown and a key does not belong
    in it. Raises ValueError with a message that never repeats the address."""
    url = fs.validate_llm_base_url(url)
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".")
    if "?" in url or "#" in url:
        raise ValueError("must not contain ? or #; an API key goes in its own field")
    if parts.port == 0:
        raise ValueError("has an invalid port")
    if fs.is_reserved_host(host) or not _HOST_RE.fullmatch(host):
        raise ValueError("must be a machine name or a normal IP address")
    if parts.scheme.lower() == "http" and not fs.is_private_host(host):
        raise ValueError("must start with https://, because this server is not on your home "
                         "network or Tailscale")  # fmt: skip
    return url


def _plain(value: str) -> str:
    if not value.isprintable():
        raise ValueError("must not contain control characters")
    return value


def _checked_key(value: str | None) -> str | None:
    if value is not None and not _KEY_RE.fullmatch(value):
        raise ValueError("must be at most 500 letters, digits and symbols, with no spaces")
    return value


Name = Annotated[str, Field(min_length=1, max_length=60)]
ModelId = Annotated[str, Field(min_length=1, max_length=MODEL_ID_MAX)]


class _Checked(_Form):
    """The same checks for every field that names a server, whichever form it came in."""

    @field_validator("base_url", check_fields=False)
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        return value if value is None else validate_endpoint_url(value)

    @field_validator("name", "model", check_fields=False)
    @classmethod
    def _text(cls, value: str | None) -> str | None:
        return value if value is None else _plain(value)

    @field_validator("api_key", check_fields=False)
    @classmethod
    def _key(cls, value: str | None) -> str | None:
        return _checked_key(value)


class ProfileIn(_Checked):
    """A new saved server."""

    name: Name
    base_url: str
    model: ModelId
    api_key: str | None = Field(default=None, repr=False)
    set_active: bool = False


class ProfilePatch(_Checked):
    """Changes to a saved server. What is blank or left out stays as it is, the key too, unless
    ``clear_api_key`` says to forget it. A saved key belongs to its server: see ``update``."""

    name: Name | None = None
    base_url: str | None = None
    model: ModelId | None = None
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False


class ActiveIn(BaseModel):
    """null for the startup default, ``off`` for no AI, or the id of a saved server."""

    profile_id: Annotated[str, Field(max_length=64)] | None


class GuardianIn(BaseModel):
    """null for the same as Triage, ``off`` for no AI, or the id of a saved server."""

    profile_id: Annotated[str, Field(max_length=64)] | None


class TestIn(_Checked):
    """A server to try. Without a key, the one saved for ``profile_id`` is used (``startup``
    for the key Home Pulse was started with)."""

    __test__ = False  # not a pytest class
    base_url: str
    api_key: str | None = Field(default=None, repr=False)
    profile_id: Annotated[str, Field(max_length=64)] | None = None


class _Profile(_Checked):
    """One server as it is in the file."""

    id: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
    name: Name
    base_url: str
    model: ModelId
    api_key: str | None = Field(default=None, repr=False)


class _File(BaseModel):
    active_id: str | None = None
    guardian_id: str | None = None
    profiles: list[_Profile] = Field(default_factory=list, max_length=MAX_PROFILES)


# -------------------------------------------------------------------------- the file


class AiConfig:
    """The saved servers and the active one, in the private file at ``path``. ``startup`` gives
    the server Home Pulse was started with, or None. A file that cannot be read counts as
    empty, so the startup default still works; it is set aside, not overwritten, when
    something new is saved."""

    def __init__(self, path: Path, startup: Callable[[], Endpoint | None]) -> None:
        self.path = path
        self.startup = startup
        self._lock = threading.Lock()  # one change at a time: each is read, edit, write

    # -- reading

    def _read(self) -> _File | None:
        """What is saved: empty when there is no file, None when it cannot be understood."""
        try:
            with self.path.open("rb") as file:
                if stat.S_IMODE(os.fstat(file.fileno()).st_mode) & 0o077:
                    os.fchmod(file.fileno(), 0o600)  # copied or edited by hand: private again
                raw = file.read(FILE_MAX_BYTES + 1)
        except FileNotFoundError:
            return _File()
        except OSError:
            return None
        if len(raw) > FILE_MAX_BYTES:
            return None
        try:
            return _File.model_validate(json.loads(raw))
        except (ValidationError, ValueError, TypeError, RecursionError):
            return None  # nothing is logged: the reason could quote a key

    def active(self) -> Endpoint | None:
        """The server and model in use right now, key included, or None when AI is off."""
        return self._active(self._read() or _File())

    def _active(self, saved: _File) -> Endpoint | None:
        if saved.active_id == OFF:
            return None
        return self._saved(saved, saved.active_id) or self.startup()

    @staticmethod
    def _saved(saved: _File, profile_id: str | None) -> Endpoint | None:
        for profile in saved.profiles:
            if profile.id == profile_id:
                return Endpoint("profile", profile.name, profile.base_url, profile.model,
                                profile.api_key, profile.id)  # fmt: skip
        return None

    def guardian_candidates(self) -> list[Endpoint]:
        """Who to ask for the brief and for answers, in order: the Guardian's own server, then
        Triage. Each server, model and key once. Empty when the Guardian is off, or when
        neither role has a model."""
        return self._candidates(self._read() or _File())

    def _candidates(self, saved: _File) -> list[Endpoint]:
        if saved.guardian_id == OFF:
            return []
        found = {}
        for endpoint in (self._saved(saved, saved.guardian_id), self._active(saved)):
            if endpoint is not None:
                found.setdefault((endpoint.base_url, endpoint.model, endpoint.api_key), endpoint)
        return list(found.values())

    def public(self) -> dict[str, Any]:
        """Everything the settings page shows. Says whether there is a key, never which."""
        found = self._read()
        saved = found or _File()
        active, startup = self._active(saved), self.startup()
        guardian = next(iter(self._candidates(saved)), None)
        known = {OFF, *(profile.id for profile in saved.profiles)}
        return {
            "active_id": saved.active_id if saved.active_id in known else None,
            "active_source": active.source if active else OFF,
            "active_label": active.label if active else None,
            "active_model": active.model if active else None,
            "active_base_url": _shown_url(active.base_url) if active else None,
            # The Guardian's first choice; with guardian_id null that is Triage's model.
            "guardian_id": saved.guardian_id if saved.guardian_id in known else None,
            "guardian_name": guardian.name if guardian else None,
            "guardian_label": guardian.label if guardian else None,
            "guardian_model": guardian.model if guardian else None,
            "startup_default": {
                "base_url": _shown_url(startup.base_url), "model": startup.model,
                "label": startup.label, "has_api_key": bool(startup.api_key),
            } if startup else None,
            "profiles": [
                {"id": profile.id, "name": profile.name, "base_url": profile.base_url,
                 "model": profile.model, "label": model_label(profile.model),
                 "has_api_key": bool(profile.api_key)}
                for profile in saved.profiles
            ],
            "presets": [{"name": name, "base_url": url} for name, url in PRESETS],
            "unreadable": found is None,
        }  # fmt: skip

    def test_target(self, data: TestIn) -> tuple[str, str | None, bool]:
        """The address to try, the key to send, and whether a saved key was held back. A saved
        key goes only to the server it was saved for: testing another address does not send it
        there."""
        if data.api_key or not data.profile_id:
            return data.base_url, data.api_key, False
        if data.profile_id == STARTUP:
            owner = self.startup()
            if owner is None:
                raise NotFound("startup AI server")
        else:
            owner = self._find(self._read() or _File(), data.profile_id)
        if owner.api_key and _origin(owner.base_url) != _origin(data.base_url):
            return data.base_url, None, True
        return data.base_url, owner.api_key, False

    # -- changing

    @staticmethod
    def _find(saved: _File, profile_id: str) -> _Profile:
        for profile in saved.profiles:
            if profile.id == profile_id:
                return profile
        raise NotFound("saved AI server")

    def _change(self, edit: Callable[[_File], Any]) -> Any:
        with self._lock:
            saved = self._read()
            if saved is None:
                self._set_aside()
                saved = _File()
            result = edit(saved)
            self._write(saved)
            return result

    def create(self, data: ProfileIn) -> str:
        def edit(saved: _File) -> str:
            if len(saved.profiles) >= MAX_PROFILES:
                raise Rejected(f"There are already {MAX_PROFILES} saved servers. Delete one first.")
            profile = _Profile(id=uuid.uuid4().hex, name=data.name, base_url=data.base_url,
                               model=data.model, api_key=data.api_key)  # fmt: skip
            saved.profiles.append(profile)
            if data.set_active:
                saved.active_id = profile.id
            return profile.id

        return self._change(edit)

    def update(self, profile_id: str, data: ProfilePatch) -> None:
        """Change a saved server. A saved key never follows it to another scheme, host or port:
        the owner types the key for the new server, or clears the old one."""

        def edit(saved: _File) -> None:
            profile = self._find(saved, profile_id)
            keeps_key = profile.api_key and data.api_key is None and not data.clear_api_key
            if keeps_key and data.base_url and _origin(data.base_url) != _origin(profile.base_url):
                raise Rejected("Server address changed. Enter the API key for the new server, or "
                               "choose Clear saved key.")  # fmt: skip
            for key in ("name", "base_url", "model", "api_key"):
                value = getattr(data, key)
                if value is not None:
                    setattr(profile, key, value)
            if data.clear_api_key and data.api_key is None:
                profile.api_key = None

        self._change(edit)

    def delete(self, profile_id: str) -> None:
        """Forget a server and its key. When it was the active one, the startup default is;
        when it was the Guardian's, the Guardian uses the same as Triage."""

        def edit(saved: _File) -> None:
            saved.profiles.remove(self._find(saved, profile_id))
            if saved.active_id == profile_id:
                saved.active_id = None
            if saved.guardian_id == profile_id:
                saved.guardian_id = None

        self._change(edit)

    def activate(self, profile_id: str | None) -> None:
        self._assign("active_id", profile_id)

    def set_guardian(self, profile_id: str | None) -> None:
        self._assign("guardian_id", profile_id)

    def _assign(self, role: Literal["active_id", "guardian_id"], profile_id: str | None) -> None:
        def edit(saved: _File) -> None:
            if profile_id not in (None, OFF):
                self._find(saved, profile_id)
            setattr(saved, role, profile_id)

        self._change(edit)

    def _write(self, saved: _File) -> None:
        """Replace the file in one step. The new one is 0600 from the moment it exists, so the
        keys are never readable by anyone else, and a crash leaves the old file or the new one."""
        temp = self.path.with_name(f".{self.path.name}.{secrets.token_hex(8)}.tmp")
        try:
            descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                os.fchmod(descriptor, 0o600)
                json.dump(saved.model_dump(), file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(descriptor)
            os.replace(temp, self.path)
        except OSError:
            temp.unlink(missing_ok=True)
            raise Rejected("Could not save the AI settings on this Mac.") from None

    def _set_aside(self) -> None:
        """Keep a file nobody could read, still private, instead of writing over it."""
        try:
            os.replace(self.path, self.path.with_name(f"{self.path.stem}.unreadable.json"))
        except OSError:
            raise Rejected("Could not save the AI settings on this Mac.") from None


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".")
    return scheme, host, parts.port or _DEFAULT_PORTS.get(scheme)


def _shown_url(url: str) -> str:
    """The startup address was never checked for a query, so it is shown without one."""
    return re.split(r"[?#]", url, maxsplit=1)[0]


# ------------------------------------------------------------------ test & load models


def list_models(base_url: str, api_key: str | None, *, key_held_back: bool = False,
                client: httpx.Client | None = None,
                timeout: float = TEST_SECONDS) -> dict[str, Any]:  # fmt: skip
    """Ask a server which models it has (``GET <base_url>/models``): whether it answered, the
    model ids, how long it took and, if it failed, why in plain words. Redirects are not
    followed, proxies are not used, and the answer is limited in size and time. Never raises,
    and nothing it returns repeats the key or the server's own words."""
    started = time.monotonic()

    def answer(models: list[str], error: str | None = None) -> dict[str, Any]:
        elapsed = round((time.monotonic() - started) * 1000)
        return {"ok": error is None, "models": models, "latency_ms": elapsed, "error": error}

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        with ExitStack() as stack:
            if client is None:
                client = stack.enter_context(httpx.Client(follow_redirects=False,
                                                          trust_env=False))  # fmt: skip
            response = stack.enter_context(
                client.stream("GET", f"{base_url}/models", headers=headers, timeout=timeout,
                              follow_redirects=False))  # fmt: skip
            if response.status_code != 200:
                return answer([], _refusal(response.status_code, bool(api_key), key_held_back))
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MODELS_MAX_BYTES:
                    return answer([], "The server's list of models is too large.")
                if time.monotonic() - started > timeout:
                    return answer([], TOO_SLOW)
    except httpx.TimeoutException:
        return answer([], TOO_SLOW)
    except httpx.ConnectError:
        return answer([], "Could not connect. Check the address, and that the server is running.")
    except Exception:  # noqa: BLE001 - whatever it was, its text could quote the key
        return answer([], "The connection failed before the server gave a full answer.")
    models = _model_ids(body, api_key)
    if models is None:
        return answer([], "The server answered, but not with a list of models. Most addresses "
                          "end in /v1.")  # fmt: skip
    return answer(models)


TOO_SLOW = f"No answer within {TEST_SECONDS:.0f} seconds. Is that machine awake?"


def _refusal(status: int, sent_key: bool, key_held_back: bool) -> str:
    if status in (401, 403):
        if key_held_back:
            return ("The server wants an API key. The saved key is only sent to the address it "
                    "was saved for, so type the key again to test this one.")  # fmt: skip
        return "The server refused the API key." if sent_key else "The server wants an API key."
    if 300 <= status < 400:
        return "The server sent us to another address, which is not followed. Use that one."
    if status == 404:
        return "No list of models at this address (HTTP 404). Most addresses end in /v1."
    return f"The server answered HTTP {status}."


def _model_ids(body: bytes, api_key: str | None) -> list[str] | None:
    """The ids in an OpenAI-style ``{"data": [{"id": ...}]}`` answer, each once, or None when
    it is something else. An id that repeats the key back is dropped."""
    try:
        listed = json.loads(body)["data"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(listed, list):
        return None
    ids = (entry.get("id") for entry in listed if isinstance(entry, dict))
    clean = (text.strip() for text in ids if isinstance(text, str))
    usable = (text for text in clean if 0 < len(text) <= MODEL_ID_MAX and text.isprintable()
              and not (api_key and api_key in text))  # fmt: skip
    return sorted(dict.fromkeys(usable), key=str.lower)[:MODELS_MAX]
