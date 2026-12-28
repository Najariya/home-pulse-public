"""Backup bundle: one folder that holds everything needed to restore the hub, and proves it.

    <bundle>/home-pulse.db      a consistent copy of the database (safe while the hub runs)
    <bundle>/uploads/...        every uploaded file
    <bundle>/manifest.sha256    a checksum per file, in ``shasum -a 256 -c`` format
    <bundle>/.bundle-complete   written last: when it was made, how many files, how many bytes

A bundle is built in a hidden folder next to its destination and renamed into place, so a folder
with the final name is always a finished bundle. Folders are 0700 and files 0600. It holds nothing
else: every attachment the database lists must be there, and anything unlisted is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
from collections.abc import Container
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import Any

from . import db

DB_FILE = "home-pulse.db"
UPLOADS = "uploads"
MANIFEST = "manifest.sha256"
MARKER = ".bundle-complete"
_MANIFEST_LINE_RE = re.compile(r"([0-9a-f]{64})  (.+)", re.DOTALL)


class _UploadsChanged(ValueError):
    """The database copy and the uploads copy do not agree."""


def create_backup_bundle(db_path: Path, uploads_dir: Path, output_dir: Path) -> Path:
    """Write a new bundle at ``output_dir`` and return it. The live files are only read. On any
    error nothing is left behind. Raises FileNotFoundError (no database), FileExistsError
    (``output_dir`` is taken) or ValueError (the copy is not sound or not complete)."""
    if not db_path.is_file():
        raise FileNotFoundError(f"no database at {db_path}")
    if os.path.lexists(output_dir):
        raise FileExistsError(f"{output_dir} already exists; choose a new folder name")
    if uploads_dir.is_symlink():  # a broken one would look like "no uploads"
        raise ValueError(f"{uploads_dir} is a symlink; the uploads must be a real folder")
    if output_dir.resolve().is_relative_to(uploads_dir.resolve()):
        raise ValueError("the bundle cannot go inside the uploads folder it is a copy of")
    try:
        return _build(db_path, uploads_dir, output_dir)
    except _UploadsChanged:  # perhaps deleted while copying: a fresh copy of both tells
        return _build(db_path, uploads_dir, output_dir)


def _build(db_path: Path, uploads_dir: Path, output_dir: Path) -> Path:
    output_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}.", dir=output_dir.parent))  # 0700
    try:
        _copy_database(db_path, temp / DB_FILE)
        if uploads_dir.is_dir():  # after the database, so every file it lists is already there
            _copy_uploads(uploads_dir, temp / UPLOADS)
        files = sorted(path.relative_to(temp).as_posix() for path in temp.rglob("*")
                       if path.is_file())  # fmt: skip
        if any("\n" in name for name in files):
            raise ValueError("an uploaded file has a line break in its name; rename it first")
        _check_attachments(temp / DB_FILE, files)
        lines = "".join(f"{_sha256(temp / name)}  {name}\n" for name in files)
        _write_private(temp / MANIFEST, os.fsencode(lines))
        marker = {"created_at": db.iso(db.utcnow()), "db_file": DB_FILE, "file_count": len(files),
                  "total_bytes": sum((temp / name).stat().st_size for name in files)}  # fmt: skip
        _write_private(temp / MARKER, json.dumps(marker).encode())
        os.rename(temp, output_dir)
    except BaseException:
        shutil.rmtree(temp, ignore_errors=True)
        raise
    return output_dir


def verify_backup_bundle(bundle_dir: Path) -> dict[str, Any]:
    """Prove a bundle is finished, unchanged and restorable; it is only read. Every file in the
    manifest must be a plain file inside the bundle with the right checksum, nothing else may be
    in it, the database must pass SQLite's own checks, and every attachment the database lists
    must be there. Raises ValueError saying what is wrong."""
    if not bundle_dir.is_dir():
        raise ValueError(f"{bundle_dir} is not a folder")
    root = bundle_dir.resolve()
    try:
        marker = _read_marker(root)
        manifest = _read_manifest(root)
        if DB_FILE not in manifest:
            raise ValueError(f"{DB_FILE} is not listed in {MANIFEST}")
        if marker["file_count"] != len(manifest):
            raise ValueError(f"file count differs: {MARKER} says {marker['file_count']}, "
                             f"{MANIFEST} lists {len(manifest)}")  # fmt: skip
        total = 0
        paths = {name: _bundled_file(root, name) for name in manifest}
        _refuse_strays(root, set(manifest))
        for name, digest in manifest.items():
            path = paths[name]
            if _sha256(path) != digest:
                raise ValueError(f"checksum mismatch: {name}")
            total += path.stat().st_size
        if marker["total_bytes"] != total:
            raise ValueError(f"size differs: {MARKER} says {marker['total_bytes']} bytes, "
                             f"the files hold {total}")  # fmt: skip
        # Last: SQLite never opens a file whose checksum is wrong, or one with a planted -wal
        # file beside it that it would replay.
        _check_database(root / DB_FILE)
        _check_attachments(root / DB_FILE, manifest)
    except OSError as error:
        raise ValueError(f"cannot read the bundle: {error}") from error
    return {"ok": True, "created_at": marker["created_at"], "files_verified": len(manifest),
            "total_bytes": total}  # fmt: skip


def _copy_database(source: Path, copy: Path) -> None:
    with closing(db.connect(source, read_only=True)) as conn:
        db.backup(conn, copy)
    copy.chmod(0o600)
    # The copy inherits the hub's WAL mode. Switched off, it is one self-contained file: opening
    # it to verify adds no -wal/-shm files, and works on a read-only disk. The hub switches WAL
    # back on when it opens a restored copy.
    with closing(sqlite3.connect(copy)) as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
    _check_database(copy)


def _check_database(path: Path) -> None:
    try:
        with closing(db.connect(path, read_only=True)) as conn:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            broken = len(conn.execute("PRAGMA foreign_key_check").fetchall())
    except sqlite3.Error as error:
        raise ValueError(f"{path.name} cannot be read as a database: {error}") from error
    if integrity != "ok":
        raise ValueError(f"{path.name} failed its integrity check: {integrity}")
    if broken:
        raise ValueError(f"{path.name} has {broken} broken foreign key links")


def _check_attachments(database: Path, files: Container[str]) -> None:
    """Every attachment the database lists must be among the bundle's files."""
    try:
        with closing(db.connect(database, read_only=True)) as conn:
            names = [row[0] for row in conn.execute("SELECT stored_filename FROM attachments")]
    except sqlite3.Error as error:
        raise ValueError(f"{database.name} is not a Home Pulse database: {error}") from error
    missing = [name for name in names if f"{UPLOADS}/{name}" not in files]
    if missing:
        raise _UploadsChanged(f"{len(missing)} of {len(names)} attachments have no file in "
                              f"{UPLOADS}/, first {missing[0]!r}")  # fmt: skip


def _raise(error: OSError) -> None:
    """For os.walk, which otherwise skips a folder it cannot read without a word."""
    raise error


def _copy_uploads(source: Path, target: Path) -> None:
    """Every regular file, at any depth. A symlink or an unreadable folder is an error: skipping
    it would make an incomplete backup look complete."""
    try:
        for folder, folders, names in os.walk(source, onerror=_raise):
            copies = target / Path(folder).relative_to(source)
            copies.mkdir(mode=0o700)
            for name in [*folders, *names]:
                original = Path(folder, name)
                kind = original.lstat().st_mode
                if stat.S_ISLNK(kind):
                    raise ValueError(f"symlink in the uploads folder: {original}")
                if not stat.S_ISREG(kind):
                    continue
                with (
                    open(os.open(original, os.O_RDONLY | os.O_NOFOLLOW), "rb") as reader,
                    open(_create_private(copies / name), "wb") as writer,
                ):
                    shutil.copyfileobj(reader, writer)
    except FileNotFoundError as error:
        raise _UploadsChanged(f"an upload went away while it was copied: {error}") from error
    for folder, _, _ in os.walk(target, topdown=False):  # the manifest lists files, so a
        if not os.listdir(folder):  # folder with none would be unaccounted for
            os.rmdir(folder)


def _create_private(path: Path) -> int:
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


def _write_private(path: Path, content: bytes) -> None:
    with open(_create_private(path), "wb") as handle:
        handle.write(content)


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()  # reads in chunks


def _bundled_file(root: Path, name: str) -> Path:
    """The regular file ``name`` strictly inside the bundle, or ValueError. No step of the path
    may be a symlink, even one that leads back inside."""
    parts = name.split("/")
    if "\0" in name or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe path: {name!r}")
    path = root
    for part in parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink in the bundle: {name}")
    if not path.exists():
        raise ValueError(f"missing from the bundle: {name}")
    if not path.is_file():
        raise ValueError(f"not a regular file: {name}")
    if not path.resolve().is_relative_to(root):
        raise ValueError(f"unsafe path: {name!r}")
    return path


def _refuse_strays(root: Path, listed: set[str]) -> None:
    """The bundle may hold the listed files, their folders, the manifest and the marker, and
    nothing else. Only the database and uploads can be listed."""
    for name in listed:
        if name != DB_FILE and not name.startswith(f"{UPLOADS}/"):
            raise ValueError(f"unexpected in {MANIFEST}: {name}")
    files = listed | {MANIFEST, MARKER}
    folders = {parent.as_posix() for name in listed for parent in PurePosixPath(name).parents}
    for folder, subfolders, names in os.walk(root, onerror=_raise):  # never follows a symlink
        for name in [*subfolders, *names]:
            path = Path(folder, name)
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise ValueError(f"symlink in the bundle: {relative}")
            if relative not in (folders if name in subfolders else files):
                raise ValueError(f"unexpected in the bundle: {relative}")


def _read_marker(root: Path) -> dict[str, Any]:
    content = _bundled_file(root, MARKER).read_bytes()
    try:
        marker = json.loads(content)
        if db.parse_ts(marker["created_at"]) is None:
            raise ValueError("no date")
        return {"created_at": marker["created_at"], "file_count": int(marker["file_count"]),
                "total_bytes": int(marker["total_bytes"])}  # fmt: skip
    except (ValueError, TypeError, KeyError) as error:
        raise ValueError(f"{MARKER} is damaged") from error


def _read_manifest(root: Path) -> dict[str, str]:
    """Path -> checksum."""
    *lines, rest = os.fsdecode(_bundled_file(root, MANIFEST).read_bytes()).split("\n")
    if rest:
        raise ValueError(f"{MANIFEST} is cut short")
    files: dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        match = _MANIFEST_LINE_RE.fullmatch(line)
        if not match:
            raise ValueError(f"{MANIFEST} line {number} is malformed")
        digest, name = match.groups()
        if name in files:
            raise ValueError(f"{MANIFEST} lists {name} twice")
        files[name] = digest
    return files
