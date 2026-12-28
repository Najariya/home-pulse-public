"""#7: the off-mini backup bundle (one folder: database copy, uploads, checksums, a "complete"
marker), its verification, and the script that pulls it to another Mac. Synthetic data only."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from home_pulse import backup_bundle, db
from home_pulse.backup_bundle import create_backup_bundle, verify_backup_bundle

from .conftest import add_household

UPLOADS = {"a" * 32: b"synthetic receipt", "b" * 32: b"\x00\x01router config" * 1000}


@pytest.fixture
def live(tmp_path) -> Path:
    """A data folder like the hub's: a WAL database and the two uploaded files it lists."""
    data = tmp_path / "var"
    conn = db.open_db(data / "home-pulse.db")
    home = add_household(conn, name="Kept Home")
    for name, content in UPLOADS.items():
        conn.execute("INSERT INTO attachments (household_id, original_filename, stored_filename, "
                     "size_bytes, uploaded_at) VALUES (?, 'r.pdf', ?, ?, '2026-12-16T06:00:00Z')",
                     (home, name, len(content)))  # fmt: skip
    conn.commit()
    conn.close()
    (data / "uploads").mkdir()
    for name, content in UPLOADS.items():
        (data / "uploads" / name).write_bytes(content)
    return data


@pytest.fixture
def bundle(live, tmp_path) -> Path:
    return create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")


def tree(folder: Path) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*")}


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def sql(path: Path, statement: str) -> None:
    conn = sqlite3.connect(path)
    conn.execute(statement)
    conn.commit()
    conn.close()


def rewrite_manifest(bundle: Path, change) -> None:
    """Edit the manifest and make the marker agree, so only the edit itself can be refused."""
    path = bundle / "manifest.sha256"
    lines = change(path.read_text().splitlines())
    path.write_text("".join(f"{line}\n" for line in lines))
    listed = [bundle / line[66:] for line in lines]
    marker = json.loads((bundle / ".bundle-complete").read_text())
    marker["file_count"] = len(lines)
    marker["total_bytes"] = sum(p.stat().st_size for p in listed if p.is_file())
    (bundle / ".bundle-complete").write_text(json.dumps(marker))


def sign(bundle: Path) -> None:
    """Give the database, as it is now, its right checksum again."""
    digest = hashlib.sha256((bundle / "home-pulse.db").read_bytes()).hexdigest()
    rewrite_manifest(bundle, lambda lines: [f"{digest}  home-pulse.db", *lines[1:]])


# --------------------------------------------------------------- creating


def test_bundle_holds_the_database_uploads_checksums_and_marker(bundle, tmp_path):
    assert bundle == tmp_path / "bundle"
    names = {"home-pulse.db", *(f"uploads/{name}" for name in UPLOADS)}
    assert tree(bundle) == names | {"uploads", "manifest.sha256", ".bundle-complete"}
    conn = sqlite3.connect(bundle / "home-pulse.db")
    assert conn.execute("SELECT name FROM households").fetchone()[0] == "Kept Home"
    conn.close()
    lines = (bundle / "manifest.sha256").read_text().splitlines()
    assert lines == [f"{hashlib.sha256((bundle / name).read_bytes()).hexdigest()}  {name}"
                     for name in sorted(names)]  # fmt: skip
    marker = json.loads((bundle / ".bundle-complete").read_text())
    assert marker == {
        "created_at": marker["created_at"], "db_file": "home-pulse.db", "file_count": 3,
        "total_bytes": sum((bundle / name).stat().st_size for name in names),
    }  # fmt: skip
    assert db.parse_ts(marker["created_at"])  # UTC, the app's own time format


def test_bundle_is_private_and_leaves_nothing_else_behind(live, bundle, tmp_path):
    for path in [bundle, *bundle.rglob("*")]:
        assert mode(path) == (0o700 if path.is_dir() else 0o600), path
    assert {p.name for p in tmp_path.iterdir()} == {"var", "bundle"}


def test_the_database_copy_is_one_self_contained_file(bundle):
    """The live database is in WAL mode, and a plain copy would keep that: opening it would
    write -wal and -shm files into the bundle, and fail on a read-only disk."""
    before = tree(bundle)
    bundle.chmod(0o500)
    try:
        assert verify_backup_bundle(bundle)["ok"] is True
    finally:
        bundle.chmod(0o700)
    assert tree(bundle) == before


def test_bundle_includes_writes_still_in_the_wal_while_the_hub_runs(live, tmp_path):
    hub = db.connect(live / "home-pulse.db")
    try:
        add_household(hub, name="Just Added", subnet="198.51.100.0/24")
        hub.commit()
        assert (live / "home-pulse.db-wal").stat().st_size > 0
        made = create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    finally:
        hub.close()
    conn = sqlite3.connect(made / "home-pulse.db")
    assert {r[0] for r in conn.execute("SELECT name FROM households")} == {"Kept Home", "Just Added"}
    conn.close()


@pytest.mark.parametrize("uploads", ["missing", "empty", "empty subfolder"])
def test_a_hub_without_attachments_makes_a_database_only_bundle(live, tmp_path, uploads):
    sql(live / "home-pulse.db", "DELETE FROM attachments")
    shutil.rmtree(live / "uploads")
    if uploads != "missing":
        (live / "uploads" / ("inner" if uploads == "empty subfolder" else "")).mkdir(parents=True)
    made = create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "out" / "b")
    assert verify_backup_bundle(made)["files_verified"] == 1
    assert tree(made) == {"home-pulse.db", "manifest.sha256", ".bundle-complete"}


@pytest.mark.parametrize("target", ["real folder", "dangling"])
def test_an_uploads_folder_that_is_a_symlink_is_refused(live, tmp_path, target):
    """Review r1 #1: it used to pass for "no uploads" when the link was broken."""
    (live / "uploads").rename(tmp_path / "elsewhere")
    (live / "uploads").symlink_to(tmp_path / ("elsewhere" if target == "real folder" else "gone"))
    for listed in (True, False):
        if not listed:
            sql(live / "home-pulse.db", "DELETE FROM attachments")
        with pytest.raises(ValueError, match="symlink"):
            create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert {p.name for p in tmp_path.iterdir()} == {"var", "elsewhere"}


@pytest.mark.parametrize("link", ["file", "folder", "dangling", "nested"])
def test_a_symlink_inside_uploads_is_refused(live, tmp_path, link):
    uploads = live / "uploads"
    (uploads / "inner").mkdir()
    (tmp_path / "outside.txt").write_text("not part of the uploads")
    place = uploads / "inner" / "link" if link == "nested" else uploads / "link"
    place.symlink_to({"folder": tmp_path, "dangling": tmp_path / "gone"}.get(
        link, tmp_path / "outside.txt"))  # fmt: skip
    with pytest.raises(ValueError, match="symlink"):
        create_backup_bundle(live / "home-pulse.db", uploads, tmp_path / "bundle")
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("lost", ["one file", "whole folder"])
def test_an_attachment_without_its_file_is_never_backed_up_as_complete(live, tmp_path, monkeypatch, lost):
    snapshots = []
    real = db.backup
    monkeypatch.setattr(db, "backup", lambda *a: snapshots.append(1) or real(*a))
    if lost == "one file":
        (live / "uploads" / ("b" * 32)).unlink()
    else:
        shutil.rmtree(live / "uploads")
    with pytest.raises(ValueError, match="attachment"):
        create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert len(snapshots) == 2  # one retry, no more
    assert {p.name for p in tmp_path.iterdir()} == {"var"}


def test_an_attachment_deleted_during_the_backup_is_retried_once(live, tmp_path, monkeypatch):
    """The first database copy still lists it, its file is already gone; the second agrees."""
    real, name = db.backup, "b" * 32

    def then_delete(conn, target):
        real(conn, target)
        if (live / "uploads" / name).exists():
            sql(live / "home-pulse.db", f"DELETE FROM attachments WHERE stored_filename = '{name}'")
            (live / "uploads" / name).unlink()

    monkeypatch.setattr(db, "backup", then_delete)
    made = create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert verify_backup_bundle(made)["files_verified"] == 2
    assert {p.name for p in tmp_path.iterdir()} == {"var", "bundle"}


def test_a_file_that_vanishes_between_listing_and_copying_is_retried_once(live, tmp_path, monkeypatch):
    real, ghosts = os.walk, ["gone"]

    def walk(top, **options):
        for folder, folders, names in real(top, **options):
            yield folder, folders, [*names, *(ghosts.pop() for _ in ghosts[:1])]

    monkeypatch.setattr(os, "walk", walk)
    made = create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert ghosts == [] and verify_backup_bundle(made)["files_verified"] == 3


def test_uploads_keep_their_subfolders(live, tmp_path):
    uploads = live / "uploads"
    (uploads / "2026" / "router backups").mkdir(parents=True)
    (uploads / "2026" / "router backups" / "wan (1).cfg").write_text("cfg")
    os.mkfifo(uploads / "pipe")  # not a regular file: opening it would hang
    made = create_backup_bundle(live / "home-pulse.db", uploads, tmp_path / "bundle")
    files = {n for n in tree(made / "uploads") if (made / "uploads" / n).is_file()}
    assert files == {*UPLOADS, "2026/router backups/wan (1).cfg"}
    assert mode(made / "uploads" / "2026") == mode(made / "uploads" / "2026" / "router backups") == 0o700
    assert verify_backup_bundle(made)["files_verified"] == 4


def test_missing_database_and_existing_output_are_refused(live, tmp_path):
    with pytest.raises(FileNotFoundError):
        create_backup_bundle(live / "nope.db", live / "uploads", tmp_path / "bundle")
    for existing in (tmp_path / "folder", tmp_path / "file", tmp_path / "dangling"):
        if existing.name == "folder":
            existing.mkdir()
        elif existing.name == "file":
            existing.write_text("keep me")
        else:
            existing.symlink_to(tmp_path / "nowhere")
        with pytest.raises(FileExistsError):
            create_backup_bundle(live / "home-pulse.db", live / "uploads", existing)
    assert (tmp_path / "file").read_text() == "keep me"
    assert {p.name for p in tmp_path.iterdir()} == {"var", "folder", "file", "dangling"}


def test_a_bundle_inside_the_uploads_folder_is_refused(live):
    with pytest.raises(ValueError, match="uploads"):
        create_backup_bundle(live / "home-pulse.db", live / "uploads", live / "uploads" / "b")
    assert tree(live / "uploads") == set(UPLOADS)


@pytest.mark.parametrize("step", ["backup", "copy", "rename", "interrupt"])
def test_any_failure_cleans_up_and_leaves_no_bundle(live, tmp_path, monkeypatch, step):
    def fail(*args, **kwargs):
        raise KeyboardInterrupt if step == "interrupt" else OSError("disk full")

    owner, name = {"backup": (db, "backup"), "copy": (shutil, "copyfileobj"),
                   "rename": (os, "rename"), "interrupt": (shutil, "copyfileobj")}[step]  # fmt: skip
    monkeypatch.setattr(owner, name, fail)
    with pytest.raises((OSError, KeyboardInterrupt)):
        create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert {p.name for p in tmp_path.iterdir()} == {"var"}


def test_an_unreadable_uploads_subfolder_is_an_error_not_a_silent_gap(live, tmp_path):
    hidden = live / "uploads" / "hidden"
    hidden.mkdir()
    (hidden / "receipt").write_text("x")
    hidden.chmod(0o000)
    try:
        with pytest.raises(PermissionError):
            create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    finally:
        hidden.chmod(0o700)
    assert not (tmp_path / "bundle").exists()


def test_a_file_name_the_manifest_cannot_hold_is_an_error(live, tmp_path):
    (live / "uploads" / "two\nlines").write_text("x")
    with pytest.raises(ValueError, match="line break"):
        create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert not (tmp_path / "bundle").exists()


def test_a_database_with_broken_links_is_not_bundled(live, tmp_path):
    conn = sqlite3.connect(live / "home-pulse.db")  # foreign keys are off by default here
    conn.execute("INSERT INTO devices (household_id, name, created_at, updated_at) "
                 "VALUES (999, 'Orphan', 'x', 'x')")  # fmt: skip
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="foreign key"):
        create_backup_bundle(live / "home-pulse.db", live / "uploads", tmp_path / "bundle")
    assert {p.name for p in tmp_path.iterdir()} == {"var"}


# -------------------------------------------------------------- verifying


def test_verify_reports_what_it_checked(bundle):
    marker = json.loads((bundle / ".bundle-complete").read_text())
    assert verify_backup_bundle(bundle) == {
        "ok": True, "created_at": marker["created_at"], "files_verified": 3,
        "total_bytes": marker["total_bytes"],
    }  # fmt: skip


@pytest.mark.parametrize("name", ["home-pulse.db", f"uploads/{'b' * 32}"])
def test_one_changed_byte_is_found(bundle, name):
    with (bundle / name).open("r+b") as handle:
        handle.seek(100)
        byte = handle.read(1)
        handle.seek(100)
        handle.write(bytes([byte[0] ^ 1]))
    with pytest.raises(ValueError, match="checksum"):
        verify_backup_bundle(bundle)


def test_missing_pieces_are_found(bundle, tmp_path):
    with pytest.raises(ValueError, match="folder"):
        verify_backup_bundle(tmp_path / "nowhere")
    with pytest.raises(ValueError, match="folder"):
        verify_backup_bundle(bundle / "home-pulse.db")
    for name in (f"uploads/{'a' * 32}", "manifest.sha256", ".bundle-complete"):
        kept = (bundle / name).read_bytes()
        (bundle / name).unlink()
        with pytest.raises(ValueError, match="missing"):
            verify_backup_bundle(bundle)
        (bundle / name).write_bytes(kept)
    assert verify_backup_bundle(bundle)["ok"]


@pytest.mark.parametrize("marker", ["", "{", "[]", "null", "{}", '{"file_count": 3}', "\xff"])
def test_a_damaged_marker_is_refused(bundle, marker):
    (bundle / ".bundle-complete").write_bytes(marker.encode("latin-1"))
    with pytest.raises(ValueError, match="bundle-complete"):
        verify_backup_bundle(bundle)


def test_a_manifest_that_lost_a_line_is_refused(bundle):
    path = bundle / "manifest.sha256"
    path.write_text("".join(path.read_text().splitlines(keepends=True)[:-1]))
    with pytest.raises(ValueError, match="file count"):
        verify_backup_bundle(bundle)


@pytest.mark.parametrize(
    "path",
    ["/etc/hosts", "../outside.txt", "uploads/../../outside.txt", "./home-pulse.db", "uploads//x",
     "uploads/", "..", ".", "uploads/\x00"],
)  # fmt: skip
def test_unsafe_manifest_paths_are_refused_unread(bundle, tmp_path, path):
    """Each names a real file with its right checksum, so only the path rule can refuse it."""
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    digest = hashlib.sha256(b"private").hexdigest()
    rewrite_manifest(bundle, lambda lines: [*lines, f"{digest}  {path}"])
    with pytest.raises(ValueError, match="unsafe path"):
        verify_backup_bundle(bundle)


@pytest.mark.parametrize("linked", ["file", "folder", "database"])
def test_symlinks_in_a_bundle_are_refused(bundle, tmp_path, linked):
    """The link leads to identical bytes, so the checksum alone would pass."""
    target = {"file": f"uploads/{'a' * 32}", "folder": "uploads", "database": "home-pulse.db"}[linked]
    moved = tmp_path / "moved"
    (bundle / target).rename(moved)
    (bundle / target).symlink_to(moved)
    with pytest.raises(ValueError, match="symlink"):
        verify_backup_bundle(bundle)


@pytest.mark.parametrize("line", ["", "nonsense", "abc  uploads/x", f"{'g' * 64}  uploads/x",
                                  f"{'0' * 64} uploads/x"])  # fmt: skip
def test_malformed_manifest_lines_are_refused(bundle, line):
    rewrite_manifest(bundle, lambda lines: [*lines, line])
    with pytest.raises(ValueError, match="manifest"):
        verify_backup_bundle(bundle)


def test_a_repeated_path_cannot_stand_in_for_a_missing_one(bundle):
    rewrite_manifest(bundle, lambda lines: [lines[0], lines[0], lines[1]])
    with pytest.raises(ValueError, match="twice"):
        verify_backup_bundle(bundle)


def test_a_listed_folder_is_not_a_file(bundle):
    rewrite_manifest(bundle, lambda lines: [*lines, f"{'0' * 64}  uploads"])
    with pytest.raises(ValueError, match="regular file"):
        verify_backup_bundle(bundle)


def test_the_database_must_be_listed(bundle):
    rewrite_manifest(bundle, lambda lines: [x for x in lines if "home-pulse.db" not in x])
    with pytest.raises(ValueError, match="home-pulse.db"):
        verify_backup_bundle(bundle)


@pytest.mark.parametrize("damage", ["not-a-database", "broken-links"])
def test_right_checksums_do_not_excuse_a_bad_database(bundle, damage):
    path = bundle / "home-pulse.db"
    if damage == "not-a-database":
        path.write_bytes(b"x" * 8192)
    else:
        conn = sqlite3.connect(path)
        conn.execute("INSERT INTO devices (household_id, name, created_at, updated_at) "
                     "VALUES (999, 'Orphan', 'x', 'x')")  # fmt: skip
        conn.commit()
        conn.close()
    sign(bundle)
    with pytest.raises(ValueError, match="home-pulse.db"):
        verify_backup_bundle(bundle)


def test_verify_wants_every_attachment_the_database_lists(bundle):
    """Checksums, count and size all agree; only the database knows a file is missing."""
    (bundle / "uploads" / ("b" * 32)).unlink()
    rewrite_manifest(bundle, lambda lines: lines[:-1])
    with pytest.raises(ValueError, match="attachment"):
        verify_backup_bundle(bundle)


def test_a_sound_database_of_something_else_is_not_a_backup(bundle):
    (bundle / "home-pulse.db").unlink()
    sql(bundle / "home-pulse.db", "CREATE TABLE other (id INTEGER)")
    sign(bundle)
    with pytest.raises(ValueError, match="home-pulse.db"):
        verify_backup_bundle(bundle)


@pytest.mark.parametrize("stray", [
    "home-pulse.db-wal", "home-pulse.db-shm", "home-pulse.db-journal", ".DS_Store", "uploads/extra",
    "extra/", "uploads/extra/", "link@", "uploads/link@", "pipe|",
])  # fmt: skip
def test_anything_the_manifest_does_not_list_is_refused_before_the_database_opens(
    bundle, monkeypatch, stray
):
    """Review r1 #4: SQLite would quietly replay a planted -wal file over a good database."""
    path = bundle / stray.rstrip("/@|")
    if stray.endswith("/"):
        path.mkdir()
    elif stray.endswith("@"):
        path.symlink_to("nowhere")
    elif stray.endswith("|"):
        os.mkfifo(path)
    else:
        path.write_bytes(b"planted")

    def opened(*args, **kwargs):
        raise AssertionError("the database must not be opened")

    monkeypatch.setattr(db, "connect", opened)
    with pytest.raises(ValueError, match="symlink" if stray.endswith("@") else "unexpected"):
        verify_backup_bundle(bundle)


def test_a_manifest_cannot_vouch_for_a_sqlite_side_file(bundle):
    (bundle / "home-pulse.db-wal").write_bytes(b"planted")
    digest = hashlib.sha256(b"planted").hexdigest()
    rewrite_manifest(bundle, lambda lines: [*lines, f"{digest}  home-pulse.db-wal"])
    with pytest.raises(ValueError, match="unexpected"):
        verify_backup_bundle(bundle)


def test_checksums_are_streamed_not_loaded_whole():
    source = Path(backup_bundle.__file__).read_text()
    assert "file_digest" in source and "read_bytes()).hexdigest" not in source


def test_a_bundle_restores_to_a_working_hub(bundle, tmp_path):
    """The README's restore steps, end to end: copy two things into a new data folder."""
    restored = tmp_path / "restored"
    restored.mkdir()
    shutil.copy(bundle / "home-pulse.db", restored)
    shutil.copytree(bundle / "uploads", restored / "uploads")
    conn = db.open_db(restored / "home-pulse.db")
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"  # as the hub expects
    assert conn.execute("SELECT name FROM households").fetchone()[0] == "Kept Home"
    conn.close()
    assert (restored / "uploads" / ("a" * 32)).read_bytes() == UPLOADS["a" * 32]


# ------------------------------------------------ scripts/studio-backup-pull.sh

SCRIPT = Path(__file__).parent.parent / "scripts" / "studio-backup-pull.sh"
SHELLS = [shell for shell in ("/bin/sh", "/bin/dash") if Path(shell).exists()]
needs_rsync = pytest.mark.skipif(not shutil.which("rsync"), reason="rsync is not installed")

# Stands in for ssh: drops the options, notes the host, runs the command in the "mini" home.
FAKE_SSH = """#!/bin/sh
while [ $# -gt 0 ]; do case $1 in -o) shift 2 ;; -*) shift ;; *) break ;; esac; done
echo "$1" >>"$FAKE_LOG"
shift
case ${FAKE_SSH:-} in
    down) exit 255 ;;
    hang) case $* in rm*) ;; *) sleep 30 ;; esac ;;
esac
cd "$FAKE_MINI" && HOME=$FAKE_MINI && export HOME && exec sh -c "$*"
"""
# Runs the real rsync, then damages what arrived.
DAMAGING_RSYNC = """#!/bin/sh
{rsync} "$@" || exit
for last; do :; done
printf x >>"$last/home-pulse.db"
"""
FAKE_DATE = """#!/bin/sh
case $* in *_*) echo "$FAKE_STAMP" ;; *) exec /bin/date "$@" ;; esac
"""


def program(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


class Studio:
    """Two pretend machines in one temporary folder: a mini with live data, and a Studio."""

    def __init__(self, tmp_path: Path, live: Path) -> None:
        self.tools, self.log = tmp_path / "tools", tmp_path / "hosts.log"
        self.mini, self.home = tmp_path / "mini", tmp_path / "studio"
        self.data = self.mini / "home-pulse" / "var"
        self.data.parent.mkdir(parents=True)
        live.rename(self.data)
        app = self.home / "app"
        self.script = app / "scripts" / SCRIPT.name
        self.script.parent.mkdir(parents=True)
        shutil.copy(SCRIPT, self.script)
        self.calls = tmp_path / "calls.log"
        for folder in (self.data.parent, app):
            program(folder / ".venv" / "bin" / "home-pulse",
                    f'#!/bin/sh\necho "$1" >>"{self.calls}"\n'
                    f'exec "{sys.executable}" -m home_pulse.cli "$@"\n')  # fmt: skip
        program(self.tools / "ssh", FAKE_SSH)
        self.root = self.home / "home-pulse-offmini-backups"

    def command(self, shell="/bin/sh", **env) -> dict:
        path = f"{self.tools}:/usr/bin:/bin"
        return {"args": [shell, str(self.script)], "text": True, "env": {
            "HOME": str(self.home), "PATH": path, "FAKE_LOG": str(self.log),
            "FAKE_MINI": str(self.mini), **env}}  # fmt: skip

    def pull(self, shell="/bin/sh", **env) -> subprocess.CompletedProcess:
        return subprocess.run(**self.command(shell, **env), capture_output=True, timeout=60)

    def status(self) -> dict:
        return json.loads((self.root / "status.json").read_text())

    def kept(self) -> set[str]:
        return {p.name for p in self.root.iterdir()} - {"status.json"}

    def add_old(self, name: str, days: float, *, complete=True) -> Path:
        folder = self.root / name
        folder.mkdir(parents=True)
        if complete:
            (folder / ".bundle-complete").write_text("{}")
        return age(folder, days)

    def add_real(self, name: str, days: float) -> Path:
        """An older backup that verifies."""
        return age(create_backup_bundle(self.data / "home-pulse.db", self.data / "uploads",
                                        self.root / name), days)  # fmt: skip


def age(folder: Path, days: float) -> Path:
    stamp = time.time() - days * 86400
    os.utime(folder, (stamp, stamp))
    return folder


@pytest.fixture
def studio(tmp_path, live) -> Studio:
    return Studio(tmp_path, live)


ERROR = {"status": "error", "verified_at": None, "bundle": None, "files": 0}


def test_script_is_portable_shell_and_executable():
    assert SCRIPT.read_text().startswith("#!/bin/sh\n") and os.access(SCRIPT, os.X_OK)
    for shell in SHELLS:
        assert subprocess.run([shell, "-n", str(SCRIPT)]).returncode == 0


@needs_rsync
@pytest.mark.parametrize("shell", SHELLS)
def test_pull_brings_home_a_verified_private_bundle(studio, shell):
    done = studio.pull(shell)
    assert done.returncode == 0, done.stderr
    (name,) = studio.kept()  # no .partial folder left
    assert time.strptime(name, "%Y-%m-%d_%H%M%S")
    bundle = studio.root / name
    assert verify_backup_bundle(bundle)["files_verified"] == 3
    checked = subprocess.run(["shasum", "-a", "256", "-c", "manifest.sha256"], cwd=bundle,
                             capture_output=True) if shutil.which("shasum") else None  # fmt: skip
    assert checked is None or checked.returncode == 0  # readable without Home Pulse, too
    status = studio.status()
    assert status == {"status": "ok", "verified_at": status["verified_at"], "bundle": name, "files": 3}
    assert db.parse_ts(status["verified_at"])
    assert mode(studio.root) == mode(bundle) == 0o700
    assert mode(studio.root / "status.json") == 0o600
    assert list((studio.data / "bundle-outbox").iterdir()) == []  # nothing left on the mini
    assert set(studio.log.read_text().split()) == {"macmini"}
    assert verify_backup_bundle(bundle)["ok"]


@needs_rsync
def test_settings_come_from_the_environment(studio, tmp_path):
    (studio.mini / "home-pulse").rename(studio.mini / "hp")
    done = studio.pull(REMOTE_HOST="home@mini.example", REMOTE_APP_DIR="hp",
                       REMOTE_DATA_DIR=str(studio.mini / "hp" / "var"),
                       LOCAL_BACKUP_ROOT=str(tmp_path / "my backups"),
                       STATUS_FILE=str(tmp_path / "pull status.json"))  # fmt: skip
    assert done.returncode == 0, done.stderr
    status = json.loads((tmp_path / "pull status.json").read_text())
    assert (tmp_path / "my backups" / status["bundle"] / "home-pulse.db").is_file()
    assert set(studio.log.read_text().split()) == {"home@mini.example"}


@needs_rsync
@pytest.mark.parametrize("failure", ["unreachable", "no database", "damaged on the way"])
def test_a_failed_pull_says_so_and_keeps_every_old_backup(studio, failure):
    studio.add_old("2026-01-01_030000", 300)
    env = {}
    if failure == "unreachable":
        env["FAKE_SSH"] = "down"
    elif failure == "no database":
        (studio.data / "home-pulse.db").unlink()
    else:
        program(studio.tools / "rsync", DAMAGING_RSYNC.format(rsync=shutil.which("rsync")))
    done = studio.pull(**env)
    assert done.returncode != 0 and "backup pull failed" in done.stderr
    assert studio.status() == ERROR
    assert studio.kept() == {"2026-01-01_030000"}  # not pruned: nothing newer was verified
    outbox = studio.data / "bundle-outbox"
    assert not outbox.exists() or list(outbox.iterdir()) == []


@needs_rsync
def test_prune_removes_only_old_finished_bundles(studio):
    studio.add_old("2026-01-01_030000", 17)
    studio.add_old("2026-01-02_030000", 16)
    studio.add_old("2026-01-03_030000", 13)
    studio.add_old("2026-01-04_030000", 12)
    studio.add_old("2025-01-03_030000", 300, complete=False)  # not a bundle of ours
    studio.add_old("my-notes", 300)
    studio.add_old(".2026-01-04_030000-99.partial", 3, complete=False)  # a run that was cut off
    elsewhere = studio.add_old("../elsewhere", 300)
    (studio.root / "2025-01-05_030000").symlink_to(elsewhere)
    assert studio.pull().returncode == 0
    new = studio.status()["bundle"]
    assert studio.kept() == {new, "2026-01-03_030000", "2026-01-04_030000", "2025-01-03_030000",
                             "my-notes", "2025-01-05_030000"}  # fmt: skip
    assert (elsewhere / ".bundle-complete").exists()


@needs_rsync
def test_the_newest_three_backups_stay_however_old_they_are(studio):
    """After a long outage the first new backup may be of a hub that was reset in between."""
    for day in range(1, 6):
        studio.add_old(f"2026-01-0{day}_030000", 200 - day)
    studio.add_old("2026-01-06_030000", 100, complete=False)  # does not count as one of the three
    assert studio.pull(KEEP_DAYS="1").returncode == 0
    new = studio.status()["bundle"]
    assert studio.kept() == {new, "2026-01-04_030000", "2026-01-05_030000", "2026-01-06_030000"}


@needs_rsync
def test_the_first_of_the_month_checks_the_newest_and_oldest_kept_backups_first(studio):
    program(studio.tools / "date", FAKE_DATE)
    studio.add_old("2026-10-01_030000", 60)  # would not verify, but it is on its way out
    for name, days in (("2026-11-20_030000", 11), ("2026-11-25_030000", 6), ("2026-11-30_030000", 1)):
        studio.add_real(name, days)
    done = studio.pull(FAKE_STAMP="2026-12-01_033000")
    assert done.returncode == 0, done.stderr
    assert studio.calls.read_text().split() == ["backup-bundle"] + ["verify-backup"] * 3
    assert studio.kept() == {"2026-11-20_030000", "2026-11-25_030000", "2026-11-30_030000",
                             "2026-12-01_033000"}  # fmt: skip


@needs_rsync
@pytest.mark.parametrize(("stamp", "checks"), [("2026-12-01_033000", 2), ("2026-12-11_013000", 1)])
def test_a_single_backup_is_checked_again_only_on_the_first(studio, stamp, checks):
    program(studio.tools / "date", FAKE_DATE)
    assert studio.pull(FAKE_STAMP=stamp).returncode == 0
    assert studio.calls.read_text().split() == ["backup-bundle"] + ["verify-backup"] * checks
    assert studio.status()["bundle"] == stamp


@needs_rsync
def test_a_failed_monthly_check_removes_nothing(studio):
    """Review r1 #6: it used to run after the pruning, then claim nothing had been touched."""
    program(studio.tools / "date", FAKE_DATE)
    studio.add_old("2026-10-01_030000", 60)
    for name, days in (("2026-11-20_030000", 11), ("2026-11-25_030000", 6), ("2026-11-30_030000", 1)):
        studio.add_real(name, days)
    with (studio.root / "2026-11-20_030000" / "uploads" / ("a" * 32)).open("ab") as handle:
        handle.write(b"rot")
    age(studio.root / "2026-11-20_030000", 11)
    before = studio.kept()
    done = studio.pull(FAKE_STAMP="2026-12-01_033000")
    assert done.returncode != 0 and "checksum mismatch" in done.stderr
    assert "earlier backups were left as they are" in done.stderr
    assert studio.status() == ERROR and studio.kept() == before | {"2026-12-01_033000"}


@needs_rsync
def test_a_failure_while_pruning_does_not_claim_nothing_was_touched(studio):
    for day in range(1, 5):
        studio.add_old(f"2026-01-0{day}_030000", 200 - day)
    stuck = studio.root / "2026-01-02_030000"
    stuck.chmod(0o500)  # its contents cannot be removed
    try:
        done = studio.pull()
    finally:
        stuck.chmod(0o700)
    assert done.returncode != 0 and studio.status() == ERROR
    assert "left as they are" not in done.stderr and "new backup is in place" in done.stderr


@needs_rsync
def test_old_leftovers_on_the_mini_are_cleared_at_the_next_run(studio):
    """Review r1 #5: a cut connection can stop the clean-up at the end of a run."""
    outbox = studio.data / "bundle-outbox"
    for name, days in (("2026-12-01_030000-123", 2), ("2026-12-02_030000-9", 1.1),
                       ("2026-12-20_030000-77", 0.5), ("2026-12-01_030000-12x", 9),
                       ("2026-12-01_030000", 9), ("my-notes", 9)):  # fmt: skip
        (outbox / name / "bundle").mkdir(parents=True)
        age(outbox / name, days)
    outside = studio.mini / "outside"
    outside.mkdir()
    (outbox / "2026-12-03_030000-5").symlink_to(age(outside, 9))
    assert studio.pull().returncode == 0
    assert {p.name for p in outbox.iterdir()} == {
        "2026-12-20_030000-77",  # perhaps still running
        "2026-12-01_030000-12x", "2026-12-01_030000", "my-notes", "2026-12-03_030000-5",  # not ours
    }  # fmt: skip
    assert outside.is_dir()


@needs_rsync
def test_a_taken_folder_name_is_an_error_not_a_bundle_inside_a_bundle(studio):
    program(studio.tools / "date", FAKE_DATE)
    assert studio.pull(FAKE_STAMP="2026-12-11_013000").returncode == 0
    before = tree(studio.root / "2026-12-11_013000")
    assert studio.pull(FAKE_STAMP="2026-12-11_013000").returncode != 0
    assert studio.status() == ERROR
    assert tree(studio.root / "2026-12-11_013000") == before


@pytest.mark.parametrize("bad", [
    {"REMOTE_HOST": "-oProxyCommand=touch pwned"}, {"REMOTE_HOST": "mini; touch pwned"},
    {"REMOTE_APP_DIR": "app'; touch pwned; '"}, {"REMOTE_DATA_DIR": "$(touch pwned)"},
    {"REMOTE_DATA_DIR": "~/home-pulse/var"}, {"KEEP_DAYS": "0"}, {"KEEP_DAYS": "two"},
])  # fmt: skip
def test_bad_settings_are_refused_before_any_connection(studio, bad):
    done = studio.pull(**bad)
    assert done.returncode == 2 and next(iter(bad)) in done.stderr
    assert studio.status() == ERROR
    assert not studio.log.exists() and not list(studio.home.parent.rglob("pwned"))


@pytest.mark.parametrize("shell", SHELLS)
def test_a_stopped_pull_records_an_error_and_cleans_up(studio, shell):
    running = subprocess.Popen(**studio.command(shell, FAKE_SSH="hang"), start_new_session=True,
                               stderr=subprocess.DEVNULL)  # fmt: skip
    deadline = time.monotonic() + 10
    while not studio.log.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    os.killpg(running.pid, signal.SIGTERM)
    assert running.wait(10) != 0
    assert studio.status() == ERROR and studio.kept() == set()
