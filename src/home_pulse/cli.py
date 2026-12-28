"""Command line: run the hub, run a site probe, sync firmware news, check the install, back up
the database, make and verify off-machine backup bundles."""

from __future__ import annotations

import argparse
import ipaddress
import os
import shutil
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, db


def _settings(args: argparse.Namespace, **options):
    from .app import Settings

    return Settings(data_dir=Path(args.data_dir), mode=args.mode, **options)


def _admin_logins(args: argparse.Namespace) -> tuple[str, ...]:
    """The --admin-login flags, else $HOME_PULSE_ADMIN_LOGINS (comma-separated). Flags win."""
    from .app import normalize_logins

    if args.admin_login is not None:
        return normalize_logins(args.admin_login)
    return normalize_logins(os.environ.get("HOME_PULSE_ADMIN_LOGINS", ""))


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cmd_run(args: argparse.Namespace) -> int:
    import uvicorn

    from . import demo
    from .app import create_app
    from .device_deduce import model_label
    from .firmware_sync import is_private_host, validate_llm_base_url

    llm_url = None
    if args.llm_url:
        try:
            llm_url = validate_llm_base_url(args.llm_url)
        except ValueError as error:  # the message never repeats the address (it may hold a key)
            print(f"error: --llm-url (or HOME_PULSE_LLM_URL) {error}. Give the base address of "
                  "an OpenAI-compatible server, for example http://127.0.0.1:8000/v1.",
                  file=sys.stderr)  # fmt: skip
            return 2
    # A read-only process only shows, so admin logins mean nothing to it (#4 P3-1): a list
    # left in the shell must not stop the family viewer from listening on a Tailscale address.
    settings = _settings(args, read_only=args.read_only,
                         admin_logins=() if args.read_only else _admin_logins(args),
                         llm_url=llm_url, llm_model=args.llm_model,
                         llm_key_env=args.llm_key_env)  # fmt: skip
    if settings.admin_logins and not _is_loopback(args.host):
        print(
            "error: --admin-login (or HOME_PULSE_ADMIN_LOGINS) needs --host 127.0.0.1 or ::1. "
            "The Tailscale-User-Login header can only be trusted when Home Pulse listens on "
            "this machine alone, behind `tailscale serve`, which sets that header itself. On "
            f"{args.host}, any device that can reach Home Pulse could send that header and act "
            "as an admin.",
            file=sys.stderr,
        )
        return 2
    if settings.read_only:
        try:  # shares an existing database; never creates, resets or upgrades one
            db.check_read_only_ready(settings.db_path)
        except RuntimeError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        if settings.demo:
            print("Demo mode, read-only: showing the running demo's synthetic data.")
    else:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if settings.demo and not settings.read_only:
        demo.reset_files(settings.db_path, settings.uploads_dir)
        conn = db.open_db(settings.db_path)
        demo.seed(conn, settings.uploads_dir, db.utcnow())
        conn.commit()
        conn.close()
        print("Demo mode: synthetic two-home data only. Nothing here is real.")
    if not _is_loopback(args.host):
        print(
            f"Note: listening on {args.host}. Anyone who can reach that address can open "
            "Home Pulse (there is no login). Use a Tailscale or LAN address only; never "
            "expose it to the internet.",
            file=sys.stderr,
        )
    access = ", read-only" if settings.read_only else ""
    print(f"Home Pulse {__version__} ({settings.mode}{access}) on http://{args.host}:{args.port}")
    if settings.admin_logins and not settings.read_only:
        count = len(settings.admin_logins)
        print(f"{count} admin login{'s' if count != 1 else ''}; everyone else gets the read-only "
              "view, including local tools such as firmware-sync at 127.0.0.1.")  # fmt: skip
    if llm_url and not settings.read_only:
        print(f"Device identification: {model_label(settings.llm_model)} "
              f"({settings.llm_model}) on the configured local model server; API key from "
              f"${settings.llm_key_env} if set. AI settings in the app can switch to another "
              "server.")  # fmt: skip
        host = urlsplit(llm_url).hostname or ""
        if urlsplit(llm_url).scheme == "http" and not is_private_host(host):
            print("Note: --llm-url is plain http to a public address, so device clues and the "
                  "API key would cross the internet unencrypted. Use https or a Tailscale "
                  "address.", file=sys.stderr)  # fmt: skip
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    from .probe import run_probe

    token = os.environ.get(args.token_env, "").strip()
    if not token:
        print(
            f"error: environment variable {args.token_env} is empty. Create a token on the "
            "Households page and export it first.",
            file=sys.stderr,
        )
        return 2
    arp_file = args.arp_file or os.environ.get("HOME_PULSE_ARP_FILE", "").strip() or None
    adguard_url = args.adguard_url or os.environ.get("HOME_PULSE_ADGUARD_URL", "").strip() or None
    adguard_user = (args.adguard_user or os.environ.get("HOME_PULSE_ADGUARD_USER", "").strip()
                    or None)  # fmt: skip
    adguard_pass = os.environ.get(args.adguard_pass_env, "") or None  # never printed, never sent
    if adguard_url and adguard_user and not adguard_pass:
        print(f"note: environment variable {args.adguard_pass_env} is empty, so AdGuard Home is "
              "asked without a login.", file=sys.stderr)  # fmt: skip
    return run_probe(args.hub, token, once=args.once, interval=max(10, args.interval),
                     use_arp=not args.no_arp, arp_file=arp_file, use_sweep=not args.no_sweep,
                     sweep_interval=max(60, args.sweep_interval), adguard_url=adguard_url,
                     adguard_user=adguard_user, adguard_pass=adguard_pass,
                     adguard_interval=max(60, args.adguard_interval))  # fmt: skip


def cmd_firmware_sync(args: argparse.Namespace) -> int:
    from . import firmware_sync

    try:
        hub = firmware_sync.validate_hub_url(args.hub)
        llm_url = firmware_sync.validate_llm_base_url(args.llm_url)
    except ValueError as error:
        print(f"error: --hub and --llm-url must be http:// or https:// addresses ({error})",
              file=sys.stderr)  # fmt: skip
        return 2
    api_key = os.environ.get(args.llm_key_env, "").strip() or None  # never printed
    host = (urlsplit(llm_url).hostname or "").lower()
    unencrypted = llm_url.startswith("http://") and not firmware_sync.is_private_host(host)
    if unencrypted and not args.no_llm:
        print("note: the model server address is plain http and not on this machine or a "
              "private network; page text (and the API key, if set) travel unencrypted.",
              file=sys.stderr)  # fmt: skip
    try:
        counts = firmware_sync.run_firmware_sync(
            hub=hub, llm_url=llm_url, llm_model=args.llm_model, api_key=api_key,
            device_id=args.device_id, dry_run=args.dry_run, use_llm=not args.no_llm,
        )  # fmt: skip
    except firmware_sync.FirmwareSyncError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 1 if counts["errors"] else 0


def cmd_doctor(args: argparse.Namespace) -> int:
    settings = _settings(args)
    failures = 0

    def report(ok: bool | None, label: str, detail: str) -> None:
        nonlocal failures
        failures += ok is False
        print(f"[{'ok' if ok else 'FAIL' if ok is False else 'note'}] {label}: {detail}")

    version = sys.version_info
    report(version >= (3, 12), "Python", f"{version.major}.{version.minor}.{version.micro}")
    report(None, "Config", f"mode={settings.mode} data_dir={settings.data_dir.resolve()}")
    if not settings.data_dir.is_dir():
        report(None, "Data folder", "not created yet (start the server once)")
    else:
        report(os.access(settings.data_dir, os.W_OK), "Data folder", "writable check")
    if not settings.db_path.is_file():
        report(None, "Database", f"{settings.db_path} not created yet")
    else:
        conn = db.connect(settings.db_path)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            report(integrity == "ok", "Database integrity", integrity)
            broken = conn.execute("PRAGMA foreign_key_check").fetchall()
            report(not broken, "Database links", f"{len(broken)} broken foreign keys")
            schema = conn.execute("PRAGMA user_version").fetchone()[0]
            report(schema == len(db.MIGRATIONS), "Schema version",
                   f"v{schema} (this build expects v{len(db.MIGRATIONS)})")  # fmt: skip
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            report(mode == "wal", "Journal mode", mode)
            if schema == len(db.MIGRATIONS):
                names = [row[0] for row in conn.execute("SELECT stored_filename FROM attachments")]
                missing = sum(not (settings.uploads_dir / name).is_file() for name in names)
                report(missing == 0, "Attachments", f"{len(names)} recorded, {missing} missing")
        except sqlite3.Error as error:
            report(False, "Database", str(error))
        finally:
            conn.close()
    if settings.uploads_dir.is_dir():
        report(os.access(settings.uploads_dir, os.W_OK), "Uploads folder",
               str(settings.uploads_dir))  # fmt: skip
    else:
        report(None, "Uploads folder", "not created yet (made on first upload)")
    for tool in ("ping", "arp"):
        report(None, f"Probe tool {tool}", shutil.which(tool) or "not found on PATH")
    print("Doctor found problems." if failures else "Doctor found no problems.")
    return 1 if failures else 0


def cmd_backup(args: argparse.Namespace) -> int:
    settings = _settings(args)
    output = Path(args.output)
    if not settings.db_path.is_file():
        print(f"error: no database at {settings.db_path}", file=sys.stderr)
        return 2
    if output.exists():
        print(f"error: {output} already exists; choose a new file name", file=sys.stderr)
        return 2
    output.parent.mkdir(parents=True, exist_ok=True)
    conn = db.connect(settings.db_path)
    try:
        db.backup(conn, output)
    finally:
        conn.close()
    output.chmod(0o600)
    check = sqlite3.connect(output)
    try:
        integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        check.close()
    if integrity != "ok":
        print(f"error: backup failed its integrity check: {integrity}", file=sys.stderr)
        return 1
    print(f"Backup written to {output} (integrity ok).")
    print(f"Attachments are separate files: also copy {settings.uploads_dir}.")
    return 0


def cmd_backup_bundle(args: argparse.Namespace) -> int:
    from .backup_bundle import create_backup_bundle, verify_backup_bundle

    settings = _settings(args)
    try:
        bundle = create_backup_bundle(settings.db_path, settings.uploads_dir,
                                      Path(args.output_dir))  # fmt: skip
        summary = verify_backup_bundle(bundle)
    except (FileNotFoundError, FileExistsError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (ValueError, OSError, sqlite3.Error) as error:
        print(f"error: backup bundle failed: {error}", file=sys.stderr)
        return 1
    print(f"Backup bundle written to {bundle} ({summary['files_verified']} files, "
          f"{summary['total_bytes']} bytes, checksums and database ok).")  # fmt: skip
    return 0


def cmd_verify_backup(args: argparse.Namespace) -> int:
    from .backup_bundle import verify_backup_bundle

    try:
        summary = verify_backup_bundle(Path(args.bundle))
    except ValueError as error:
        print(f"error: backup bundle is not good: {error}", file=sys.stderr)
        return 1
    print(f"Backup bundle ok: {summary['files_verified']} files verified, "
          f"{summary['total_bytes']} bytes, made {summary['created_at']}.")  # fmt: skip
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="home-pulse", description=__doc__)
    parser.add_argument("--version", action="version", version=f"home-pulse {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def data_options(sub: argparse.ArgumentParser, default_mode: str = "live") -> None:
        sub.add_argument("--mode", choices=("demo", "live"), default=default_mode)
        sub.add_argument("--data-dir", default="var", help="folder for the database and uploads")

    run = commands.add_parser("run", help="start the hub web app")
    data_options(run)
    run.add_argument("--host", default="127.0.0.1",
                     help="address to listen on (default: this machine only)")  # fmt: skip
    run.add_argument("--port", type=int, default=8790)
    run.add_argument("--read-only", action="store_true",
                     help="only show: refuse every change, the probe API, file downloads and "
                          "debug snapshots. For a family viewer next to the main hub, sharing "
                          "its database (e.g. --port 8791 behind tailscale serve)")  # fmt: skip
    run.add_argument("--admin-login", action="append", metavar="EMAIL",
                     help="Tailscale login that may change things (repeat for more); everyone "
                          "else gets the read-only view. Needs --host 127.0.0.1 or ::1 behind "
                          "tailscale serve (default: $HOME_PULSE_ADMIN_LOGINS, "
                          "comma-separated)")  # fmt: skip
    run.add_argument("--llm-url", default=os.environ.get("HOME_PULSE_LLM_URL", "").strip() or None,
                     help="OpenAI-compatible base URL of a local model that identifies unknown "
                          "devices, e.g. http://127.0.0.1:8000/v1 (default: "
                          "$HOME_PULSE_LLM_URL; when unset, only the built-in guess)")
    run.add_argument("--llm-model", default=os.environ.get("HOME_PULSE_LLM_MODEL", "").strip()
                     or "gemma-4-12B-it-oQ4e-mtp",
                     help="model name (default: $HOME_PULSE_LLM_MODEL or "
                          "gemma-4-12B-it-oQ4e-mtp)")  # fmt: skip
    run.add_argument("--llm-key-env", default=os.environ.get("HOME_PULSE_LLM_KEY_ENV", "").strip()
                     or "HOME_PULSE_LLM_KEY",
                     help="environment variable holding the model server's API key, if it "
                          "needs one (default: $HOME_PULSE_LLM_KEY_ENV or HOME_PULSE_LLM_KEY; "
                          "OMLX_API_KEY is tried when that is unset)")  # fmt: skip
    run.set_defaults(handler=cmd_run)

    probe = commands.add_parser("probe", help="run the site probe inside a household LAN")
    probe.add_argument("--hub", required=True, help="hub address, e.g. http://studio:8790")
    probe.add_argument("--token-env", default="HOME_PULSE_TOKEN",
                       help="environment variable that holds the probe token")  # fmt: skip
    probe.add_argument("--once", action="store_true", help="run one cycle and exit")
    probe.add_argument("--interval", type=int, default=60, help="seconds between cycles")
    probe.add_argument("--no-arp", action="store_true", help="skip LAN neighbour discovery")
    probe.add_argument("--arp-file", metavar="PATH",
                       help="read neighbours from this file (output of `arp -an`) instead of "
                            "running arp; for macOS when Local Network privacy hides the ARP "
                            "table (default: $HOME_PULSE_ARP_FILE)")  # fmt: skip
    probe.add_argument("--no-sweep", action="store_true",
                       help="skip the gentle UDP sweep that wakes quiet devices before the "
                            "ARP table is read")  # fmt: skip
    probe.add_argument("--sweep-interval", type=int, default=300,
                       help="seconds between LAN sweeps (default 300, at least 60)")  # fmt: skip
    probe.add_argument("--adguard-url", metavar="URL",
                       help="send a 24-hour DNS summary from the AdGuard Home on this same "
                            "machine, e.g. http://127.0.0.1:3000; any other machine is refused "
                            "(default: $HOME_PULSE_ADGUARD_URL, or off)")  # fmt: skip
    probe.add_argument("--adguard-user", metavar="NAME",
                       help="AdGuard Home user name, if it asks for a login (default: "
                            "$HOME_PULSE_ADGUARD_USER)")  # fmt: skip
    probe.add_argument("--adguard-pass-env", metavar="NAME", default="HOME_PULSE_ADGUARD_PASS",
                       help="environment variable that holds the AdGuard Home password; it is "
                            "never printed and never sent to the hub")  # fmt: skip
    probe.add_argument("--adguard-interval", type=int, default=300,
                       help="seconds between DNS summaries (default 300, at least 60)")  # fmt: skip
    probe.set_defaults(handler=cmd_probe)

    sync = commands.add_parser(
        "firmware-sync",
        help="check tracked devices against endoflife.date and official vendor pages",
        description="For each tracked device on the hub: ask endoflife.date when it has a "
        "product name, otherwise read its official vendor release page with a local "
        "OpenAI-compatible model. A version counts only if it appears on the page itself.",
    )  # fmt: skip
    sync.add_argument("--hub", default="http://127.0.0.1:8790",
                      help="hub address (default: this machine)")  # fmt: skip
    sync.add_argument("--llm-url", default=os.environ.get("HOME_PULSE_LLM_URL", "").strip()
                      or "http://127.0.0.1:8000/v1",
                      help="OpenAI-compatible base URL (default: $HOME_PULSE_LLM_URL or local "
                           "oMLX at http://127.0.0.1:8000/v1)")  # fmt: skip
    sync.add_argument("--llm-model", default=os.environ.get("HOME_PULSE_LLM_MODEL", "").strip()
                      or "local-main",
                      help="model name (default: $HOME_PULSE_LLM_MODEL or local-main)")  # fmt: skip
    sync.add_argument("--llm-key-env", default="OMLX_API_KEY",
                      help="environment variable that holds the model server's API key, if "
                           "it needs one (default: OMLX_API_KEY)")  # fmt: skip
    sync.add_argument("--device-id", type=int, help="check only this device")
    sync.add_argument("--dry-run", action="store_true",
                      help="read pages and ask the model, but save nothing")  # fmt: skip
    sync.add_argument("--no-llm", action="store_true",
                      help="only use endoflife.date; do not read vendor pages")  # fmt: skip
    sync.set_defaults(handler=cmd_firmware_sync)

    doctor = commands.add_parser("doctor", help="check Python, database, uploads and config")
    data_options(doctor)
    doctor.set_defaults(handler=cmd_doctor)

    backup = commands.add_parser("backup", help="write a safe copy of the database")
    data_options(backup)
    backup.add_argument("--output", required=True, help="new file to write the copy to")
    backup.set_defaults(handler=cmd_backup)

    bundle = commands.add_parser(
        "backup-bundle", help="write the database and uploads to one checksummed folder")
    data_options(bundle)
    bundle.add_argument("--output-dir", required=True, help="new folder to write the bundle to")
    bundle.set_defaults(handler=cmd_backup_bundle)

    verify = commands.add_parser(
        "verify-backup", help="check a backup bundle: checksums, completeness, database")
    verify.add_argument("--bundle", required=True, help="the bundle folder (it is only read)")
    verify.set_defaults(handler=cmd_verify_backup)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
