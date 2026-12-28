from __future__ import annotations

import sqlite3

import pytest

from home_pulse import cli, db

from .conftest import add_household


def test_run_defaults_bind_to_this_machine_only():
    args = cli.build_parser().parse_args(["run"])
    assert (args.host, args.port, args.mode, args.data_dir) == ("127.0.0.1", 8790, "live", "var")
    assert cli._is_loopback("127.0.0.1") and cli._is_loopback("localhost") and cli._is_loopback("::1")
    assert not cli._is_loopback("0.0.0.0") and not cli._is_loopback("100.64.0.1")  # noqa: S104


def test_probe_defaults_and_flags():
    args = cli.build_parser().parse_args(["probe", "--hub", "http://hub.example:8790"])
    assert (args.token_env, args.once, args.interval, args.no_arp) == (
        "HOME_PULSE_TOKEN", False, 60, False,
    )  # fmt: skip


def test_probe_discovery_flag_defaults():
    args = cli.build_parser().parse_args(["probe", "--hub", "http://hub.example:8790"])
    assert (args.arp_file, args.no_sweep, args.sweep_interval) == (None, False, 300)
    args = cli.build_parser().parse_args([
        "probe", "--hub", "http://hub.example:8790", "--arp-file", "var/arp.txt", "--no-sweep",
        "--sweep-interval", "900",
    ])  # fmt: skip
    assert (args.arp_file, args.no_sweep, args.sweep_interval) == ("var/arp.txt", True, 900)


def capture_run_probe(monkeypatch):
    from home_pulse import probe

    calls = []
    monkeypatch.setattr(probe, "run_probe", lambda *a, **kw: calls.append((a, kw)) or 0)
    monkeypatch.setenv("HOME_PULSE_TOKEN", "synthetic-test-token")
    return calls


def test_probe_passes_discovery_options_through(monkeypatch):
    calls = capture_run_probe(monkeypatch)
    monkeypatch.delenv("HOME_PULSE_ARP_FILE", raising=False)
    assert cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once"]) == 0
    assert {k: calls[-1][1][k] for k in ("arp_file", "use_sweep", "sweep_interval")} == {
        "arp_file": None, "use_sweep": True, "sweep_interval": 300,
    }  # fmt: skip
    cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once", "--no-sweep",
              "--arp-file", "var/arp.txt", "--sweep-interval", "5"])  # fmt: skip
    kwargs = calls[-1][1]
    assert (kwargs["arp_file"], kwargs["use_sweep"]) == ("var/arp.txt", False)
    assert kwargs["sweep_interval"] == 60  # never more often than once a minute


def test_probe_arp_file_falls_back_to_the_environment(monkeypatch):
    calls = capture_run_probe(monkeypatch)
    monkeypatch.setenv("HOME_PULSE_ARP_FILE", "var/from-env.txt")
    cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once"])
    assert calls[-1][1]["arp_file"] == "var/from-env.txt"
    cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once", "--arp-file", "var/flag.txt"])
    assert calls[-1][1]["arp_file"] == "var/flag.txt"  # the flag wins


def test_probe_without_a_token_exits_with_a_clear_error(monkeypatch, capsys):
    monkeypatch.delenv("HOME_PULSE_TOKEN", raising=False)
    assert cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once"]) == 2
    assert "HOME_PULSE_TOKEN is empty" in capsys.readouterr().err


def test_probe_reports_an_unreachable_hub_without_printing_the_token(monkeypatch, capsys):
    monkeypatch.setenv("HOME_PULSE_TOKEN", "synthetic-test-token")
    assert cli.main(["probe", "--hub", "http://127.0.0.1:1", "--once", "--no-arp"]) == 1
    output = capsys.readouterr()
    assert "cannot reach hub" in output.err
    assert "synthetic-test-token" not in output.err + output.out


def test_doctor_passes_on_a_fresh_folder_and_on_a_healthy_database(tmp_path, capsys):
    data_dir = tmp_path / "var"
    assert cli.main(["doctor", "--data-dir", str(data_dir)]) == 0
    assert not data_dir.exists()  # doctor only looks; it creates nothing
    db.open_db(data_dir / "home-pulse.db").close()
    assert cli.main(["doctor", "--data-dir", str(data_dir)]) == 0
    out = capsys.readouterr().out
    assert "Database integrity: ok" in out
    assert "[ok] Schema version: v13 (this build expects v13)" in out


def test_doctor_fails_on_a_missing_attachment_file(tmp_path, capsys):
    data_dir = tmp_path / "var"
    conn = db.open_db(data_dir / "home-pulse.db")
    home = add_household(conn)
    conn.execute(
        "INSERT INTO attachments (household_id, original_filename, stored_filename, size_bytes, "
        "uploaded_at) VALUES (?, 'r.pdf', ?, 1, '2026-12-16T06:00:00Z')",
        (home, "a" * 32),
    )
    conn.commit()
    conn.close()
    assert cli.main(["doctor", "--data-dir", str(data_dir)]) == 1
    assert "1 missing" in capsys.readouterr().out


def test_backup_writes_a_private_valid_copy_and_never_overwrites(tmp_path, capsys):
    data_dir = tmp_path / "var"
    conn = db.open_db(data_dir / "home-pulse.db")
    add_household(conn, name="Kept Home")
    conn.commit()
    conn.close()
    output = tmp_path / "backups" / "copy.db"
    assert cli.main(["backup", "--data-dir", str(data_dir), "--output", str(output)]) == 0
    assert output.stat().st_mode & 0o777 == 0o600
    copy = sqlite3.connect(output)
    assert copy.execute("SELECT name FROM households").fetchone()[0] == "Kept Home"
    copy.close()
    assert cli.main(["backup", "--data-dir", str(data_dir), "--output", str(output)]) == 2
    assert "already exists" in capsys.readouterr().err


def test_backup_without_a_database_is_an_error(tmp_path):
    assert cli.main(["backup", "--data-dir", str(tmp_path), "--output", str(tmp_path / "x.db")]) == 2


# ------------------------------------------------- #14: device identification


def test_run_has_no_model_server_unless_one_is_given(monkeypatch):
    for name in ("HOME_PULSE_LLM_URL", "HOME_PULSE_LLM_MODEL", "HOME_PULSE_LLM_KEY_ENV"):
        monkeypatch.delenv(name, raising=False)
    args = cli.build_parser().parse_args(["run"])
    assert (args.llm_url, args.llm_model, args.llm_key_env) == (
        None, "gemma-4-12B-it-oQ4e-mtp", "HOME_PULSE_LLM_KEY")  # fmt: skip


def test_run_reads_model_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv("HOME_PULSE_LLM_URL", " http://100.64.0.9:8000/v1 ")
    monkeypatch.setenv("HOME_PULSE_LLM_MODEL", "gemma-4-27b")
    monkeypatch.setenv("HOME_PULSE_LLM_KEY_ENV", "MY_KEY")
    args = cli.build_parser().parse_args(["run"])
    assert (args.llm_url, args.llm_model, args.llm_key_env) == (
        "http://100.64.0.9:8000/v1", "gemma-4-27b", "MY_KEY")  # fmt: skip
    flags = cli.build_parser().parse_args(["run", "--llm-url", "http://127.0.0.1:8000/v1/",
                                           "--llm-model", "local-main"])  # fmt: skip
    assert (flags.llm_url, flags.llm_model) == ("http://127.0.0.1:8000/v1/", "local-main")


@pytest.fixture
def served(monkeypatch):
    """What ``home-pulse run`` would serve, without starting a server."""
    import uvicorn

    from home_pulse import app as app_module

    found: list = []
    real = app_module.create_app
    monkeypatch.setattr(app_module, "create_app", lambda settings: found.append(settings)
                        or real(settings))  # fmt: skip
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: found.append(options))
    monkeypatch.delenv("HOME_PULSE_ADMIN_LOGINS", raising=False)
    for name in ("HOME_PULSE_LLM_URL", "HOME_PULSE_LLM_MODEL", "HOME_PULSE_LLM_KEY_ENV"):
        monkeypatch.delenv(name, raising=False)
    return found


def test_run_passes_model_settings_and_never_prints_the_address(served, tmp_path, capsys):
    url = "http://100.64.0.9:8000/v1/"
    argv = ["run", "--data-dir", str(tmp_path / "var"), "--llm-url", url,
            "--llm-key-env", "MY_KEY"]  # fmt: skip
    assert cli.main(argv) == 0
    settings = served[0]
    assert settings.llm_url == "http://100.64.0.9:8000/v1"  # no trailing slash
    assert (settings.llm_model, settings.llm_key_env) == ("gemma-4-12B-it-oQ4e-mtp", "MY_KEY")
    out = capsys.readouterr()
    assert "100.64.0.9" not in out.out + out.err
    assert "Gemma 4" in out.out


@pytest.mark.parametrize("url", ["ftp://127.0.0.1/v1", "http://user:pw@127.0.0.1/v1", "nope"])
def test_run_refuses_a_bad_model_address(served, tmp_path, capsys, url):
    argv = ["run", "--data-dir", str(tmp_path / "var"), "--llm-url", url]
    assert cli.main(argv) == 2 and served == []
    err = capsys.readouterr().err
    assert "--llm-url" in err and "pw" not in err


# --------------------------------------------------- #7: off-mini backup bundle


def test_backup_bundle_then_verify_backup(tmp_path, capsys):
    data_dir = tmp_path / "var"
    db.open_db(data_dir / "home-pulse.db").close()
    (data_dir / "uploads").mkdir()
    (data_dir / "uploads" / ("a" * 32)).write_bytes(b"synthetic")
    bundle = tmp_path / "off-mini" / "bundle"
    create = ["backup-bundle", "--mode", "live", "--data-dir", str(data_dir), "--output-dir", str(bundle)]
    assert cli.main(create) == 0
    assert f"{bundle} (2 files" in capsys.readouterr().out
    assert cli.main(["verify-backup", "--bundle", str(bundle)]) == 0
    assert "2 files verified" in capsys.readouterr().out
    assert cli.main(create) == 2  # never overwrites
    assert "already exists" in capsys.readouterr().err
    (bundle / "uploads" / ("a" * 32)).write_bytes(b"synthetix")
    assert cli.main(["verify-backup", "--bundle", str(bundle)]) == 1
    output = capsys.readouterr()
    assert output.err.startswith("error:") and "checksum" in output.err and output.out == ""


def test_backup_bundle_uses_the_demo_files_in_demo_mode(tmp_path):
    db.open_db(tmp_path / "demo.db").close()
    (tmp_path / "demo-uploads").mkdir()
    (tmp_path / "demo-uploads" / "x").write_text("synthetic")
    argv = ["backup-bundle", "--mode", "demo", "--data-dir", str(tmp_path), "--output-dir"]
    assert cli.main([*argv, str(tmp_path / "bundle")]) == 0
    assert (tmp_path / "bundle" / "home-pulse.db").is_file()
    assert (tmp_path / "bundle" / "uploads" / "x").is_file()


def test_backup_bundle_reports_problems_plainly(tmp_path, capsys):
    output = str(tmp_path / "bundle")
    argv = ["backup-bundle", "--data-dir", str(tmp_path), "--output-dir", output]
    assert cli.main(argv) == 2
    assert "no database" in capsys.readouterr().err
    (tmp_path / "home-pulse.db").write_bytes(b"not a database" * 1000)
    assert cli.main(argv) == 1
    assert capsys.readouterr().err.startswith("error:")
    assert cli.main(["verify-backup", "--bundle", output]) == 1
    assert "not a folder" in capsys.readouterr().err
    assert not (tmp_path / "bundle").exists()
