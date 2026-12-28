"""Tests for Part A reliability & honest score fixes (Issue #42)."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from home_pulse import dashboard, db, models, probe, services

NOW = datetime(2026, 12, 27, 8, 0, tzinfo=UTC)


def test_arp_scan_falls_back_to_direct_arp_when_arp_file_is_empty(tmp_path, monkeypatch, capsys):
    empty = tmp_path / "arp-cache.txt"
    empty.write_text("", encoding="utf-8")
    called: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        called.append(cmd)
        return subprocess.CompletedProcess(
            cmd, 0,
            stdout="? (192.168.50.10) at aa:bb:cc:dd:ee:01 on en0 [ethernet]\n",
            stderr="",
        )

    probe._memory.warned.clear()
    monkeypatch.setattr(probe.subprocess, "run", fake_run)
    rows1 = probe.arp_scan("192.168.50.0/24", arp_file=empty)
    rows2 = probe.arp_scan("192.168.50.0/24", arp_file=empty)
    assert len(called) == 2
    assert rows1 == [{"ip_address": "192.168.50.10", "mac_address": "aa:bb:cc:dd:ee:01"}]
    assert rows2 == rows1
    err = capsys.readouterr().err
    assert err.count("falling back to direct arp -an") == 1


def test_request_with_retry_get_vs_post_and_no_401_retry():
    # GET retries ReadTimeout / ConnectTimeout, never 401.
    attempts = {"n": 0}

    def flaky_get():
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(200, request=httpx.Request("GET", "http://hub/api/probe/targets"))

    sleeps: list[float] = []
    resp = probe._request_with_retry(flaky_get, retries=2, backoff=(0.1, 0.2), sleep=sleeps.append)
    assert resp.status_code == 200
    assert attempts["n"] == 3
    assert sleeps == [0.1, 0.2]

    # POST with _CONNECT_ONLY_ERRORS retries ConnectError/ConnectTimeout...
    conn_attempts = {"n": 0}

    def flaky_connect_post():
        conn_attempts["n"] += 1
        if conn_attempts["n"] == 1:
            raise httpx.ConnectTimeout("connect timed out")
        return httpx.Response(200, request=httpx.Request("POST", "http://hub/api/probe/report"))

    resp2 = probe._request_with_retry(
        flaky_connect_post,
        retries=2,
        backoff=(0.1, 0.2),
        sleep=lambda _: None,
        retryable=probe._CONNECT_ONLY_ERRORS,
    )
    assert resp2.status_code == 200
    assert conn_attempts["n"] == 2

    # ...but NEVER retries ReadTimeout or RemoteProtocolError (hub may have saved the report).
    post_read_attempts = {"n": 0}

    def lost_reply_post():
        post_read_attempts["n"] += 1
        raise httpx.ReadTimeout("reply lost after hub saved report")

    with pytest.raises(httpx.ReadTimeout):
        probe._request_with_retry(
            lost_reply_post,
            retries=2,
            backoff=(0.1, 0.2),
            sleep=lambda _: None,
            retryable=probe._CONNECT_ONLY_ERRORS,
        )
    assert post_read_attempts["n"] == 1

    # 401 is never retried.
    auth_attempts = {"n": 0}

    def unauth():
        auth_attempts["n"] += 1
        return httpx.Response(401, request=httpx.Request("GET", "http://hub/api/probe/targets"))

    with pytest.raises(httpx.HTTPStatusError):
        probe._request_with_retry(unauth, retries=2, backoff=(0.1, 0.2), sleep=lambda _: None)
    assert auth_attempts["n"] == 1


def test_run_cycle_retries_get_and_connect_only_post(monkeypatch):
    monkeypatch.setattr(probe.time, "sleep", lambda _: None)
    monkeypatch.setattr(probe, "detect_probe_host", lambda *a, **kw: None)
    counts = {"get": 0, "post": 0}

    def handler_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/probe/targets":
            counts["get"] += 1
            if counts["get"] == 1:
                raise httpx.ReadTimeout("transient get timeout")
            return httpx.Response(200, json={"household": {"subnet_cidr": None}, "targets": []})
        if request.url.path == "/api/probe/report":
            counts["post"] += 1
            if counts["post"] == 1:
                raise httpx.ConnectTimeout("transient connect timeout")
            return httpx.Response(200, json={"accepted": 0})
        raise AssertionError(request.url.path)

    with httpx.Client(transport=httpx.MockTransport(handler_ok), base_url="http://hub") as client:
        probe.run_cycle(client, use_arp=False)
    assert counts == {"get": 2, "post": 2}

    # A POST ReadTimeout (hub may already have saved the report) must NOT be retried by run_cycle.
    post_read_calls = {"n": 0}

    def handler_post_read_timeout(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/probe/targets":
            return httpx.Response(200, json={"household": {"subnet_cidr": None}, "targets": []})
        post_read_calls["n"] += 1
        raise httpx.ReadTimeout("reply lost after hub saved")

    with (
        httpx.Client(
            transport=httpx.MockTransport(handler_post_read_timeout), base_url="http://hub"
        ) as client,
        pytest.raises(httpx.ReadTimeout),
    ):
        probe.run_cycle(client, use_arp=False)
    assert post_read_calls["n"] == 1


def test_passive_device_ping_presence_misses_ip_reuse_and_no_jnap(conn, monkeypatch):
    home = services.save_household(
        conn, models.HouseholdIn(name="Home B", subnet_cidr="192.168.50.0/22"), NOW
    )
    tv_id = services.save_device(
        conn,
        models.DeviceIn(
            household_id=home,
            name="Living Room TV",
            category="tv",
            role_mode="passive",
            ip_address="192.168.50.57",
            mac_address="00:11:22:33:44:55",
            check_type="none",
        ),
        NOW,
    )
    manual_id = services.save_device(
        conn,
        models.DeviceIn(
            household_id=home,
            name="Unmanaged Switch",
            category="switch",
            role_mode="manual",
            ip_address="192.168.50.99",
            check_type="none",
        ),
        NOW,
    )
    tailscale_id = services.save_device(
        conn,
        models.DeviceIn(
            household_id=home,
            name="Remote Tailscale Laptop",
            category="computer",
            role_mode="passive",
            ip_address="100.64.0.10",
            check_type="none",
        ),
        NOW,
    )
    targets = services.probe_targets(conn, home)
    assert targets == [{
        "device_id": tv_id,
        "check_type": "ping",
        "check_target": "192.168.50.57",
        "presence_only": True,
    }]
    assert all(t["device_id"] not in (manual_id, tailscale_id) for t in targets)

    # Presence-only targets must never trigger Linksys JNAP version lookups.
    jnap_called: list[object] = []
    monkeypatch.setattr(probe, "_look_up_version", lambda mem, key: jnap_called.append(key))
    found_versions = probe.installed_versions(
        targets, [{"device_id": tv_id, "status": "online", "latency_ms": 3.0}]
    )
    assert found_versions == {}
    assert jnap_called == []

    hh = services.get_row(conn, "households", home)
    # Answering ping refreshes last_seen_at, latency_ms, and summary online/unknown counts.
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=tv_id, status="online", latency_ms=4.2)],
        ),
        NOW,
    )
    state = dashboard.build_state(conn, NOW, mode="live", version="t")
    tv = next(d for d in state["devices"] if d["id"] == tv_id)
    assert tv["presence_state"] == "online"
    assert tv["latency_ms"] == 4.2
    assert state["summary"]["all"]["online"] == 1
    assert state["summary"]["all"]["offline"] == 0
    assert state["summary"]["all"]["unknown"] == 2  # manual switch + non-RFC1918 passive

    # Four consecutive misses (past OFFLINE_AFTER=3) never fire an outage and clear latency_ms.
    for i in range(1, 5):
        services.ingest_report(
            conn, hh,
            models.ProbeReport(
                probe_version="0.7.3",
                results=[models.ProbeResult(device_id=tv_id, status="offline", detail="no reply")],
            ),
            NOW + timedelta(minutes=i),
        )
    tv_row = services.get_row(conn, "devices", tv_id)
    assert tv_row["latency_ms"] is None
    assert tv_row["status"] == "unknown"
    assert conn.execute(
        "SELECT COUNT(*) FROM network_events WHERE event_type = 'offline'"
    ).fetchone()[0] == 0

    # When the TV sleeps (outside live window, probe still fresh), it is excluded from unknown.
    two_hours = NOW + timedelta(hours=2)
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=tv_id, status="offline", detail="no reply")],
        ),
        two_hours,
    )
    asleep_state = dashboard.build_state(conn, two_hours, mode="live", version="t")
    tv_asleep = next(d for d in asleep_state["devices"] if d["id"] == tv_id)
    assert tv_asleep["presence_state"] == "asleep"
    assert asleep_state["summary"]["all"]["online"] == 0
    assert asleep_state["summary"]["all"]["unknown"] == 2  # manual switch + non-RFC1918 passive

    # If ONLY a stranger's MAC holds the TV's old IP, a ping reply must be ignored (TV stays
    # offline and last_seen_at does not advance).
    later = NOW + timedelta(days=2)
    before_seen = services.get_row(conn, "devices", tv_id)["last_seen_at"]
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=tv_id, status="online", latency_ms=2.1)],
            discovered=[
                models.ProbeNeighbour(
                    ip_address="192.168.50.57", mac_address="66:77:88:99:aa:bb"
                ),
            ],
        ),
        later,
    )
    ignored_state = dashboard.build_state(conn, later, mode="live", version="t")
    tv_ignored = next(d for d in ignored_state["devices"] if d["id"] == tv_id)
    assert tv_ignored["presence_state"] == "offline"
    assert services.get_row(conn, "devices", tv_id)["last_seen_at"] == before_seen

    # Next minute, a report arrives with NO ARP rows (e.g. stale ARP file / --no-arp) plus a
    # passive ping reply and a malware DNS lookup at .57. The hub already saw the stranger's MAC
    # at .57 more recently than the TV, so the TV must stay offline AND the DNS finding must be
    # attributed to the stranger's discovered row, never to the TV.
    stranger_disc = conn.execute(
        "SELECT id FROM discovered_devices WHERE household_id = ? AND mac_address = ?",
        (home, "66:77:88:99:aa:bb"),
    ).fetchone()
    assert stranger_disc is not None
    later_no_arp = later + timedelta(minutes=1)
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=tv_id, status="online", latency_ms=2.0)],
            discovered=[],
            dns=models.ProbeDnsSummary(
                protection_enabled=True,
                total_queries_24h=10,
                blocked_queries_24h=1,
                malware_blocked_24h=1,
                hourly_queries=[0] * 23 + [10],
                hourly_blocked=[0] * 23 + [1],
                hourly_malware=[0] * 23 + [1],
                clients=[
                    models.ProbeDnsClient(
                        client_ip="192.168.50.57",
                        queries_24h=10,
                        blocked_24h=1,
                        malware_24h=1,
                        top_domains=[
                            models.ProbeDnsDomain(
                                domain="bad.example", count=1, blocked=1, category="malware"
                            )
                        ],
                        hourly=[0] * 23 + [10],
                    )
                ],
            ),
        ),
        later_no_arp,
    )
    no_arp_state = dashboard.build_state(conn, later_no_arp, mode="live", version="t")
    tv_no_arp = next(d for d in no_arp_state["devices"] if d["id"] == tv_id)
    assert tv_no_arp["presence_state"] == "offline"
    assert services.get_row(conn, "devices", tv_id)["last_seen_at"] == before_seen
    dns_row = conn.execute(
        "SELECT device_id, discovered_id, malware_24h FROM dns_device_stats "
        "WHERE household_id = ? AND client_ip = ?",
        (home, "192.168.50.57"),
    ).fetchone()
    assert dns_row is not None
    assert dns_row["device_id"] is None
    assert dns_row["discovered_id"] == stranger_disc["id"]
    assert dns_row["malware_24h"] == 1

    # And if another tracked device holds the same IP with a fresher MAC on an empty-ARP report,
    # the older passive device's ping reply is also ignored.
    other_home = services.save_household(
        conn, models.HouseholdIn(name="Home E", subnet_cidr="192.168.72.0/24"), NOW
    )
    old_passive = services.save_device(
        conn,
        models.DeviceIn(
            household_id=other_home,
            name="Old TV",
            category="tv",
            role_mode="passive",
            ip_address="192.168.72.40",
            mac_address="00:11:22:33:44:70",
            check_type="none",
        ),
        NOW,
    )
    newer_box = services.save_device(
        conn,
        models.DeviceIn(
            household_id=other_home,
            name="Newer Laptop",
            category="computer",
            role_mode="passive",
            ip_address="192.168.72.40",
            mac_address="00:11:22:33:44:71",
            check_type="none",
        ),
        NOW,
    )
    conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?", (db.iso(NOW), old_passive))
    conn.execute(
        "UPDATE devices SET last_seen_at = ? WHERE id = ?",
        (db.iso(NOW + timedelta(hours=1)), newer_box),
    )
    other_hh = services.get_row(conn, "households", other_home)
    services.ingest_report(
        conn, other_hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=old_passive, status="online", latency_ms=1.5)],
            discovered=[],
        ),
        NOW + timedelta(hours=2),
    )
    assert services.get_row(conn, "devices", old_passive)["last_seen_at"] == db.iso(NOW)

    # Also test: another tracked device saved at a DIFFERENT IP (.80) is seen via ARP at the
    # passive TV's IP (.40), followed by an empty-ARP report with a ping reply for the TV ->
    # TV must stay offline (last_seen_at unchanged) and must never save installed_version.
    diff_home = services.save_household(
        conn, models.HouseholdIn(name="Home F", subnet_cidr="192.168.73.0/24"), NOW
    )
    tv_f = services.save_device(
        conn,
        models.DeviceIn(
            household_id=diff_home,
            name="TV F",
            category="tv",
            role_mode="passive",
            ip_address="192.168.73.57",
            mac_address="00:11:22:33:44:80",
            check_type="none",
        ),
        NOW,
    )
    services.save_device(
        conn,
        models.DeviceIn(
            household_id=diff_home,
            name="Laptop F",
            category="computer",
            role_mode="passive",
            ip_address="192.168.73.80",
            mac_address="00:11:22:33:44:81",
            check_type="none",
        ),
        NOW,
    )
    conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?", (db.iso(NOW), tv_f))
    hh_f = services.get_row(conn, "households", diff_home)
    day2 = NOW + timedelta(days=2)
    # Report 1: Laptop F (saved at .80) is seen at .57 via ARP; also carries installed_version.
    services.ingest_report(
        conn, hh_f,
        models.ProbeReport(
            probe_version="0.7.2",
            results=[
                models.ProbeResult(
                    device_id=tv_f, status="online", latency_ms=2.0, installed_version="1.2.3"
                )
            ],
            discovered=[
                models.ProbeNeighbour(ip_address="192.168.73.57", mac_address="00:11:22:33:44:81"),
            ],
        ),
        day2,
    )
    assert services.get_row(conn, "devices", tv_f)["last_seen_at"] == db.iso(NOW)
    assert conn.execute(
        "SELECT COUNT(*) FROM firmware_records WHERE device_id = ?", (tv_f,)
    ).fetchone()[0] == 0
    # Report 2: empty ARP + ping reply for TV F -> still ignored!
    services.ingest_report(
        conn, hh_f,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[
                models.ProbeResult(
                    device_id=tv_f, status="online", latency_ms=2.0, installed_version="1.2.3"
                )
            ],
            discovered=[],
        ),
        day2 + timedelta(minutes=1),
    )
    assert services.get_row(conn, "devices", tv_f)["last_seen_at"] == db.iso(NOW)
    assert conn.execute(
        "SELECT COUNT(*) FROM firmware_records WHERE device_id = ?", (tv_f,)
    ).fetchone()[0] == 0

    # Switching a passive device with a saved latency_ms to manual clears latency_ms.
    conn.execute("UPDATE devices SET latency_ms = 4.2 WHERE id = ?", (tv_f,))
    services.save_device(
        conn,
        models.DeviceIn(
            household_id=diff_home,
            name="TV F",
            category="tv",
            role_mode="manual",
            ip_address="192.168.73.57",
            mac_address="00:11:22:33:44:80",
            check_type="none",
        ),
        day2 + timedelta(minutes=2),
        device_id=tv_f,
    )
    assert services.get_row(conn, "devices", tv_f)["latency_ms"] is None

    # Probe host sitting at a passive TV's IP must NOT keep the TV online by pinging itself.
    ph_home = services.save_household(
        conn, models.HouseholdIn(name="Home G", subnet_cidr="192.168.74.0/24"), NOW
    )
    tv_g = services.save_device(
        conn,
        models.DeviceIn(
            household_id=ph_home,
            name="TV G",
            category="tv",
            role_mode="passive",
            ip_address="192.168.74.57",
            mac_address="00:11:22:33:44:90",
            check_type="none",
        ),
        NOW,
    )
    services.save_device(
        conn,
        models.DeviceIn(
            household_id=ph_home,
            name="Probe Mac G",
            category="computer",
            role_mode="always_on",
            ip_address="192.168.74.10",
            mac_address="5c:1b:f4:00:00:74",
            check_type="ping",
            check_target="192.168.74.10",
        ),
        NOW,
    )
    hh_g = services.get_row(conn, "households", ph_home)
    services.ingest_report(
        conn, hh_g,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=tv_g, status="online", latency_ms=0.2)],
            probe_host=models.ProbeHostInfo(
                ip_address="192.168.74.57",
                mac_address="5c:1b:f4:00:00:74",
                active_mac="2e:aa:bb:cc:dd:74",
                hostname="probe-g.lan",
            ),
        ),
        NOW,
    )
    assert services.get_row(conn, "devices", tv_g)["last_seen_at"] is None

    # A MAC-less passive TV must NOT go online when ARP shows another tracked device at its IP,
    # but an untracked MAC at its IP still counts (matching existing match-by-IP behaviour).
    macless_tv = services.save_device(
        conn,
        models.DeviceIn(
            household_id=ph_home,
            name="MAC-less TV",
            category="tv",
            role_mode="passive",
            ip_address="192.168.74.66",
            mac_address=None,
            check_type="none",
        ),
        NOW,
    )
    services.save_device(
        conn,
        models.DeviceIn(
            household_id=ph_home,
            name="Tracked Laptop G",
            category="computer",
            role_mode="passive",
            ip_address="192.168.74.88",
            mac_address="00:11:22:33:44:91",
            check_type="none",
        ),
        NOW,
    )
    services.ingest_report(
        conn, hh_g,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=macless_tv, status="online", latency_ms=1.8)],
            discovered=[
                models.ProbeNeighbour(ip_address="192.168.74.66", mac_address="00:11:22:33:44:91"),
            ],
        ),
        NOW + timedelta(minutes=1),
    )
    assert services.get_row(conn, "devices", macless_tv)["last_seen_at"] is None
    # Untracked MAC at .66 -> MAC-less TV still marks online.
    services.ingest_report(
        conn, hh_g,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=macless_tv, status="online", latency_ms=1.8)],
            discovered=[
                models.ProbeNeighbour(ip_address="192.168.74.66", mac_address="aa:bb:cc:dd:ee:74"),
            ],
        ),
        NOW + timedelta(minutes=2),
    )
    assert services.get_row(conn, "devices", macless_tv)["last_seen_at"] == db.iso(
        NOW + timedelta(minutes=2)
    )

    # And when the TV reappears at .60 while the stranger holds .57, passive ping does NOT block
    # IP move tracking.
    for step in range(5):
        services.ingest_report(
            conn, hh,
            models.ProbeReport(
                probe_version="0.7.3",
                results=[models.ProbeResult(device_id=tv_id, status="online", latency_ms=2.1)],
                discovered=[
                    models.ProbeNeighbour(
                        ip_address="192.168.50.57", mac_address="66:77:88:99:aa:bb"
                    ),
                    models.ProbeNeighbour(
                        ip_address="192.168.50.60", mac_address="00:11:22:33:44:55"
                    ),
                ],
            ),
            later + timedelta(minutes=(step + 1) * 2),
        )
    moved_tv = services.get_row(conn, "devices", tv_id)
    assert moved_tv["ip_address"] == "192.168.50.60"


def test_probe_host_clears_only_own_stale_private_mac_not_strangers(conn):
    home = services.save_household(
        conn, models.HouseholdIn(name="Main Home", subnet_cidr="192.168.11.0/24"), NOW
    )
    hub_id = services.save_device(
        conn,
        models.DeviceIn(
            household_id=home,
            name="Home Mac mini (Hub)",
            category="computer",
            role_mode="always_on",
            ip_address="192.168.11.142",
            mac_address="5c:1b:f4:00:00:01",
            check_type="ping",
            check_target="192.168.11.142",
        ),
        NOW,
    )
    # 1. Probe's own stale rotated private MAC (same hostname) -> cleared, but its heuristic
    # promotion does NOT move any DNS Action Case onto the probe device.
    cur = conn.execute(
        "INSERT INTO discovered_devices "
        "(household_id, ip_address, mac_address, hostname, first_seen_at, last_seen_at, state) "
        "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
        (home, "192.168.11.142", "1e:30:44:00:00:01", "mac.lan", db.iso(NOW), db.iso(NOW)),
    )
    own_disc_id = cur.lastrowid
    case_key = f"dns:{home}:d{own_disc_id}:malware"
    conn.execute(
        "INSERT INTO action_cases "
        "(household_id, device_id, discovered_id, issue_key, title, severity, status, "
        "created_at, updated_at) VALUES (?, NULL, ?, ?, 'Malware blocked', 'high', 'open', ?, ?)",
        (home, own_disc_id, case_key, db.iso(NOW), db.iso(NOW)),
    )
    # 2. A stranger's phone previously at .142 (different hostname) -> MUST stay pending!
    conn.execute(
        "INSERT INTO discovered_devices "
        "(household_id, ip_address, mac_address, hostname, first_seen_at, last_seen_at, state) "
        "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
        (
            home, "192.168.11.142", "2e:99:88:77:66:55",
            "strangers-iphone", db.iso(NOW), db.iso(NOW),
        ),
    )
    hh = services.get_row(conn, "households", home)
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=hub_id, status="online", latency_ms=0.2)],
            probe_host=models.ProbeHostInfo(
                ip_address="192.168.11.142",
                mac_address="5c:1b:f4:00:00:01",
                active_mac="2e:44:55:00:00:02",
                hostname="mac.lan",
            ),
        ),
        NOW,
    )
    own_row = conn.execute(
        "SELECT state, promoted_device_id FROM discovered_devices WHERE mac_address = ?",
        ("1e:30:44:00:00:01",),
    ).fetchone()
    stranger_row = conn.execute(
        "SELECT state, promoted_device_id FROM discovered_devices WHERE mac_address = ?",
        ("2e:99:88:77:66:55",),
    ).fetchone()
    assert (own_row["state"], own_row["promoted_device_id"]) == ("promoted", hub_id)
    assert (stranger_row["state"], stranger_row["promoted_device_id"]) == ("pending", None)
    case_after_promo = conn.execute(
        "SELECT device_id, discovered_id, issue_key FROM action_cases WHERE discovered_id = ?",
        (own_disc_id,),
    ).fetchone()
    assert (
        case_after_promo["device_id"],
        case_after_promo["discovered_id"],
        case_after_promo["issue_key"],
    ) == (None, own_disc_id, case_key)

    # 2b. If that auto-promoted unlinked private MAC later shows up at a different IP (it was
    # actually a stranger whose DHCP name clashed), it returns to the pending review queue
    # with its DNS Action Case still intact on the discovered row!
    services.ingest_report(
        conn, hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=hub_id, status="online", latency_ms=0.2)],
            probe_host=models.ProbeHostInfo(
                ip_address="192.168.11.142",
                mac_address="5c:1b:f4:00:00:01",
                active_mac="2e:44:55:00:00:02",
                hostname="mac.lan",
            ),
            discovered=[
                models.ProbeNeighbour(
                    ip_address="192.168.11.77",
                    mac_address="1e:30:44:00:00:01",
                    hostname="other-phone",
                ),
            ],
        ),
        NOW + timedelta(days=1),
    )
    reopened = conn.execute(
        "SELECT state, promoted_device_id FROM discovered_devices WHERE mac_address = ?",
        ("1e:30:44:00:00:01",),
    ).fetchone()
    assert (reopened["state"], reopened["promoted_device_id"]) == ("pending", None)
    case_after_reopen = conn.execute(
        "SELECT device_id, discovered_id, issue_key FROM action_cases WHERE discovered_id = ?",
        (own_disc_id,),
    ).fetchone()
    assert (
        case_after_reopen["device_id"],
        case_after_reopen["discovered_id"],
        case_after_reopen["issue_key"],
    ) == (None, own_disc_id, case_key)

    # 3. Probe device found by _probe_device whose ONLY MAC is private must NOT clear stale rows.
    priv_home = services.save_household(
        conn, models.HouseholdIn(name="Home C", subnet_cidr="192.168.70.0/24"), NOW
    )
    priv_id = services.save_device(
        conn,
        models.DeviceIn(
            household_id=priv_home,
            name="Private Probe",
            category="computer",
            role_mode="always_on",
            ip_address="192.168.70.10",
            mac_address="1e:aa:bb:cc:dd:ee",
            check_type="ping",
            check_target="192.168.70.10",
        ),
        NOW,
    )
    conn.execute(
        "INSERT INTO discovered_devices "
        "(household_id, ip_address, mac_address, hostname, first_seen_at, last_seen_at, state) "
        "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
        (priv_home, "192.168.70.10", "3e:11:22:33:44:55", "probe.lan", db.iso(NOW), db.iso(NOW)),
    )
    priv_hh = services.get_row(conn, "households", priv_home)
    services.ingest_report(
        conn, priv_hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=priv_id, status="online", latency_ms=0.2)],
            probe_host=models.ProbeHostInfo(
                ip_address="192.168.70.10",
                mac_address="1e:aa:bb:cc:dd:ee",
                active_mac="5e:11:22:33:44:55",
                hostname="probe.lan",
            ),
        ),
        NOW,
    )
    kept = conn.execute(
        "SELECT state FROM discovered_devices WHERE mac_address = ?",
        ("3e:11:22:33:44:55",),
    ).fetchone()
    assert kept["state"] == "pending"

    # 4. When another tracked device holds host.ip_address (not other is False), do NOT clear.
    other_home = services.save_household(
        conn, models.HouseholdIn(name="Home D", subnet_cidr="192.168.71.0/24"), NOW
    )
    probe_d = services.save_device(
        conn,
        models.DeviceIn(
            household_id=other_home,
            name="Probe D",
            category="computer",
            role_mode="always_on",
            ip_address="192.168.71.10",
            mac_address="5c:1b:f4:00:00:09",
            check_type="ping",
            check_target="192.168.71.10",
        ),
        NOW,
    )
    services.save_device(
        conn,
        models.DeviceIn(
            household_id=other_home,
            name="Other Box",
            category="computer",
            role_mode="always_on",
            ip_address="192.168.71.20",
            mac_address="00:11:22:33:44:99",
            check_type="ping",
            check_target="192.168.71.20",
        ),
        NOW,
    )
    conn.execute(
        "INSERT INTO discovered_devices "
        "(household_id, ip_address, mac_address, hostname, first_seen_at, last_seen_at, state) "
        "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
        (other_home, "192.168.71.20", "7e:11:22:33:44:55", "probe-d.lan", db.iso(NOW), db.iso(NOW)),
    )
    other_hh = services.get_row(conn, "households", other_home)
    services.ingest_report(
        conn, other_hh,
        models.ProbeReport(
            probe_version="0.7.3",
            results=[models.ProbeResult(device_id=probe_d, status="online", latency_ms=0.2)],
            probe_host=models.ProbeHostInfo(
                ip_address="192.168.71.20",
                mac_address="5c:1b:f4:00:00:09",
                active_mac="7e:aa:bb:cc:dd:ee",
                hostname="probe-d.lan",
            ),
        ),
        NOW,
    )
    kept_other = conn.execute(
        "SELECT state FROM discovered_devices WHERE mac_address = ?",
        ("7e:11:22:33:44:55",),
    ).fetchone()
    assert kept_other["state"] == "pending"


def test_shield_score_never_turns_red_without_active_risk_but_does_with_real_risk():
    calm = dashboard.shield_score(
        {
            "hardening": 12,
            "security_warn": 10,
            "unknown_devices": 10,
            "firmware_update": 10,
            "firmware_due": 10,
            "backup_expired": 10,
        },
        homes=2,
    )
    assert calm["score"] < 60
    assert calm["grade"] == "Fair"
    assert calm["tone"] == "warn"

    real_risk = dashboard.shield_score(
        {
            "offline": 1,
            "hardening": 12,
            "security_warn": 10,
            "unknown_devices": 10,
            "firmware_update": 10,
            "firmware_due": 10,
            "backup_expired": 10,
        },
        homes=2,
    )
    assert real_risk["score"] < 60
    assert real_risk["grade"] == "Needs work"
    assert real_risk["tone"] == "err"
