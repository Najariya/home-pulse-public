"""Shared fixtures. Everything here is synthetic: documentation IPs/MACs and made-up names."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from home_pulse import db, services
from home_pulse.app import Settings, create_app
from home_pulse.models import DeviceIn, HouseholdIn

NOW = datetime(2026, 12, 16, 6, 0, 0, tzinfo=UTC)  # 11:30 IST


@pytest.fixture
def now() -> datetime:
    return NOW


@pytest.fixture
def conn(tmp_path):
    connection = db.open_db(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(data_dir=tmp_path / "var", max_upload_bytes=64 * 1024)


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings, clock=lambda: NOW), follow_redirects=False) as test_client:
        yield test_client


@pytest.fixture
def app_conn(settings, client):
    """A second connection to the running app's database, for arranging and inspecting."""
    connection = db.connect(settings.db_path)
    yield connection
    connection.close()


def add_household(conn, name="Test Home", subnet="192.0.2.0/24", **fields) -> int:
    return services.save_household(conn, HouseholdIn(name=name, subnet_cidr=subnet, **fields), NOW)


def add_device(conn, household_id, name="Router", **fields) -> int:
    values = {"role_mode": "always_on", "check_type": "ping", "check_target": "192.0.2.1"}
    values.update(fields)
    return services.save_device(conn, DeviceIn(household_id=household_id, name=name, **values), NOW)
