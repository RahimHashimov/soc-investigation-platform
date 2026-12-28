# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import json
from pathlib import Path
import pytest
from app import create_app
from soc.replay import ReplayBackend
from soc.store import CaseStore
from soc.search import SearchFailure

TOKEN = {"Authorization": "Bearer test-secret"}

@pytest.fixture
def client(tmp_path):
    app = create_app(ReplayBackend(), CaseStore(tmp_path / "cases.db"), token="test-secret", allow_loopback=False)
    return app.test_client()

def alert():
    return json.loads(Path("examples/network_alert.json").read_text())

def test_health(client):
    assert client.get("/health").json["status"] == "online"

def test_requires_auth(client):
    assert client.post("/alert", json=alert()).status_code == 401

def test_bad_request(client):
    assert client.post("/alert", json={"result": None}, headers=TOKEN).status_code == 400

def test_idempotent_saved_case(client):
    a = client.post("/alert", json=alert(), headers=TOKEN)
    assert a.status_code == 201
    assert a.json["case"]["features"]["total_events"] == 5
    b = client.post("/alert", json=alert(), headers=TOKEN)
    assert b.status_code == 200 and b.json["duplicate"]
    assert a.json["case"] == b.json["case"]
    path = "/cases/" + a.json["case"]["case_id"]
    assert client.get(path).status_code == 401
    assert client.get(path, headers=TOKEN).json == a.json["case"]

def test_unknown_case(client):
    assert client.get("/cases/missing", headers=TOKEN).status_code == 404

def test_body_limit(client):
    assert client.post("/alert", data="x"*70000, content_type="application/json", headers=TOKEN).status_code == 413

def test_restart_persistence(tmp_path):
    store = CaseStore(tmp_path / "cases.db")
    app = create_app(ReplayBackend(), store, token="test-secret", allow_loopback=False)
    case = app.test_client().post("/alert", json=alert(), headers=TOKEN).json["case"]
    assert CaseStore(tmp_path / "cases.db").get(case["case_id"]) == case

def test_failed_search_does_not_save(tmp_path):
    class Broken:
        def search(self, query):
            raise SearchFailure("internal details")
    store = CaseStore(tmp_path / "cases.db")
    client = create_app(Broken(), store, token="test-secret", allow_loopback=False).test_client()
    response = client.post("/alert", json=alert(), headers=TOKEN)
    assert response.status_code == 502
    assert "internal details" not in response.text
    from soc.models import Alert
    assert store.get(Alert.parse(alert()).case_id) is None

def test_loopback_only_mode(tmp_path):
    client = create_app(ReplayBackend(), CaseStore(tmp_path / "cases.db"), token="", allow_loopback=True).test_client()
    assert client.post("/alert", json=alert(), environ_base={"REMOTE_ADDR":"192.0.2.129"}).status_code == 401
    assert client.post("/alert", json=alert()).status_code == 201

def test_disabled_auth_configuration(tmp_path):
    with pytest.raises(ValueError):
        create_app(ReplayBackend(), CaseStore(tmp_path / "cases.db"), token="", allow_loopback=False)
