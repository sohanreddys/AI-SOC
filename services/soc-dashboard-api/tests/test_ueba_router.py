"""Proves /api/ueba/* is never empty once ueba-engine has scored real
entities -- the concrete regression this guards against is the
dashboard permanently showing "No entities scored yet" because this
API's reader silently disagrees with ueba-engine's own schema, or the
new /graph endpoint 500s instead of degrading gracefully.

Seeds the SQLite file directly with raw SQL rather than importing the
ueba-engine package: same per-service isolation this API's own
ueba_reader.py docstring already commits to.
"""

from __future__ import annotations

import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app.deps import get_ueba_reader
from app.main import app
from app.ueba_reader import UEBAReader


def _seed_ueba_db(db_path, *, now: float) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE entity_scores (id INTEGER PRIMARY KEY AUTOINCREMENT, entity_type TEXT, entity_id TEXT, "
        "total_score REAL, isolation_forest_score REAL, z_scores TEXT, factors TEXT, scored_at REAL)"
    )
    conn.execute(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT, entity_type TEXT, "
        "entity_id TEXT, title TEXT, description TEXT, severity_points REAL, evidence TEXT, detected_at REAL)"
    )
    conn.execute(
        "CREATE TABLE entity_relationships (entity_type_a TEXT, entity_id_a TEXT, entity_type_b TEXT, "
        "entity_id_b TEXT, co_occurrence_count INTEGER, first_seen REAL, last_seen REAL, "
        "PRIMARY KEY (entity_type_a, entity_id_a, entity_type_b, entity_id_b))"
    )
    conn.execute(
        "INSERT INTO entity_scores VALUES (NULL, 'user', 'developer', 85.0, 75.0, ?, ?, ?)",
        (json.dumps({"login_failure_count": 9.5}), json.dumps([{"name": "finding:credential_abuse", "points": 40.0, "description": "x"}]), now),
    )
    conn.execute(
        "INSERT INTO entity_scores VALUES (NULL, 'host', 'MacBook-Air', 15.0, 50.0, '{}', '[]', ?)", (now,)
    )
    conn.execute(
        "INSERT INTO findings VALUES (NULL, 'credential_abuse', 'user', 'developer', 'Abnormal failed-login rate', "
        "'desc', 40.0, '{}', ?)", (now,)
    )
    conn.execute(
        "INSERT INTO entity_relationships VALUES ('host', 'MacBook-Air', 'user', 'developer', 12, ?, ?)", (now - 3600, now)
    )
    conn.execute(
        "INSERT INTO entity_relationships VALUES ('host', 'stale-host', 'user', 'developer', 3, ?, ?)",
        (now - 200 * 3600, now - 200 * 3600),
    )
    conn.commit()
    conn.close()


@pytest.fixture
def bootstrapped_client(tmp_path) -> TestClient:
    now = time.time()
    db_path = tmp_path / "ueba.db"
    _seed_ueba_db(db_path, now=now)

    reader = UEBAReader(db_path)
    app.dependency_overrides[get_ueba_reader] = lambda: reader
    client = TestClient(app)
    yield client
    app.dependency_overrides.pop(get_ueba_reader, None)


def test_entities_endpoint_is_non_empty_after_seeding(bootstrapped_client):
    response = bootstrapped_client.get("/api/ueba/entities")
    assert response.status_code == 200
    entities = response.json()
    assert len(entities) == 2
    assert entities[0]["entity_id"] == "developer"  # highest total_score first


def test_entity_score_history_endpoint(bootstrapped_client):
    response = bootstrapped_client.get("/api/ueba/entities/user/developer/scores")
    assert response.status_code == 200
    history = response.json()
    assert len(history) == 1
    assert history[0]["total_score"] == 85.0


def test_findings_endpoint_returns_the_seeded_finding(bootstrapped_client):
    response = bootstrapped_client.get("/api/ueba/findings")
    assert response.status_code == 200
    findings = response.json()
    assert len(findings) == 1
    assert findings[0]["category"] == "credential_abuse"


def test_graph_endpoint_returns_nodes_and_edges(bootstrapped_client):
    response = bootstrapped_client.get("/api/ueba/graph")
    assert response.status_code == 200
    graph = response.json()
    assert len(graph["edges"]) == 1
    assert graph["edges"][0]["weight"] == 12
    assert len(graph["nodes"]) == 2
    node_ids = {n["id"] for n in graph["nodes"]}
    assert node_ids == {"host:MacBook-Air", "user:developer"}
    developer_node = next(n for n in graph["nodes"] if n["id"] == "user:developer")
    assert developer_node["total_score"] == 85.0  # risk pulled from entity_scores, not left at 0


def test_graph_endpoint_respects_window_hours(bootstrapped_client):
    # the seed data has one edge ~1h old and one ~200h old (see
    # _seed_ueba_db) -- a narrow window must exclude the stale edge that
    # a wide window includes.
    narrow = bootstrapped_client.get("/api/ueba/graph", params={"window_hours": 1.0}).json()
    wide = bootstrapped_client.get("/api/ueba/graph", params={"window_hours": 250.0}).json()
    assert len(narrow["edges"]) == 1
    assert len(wide["edges"]) == 2


def test_all_endpoints_degrade_to_empty_without_crashing(tmp_path):
    # no ueba.db written at all -- the "fresh deployment, ueba-engine
    # hasn't scored anything yet" state ueba_reader.py's own docstring
    # says must degrade gracefully, not 500.
    reader = UEBAReader(tmp_path / "missing.db")
    app.dependency_overrides[get_ueba_reader] = lambda: reader
    try:
        client = TestClient(app)
        assert client.get("/api/ueba/entities").json() == []
        assert client.get("/api/ueba/findings").json() == []
        assert client.get("/api/ueba/graph").json() == {"nodes": [], "edges": []}
    finally:
        app.dependency_overrides.pop(get_ueba_reader, None)
