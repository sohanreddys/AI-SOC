from __future__ import annotations

import json

import numpy as np
import pandas as pd

from dataset_pipeline.export import write_embeddings, write_json, write_records_csv

from .conftest import make_event


def test_write_json_round_trips_core_fields(tmp_path):
    events = [make_event("e1", label="port_scan"), make_event("e2", label="normal")]
    path = tmp_path / "dataset.json"
    write_json(events, path)

    data = json.loads(path.read_text())
    assert len(data) == 2
    assert data[0]["event_id"] == "e1"
    assert data[0]["label"] == "port_scan"
    assert "embedding" in data[0]


def test_write_records_csv_produces_readable_table(tmp_path):
    events = [make_event("e1"), make_event("e2")]
    rows = [e.to_csv_row() for e in events]
    path = tmp_path / "dataset.csv"
    write_records_csv(rows, path)

    df = pd.read_csv(path)
    assert len(df) == 2
    assert "risk_score" in df.columns
    assert "label" in df.columns


def test_write_embeddings_matrix_and_index_are_consistent(tmp_path):
    events = [
        make_event("e1", embedding=[1.0, 2.0, 3.0]),
        make_event("e2", embedding=[4.0, 5.0, 6.0]),
    ]
    npy_path = tmp_path / "embeddings.npy"
    index_path = tmp_path / "embeddings_index.csv"
    write_embeddings(events, npy_path, index_path)

    matrix = np.load(npy_path)
    assert matrix.shape == (2, 3)
    assert matrix[0].tolist() == [1.0, 2.0, 3.0]

    index = pd.read_csv(index_path)
    assert list(index["event_id"]) == ["e1", "e2"]
    assert list(index["row"]) == [0, 1]


def test_write_embeddings_handles_empty_input(tmp_path):
    npy_path = tmp_path / "embeddings.npy"
    index_path = tmp_path / "embeddings_index.csv"
    write_embeddings([], npy_path, index_path)
    matrix = np.load(npy_path)
    assert matrix.shape == (0, 0)
