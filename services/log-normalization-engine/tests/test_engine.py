import json

from normalizer.engine import NormalizationEngine
from normalizer.parsers import REGISTRY
from normalizer.sink import RotatingJSONLWriter


def _write_raw_events(path, events):
    with open(path, "w") as fh:
        for event in events:
            fh.write(json.dumps(event) + "\n")


def test_run_once_processes_every_line_and_writes_output(tmp_path):
    input_dir = tmp_path / "raw"
    input_dir.mkdir()
    output_dir = tmp_path / "normalized"

    events = [
        {
            "source": "process_monitor",
            "event_type": "process_start",
            "timestamp_utc": "2026-07-28T10:00:00.000000Z",
            "host_id": "h1",
            "severity": "info",
            "data": {"pid": 1, "name": "curl", "exe": "/usr/bin/curl", "cmdline": ["curl"], "username": "u"},
        },
        {
            "source": "macos_auth_log",
            "event_type": "auth_event",
            "timestamp_utc": "2026-07-28T10:00:01.000000Z",
            "host_id": "h1",
            "severity": "high",
            "data": {"process": "loginwindow", "message": "authentication failed", "result": "failure"},
        },
    ]
    _write_raw_events(input_dir / "events.jsonl", events)

    sink = RotatingJSONLWriter(directory=output_dir)
    engine = NormalizationEngine(registry=REGISTRY, sink=sink)
    count = engine.run_once(input_dir)
    sink.close()

    assert count == 2
    assert engine.processed_count == 2
    assert engine.error_count == 0

    output_lines = (output_dir / "normalized_events.jsonl").read_text().strip().splitlines()
    assert len(output_lines) == 2
    parsed = [json.loads(line) for line in output_lines]
    assert {row["source"] for row in parsed} == {"process", "authentication"}


def test_unknown_source_falls_back_to_generic_without_crashing(tmp_path):
    input_dir = tmp_path / "raw"
    input_dir.mkdir()
    output_dir = tmp_path / "normalized"

    _write_raw_events(
        input_dir / "events.jsonl",
        [
            {
                "source": "some_future_collector_v2",
                "event_type": "mystery_event",
                "timestamp_utc": "2026-07-28T10:00:00.000000Z",
                "host_id": "h1",
                "severity": "info",
                "data": {"anything": "goes"},
            }
        ],
    )

    sink = RotatingJSONLWriter(directory=output_dir)
    engine = NormalizationEngine(registry=REGISTRY, sink=sink)
    engine.run_once(input_dir)
    sink.close()

    row = json.loads((output_dir / "normalized_events.jsonl").read_text().strip())
    assert row["source"] == "unknown"
    assert "some_future_collector_v2" in row["description"]


def test_malformed_json_line_produces_error_event_not_a_crash(tmp_path):
    input_dir = tmp_path / "raw"
    input_dir.mkdir()
    output_dir = tmp_path / "normalized"

    (input_dir / "events.jsonl").write_text("{not valid json\n")

    sink = RotatingJSONLWriter(directory=output_dir)
    engine = NormalizationEngine(registry=REGISTRY, sink=sink)
    count = engine.run_once(input_dir)
    sink.close()

    assert count == 1
    assert engine.error_count == 1
    row = json.loads((output_dir / "normalized_events.jsonl").read_text().strip())
    assert row["event_type"] == "normalization_error"
    assert row["raw_log"] == "{not valid json"


def test_every_source_in_registry_round_trips_through_run_once(tmp_path):
    """Every one of the 8 registered sources produces exactly one valid,
    schema-complete UnifiedEvent — a broad regression net so a future change
    to base.py or a parser can't silently break one source without a test
    failing."""
    input_dir = tmp_path / "raw"
    input_dir.mkdir()
    output_dir = tmp_path / "normalized"

    sample_data = {
        "macos_unified_log": {"subsystem": "s", "process": "p", "pid": 1, "message": "m"},
        "macos_auth_log": {"process": "loginwindow", "message": "authentication succeeded", "result": "success"},
        "process_monitor": {"pid": 1, "name": "n", "exe": "/bin/n", "cmdline": ["n"], "username": "u"},
        "network_monitor": {"pid": 1, "local_address": "127.0.0.1:1", "remote_address": "1.2.3.4:2", "status": "ESTABLISHED"},
        "tshark": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "src_port": 1, "dst_port": 2, "protocol": "TCP", "frame_len": 60},
        "zeek": {"id": {"orig_h": "1.1.1.1", "orig_p": 1, "resp_h": "2.2.2.2", "resp_p": 2}, "proto": "tcp"},
        "file_monitor": {"path": "/tmp/x", "src_path": "/tmp/x", "is_directory": False},
        "crash_report": {"process": "App", "exception_type": "EXC_CRASH", "crashed_thread": "0"},
    }
    events = [
        {
            "source": source,
            "event_type": "zeek_conn" if source == "zeek" else "event",
            "timestamp_utc": "2026-07-28T10:00:00.000000Z",
            "host_id": "h1",
            "severity": "info",
            "data": data,
        }
        for source, data in sample_data.items()
    ]
    _write_raw_events(input_dir / "events.jsonl", events)

    sink = RotatingJSONLWriter(directory=output_dir)
    engine = NormalizationEngine(registry=REGISTRY, sink=sink)
    engine.run_once(input_dir)
    sink.close()

    lines = (output_dir / "normalized_events.jsonl").read_text().strip().splitlines()
    assert len(lines) == len(sample_data)
    for line in lines:
        row = json.loads(line)
        assert row["description"]
        assert row["source"]
        assert isinstance(row["risk_score"], int)
        assert 0 <= row["risk_score"] <= 100
