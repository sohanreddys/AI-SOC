from analyst.aggregation import build_log_digest, cluster_context, cluster_detections, digest_to_text


def _event(**overrides):
    base = {
        "source": "system", "severity": "info", "host": "h1",
        "timestamp": "2026-07-28T10:00:00.000000Z", "risk_score": 5,
        "description": "routine", "process": None,
    }
    base.update(overrides)
    return base


def _detection(**overrides):
    base = {
        "detection_id": "d1", "host": "h1", "timestamp": "2026-07-28T10:00:00Z",
        "category": "persistence", "severity": "high", "risk_score": 70,
        "title": "x", "rule_id": "PERSIST-001", "evidence": [],
    }
    base.update(overrides)
    return base


class TestLogDigest:
    def test_counts_events_by_category_and_severity(self):
        events = [_event(source="process", severity="critical"), _event(source="system", severity="info")]
        digest = build_log_digest(events)
        assert digest.total_events == 2
        assert digest.category_counts == {"process": 1, "system": 1}
        assert digest.severity_counts == {"critical": 1, "info": 1}

    def test_top_hosts_and_processes_ranked_by_frequency(self):
        events = [
            _event(host="h1", process={"name": "curl"}),
            _event(host="h1", process={"name": "curl"}),
            _event(host="h2", process={"name": "nc"}),
        ]
        digest = build_log_digest(events)
        assert digest.top_hosts[0] == ("h1", 2)
        assert digest.top_processes[0] == ("curl", 2)

    def test_sample_events_are_highest_risk_first(self):
        events = [_event(risk_score=10), _event(risk_score=95), _event(risk_score=50)]
        digest = build_log_digest(events, sample_n=2)
        assert len(digest.sample_high_risk_events) == 2
        assert digest.sample_high_risk_events[0]["risk_score"] == 95

    def test_empty_events_produces_empty_digest(self):
        digest = build_log_digest([])
        assert digest.total_events == 0
        assert digest.start_time is None
        assert digest.sample_high_risk_events == []

    def test_digest_to_text_includes_key_stats(self):
        digest = build_log_digest([_event(host="h1", risk_score=90)])
        text = digest_to_text(digest)
        assert "1 log event(s)" in text
        assert "h1" in text


class TestClusterDetections:
    def test_close_detections_on_same_host_form_one_cluster(self):
        detections = [
            _detection(timestamp="2026-07-28T10:00:00Z", category="persistence"),
            _detection(timestamp="2026-07-28T10:10:00Z", category="reverse_shell"),
        ]
        clusters = cluster_detections(detections, window_seconds=3600)
        assert len(clusters) == 1
        assert set(clusters[0].categories) == {"persistence", "reverse_shell"}

    def test_far_apart_detections_form_separate_clusters(self):
        detections = [
            _detection(timestamp="2026-07-28T10:00:00Z"),
            _detection(timestamp="2026-07-28T14:00:00Z"),
        ]
        clusters = cluster_detections(detections, window_seconds=3600)
        assert len(clusters) == 2

    def test_different_hosts_never_share_a_cluster(self):
        detections = [
            _detection(host="h1", timestamp="2026-07-28T10:00:00Z"),
            _detection(host="h2", timestamp="2026-07-28T10:00:01Z"),
        ]
        clusters = cluster_detections(detections, window_seconds=3600)
        assert len(clusters) == 2
        assert {c.host for c in clusters} == {"h1", "h2"}

    def test_cluster_max_severity_is_the_highest_among_members(self):
        detections = [
            _detection(timestamp="2026-07-28T10:00:00Z", severity="low"),
            _detection(timestamp="2026-07-28T10:05:00Z", severity="critical"),
        ]
        clusters = cluster_detections(detections, window_seconds=3600)
        assert clusters[0].max_severity == "critical"
        assert clusters[0].max_risk_score == 70  # both detections share the default risk_score fixture value

    def test_chained_detections_within_gap_stay_one_cluster_even_if_span_exceeds_window(self):
        # 10:00 -> 10:50 -> 11:40: each gap is 50min (< 60min window), but the
        # first-to-last span is 100min (> window) — chaining must still keep
        # this as one cluster since no single *gap* exceeded the window.
        detections = [
            _detection(timestamp="2026-07-28T10:00:00Z"),
            _detection(timestamp="2026-07-28T10:50:00Z"),
            _detection(timestamp="2026-07-28T11:40:00Z"),
        ]
        clusters = cluster_detections(detections, window_seconds=3600)
        assert len(clusters) == 1
        assert len(clusters[0].detections) == 3

    def test_empty_detections_produces_no_clusters(self):
        assert cluster_detections([]) == []

    def test_cluster_context_includes_detections_and_evidence_text(self):
        detections = [_detection(evidence=[{"timestamp": "2026-07-28T10:00:00Z", "summary": "file write"}])]
        clusters = cluster_detections(detections)
        context = cluster_context(clusters[0])
        assert "file write" in context["evidence_text"]
        assert context["host"] == "h1"
