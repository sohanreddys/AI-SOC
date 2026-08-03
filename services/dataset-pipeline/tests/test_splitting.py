from __future__ import annotations

from collections import Counter

import pytest

from dataset_pipeline.splitting import stratified_split

from .conftest import make_event


def _balanced_events(n_per_label: int, labels: list[str]) -> list:
    events = []
    for label in labels:
        for i in range(n_per_label):
            events.append(make_event(f"{label}-{i}", label=label))
    return events


def test_split_ratios_are_respected_within_rounding():
    events = _balanced_events(30, ["normal", "port_scan"])
    train, val, test = stratified_split(events, 0.7, 0.15, 0.15, seed=1)
    total = len(events)
    assert abs(len(train) / total - 0.7) < 0.05
    assert abs(len(val) / total - 0.15) < 0.05
    assert abs(len(test) / total - 0.15) < 0.05


def test_every_event_appears_in_exactly_one_split():
    events = _balanced_events(20, ["normal", "port_scan", "reverse_shell"])
    train, val, test = stratified_split(events, seed=2)
    all_ids = [e.event_id for e in train] + [e.event_id for e in val] + [e.event_id for e in test]
    assert sorted(all_ids) == sorted(e.event_id for e in events)
    assert len(all_ids) == len(set(all_ids))


def test_stratification_preserves_label_proportions_across_splits():
    events = _balanced_events(40, ["normal", "port_scan"])  # exactly balanced 50/50
    train, val, test = stratified_split(events, seed=3)
    for split in (train, val, test):
        counts = Counter(e.label for e in split)
        assert counts["normal"] == counts["port_scan"]  # still balanced after stratified splitting


def test_invalid_ratios_raise():
    events = _balanced_events(5, ["normal"])
    with pytest.raises(ValueError):
        stratified_split(events, train_ratio=0.5, val_ratio=0.5, test_ratio=0.5)


def test_rare_label_falls_back_to_unstratified_without_raising(caplog):
    events = _balanced_events(20, ["normal"]) + [make_event("rare-1", label="rare_attack")]
    train, val, test = stratified_split(events, seed=4)  # must not raise despite the singleton class
    assert len(train) + len(val) + len(test) == len(events)
