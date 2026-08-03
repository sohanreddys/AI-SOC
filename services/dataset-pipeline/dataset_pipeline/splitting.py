# Stratified by label (not just by category="normal"/"attack") so every
# split gets a representative mix of all nine attack types plus normal —
# an unstratified split could easily starve the test set of, say,
# ransomware_behavior examples by chance, making test metrics for that
# class meaningless.

from __future__ import annotations

import logging
from collections import Counter
from typing import Sequence

from sklearn.model_selection import train_test_split

from .models import LabeledEvent

logger = logging.getLogger(__name__)


def stratified_split(
    events: Sequence[LabeledEvent],
    train_ratio: float = 0.7,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> tuple[list[LabeledEvent], list[LabeledEvent], list[LabeledEvent]]:
    total = train_ratio + val_ratio + test_ratio
    if abs(total - 1.0) > 1e-6:
        raise ValueError(f"split ratios must sum to 1.0, got {total}")

    events = list(events)
    labels = [e.label for e in events]
    counts = Counter(labels)
    min_class_count = min(counts.values()) if counts else 0

    # sklearn's stratify needs every class to survive two splits with at
    # least one member in each resulting subset -- a rare label with only
    # a couple of examples makes that impossible. Falling back to an
    # unstratified split keeps a small dataset usable instead of raising;
    # logged rather than silent, since it changes the guarantee callers get.
    can_stratify = min_class_count >= 3
    if not can_stratify:
        logger.warning(
            "at least one label has fewer than 3 examples (min=%d, counts=%s) -- "
            "falling back to an unstratified split",
            min_class_count,
            dict(counts),
        )

    train, remainder = train_test_split(
        events, train_size=train_ratio, random_state=seed, stratify=labels if can_stratify else None
    )
    remainder_labels = [e.label for e in remainder] if can_stratify else None
    val_fraction_of_remainder = val_ratio / (val_ratio + test_ratio)
    val, test = train_test_split(
        remainder, train_size=val_fraction_of_remainder, random_state=seed, stratify=remainder_labels
    )
    return train, val, test
