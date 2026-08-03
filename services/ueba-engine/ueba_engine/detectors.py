"""Five real detectors, each mapping directly onto one of the brief's
five non-"future" categories, operating on the same inputs every
detector in this module shares: a window's raw feature values, the
per-feature z-scores against that entity's own baseline (`None` where
the baseline is still too young to trust — see `baseline.py`), and the
entity type's Isolation Forest anomaly score.

Design decision — thresholds are z-score-relative, not absolute counts:
`threat-detection-engine/behaviors/credential_attack.py`'s real detector
flags 5 failed logins in 90 seconds for *any* account — a fixed,
population-wide bar. UEBA's `credential_abuse` detector below instead
asks "is this many failures unusual *for this specific account's own
history*" — a user whose job involves frequent legitimate password
retries has a different normal than one who's never failed a login. This
is the actual distinction that justifies UEBA as a separate capability
from the rule-based detectors this project already has, not a
duplicate of them.

Design decision — `z >= 3.0` as the standard trigger bar (three standard
deviations): the conventional statistical threshold for "this is a real
outlier, not noise" (~99.7th percentile for a roughly normal feature),
used consistently across every detector below rather than a different
ad hoc number per detector.
"""

from __future__ import annotations

from .models import DetectionCategory, EntityType, Finding

Z_THRESHOLD = 3.0
Z_THRESHOLD_MODERATE = 2.0
IF_THRESHOLD = 70.0


def _z(z_scores: dict[str, float | None], name: str) -> float:
    value = z_scores.get(name)
    return value if value is not None else 0.0


def detect_insider_threat(entity_id: str, features: dict[str, float], z_scores: dict[str, float | None]) -> Finding | None:
    """USER entity: unusual hours combined with unusual activity volume
    *for this specific person* -- someone with legitimate access
    behaving in a way that departs from their own established pattern,
    the defining signature of an insider-threat signal as opposed to an
    externally-compromised one (which `compromised_account` below covers
    instead)."""
    off_hours_z = _z(z_scores, "off_hours_ratio")
    activity_z = max(_z(z_scores, "process_exec_count"), _z(z_scores, "privesc_attempt_count"))
    if off_hours_z >= Z_THRESHOLD and activity_z >= Z_THRESHOLD_MODERATE:
        return Finding(
            category=DetectionCategory.INSIDER_THREAT, entity_type=EntityType.USER, entity_id=entity_id,
            title=f"Unusual off-hours activity volume for user {entity_id}",
            description=(
                f"Off-hours activity ratio is {off_hours_z:.1f} standard deviations above this user's own "
                f"baseline, alongside elevated activity ({activity_z:.1f}σ) -- a pattern of legitimate-access "
                f"activity outside this person's established working hours."
            ),
            severity_points=min(40.0, 15.0 + 5.0 * (off_hours_z + activity_z)),
            evidence={"off_hours_ratio_z": off_hours_z, "activity_z": activity_z, "off_hours_ratio": features.get("off_hours_ratio")},
        )
    return None


def detect_compromised_account(entity_id: str, features: dict[str, float], z_scores: dict[str, float | None], isolation_forest_score: float | None) -> Finding | None:
    """USER entity: a sudden, multivariate shift away from this account's
    normal behavior -- the Isolation Forest signal is central here
    because a compromised account rarely deviates on just one feature;
    it looks different across many correlated features at once (new
    process mix, new hosts, different timing), which is exactly what a
    single-feature z-score threshold structurally can't see but a
    multivariate anomaly model can."""
    if isolation_forest_score is None or isolation_forest_score < IF_THRESHOLD:
        return None
    max_feature_z = max((v for v in z_scores.values() if v is not None), default=0.0)
    if max_feature_z < Z_THRESHOLD_MODERATE:
        return None
    return Finding(
        category=DetectionCategory.COMPROMISED_ACCOUNT, entity_type=EntityType.USER, entity_id=entity_id,
        title=f"Account {entity_id} behaving unlike its own established pattern",
        description=(
            f"This window scores {isolation_forest_score:.0f}/100 on this user's multivariate behavioral model "
            f"(a combination of features unlike anything in this account's own training history), with at "
            f"least one individual feature {max_feature_z:.1f}σ off baseline."
        ),
        severity_points=min(45.0, isolation_forest_score * 0.5),
        evidence={"isolation_forest_score": isolation_forest_score, "max_feature_z": max_feature_z},
    )


def detect_credential_abuse(entity_id: str, features: dict[str, float], z_scores: dict[str, float | None]) -> Finding | None:
    """USER entity: this account's own failed-login rate is a real
    statistical outlier against its own history -- a brute-force or
    credential-stuffing signal scoped to what's abnormal *for this
    account*, not a population-wide fixed count (see module docstring)."""
    failure_z = _z(z_scores, "login_failure_count")
    if failure_z < Z_THRESHOLD:
        return None
    return Finding(
        category=DetectionCategory.CREDENTIAL_ABUSE, entity_type=EntityType.USER, entity_id=entity_id,
        title=f"Abnormal failed-login rate for user {entity_id}",
        description=(
            f"{features.get('login_failure_count', 0):.0f} failed login(s) this window is {failure_z:.1f}σ "
            f"above this account's own baseline failure rate."
        ),
        severity_points=min(40.0, 15.0 + 5.0 * failure_z),
        evidence={"login_failure_count_z": failure_z, "login_failure_count": features.get("login_failure_count")},
    )


def detect_lateral_movement(entity_id: str, features: dict[str, float], z_scores: dict[str, float | None]) -> Finding | None:
    """USER entity: `distinct_hosts_accessed` spiking against this
    account's own baseline -- the same signal `feature-store/extractors/
    user_activity.py`'s own docstring already names as "a lateral-
    movement signal" for its `user.distinct_hosts_active` feature,
    reimplemented here relative to a learned per-user baseline instead
    of read as a raw count."""
    hosts_z = _z(z_scores, "distinct_hosts_accessed")
    if hosts_z < Z_THRESHOLD:
        return None
    return Finding(
        category=DetectionCategory.LATERAL_MOVEMENT, entity_type=EntityType.USER, entity_id=entity_id,
        title=f"User {entity_id} accessed an unusual number of distinct hosts",
        description=(
            f"{features.get('distinct_hosts_accessed', 0):.0f} distinct host(s) this window is {hosts_z:.1f}σ "
            f"above this user's normal host-access footprint -- consistent with credential reuse across "
            f"multiple systems in a short window."
        ),
        severity_points=min(45.0, 15.0 + 6.0 * hosts_z),
        evidence={"distinct_hosts_accessed_z": hosts_z, "distinct_hosts_accessed": features.get("distinct_hosts_accessed")},
    )


def detect_abnormal_login(entity_type: EntityType, entity_id: str, features: dict[str, float], z_scores: dict[str, float | None]) -> Finding | None:
    """USER or DEVICE entity: a login pattern -- volume, timing, or (for
    a device) how many distinct accounts are using it -- that departs
    from that entity's own baseline. Distinct from `credential_abuse`
    (which is specifically about *failure* rate) and from
    `insider_threat` (which requires elevated non-login activity too,
    not just the login itself)."""
    login_volume_z = _z(z_scores, "login_count")
    off_hours_z = _z(z_scores, "off_hours_ratio")
    login_count = features.get("login_count", 0.0)

    if login_volume_z >= Z_THRESHOLD:
        return Finding(
            category=DetectionCategory.ABNORMAL_LOGIN, entity_type=entity_type, entity_id=entity_id,
            title=f"Abnormal login volume for {entity_type.value} {entity_id}",
            description=f"{login_count:.0f} login(s) this window is {login_volume_z:.1f}σ above baseline.",
            severity_points=min(35.0, 12.0 + 5.0 * login_volume_z),
            evidence={"login_count_z": login_volume_z, "login_count": login_count},
        )
    if login_count > 0 and off_hours_z >= Z_THRESHOLD_MODERATE:
        return Finding(
            category=DetectionCategory.ABNORMAL_LOGIN, entity_type=entity_type, entity_id=entity_id,
            title=f"Off-hours login for {entity_type.value} {entity_id}",
            description=f"A login occurred during a window with off-hours activity {off_hours_z:.1f}σ above baseline.",
            severity_points=min(30.0, 10.0 + 4.0 * off_hours_z),
            evidence={"off_hours_ratio_z": off_hours_z, "login_count": login_count},
        )
    if entity_type is EntityType.DEVICE:
        distinct_users_z = _z(z_scores, "distinct_users_on_device")
        if distinct_users_z >= Z_THRESHOLD:
            return Finding(
                category=DetectionCategory.ABNORMAL_LOGIN, entity_type=entity_type, entity_id=entity_id,
                title=f"Unusual number of distinct accounts on device {entity_id}",
                description=(
                    f"{features.get('distinct_users_on_device', 0):.0f} distinct account(s) active this window "
                    f"is {distinct_users_z:.1f}σ above this device's normal single-owner pattern."
                ),
                severity_points=min(35.0, 12.0 + 5.0 * distinct_users_z),
                evidence={"distinct_users_on_device_z": distinct_users_z},
            )
    return None


# Which detectors apply to which entity type -- the scoring engine looks
# this up rather than every detector re-checking its own applicability.
DETECTORS_BY_ENTITY_TYPE: dict[EntityType, tuple[str, ...]] = {
    EntityType.USER: ("insider_threat", "compromised_account", "credential_abuse", "lateral_movement", "abnormal_login"),
    EntityType.DEVICE: ("abnormal_login",),
}
