from __future__ import annotations

from threat_intel.actor_mapping import (
    from_misp_galaxy_tag,
    from_opencti_campaign,
    from_opencti_intrusion_set,
    from_otx_adversary,
    from_stix_campaign,
    from_stix_threat_actor,
    known_aliases_for,
)
from threat_intel.context import Campaign, ThreatActor


def test_known_aliases_for_curated_group():
    assert "Fancy Bear" in known_aliases_for("APT28")
    assert "Fancy Bear" in known_aliases_for("apt28")  # case-insensitive


def test_known_aliases_for_unknown_group_is_empty():
    assert known_aliases_for("Some Unheard Of Group") == ()


def test_from_stix_threat_actor_uses_own_aliases_when_present():
    obj = {"name": "Custom Group", "aliases": ["Alias1"], "description": "d", "confidence": 70}
    actor = from_stix_threat_actor(obj, "taxii")
    assert actor.name == "Custom Group"
    assert actor.aliases == ("Alias1",)
    assert actor.confidence == 70.0


def test_from_stix_threat_actor_falls_back_to_known_aliases():
    obj = {"name": "APT28"}
    actor = from_stix_threat_actor(obj, "taxii")
    assert "Fancy Bear" in actor.aliases


def test_from_stix_threat_actor_missing_name_returns_none():
    assert from_stix_threat_actor({}, "taxii") is None


def test_from_stix_campaign():
    obj = {"name": "Op Ghost", "aliases": ["OpGhost"], "first_seen": "2025-01-01", "last_seen": "2025-06-01"}
    campaign = from_stix_campaign(obj, "taxii")
    assert campaign.name == "Op Ghost"
    assert campaign.first_seen == "2025-01-01"


def test_from_misp_galaxy_tag_actor():
    result = from_misp_galaxy_tag('misp-galaxy:threat-actor="APT29 - G0016"')
    assert isinstance(result, ThreatActor)
    assert result.name == "APT29"


def test_from_misp_galaxy_tag_intrusion_set_alias():
    result = from_misp_galaxy_tag('misp-galaxy:mitre-intrusion-set="APT28 - G0007"')
    assert isinstance(result, ThreatActor)
    assert result.name == "APT28"


def test_from_misp_galaxy_tag_campaign():
    result = from_misp_galaxy_tag('misp-galaxy:campaign="Operation Ghost"')
    assert isinstance(result, Campaign)
    assert result.name == "Operation Ghost"


def test_from_misp_galaxy_tag_unrelated_tag_returns_none():
    assert from_misp_galaxy_tag("tlp:white") is None


def test_from_opencti_intrusion_set():
    node = {"name": "APT28", "aliases": [], "confidence": 60}
    actor = from_opencti_intrusion_set(node)
    assert actor.name == "APT28"
    assert actor.confidence == 60.0
    assert "Fancy Bear" in actor.aliases  # falls back to curated table since OpenCTI reported no aliases


def test_from_opencti_campaign():
    node = {"name": "Op X", "first_seen": "2025-01-01"}
    campaign = from_opencti_campaign(node)
    assert campaign.name == "Op X"


def test_from_otx_adversary_non_empty():
    actor = from_otx_adversary("APT28")
    assert actor.name == "APT28"


def test_from_otx_adversary_empty_or_missing_returns_none():
    assert from_otx_adversary("") is None
    assert from_otx_adversary(None) is None
    assert from_otx_adversary("   ") is None
