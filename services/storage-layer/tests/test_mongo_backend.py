from __future__ import annotations

from storage.backends.mongo_backend import AlertMongoRepository, SummaryMongoRepository, ThreatIntelMongoRepository
from storage.models import AlertRecord, SummaryRecord, ThreatIntelRecord


async def test_alert_insert_get_and_fingerprint_lookup(mongo_db):
    repo = AlertMongoRepository(mongo_db)
    await repo.ensure_indexes()

    alert = AlertRecord(alert_id="a1", fingerprint="fp-1", host="h1", severity="critical", mitre_mapping=[{"id": "T1003"}])
    await repo.insert(alert)

    assert (await repo.get(alert.id)).alert_id == "a1"
    assert (await repo.get_by_fingerprint("fp-1")).id == alert.id
    assert await repo.get_by_fingerprint("no-such-fp") is None


async def test_alert_update_status_and_query_filters(mongo_db):
    repo = AlertMongoRepository(mongo_db)
    await repo.ensure_indexes()
    await repo.insert(AlertRecord(alert_id="a1", fingerprint="f1", host="h1", severity="critical", status="new"))
    await repo.insert(AlertRecord(alert_id="a2", fingerprint="f2", host="h1", severity="low", status="new"))

    a1 = (await repo.query(host="h1", severity="critical"))[0]
    updated = await repo.update_status(a1.id, "acknowledged")
    assert updated is True
    assert (await repo.get(a1.id)).status == "acknowledged"

    filtered = await repo.query(host="h1", severity="critical")
    assert len(filtered) == 1 and filtered[0].alert_id == "a1"


async def test_summary_nested_content_and_cluster_query(mongo_db):
    repo = SummaryMongoRepository(mongo_db)
    await repo.ensure_indexes()

    await repo.insert(
        SummaryRecord(
            report_id="r1", summary_type="executive_report", incident_cluster_id="c1",
            content={"headline": "x", "impact": {"scope": "3 hosts", "severity": "high"}},
        )
    )
    await repo.insert(SummaryRecord(report_id="r2", summary_type="soc_comment", incident_cluster_id="c2", content={"text": "y"}))

    results = await repo.query(incident_cluster_id="c1")
    assert len(results) == 1
    assert results[0].content["impact"]["scope"] == "3 hosts"


async def test_threat_intel_upsert_is_idempotent_on_indicator_key(mongo_db):
    repo = ThreatIntelMongoRepository(mongo_db)
    await repo.ensure_indexes()

    await repo.upsert(ThreatIntelRecord(indicator_type="hash", indicator_value="deadbeef", overall_malicious=True, overall_score=90.0))
    await repo.upsert(ThreatIntelRecord(indicator_type="hash", indicator_value="deadbeef", overall_malicious=False, overall_score=0.0))

    record = await repo.get("hash", "deadbeef")
    assert record.overall_malicious is False

    all_records = await repo.query()
    assert len(all_records) == 1


async def test_threat_intel_query_malicious_only(mongo_db):
    repo = ThreatIntelMongoRepository(mongo_db)
    await repo.ensure_indexes()
    await repo.upsert(ThreatIntelRecord(indicator_type="url", indicator_value="http://bad.example.com", overall_malicious=True, overall_score=100.0))
    await repo.upsert(ThreatIntelRecord(indicator_type="url", indicator_value="http://good.example.com", overall_malicious=False, overall_score=0.0))

    malicious = await repo.query(malicious_only=True)
    assert len(malicious) == 1
    assert malicious[0].indicator_value == "http://bad.example.com"
