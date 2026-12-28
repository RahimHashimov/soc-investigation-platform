# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Controlled regression fixtures, not incident or ML performance evidence."""
import pandas as pd
import pytest

from soc.analytics.pivot import audit_pivot
from soc.analytics.review import prepare_review


def review():
    return {"entity_ref":"ENTITY-00001","earliest":"2026-01-03T00:00:00+00:00",
            "latest_exclusive":"2026-01-03T01:00:00+00:00",
            "expected_feature_observation":{"total_events":5,"distinct_destinations":2,
                "distinct_ports":2,"denied_events":2,"sent_bytes":20,"received_bytes":200}}


def pivot():
    return pd.DataFrame([
        {"ml_dst":"203.0.113.1","ml_port":443,"ml_action":"close","ml_dstrole":"wan","ml_utm":"unknown","events":3,"sent_bytes":20,"received_bytes":200},
        {"ml_dst":"203.0.113.2","ml_port":137,"ml_action":"deny","ml_dstrole":"undefined","ml_utm":"unknown","events":2,"sent_bytes":0,"received_bytes":0},
    ])


def test_pivot_exact_reconciliation_and_privacy():
    report=audit_pivot(pivot(),review())
    assert report["matching_features"]==6
    assert report["status"]=="feature_reconciled"
    assert report["disposition"]=="unreviewed_independent_evidence_required"
    assert "203.0.113." not in str(report)
    assert report["destination_concentration"]["top_five_destinations_received_fraction"]==1


def test_pivot_mismatch_is_not_success():
    x=pivot()
    x.loc[0,"received_bytes"]=201
    report=audit_pivot(x,review())
    assert report["status"]=="feature_mismatch"
    assert report["comparisons"]["received_bytes"]["difference"]==1


def test_pivot_rejects_duplicate_and_invalid_denial():
    x=pivot()
    with pytest.raises(ValueError,match="Duplicate"):audit_pivot(pd.concat([x,x]),review())
    x["denied_events"]=[1,2]
    with pytest.raises(ValueError,match="Explicit denied"):audit_pivot(x,review())


def test_private_candidate_requires_matching_manifest_and_safe_ip():
    x=pd.DataFrame([{"_time":"2026-01-03T00:00:00+00:00","entity":"192.0.2.1",
                    **review()["expected_feature_observation"]}])
    manifest=[{"sha256":"controlled-fixture"}]
    report={"source_manifest":manifest,"partitions":{"test_start":"2026-01-03T00:00:00+00:00"},
            "review_queue":[{"entity_ref":"ENTITY-00001","time":"2026-01-03T00:00:00+00:00",
                             "flagged":True,"review_route":"new_asset_review"}]}
    private=prepare_review(x,manifest,report)
    assert private["disposition"]=="unreviewed"
    assert private["source_ip"]=="192.0.2.1"
    assert 'ml_src="192.0.2.1"' in private["spl"]
    assert private["expected_feature_observation"]==review()["expected_feature_observation"]
    with pytest.raises(ValueError,match="manifest"):prepare_review(x,[],report)
    x.loc[0,"entity"]='not-an-ip"'
    with pytest.raises(ValueError):prepare_review(x,manifest,report)
