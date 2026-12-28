# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Synthetic unit inputs only; these tests do not represent SOC model performance."""
import pandas as pd
import pytest
from soc.analytics.behavior import evaluate_frame

def frame(labels=False):
    out=[]
    for i,t in enumerate(pd.date_range('2026-01-01',periods=24*9,freq='h',tz='UTC')):
        for entity in ['TEST-A','TEST-B','TEST-C']:
            extreme=i>195 and entity=='TEST-C'
            r={'_time':t.isoformat(),'entity':entity,'total_events':500 if extreme else 10+i%6,'distinct_destinations':70 if extreme else 3,'distinct_ports':10 if extreme else 2,'denied_events':50 if extreme else 0,'sent_bytes':300000 if extreme else 300+i%8,'received_bytes':420+i%9}
            if labels:r['label']=int(extreme)
            out.append(r)
    return pd.DataFrame(out)

def test_chronological_behavior_evaluation():
    x=frame();r=evaluate_frame(x);p=r['partitions']
    assert sum(p[k] for k in ('train_rows','calibration_rows','test_rows'))==len(x)
    assert p['calibration_start']<p['test_start'] and r['label_based_metrics'] is None
    assert r['observed']['test_rows']>0 and r['observed']['robust_deviation_alert_rows']>0
    assert 0<=r['observed']['isol_forest_alert_rows']<=r['observed']['test_rows']
    assert not any('TEST-' in x['entity_ref'] for x in r['top_ranked'])

def test_independent_labels_metrics():
    r=evaluate_frame(frame(True));assert set(r['label_based_metrics'])=={'isolation_forest','robust_deviation'}
    assert all(0<=v<=1 for m in r['label_based_metrics'].values() for v in m.values())

def test_reject_insufficient_or_invalid():
    x=frame();
    with pytest.raises(ValueError):evaluate_frame(x.head(20))
    with pytest.raises(ValueError):evaluate_frame(pd.concat([x,x.head(1)]))
    x.loc[0,'sent_bytes']=-1
    with pytest.raises(ValueError):evaluate_frame(x)

def test_no_entity_time_overlap_between_splits():
    x=frame();r=evaluate_frame(x);a=pd.Timestamp(r['partitions']['calibration_start']);b=pd.Timestamp(r['partitions']['test_start']);t=pd.to_datetime(x._time,utc=True)
    assert r['partitions']['train_rows']==int((t<a).sum())
    assert r['partitions']['test_rows']==int((t>=b).sum())


def test_realistic_short_baseline_audit_rejects_training():
    from soc.analytics.behavior import audit_frame
    x=frame().head(75)
    report=audit_frame(x)
    assert report['data']['rows']==75
    assert report['data']['span_hours']==24
    assert report['data']['observed_hour_bins']==25
    assert report['data']['entities']==3
    assert report['readiness']['eligible_for_evaluation'] is False
    assert report['model_trained'] is False
    assert 'TEST-A' not in str(report)
    with pytest.raises(ValueError,match='Insufficient baseline'):evaluate_frame(x)


def test_audit_long_enough_and_invalid_counts():
    from soc.analytics.behavior import audit_frame
    x=frame()
    assert audit_frame(x)['readiness']['eligible_for_evaluation'] is True
    x['received_bytes']=x.received_bytes.astype(float)
    x.loc[0,'received_bytes']=0.5
    with pytest.raises(ValueError,match='integers'):audit_frame(x)


def test_comparison_overlap_and_fit_only_review_context():
    x=frame()
    r=evaluate_frame(x)
    o=r['observed']
    assert o['both_methods_flagged_rows']+o['isolation_forest_only_rows']==o['isol_forest_alert_rows']
    assert o['both_methods_flagged_rows']+o['statistical_baseline_only_rows']==o['robust_deviation_alert_rows']
    assert sum(o[k] for k in ('both_methods_flagged_rows','isolation_forest_only_rows','statistical_baseline_only_rows','neither_method_flagged_rows'))==o['test_rows']
    assert sum(day['observations'] for day in r['by_utc_day'])==o['test_rows']
    fit=x[pd.to_datetime(x._time,utc=True)<pd.Timestamp(r['partitions']['calibration_start'])]
    aliases={v:f'ENTITY-{i:05d}' for i,v in enumerate(sorted(set(x.entity)),1)}
    reverse={v:k for k,v in aliases.items()}
    for row in r['top_ranked']:
        e=reverse[row['entity_ref']]
        assert row['review_context']['entity_fit_rows']==len(fit[fit.entity==e])
        assert len(row['review_context']['largest_feature_shifts'])==3


def test_multiple_exports_reject_overlaps_and_preserve_provenance(tmp_path):
    from soc.analytics.inputs import load_hourly_exports
    import hashlib
    x=frame()
    a,b=tmp_path/'private-a.csv',tmp_path/'private-b.csv'
    x.iloc[:300].to_csv(a,index=False)
    x.iloc[300:].to_csv(b,index=False)
    combined,manifest=load_hourly_exports([a,b])
    assert len(combined)==len(x)
    assert manifest[0]['sha256']==hashlib.sha256(a.read_bytes()).hexdigest()
    assert 'private-a.csv' not in str(manifest)
    with pytest.raises(ValueError,match='Duplicate entity-hour'):load_hourly_exports([a,a])


def test_review_routing_preserves_flagged_observations():
    r=evaluate_frame(frame())
    routing=r["analyst_routing"]
    assert sum(routing[k] for k in ("new_asset_review","limited_history_review","established_entity_review"))==r["observed"]["isol_forest_alert_rows"]
    assert not r["review_queue_truncated"]
    assert len(r["review_queue"])==r["observed"]["isol_forest_alert_rows"]
    assert all(item["flagged"] for item in r["review_queue"])
