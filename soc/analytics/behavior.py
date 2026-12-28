# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Chronological Isolation Forest evaluation on entity-hour firewall features.

Training and thresholds use only historical partitions. Without independent labels,
results describe anomaly ranking and alert volume, not attack-detection accuracy.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score,recall_score,average_precision_score

FEATURES=['total_events','distinct_destinations','distinct_ports','denied_events','sent_bytes','received_bytes']


def validate_frame(frame):
    """Return validated, chronologically sorted data; never train during validation."""
    required=['_time','entity',*FEATURES]
    if not set(required).issubset(frame.columns):raise ValueError('Baseline is missing required entity-hour feature columns')
    if frame.empty or len(frame)>1_000_000:raise ValueError('Baseline must contain 1–1,000,000 rows')
    df=frame[required+(['label'] if 'label' in frame else [])].copy()
    if df['entity'].isna().any() or df['entity'].astype(str).str.strip().eq('').any():raise ValueError('Missing entity')
    df['entity']=df.entity.astype(str)
    # SPL exports either offset-bearing timestamps or epoch seconds.
    raw=df['_time'].astype(str).str.strip()
    if raw.str.fullmatch(r'\d+(?:\.\d+)?').all():
        df['_time']=pd.to_datetime(pd.to_numeric(raw),unit='s',utc=True,errors='raise')
    else:
        if not raw.str.contains(r'(?:Z|[+-]\d\d:?\d\d)$',regex=True).all():raise ValueError('All baseline timestamps must include an explicit offset')
        df['_time']=pd.to_datetime(raw,utc=True,format='mixed',errors='raise')
    if not df['_time'].eq(df['_time'].dt.floor('h')).all():raise ValueError('Baseline timestamps must identify hourly bins')
    if df.duplicated(['entity','_time']).any():raise ValueError('Duplicate entity-hour rows; aggregate before training')
    for key in FEATURES:df[key]=pd.to_numeric(df[key],errors='raise')
    matrix=df[FEATURES].to_numpy(dtype=float)
    if not np.isfinite(matrix).all() or (matrix<0).any():raise ValueError('Missing, negative or nonfinite features')
    if not np.equal(matrix,np.floor(matrix)).all():raise ValueError('Traffic counts and byte counters must be integers')
    if (df['total_events']<=0).any() or (df['denied_events']>df['total_events']).any():raise ValueError('Inconsistent event counts')
    for k in ('distinct_destinations','distinct_ports'):
        if (df[k]>df.total_events).any():raise ValueError('Distinct counts cannot exceed total events')
    if 'label' in df:
        # Labels must be independently reviewed (0 benign, 1 incident); no severity or rule score leakage.
        df['label']=pd.to_numeric(df.label,errors='raise')
        if not df.label.isin([0,1]).all():raise ValueError('Optional labels must be independently reviewed binary 0/1')
    return df.sort_values(['_time','entity'],kind='stable').reset_index(drop=True)


def audit_frame(frame):
    """Report privacy-preserving aggregates and baseline readiness without fitting a model."""
    df=validate_frame(frame)
    times=df['_time'].drop_duplicates()
    observed_hours=len(times)
    span_hours=(times.iloc[-1]-times.iloc[0]).total_seconds()/3600
    entities=int(df.entity.nunique())
    counts=df.groupby('entity').size()
    checks={
        'minimum_duration':span_hours>=6.95*24,
        'minimum_observed_hours':observed_hours>=72,
        'minimum_rows':len(df)>=200,
    }
    partitions=None
    if all(checks.values()):
        i,j=int(observed_hours*.60),int(observed_hours*.80)
        a,b=times.iloc[i],times.iloc[j]
        fit=df[df._time<a]
        calibrate=df[(df._time>=a)&(df._time<b)]
        test=df[df._time>=b]
        if 'label' in df:
            fit=fit[fit.label==0]
            calibrate=calibrate[calibrate.label==0]
        partitions={'fit_rows':len(fit),'calibration_fit_rows':len(calibrate),'test_rows':len(test)}
        checks['minimum_partition_rows']=len(fit)>=100 and len(calibrate)>=30 and len(test)>=30
    return {
        'schema_version':1,
        'data':{'rows':len(df),'entities':entities,'span_hours':span_hours,
                'observed_hour_bins':observed_hours,'missing_hour_bins':int(span_hours)+1-observed_hours,
                'missing_values':0,'duplicate_entity_hours':0,
                'independent_labels_supplied':'label' in df,
                'entities_observed_every_hour':int((counts==observed_hours).sum()),
                'entities_observed_once':int((counts==1).sum())},
        'aggregate':{**{k:int(df[k].sum()) for k in ('total_events','denied_events','sent_bytes','received_bytes')},
                     'entity_hours_with_denials':int((df.denied_events>0).sum())},
        'readiness':{'minimum_elapsed_days':6.95,'minimum_observed_hour_bins':72,'minimum_rows':200,
                     'checks':checks,'partitions':partitions,'eligible_for_evaluation':all(checks.values())},
        'model_trained':False,
        'interpretation':'Coverage and schema audit only. Aggregate counts are reported traffic records and counters, not deduplicated sessions or independent attack labels.'
    }


def evaluate_frame(frame,alert_quantile=.99,seed=42):
    if not 0.9<=alert_quantile<1:raise ValueError('Alert quantile must be at least .90 and below 1')
    df=validate_frame(frame)
    times=list(df['_time'].drop_duplicates()); span=(times[-1]-times[0]).total_seconds()/86400
    if span<6.95 or len(times)<72 or len(df)<200:raise ValueError('Insufficient baseline: at least seven days, 72 observed hourly bins and 200 entity-hour rows required')
    i,j=int(len(times)*.60),int(len(times)*.80);a,b=times[i],times[j]
    train=df[df._time<a];calib=df[(df._time>=a)&(df._time<b)];test=df[df._time>=b]
    fit=train[train.label==0] if 'label' in df else train
    calibration=calib[calib.label==0] if 'label' in df else calib
    if len(fit)<100 or len(calibration)<30 or len(test)<30:raise ValueError('Insufficient rows in train, calibration or test partition')
    transform=lambda d:np.log1p(d[FEATURES].to_numpy(dtype=float))
    model=IsolationForest(n_estimators=200,random_state=seed,n_jobs=1,contamination='auto');model.fit(transform(fit))
    cal_scores=-model.score_samples(transform(calibration));threshold=float(np.quantile(cal_scores,alert_quantile))
    baseline_center=fit[FEATURES].median().to_numpy(float);baseline_mad=np.abs(fit[FEATURES].to_numpy(float)-baseline_center);baseline_mad=np.maximum(np.median(baseline_mad,axis=0),1.0)
    baseline_score=lambda d:np.max(np.abs(d[FEATURES].to_numpy(float)-baseline_center)/baseline_mad,axis=1)
    rule_threshold=float(np.quantile(baseline_score(calibration),alert_quantile));rule_scores=baseline_score(test)
    scores=-model.score_samples(transform(test));pred=scores>threshold;rule_pred=rule_scores>rule_threshold
    measured={'isol_forest_alert_rows':int(pred.sum()),'robust_deviation_alert_rows':int(rule_pred.sum()),'test_rows':len(test),
              'model_alert_fraction':float(pred.mean()),'baseline_alert_fraction':float(rule_pred.mean()),
              'test_observed_entity_days':int(test.assign(day=test['_time'].dt.date)[['entity','day']].drop_duplicates().shape[0])}
    measured['model_alerts_per_observed_entity_day']=measured['isol_forest_alert_rows']/measured['test_observed_entity_days']
    measured['baseline_alerts_per_observed_entity_day']=measured['robust_deviation_alert_rows']/measured['test_observed_entity_days']
    unseen=~test.entity.isin(fit.entity)
    measured.update({
        'both_methods_flagged_rows':int((pred & rule_pred).sum()),
        'isolation_forest_only_rows':int((pred & ~rule_pred).sum()),
        'statistical_baseline_only_rows':int((rule_pred & ~pred).sum()),
        'neither_method_flagged_rows':int((~pred & ~rule_pred).sum()),
        'isolation_forest_flagged_entities':int(test.loc[pred,'entity'].nunique()),
        'statistical_baseline_flagged_entities':int(test.loc[rule_pred,'entity'].nunique()),
        'test_rows_for_entities_unseen_in_fit':int(unseen.sum()),
        'isolation_forest_flags_for_unseen_entities':int((pred & unseen).sum()),
        'statistical_flags_for_unseen_entities':int((rule_pred & unseen).sum())
    })
    calibration_observed={
        'rows':len(calibration),
        'isolation_forest_flagged_rows':int((cal_scores>threshold).sum()),
        'statistical_baseline_flagged_rows':int((baseline_score(calibration)>rule_threshold).sum())
    }
    by_day=[]
    scored=test.assign(model_flag=pred,baseline_flag=rule_pred)
    for day,group in scored.groupby(scored['_time'].dt.date):
        by_day.append({'utc_day':day.isoformat(),'observations':len(group),
                       'model_flags':int(group.model_flag.sum()),'baseline_flags':int(group.baseline_flag.sum())})
    metrics={}
    if 'label' in df and len(set(test.label))==2:
        for name,sc,pr in [('isolation_forest',scores,pred),('robust_deviation',rule_scores,rule_pred)]:
            metrics[name]={'precision':float(precision_score(test.label,pr,zero_division=0)),'recall':float(recall_score(test.label,pr,zero_division=0)),'average_precision':float(average_precision_score(test.label,sc))}
    ranked=sorted(zip(test.to_dict('records'),scores,pred,rule_scores,rule_pred),key=lambda x:-x[1])
    aliases={value:f'ENTITY-{i:05d}' for i,value in enumerate(sorted(set(df.entity)),1)}
    # Analyst review context, not model feature attribution. All references are from fit only.
    medians=fit.groupby('entity')[FEATURES].median()
    history=fit.groupby('entity').size()
    pooled=fit[FEATURES].median().to_numpy(float)
    fit_counts=test.entity.map(history).fillna(0).to_numpy()
    routing={
        'new_asset_review':int((pred & (fit_counts==0)).sum()),
        'limited_history_review':int((pred & (fit_counts>0) & (fit_counts<24)).sum()),
        'established_entity_review':int((pred & (fit_counts>=24)).sum()),
        'policy':'Route every Isolation Forest flag for analyst review; no cold-start suppression or malicious verdict.'
    }
    def review_record(item):
        r,s,p,bs,bp=item
        entity=r['entity']; available=int(history.get(entity,0))
        personal=available>=24
        reference=medians.loc[entity].to_numpy(float) if personal else pooled
        values=np.array([r[f] for f in FEATURES],dtype=float)
        # +1 prevents infinite ratios for zero counters. Signed log2 ratio is descriptive, not SHAP.
        shifts=np.log2((values+1)/(reference+1))
        order=np.argsort(-np.abs(shifts),kind='stable')[:3]
        return {'time':r['_time'].isoformat(),'entity_ref':aliases[entity],
                    'review_route':'new_asset_review' if available==0 else 'limited_history_review' if not personal else 'established_entity_review',
                    'score':float(s),'flagged':bool(p),'baseline_flagged':bool(bp),'baseline_score':float(bs),
                    'review_context':{'reference':'entity_fit_median' if personal else 'pooled_fit_median',
                                      'entity_fit_rows':available,
                                      'largest_feature_shifts':[{'feature':FEATURES[j],'log2_ratio_plus_one':round(float(shifts[j]),3)} for j in order]}}
    top=[review_record(item) for item in ranked[:20]]
    flagged=[item for item in ranked if item[2]]
    review_queue=[review_record(item) for item in flagged[:1000]]
    return {'method':'IsolationForest vs robust median-deviation baseline','model_trained':True,'seed':seed,'features':FEATURES,'alert_quantile':alert_quantile,
            'data':{'rows':len(df),'days_spanned':round(span,3),'distinct_hour_bins':len(times),'labeled':'label' in df},
            'partitions':{'train_rows':len(train),'fit_rows':len(fit),'calibration_rows':len(calib),'calibration_fit_rows':len(calibration),'test_rows':len(test),'calibration_start':a.isoformat(),'test_start':b.isoformat()},
            'thresholds':{'isolation_forest':threshold,'robust_deviation':rule_threshold},'observed':measured,
            'calibration_observed':calibration_observed,'by_utc_day':by_day,
            'label_based_metrics':metrics or None,'top_ranked':top,
            'analyst_routing':routing,'review_queue':review_queue,'review_queue_truncated':len(flagged)>len(review_queue),
            'interpretation':'Independent test labels required for detection accuracy; unsupervised scores identify unusual feature patterns, not attacks.'}
