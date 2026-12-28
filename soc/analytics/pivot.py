# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Reconcile a bounded Splunk traffic pivot with the original ML feature observation."""
import numpy as np
import pandas as pd

from soc.analytics.behavior import FEATURES

KEYS = ["ml_dst", "ml_port", "ml_action", "ml_dstrole", "ml_utm"]
COUNTERS = ["events", "sent_bytes", "received_bytes"]
ACTIONS = {"close", "client-rst", "server-rst", "timeout", "deny"}


def audit_pivot(frame, review):
    if not set(KEYS + COUNTERS).issubset(frame.columns) or frame.empty:
        raise ValueError("Pivot is missing required grouped features or contains no rows")
    if len(frame)>100_000:
        raise ValueError("Pivot exceeds the bounded review size")
    df=frame[KEYS+COUNTERS+(['denied_events'] if 'denied_events' in frame else [])].copy()
    if df.isna().any().any():
        raise ValueError("Pivot contains missing group keys or counters; inspect source coverage")
    for key in KEYS:
        df[key]=df[key].astype(str)
        if df[key].str.strip().eq("").any():
            raise ValueError("Pivot contains empty group keys")
    if df.duplicated(KEYS).any():
        raise ValueError("Duplicate grouped pivot key")
    if not df.ml_action.isin(ACTIONS).all():
        raise ValueError("Pivot includes actions outside the selected feature population")
    for key in COUNTERS+(['denied_events'] if 'denied_events' in df else []):
        df[key]=pd.to_numeric(df[key],errors="raise")
        values=df[key].to_numpy(dtype=float)
        if not np.isfinite(values).all() or (values<0).any() or not np.equal(values,np.floor(values)).all():
            raise ValueError("Pivot counters must be finite nonnegative integers")
    if (df.events<=0).any():
        raise ValueError("Every pivot group must represent at least one event")
    df['derived_denied_events']=df.events.where((df.ml_action=="deny") | (df.ml_utm=="block"),0)
    if 'denied_events' in df and not df.denied_events.eq(df.derived_denied_events).all():
        raise ValueError("Explicit denied counts disagree with grouped actions")
    known_ports=df.loc[df.ml_port.ne("unknown"),"ml_port"]
    if not known_ports.str.fullmatch(r"\d{1,5}").all() or (known_ports.astype(int)>65535).any():
        raise ValueError("Invalid grouped destination port")
    aggregate={
        "total_events":int(df.events.sum()),
        "distinct_destinations":int(df.loc[df.ml_dst.ne("unknown"),"ml_dst"].nunique()),
        "distinct_ports":int(known_ports.astype(int).nunique()),
        "denied_events":int(df.derived_denied_events.sum()),
        "sent_bytes":int(df.sent_bytes.sum()),
        "received_bytes":int(df.received_bytes.sum())
    }
    expected=review.get("expected_feature_observation", {})
    if set(expected)!=set(FEATURES) or not all(type(v) is int and v>=0 for v in expected.values()):
        raise ValueError("Private review does not contain a valid expected feature observation")
    comparisons={feature:{"expected":expected[feature],"observed":aggregate[feature],
                          "difference":aggregate[feature]-expected[feature]} for feature in FEATURES}
    safe_values={"ml_dstrole":{"wan","lan","dmz","undefined","unknown"},
                 "ml_utm":{"allow","block","pass","monitor","unknown"}}
    def group_summary(key):
        # Unexpected role/action text is aggregated under "other" rather than emitted verbatim.
        groups=df[key] if key not in safe_values else df[key].where(df[key].isin(safe_values[key]),"other")
        return [{key: value,**{counter:int(rows[counter].sum()) for counter in COUNTERS}}
                for value,rows in df.groupby(groups,sort=True)]
    by_destination=df.groupby("ml_dst").received_bytes.sum().sort_values(ascending=False)
    total=aggregate["received_bytes"]
    # Only aggregate concentration is exposed; actual destination identifiers are not emitted.
    concentration={
        "largest_destination_received_fraction":float(by_destination.iloc[0]/total) if total else None,
        "top_five_destinations_received_fraction":float(by_destination.head(5).sum()/total) if total else None
    }
    match_count=sum(value["difference"]==0 for value in comparisons.values())
    return {
        "scope":"authorized one-hour grouped FortiGate traffic pivot; aggregate reconciliation",
        "entity_ref":review["entity_ref"],"earliest":review["earliest"],"latest_exclusive":review["latest_exclusive"],
        "grouped_rows":len(df),"duplicate_group_keys":0,"missing_values":0,
        "matching_features":match_count,"feature_count":len(FEATURES),
        "status":"feature_reconciled" if match_count==len(FEATURES) else "feature_mismatch",
        "comparisons":comparisons,
        "by_port":group_summary("ml_port"),"by_action":group_summary("ml_action"),
        "by_destination_role":group_summary("ml_dstrole"),"by_utm_action":group_summary("ml_utm"),
        "destination_concentration":concentration,
        "disposition":"unreviewed_independent_evidence_required",
        "interpretation":"Matching a pivot to the original feature row corroborates aggregation, not maliciousness. Traffic lifecycle, reported UTM action and port are not application or endpoint verdicts."
    }
