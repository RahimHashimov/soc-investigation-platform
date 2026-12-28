# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Private analyst handoff for a previously evaluated anomaly candidate."""
from ipaddress import ip_address

import pandas as pd

from soc.analytics.behavior import FEATURES, validate_frame


def prepare_review(frame, source_manifest, report, rank=1):
    """Match a public candidate to exact source bytes and a private entity-hour key."""
    if source_manifest != report.get("source_manifest"):
        raise ValueError("Source manifest differs from the evaluated exports")
    queue = report.get("review_queue", [])
    if not isinstance(rank, int) or not 1 <= rank <= len(queue):
        raise ValueError("Candidate rank is outside the preserved review queue")
    candidate = queue[rank - 1]
    if candidate.get("flagged") is not True:
        raise ValueError("Candidate is not a recorded isolation forest flag")
    checked = validate_frame(frame)
    aliases = {f"ENTITY-{i:05d}": entity for i, entity in enumerate(sorted(set(checked.entity)), 1)}
    entity = aliases.get(candidate.get("entity_ref"))
    if not entity or "%" in entity:
        raise ValueError("Expected unscoped IP entity")
    ip_address(entity)  # Reject untrusted values before interpolation.
    start = pd.Timestamp(candidate["time"])
    if start.tzinfo is None or start< pd.Timestamp(report["partitions"]["test_start"]):
        raise ValueError("Candidate is outside the temporal holdout")
    matched = checked[(checked.entity == entity) & (checked["_time"] == start)]
    if len(matched) != 1:
        raise ValueError("Candidate does not identify a unique source observation")
    end = start + pd.Timedelta(hours=1)
    # Scope is one historical hour and one validated source; selected actions match the replay feature query.
    spl = (
        f'index=fortinet sourcetype=fortigate_traffic earliest={int(start.timestamp())} latest={int(end.timestamp())}\n'
        r'| rex field=_raw "\bsrcip=\"?(?<ml_src>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\bdstip=\"?(?<ml_dst>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\bdstport=\"?(?<ml_port>\d+)"' '\n'
        r'| rex field=_raw "\baction=\"?(?<ml_action>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\bsrcintfrole=\"?(?<ml_role>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\bdstintfrole=\"?(?<ml_dstrole>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\butmaction=\"?(?<ml_utm>[^\s\"]+)"' '\n'
        r'| rex field=_raw "\bsentbyte=\"?(?<ml_sent>\d+)"' '\n'
        r'| rex field=_raw "\brcvdbyte=\"?(?<ml_received>\d+)"' '\n'
        f'| where ml_src="{entity}" AND ml_role IN ("lan","dmz") AND ml_action IN ("close","client-rst","server-rst","timeout","deny")\n'
        '| eval ml_dst=coalesce(ml_dst,"unknown"), ml_port=coalesce(ml_port,"unknown"), ml_dstrole=coalesce(ml_dstrole,"unknown"), ml_utm=coalesce(ml_utm,"unknown")\n'
        '| stats count as events count(eval(ml_action="deny" OR ml_utm="block")) as denied_events sum(ml_sent) as sent_bytes sum(ml_received) as received_bytes by ml_dst ml_port ml_action ml_dstrole ml_utm\n'
        '| sort 0 - received_bytes'
    )
    return {
        "visibility":"PRIVATE — contains original entity identifier; never commit",
        "entity_ref":candidate["entity_ref"], "source_ip":entity,
        "earliest":start.isoformat(), "latest_exclusive":end.isoformat(),
        "review_route":candidate["review_route"],
        "expected_feature_observation":{f:int(matched.iloc[0][f]) for f in FEATURES},
        "spl":spl, "disposition":"unreviewed", "independent_evidence_refs":[],
        "warning":"A traffic summary corroborates feature counts, not malicious activity. Independently validate asset role, change activity and application/endpoint evidence."
    }
