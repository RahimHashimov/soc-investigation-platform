# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded review of traffic counter snapshots and SSL/traffic session associations."""
from collections import Counter
from ipaddress import ip_address

import pandas as pd

from soc.analytics.pivot import audit_pivot


def require_columns(frame, columns):
    if frame.empty or len(frame) > 100_000 or not set(columns).issubset(frame):
        raise ValueError("Missing required columns or invalid review size")
    if frame[list(columns)].isna().any().any():
        raise ValueError("Missing mandatory review values")


def integers(frame, columns):
    for key in columns:
        vals = pd.to_numeric(frame[key], errors="raise")
        if not ((vals >= 0) & (vals <= 2**53 - 1) & (vals % 1 == 0)).all():
            raise ValueError("Invalid review counter")
        frame[key] = vals.astype('int64')


def times(frame, review):
    # The source export must include timezone offsets; no implicit timezone guessing.
    if not frame['_time'].astype(str).str.match(r'.*(?:Z|[+-]\d{2}:?\d{2})$').all():
        raise ValueError("Timezone offset required")
    frame['_time'] = pd.to_datetime(frame['_time'], utc=True, errors='raise')
    if not ((frame['_time'] >= pd.Timestamp(review['earliest'])) &
            (frame['_time'] < pd.Timestamp(review['latest_exclusive']))).all():
        raise ValueError("Record outside bounded candidate window")


def audit_context(pivot, review, application, lifecycle, ssl, paired):
    """Strictly reconcile one exported candidate, never assign an incident label.

    Lifecycle export is explicitly scoped to the one differing destination by
    the operator. It omits device, vdom and endpoint fields; associations in
    that export are therefore only within its asserted query scope.
    """
    if audit_pivot(pivot, review)['matching_features'] != 6:
        raise ValueError("Candidate feature reconciliation failed")
    app = application.copy()
    require_columns(app, ['dst','port','svc','app_name','app_category','fqdn','events','received_bytes'])
    integers(app, ['port','events','received_bytes'])
    if (app.duplicated(['dst','port','svc','app_name','app_category','fqdn']).any() or
            not app.port.between(0,65535).all() or not (app.events > 0).all()):
        raise ValueError("Invalid application grouping")
    p = pivot.copy()
    integers(p, ['events','received_bytes','sent_bytes'])
    top = p.groupby('ml_dst').received_bytes.sum().nlargest(5)
    if set(app.dst) != set(top.index):
        raise ValueError("Application export must cover precisely the five top destinations")
    delta = app.groupby('dst')[['events','received_bytes']].sum() - p.groupby('ml_dst')[['events','received_bytes']].sum().loc[top.index]
    differing = delta[(delta != 0).any(axis=1)]
    if len(differing) != 1:
        raise ValueError("Expected one destination accounting discrepancy")
    dst = differing.index[0]
    target = p[p.ml_dst == dst]
    l = lifecycle.copy()
    require_columns(l, ['_time','sid','act','role','duration','received'])
    integers(l, ['sid','duration','received'])
    times(l, review)
    if l.duplicated(['sid','_time']).any() or not l.role.isin(['lan','dmz']).all() or not l.act.isin(['accept','client-rst']).all():
        raise ValueError("Ambiguous or unexpected lifecycle records")
    if set(target.ml_action) != {'client-rst'}:
        raise ValueError("Terminal population differs from the original feature scope")
    terminal = l[l.act == 'client-rst']
    earlier = l[l.act == 'accept']
    if earlier.empty or terminal.sid.duplicated().any() or earlier.sid.duplicated().any() or not set(earlier.sid).issubset(terminal.sid):
        raise ValueError("Ambiguous or unmatched lifecycle snapshot")
    match = earlier.merge(terminal, on='sid', suffixes=('_early','_late'), validate='one_to_one')
    if not ((match._time_late > match._time_early) & (match.duration_late >= match.duration_early) &
            (match.received_late >= match.received_early) & (match.role_late == match.role_early)).all():
        raise ValueError("Lifecycle counters or timestamps contradict cumulative snapshots")
    if (len(terminal), int(terminal.received.sum())) != (int(target.events.sum()), int(target.received_bytes.sum())):
        raise ValueError("Terminal rows do not reconcile to pivot")
    if (len(earlier), int(earlier.received.sum())) != tuple(int(differing.loc[dst,k]) for k in ['events','received_bytes']):
        raise ValueError("Additional records do not explain application discrepancy")
    accounting = {
        'top_five_destinations': len(top), 'pivot_records': int(p[p.ml_dst.isin(top.index)].events.sum()),
        'pivot_received_bytes': int(top.sum()), 'broader_records': int(app.events.sum()),
        'broader_received_bytes': int(app.received_bytes.sum()), 'differing_destinations': 1,
        'target_terminal_records': len(terminal), 'target_terminal_received_bytes': int(terminal.received.sum()),
        'target_additional_accept_records': len(earlier), 'target_additional_received_bytes': int(earlier.received.sum()),
        'matched_earlier_snapshots': len(match), 'target_unique_session_ids': int(l.sid.nunique()),
        'scope_reconciled': True, 'application_unknown_rows': int(app.app_name.eq('unknown').sum()),
        'fqdn_unknown_rows': int(app.fqdn.eq('unknown').sum()),
        'application_unscanned_rows': int(app.app_category.eq('unscanned').sum()),
        'association_limitation': 'Lifecycle export lacks device, vdom and endpoint fields; grouping is within the operator-scoped destination query. Earlier and terminal counters are consistent with cumulative snapshots, not independent transfers.'
    }
    s = ssl.copy()
    require_columns(s, ['_time','ssl_logid','ssl_sessionid','ssl_srcip','ssl_dstip','ssl_dstport','ssl_hostname','ssl_action'])
    times(s, review)
    integers(s, ['ssl_logid','ssl_sessionid','ssl_dstport'])
    if not s.ssl_dstport.eq(443).all() or not s.ssl_action.eq('info').all() or not s.ssl_logid.eq(1700062307).all():
        raise ValueError("Unexpected SSL event population")
    q = paired.copy()
    key = ['device','vdom','sid','src','dst','port']
    require_columns(q, key + ['_time','sourcetype','act'])
    integers(q, ['sid','port'])
    times(q, review)
    src = str(ip_address(review['source_ip']))
    if not q.src.eq(src).all() or not s.ssl_srcip.eq(src).all() or not q.port.eq(443).all():
        raise ValueError("SSL/traffic export does not match candidate")
    for addr in q.dst:
        ip_address(addr)
    u = q[q.sourcetype == 'fortigate_utm'].copy()
    t = q[q.sourcetype == 'fortigate_traffic'].copy()
    if len(u)+len(t)!=len(q) or not u.act.eq('info').all() or not t.act.eq('client-rst').all():
        raise ValueError("Unexpected paired event type or action")
    require_columns(t, ['utm_act','sent','received','duration'])
    integers(t, ['sent','received','duration'])
    if not t.utm_act.eq('allow').all():
        raise ValueError("Unexpected traffic UTM outcome")
    joined = u.merge(t,on=key,suffixes=('_utm','_traffic'),validate='one_to_one')
    if len(joined)!=len(u) or len(joined)!=len(t) or len(joined)!=len(s):
        raise ValueError("Unmatched SSL or terminal traffic association")
    ssl_key = ['_time','sid','src','dst','port']
    ss = s.rename(columns={'ssl_sessionid':'sid','ssl_srcip':'src','ssl_dstip':'dst','ssl_dstport':'port'})
    if len(ss.merge(u,on=ssl_key,validate='one_to_one')) != len(s):
        raise ValueError("SSL source does not match paired UTM records")
    delays = (joined._time_traffic - joined._time_utm).dt.total_seconds()
    if not ((delays>=0)&(delays<=joined.duration_traffic)).all():
        raise ValueError("UTM event lies outside traffic session lifetime")
    expected = p[(p.ml_dst.isin(t.dst.unique())) & (p.ml_port.astype(str)=='443') & (p.ml_action=='client-rst') & (p.ml_utm=='allow')]
    expected_totals = expected.groupby('ml_dst')[['events','sent_bytes','received_bytes']].sum()
    actual_totals = t.groupby('dst').agg(events=('sid','size'),sent_bytes=('sent','sum'),received_bytes=('received','sum'))
    if not actual_totals.sort_index().equals(expected_totals.sort_index()):
        raise ValueError("SSL session traffic does not reconcile to grouped pivot")
    received = int(t.received.sum()); total = int(p.received_bytes.sum())
    ssl_review = {
        'ssl_records': len(s), 'matched_sessions': len(joined), 'destination_count': int(t.dst.nunique()),
        'traffic_sent_bytes': int(t.sent.sum()), 'traffic_received_bytes': received,
        'candidate_received_fraction': received/total if total else None,
        'delay_seconds': {'min': float(delays.min()), 'max': float(delays.max())},
        'traffic_utm_outcomes': dict(Counter(t.utm_act)), 'ssl_action': 'info',
        'vendor_documented_hostname_matches': int(s.ssl_hostname.str.lower().eq('osce140-en.fbs25.trendmicro.com').sum()),
        'interpretation': 'Vendor-documented hostname context is not endpoint process or certificate validation. SSL records and traffic are from the same firewall source.'
    }
    return {'scope':'bounded candidate accounting and SSL session review', 'accounting':accounting,
            'ssl_review':ssl_review, 'disposition':'unreviewed_independent_evidence_required'}
