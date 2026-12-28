# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
import pytest
from investigation import investigate
from soc.models import Alert, pid, utc
from soc.replay import ReplayBackend
from soc.search import SearchResult, SearchFailure, parse_export, plan

NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)

def payload(name="network"):
    return json.loads(Path(f"examples/{name}_alert.json").read_text())

@pytest.mark.parametrize("bad", ['1.2.3.4" | delete', "fe80::1%bad", "999.1.1.1", 123, None, ""])
def test_ip_validation(bad):
    p = payload()
    p["result"]["src_ip"] = bad
    with pytest.raises(ValueError):
        Alert.parse(p)

@pytest.mark.parametrize("bad", [None, "2026-12-15T10:00:00", "now", True, float("inf")])
def test_time_validation(bad):
    p = payload()
    p["result"]["_time"] = bad
    with pytest.raises(ValueError):
        Alert.parse(p)

def test_times_and_query_bounds():
    a = Alert.parse(payload())
    q = plan(a, NOW)
    assert q.earliest.isoformat() == "2026-12-15T14:07:05+00:00"
    assert q.latest.isoformat() == "2026-12-15T14:27:05+00:00"
    assert 'src_ip="203.0.113.25"' in q.spl
    assert "head 1001" in q.spl

def test_clips_forward_window():
    a = Alert.parse(payload())
    q = plan(a, utc(a.event_time))
    assert q.latest == utc(a.event_time)

def test_network_evidence():
    case = investigate(payload(), ReplayBackend(), NOW)
    assert case["features"] == {"total_events":5,"affected_assets":3,"allowed_events":3,
                                "blocked_events":2,"allowed_high":3,"distinct_attack_types":3}
    assert case["triage"]["score"] == 70
    assert case["triage"]["priority"] == "high"
    assert case["triage"]["disposition"] == "analyst_review_required"
    assert case["coverage_gaps"] == []

def test_endpoint_evidence():
    case = investigate(payload("endpoint"), ReplayBackend(), NOW)
    assert case["evidence_count"] == 5
    assert case["context"]["anchor"]["process_id"] == "0x2b88"
    assert case["context"]["candidate_parent_links"][0]["parent_pid"] == 1452
    assert case["triage"]["score"] == 20
    assert case["triage"]["priority"] == "low"

def test_pid_and_host_validation():
    assert pid("0x2b88") == 11144
    assert pid("11144") == 11144
    p = payload("endpoint")
    p["result"]["host"] = 'host" | delete'
    with pytest.raises(ValueError):
        Alert.parse(p)
    with pytest.raises(ValueError):
        pid("-1")

def test_duplicate_anchor_is_not_confident():
    class Duplicate:
        def search(self, query):
            rows = ReplayBackend().search(query).rows
            return SearchResult(rows + [copy.deepcopy(rows[-2])])
    case = investigate(payload("endpoint"), Duplicate(), NOW)
    assert case["triage"]["priority"] == "unassessed"
    assert "Unique process anchor not established" in case["coverage_gaps"]

def test_no_matches_is_not_clearance():
    class Empty:
        def search(self, query):
            return SearchResult([])
    case = investigate(payload(), Empty(), NOW)
    assert case["status"] == "review_required"
    assert case["triage"]["priority"] == "unassessed"
    assert case["coverage_gaps"]

def test_limit_and_warning_propagation():
    class Partial:
        def search(self, query):
            return SearchResult([{"_time":"2026-12-15T14:22:05Z","src_ip":"203.0.113.25","action":"blocked"}], True, ("test warning",))
    case = investigate(payload(), Partial(), NOW)
    assert case["status"] == "review_required"
    assert "Result cap reached" in " ".join(case["coverage_gaps"])

def test_stable_case_identity():
    p = payload()
    a = Alert.parse(p)
    assert a.case_id == Alert.parse(copy.deepcopy(p)).case_id
    p["result"]["_time"] = "2026-12-15T14:22:05Z"
    assert a.case_id == Alert.parse(p).case_id
    p["sid"] = "different-search"
    assert a.case_id != Alert.parse(p).case_id

def test_export_parser_final_and_cap():
    lines = [b'{"preview":true,"result":{"v":0}}', b'{"preview":false,"result":{"v":1}}',
             b'{"result":{"v":2}}', b'{"messages":[{"type":"WARN","text":"details"}]}']
    result = parse_export(lines, 1)
    assert result.rows == [{"v":1}]
    assert result.limited and result.warnings

@pytest.mark.parametrize("line", [b'not-json', b'{"messages":[{"type":"ERROR","text":"oops"}]}', b'{"result":42}', b'[]'])
def test_invalid_export(line):
    with pytest.raises(SearchFailure):
        parse_export([line], 10)

def test_future_alert_rejected():
    with pytest.raises(ValueError):
        plan(Alert.parse(payload()), datetime(2026, 12, 14, tzinfo=timezone.utc))

def test_invalid_upstream_time_fails():
    class Invalid:
        def search(self, query):
            return SearchResult([{"src_ip":"203.0.113.25"}])
    with pytest.raises(SearchFailure):
        investigate(payload(), Invalid(), NOW)

def test_missing_network_fields_flagged():
    class Missing:
        def search(self, query):
            return SearchResult([{"_time":"2026-12-15T14:22:05Z","src_ip":"203.0.113.25","action":"blocked"}])
    case = investigate(payload(), Missing(), NOW)
    assert case["status"] == "review_required"
    assert "Some network events lack destination, action or severity fields" in case["coverage_gaps"]
