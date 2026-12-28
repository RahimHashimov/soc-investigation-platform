# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Probe contract tests using isolated responses; live SIEM acceptance is separate."""
from datetime import datetime, timedelta, timezone

import pytest

from soc.search import SearchFailure, SearchResult
from tools.splunk_acceptance import run_probe


class Stub:
    verify=True
    def __init__(self,result):
        self.result=result
        self.calls=[]
    def search(self,query):
        self.calls.append(query)
        if len(self.calls)==1:
            return SearchResult([{"soc_probe":"soc-rest-v1"}])
        if isinstance(self.result,Exception):
            raise self.result
        return self.result


def interval():
    end=datetime.now(timezone.utc)-timedelta(days=1)
    return (end-timedelta(hours=1)).isoformat(),end.isoformat()


def test_probe_count_and_bounded_query():
    client=Stub(SearchResult([{"total_events":"12"}]))
    report=run_probe(client,*interval())
    assert report["accepted"] is True and report["fortigate_event_count"]==12
    assert "index=fortinet" in client.calls[1].spl
    assert client.calls[1].latest-client.calls[1].earliest==timedelta(hours=1)


def test_probe_distinguishes_empty_unauthorized_and_insecure():
    report=run_probe(Stub(SearchResult([{"total_events":"0"}])),*interval())
    assert not report["accepted"] and report["checks"]["fortigate_index_read"]=="no_events"
    report=run_probe(Stub(SearchFailure("Splunk returned HTTP 403")),*interval())
    assert not report["accepted"] and report["checks"]["fortigate_index_read"]=="http_403"
    client=Stub(SearchResult([]))
    client.verify=False
    with pytest.raises(ValueError,match="certificate"):run_probe(client,*interval())
