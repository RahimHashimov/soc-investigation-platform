# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

from unittest.mock import patch, MagicMock
from datetime import datetime, timezone
import pytest
import json
import requests
from pathlib import Path
from soc.models import Alert
from soc.search import plan, SearchFailure
from splunk_client import SplunkClient

def query():
    return plan(Alert.parse(json.loads(Path("examples/network_alert.json").read_text())), datetime(2026,12,24,tzinfo=timezone.utc))

def test_secure_transport():
    client = SplunkClient("https://127.0.0.1:8089", "reader", "secret")
    response = MagicMock(status_code=200)
    response.iter_lines.return_value = [b'{"result":{"src_ip":"203.0.113.25"}}']
    response.__enter__.return_value = response
    with patch("splunk_client.requests.post", return_value=response) as post:
        assert client.search(query()).rows == [{"src_ip":"203.0.113.25"}]
        kwargs = post.call_args.kwargs
        assert kwargs["verify"] is True
        assert kwargs["allow_redirects"] is False
        assert kwargs["timeout"] == (5,30)
        assert kwargs["data"]["earliest_time"] == str(query().earliest.timestamp())
        assert kwargs["data"]["latest_time"] == str(query().latest.timestamp())

def test_insecure_remote_denied():
    with pytest.raises(ValueError):
        SplunkClient("https://outside.example:8089","reader","secret",insecure_lab=True)

def test_http_denied():
    with pytest.raises(ValueError):
        SplunkClient("http://localhost:8089","reader","secret")

def test_network_error():
    client = SplunkClient("https://localhost:8089","reader","secret")
    with patch("splunk_client.requests.post", side_effect=requests.Timeout):
        with pytest.raises(SearchFailure):
            client.search(query())
