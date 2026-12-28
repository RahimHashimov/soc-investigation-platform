# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Splunk REST search/export connector with TLS verification by default."""
import os
from urllib.parse import urlparse
import requests
from soc.search import parse_export, SearchFailure


class SplunkClient:
    def __init__(self, url, username, password, ca_bundle=None, insecure_lab=False):
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("SPLUNK_URL must be an HTTPS origin")
        if insecure_lab and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Insecure TLS is allowed only for a loopback lab")
        if not username or not password:
            raise ValueError("Splunk credentials are not configured")
        self.url = url.rstrip("/")
        self.auth = (username, password)
        self.verify = False if insecure_lab else (ca_bundle or True)

    @classmethod
    def from_env(cls):
        return cls(os.getenv("SPLUNK_URL", "https://127.0.0.1:8089"),
                   os.getenv("SPLUNK_USERNAME"), os.getenv("SPLUNK_PASSWORD"),
                   os.getenv("SPLUNK_CA_BUNDLE"), os.getenv("SPLUNK_INSECURE_LAB", "").lower() == "true")

    def search(self, query):
        try:
            with requests.post(
                f"{self.url}/services/search/v2/jobs/export",
                auth=self.auth,
                data={"search": query.spl, "output_mode": "json",
                      "earliest_time": str(query.earliest.timestamp()),
                      "latest_time": str(query.latest.timestamp())},
                verify=self.verify, timeout=(5, 30), stream=True, allow_redirects=False,
            ) as response:
                if response.status_code != 200:
                    raise SearchFailure(f"Splunk returned HTTP {response.status_code}")
                return parse_export(response.iter_lines(), query.limit)
        except requests.RequestException as exc:
            raise SearchFailure("Splunk connection or response failed") from exc
