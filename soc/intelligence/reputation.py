# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Opt-in indicator reputation. Never connects to observed destinations or uploads samples."""
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import quote
from contextlib import closing
from pathlib import Path
import hashlib
import json
import re
import sqlite3
import time

import requests

PROVIDERS = {"virustotal", "abuseipdb"}
TYPES = {"ip", "domain", "sha256"}
VT_PATH = {"ip": "ip_addresses", "domain": "domains", "sha256": "files"}
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NONPUBLIC_SUFFIXES = {"localhost", "local", "internal", "lan", "home", "test",
                      "invalid", "example", "onion", "arpa", "corp"}


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Expected a globally routable IP")
    ip = ip_address(value)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        raise ValueError("Non-public, reserved and multicast IPs are not eligible for external enrichment")
    return str(ip)


def normalize_indicator(value, indicator_type="ip"):
    """Canonicalize eligible indicators without resolving DNS or contacting them."""
    if not isinstance(indicator_type, str) or indicator_type not in TYPES:
        raise ValueError("Unsupported indicator type")
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Invalid indicator")
    if indicator_type == "ip":
        return public_ip(value)
    if indicator_type == "sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("Expected a complete SHA-256 hash")
        return value.lower()
    domain = value.lower().removesuffix(".")
    labels = domain.split(".")
    if (len(domain) > 253 or len(labels) < 2 or
        not all(DOMAIN_LABEL.fullmatch(label) for label in labels) or
        not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}", labels[-1]) or
        labels[-1] in NONPUBLIC_SUFFIXES):
        raise ValueError("Expected an eligible public-format ASCII domain")
    return domain


def nonnegative(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid provider numeric field")
    return value


class ReputationClient:
    def __init__(self, path, keys=None, http=None, ttl=86400, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.keys = keys or {}
        self.http = http or requests
        self.ttl = ttl
        self.clock = clock
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS reputation (key TEXT PRIMARY KEY, expires REAL NOT NULL, result TEXT NOT NULL)")

    def lookup(self, indicator, provider, *, consent=False, enabled=False, indicator_type="ip"):
        addr = normalize_indicator(indicator, indicator_type)
        if not isinstance(provider, str) or provider not in PROVIDERS:
            raise ValueError("Unsupported reputation provider")
        if provider == "abuseipdb" and indicator_type != "ip":
            raise ValueError("AbuseIPDB supports IP addresses only")
        # Preserve the v5.2 IP cache key; namespace newly supported types.
        identity = provider + "|" + addr if indicator_type == "ip" else provider + "|" + indicator_type + "|" + addr
        key = hashlib.sha256(identity.encode()).hexdigest()
        base = {"provider": provider, "indicator_type": indicator_type,
                "indicator_sha256": hashlib.sha256(addr.encode()).hexdigest()}
        if not (enabled is True and consent is True):
            return base | {"status": "disabled", "reason": "External indicator disclosure requires explicit opt-in and authorization"}
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT result FROM reputation WHERE key=? AND expires>?", (key, self.clock())).fetchone()
        if row:
            return base | json.loads(row[0]) | {"cached": True}
        credential = self.keys.get(provider)
        if not credential:
            return base | {"status": "unavailable", "reason": "Provider credential not configured"}
        try:
            if provider == "virustotal":
                response = self.http.get(
                    "https://www.virustotal.com/api/v3/" + VT_PATH[indicator_type] + "/" + quote(addr, safe=""),
                    headers={"x-apikey": credential, "Accept": "application/json"},
                    timeout=(3, 8), allow_redirects=False)
            else:
                response = self.http.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": addr, "maxAgeInDays": 30},
                    headers={"Key": credential, "Accept": "application/json"},
                    timeout=(3, 8), allow_redirects=False)
            retrieved = datetime.fromtimestamp(self.clock(), timezone.utc).isoformat()
            if response.status_code != 200:
                status = {404: "not_found", 429: "rate_limited"}.get(response.status_code, "unavailable")
                return base | {"status": status, "http_status": response.status_code,
                               "retrieved_at": retrieved, "cached": False,
                               "interpretation": "No positive or negative verdict can be inferred from this result"}
            data = response.json()
            if provider == "virustotal":
                attrs = data["data"]["attributes"]
                stats = attrs["last_analysis_stats"]
                findings = {k: nonnegative(stats[k]) for k in ("malicious", "suspicious", "harmless", "undetected")}
                assessed = attrs.get("last_analysis_date")
                findings["last_analysis_epoch"] = nonnegative(assessed) if assessed is not None else None
            else:
                attrs = data["data"]
                score = nonnegative(attrs["abuseConfidenceScore"])
                if score > 100:
                    raise ValueError("Incorrect confidence score")
                findings = {"abuse_confidence_score": score, "reports_in_30_days": nonnegative(attrs["totalReports"])}
        except (requests.RequestException, ValueError, TypeError, KeyError, AttributeError):
            return base | {"status": "unavailable", "reason": "Provider connection or response validation failed"}
        result = base | {
            "status": "observed", "retrieved_at": retrieved, "findings": findings, "cached": False,
            "interpretation": "current provider observations; not proof of compromise or historical verdict"}
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR REPLACE INTO reputation VALUES (?,?,?)", (key, self.clock() + self.ttl, json.dumps(result)))
        return result
