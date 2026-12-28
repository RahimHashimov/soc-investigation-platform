# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Normalize alerts and reject ambiguous or unsafe inputs at the boundary."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
import hashlib
import json
import re

HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SID = re.compile(r"[A-Za-z0-9_.:@-]{1,256}\Z")


def utc(value):
    """Parse Splunk epoch seconds or an ISO timestamp with explicit offset."""
    if isinstance(value, bool) or value is None:
        raise ValueError("An event timestamp (_time) is required")
    try:
        if isinstance(value, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(value)):
            result = datetime.fromtimestamp(float(value), timezone.utc)
        else:
            result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if result.tzinfo is None:
                raise ValueError("Timestamp must include a timezone")
        return result.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError) as exc:
        raise ValueError("Invalid event timestamp; use epoch seconds or ISO 8601 with offset") from exc


def pid(value):
    if isinstance(value, bool):
        raise ValueError("Invalid process ID")
    s = str(value)
    if not re.fullmatch(r"(?:[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8})", s):
        raise ValueError("Invalid process ID")
    result = int(s, 16 if s.lower().startswith("0x") else 10)
    if not 0 <= result <= 4294967295:
        raise ValueError("Invalid process ID")
    return result


@dataclass(frozen=True)
class Alert:
    sid: str
    name: str
    kind: str
    entity: str
    event_time: str
    host: str | None = None
    process_id: int | None = None

    @classmethod
    def parse(cls, payload):
        if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
            raise ValueError("Expected Splunk webhook object with a result object")
        result = payload["result"]
        sid = payload.get("sid")
        if not isinstance(sid, str) or not SID.fullmatch(sid):
            raise ValueError("A valid search ID (sid) is required")
        name = payload.get("search_name") or "Unnamed search"
        if not isinstance(name, str) or len(name) > 160:
            raise ValueError("Invalid search name")
        time = utc(result.get("_time")).isoformat()
        kind = result.get("investigation_type", "network" if "src_ip" in result else "endpoint")
        if kind == "network":
            s = result.get("src_ip")
            if not isinstance(s, str) or "%" in s:
                raise ValueError("Expected an unscoped source IP address")
            return cls(sid, name, kind, str(ip_address(s)), time)
        if kind == "endpoint":
            host = result.get("host")
            if not isinstance(host, str) or not HOST.fullmatch(host):
                raise ValueError("Invalid endpoint hostname")
            process_id = pid(result.get("process_id"))
            return cls(sid, name, kind, f"{host.lower()}:{process_id}", time, host.lower(), process_id)
        raise ValueError("Unsupported investigation type")

    @property
    def case_id(self):
        key = json.dumps([self.sid, self.kind, self.entity, self.event_time], separators=(",", ":"))
        return hashlib.sha256(key.encode()).hexdigest()[:24]

    @property
    def bounds(self):
        anchor = utc(self.event_time)
        return anchor - timedelta(minutes=15), anchor + timedelta(minutes=5)

    def json(self):
        return asdict(self)
