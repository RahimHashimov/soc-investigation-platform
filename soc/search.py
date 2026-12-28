# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed SPL templates. No caller-supplied SPL or index names."""
from dataclasses import dataclass
from datetime import datetime
from .models import Alert, utc, pid


@dataclass
class SearchResult:
    rows: list[dict]
    limited: bool = False
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class Query:
    name: str
    spl: str
    earliest: datetime
    latest: datetime
    limit: int
    alert: Alert


def plan(alert: Alert, now: datetime | None = None) -> Query:
    start, end = alert.bounds
    # Do not query future telemetry. Record effective window in the report.
    if now is not None:
        if utc(alert.event_time) > now:
            raise ValueError("Event timestamp is in the future")
        end = min(end, now)
    if end <= start:
        raise ValueError("Event timestamp is in the future")
    if alert.kind == "network":
        spl = f'''search index=security src_ip="{alert.entity}"
| sort 0 _time
| table _time src_ip dest_ip dest_port protocol action attack_type severity
| head 1001'''
        return Query("network_context", spl, start, end, 1000, alert)
    spl = f'''search index=windows host="{alert.host}" (EventCode=4688 OR EventID=4688)
| eval process_id=coalesce(NewProcessId, New_Process_ID, process_id), parent_id=coalesce(ProcessId, Creator_Process_ID, parent_id), image=coalesce(NewProcessName, New_Process_Name, image), parent_image=coalesce(ParentProcessName, Creator_Process_Name, parent_image), command_line=coalesce(CommandLine, Process_Command_Line, command_line), user=coalesce(SubjectUserName, Account_Name, user), integrity=coalesce(MandatoryLabel, integrity), elevation=coalesce(TokenElevationType, elevation)
| sort 0 _time
| table _time host process_id parent_id image parent_image command_line user integrity elevation
| head 1001'''
    return Query("endpoint_context", spl, start, end, 1000, alert)


class SearchFailure(RuntimeError):
    """A failed search is never equivalent to zero matches."""


def parse_export(lines, limit):
    """Parse newline-delimited REST export; ignore preview rows; expose gaps."""
    import json
    rows, warnings = [], []
    limited = False
    for line in lines:
        if not line:
            continue
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise SearchFailure("Invalid Splunk JSON stream") from exc
        if not isinstance(event, dict):
            raise SearchFailure("Unexpected Splunk response")
        for message in event.get("messages", []):
            if not isinstance(message, dict):
                raise SearchFailure("Malformed search message")
            level = str(message.get("type", "")).upper()
            if level in {"ERROR", "FATAL"}:
                raise SearchFailure("Splunk reported a search error")
            if level == "WARN":
                warnings.append("Splunk emitted a warning; review search job")
        if "result" in event and not event.get("preview"):
            if not isinstance(event["result"], dict):
                raise SearchFailure("Unexpected Splunk result row")
            if len(rows) < limit:
                rows.append(event["result"])
            else:
                limited = True
    return SearchResult(rows, limited, tuple(dict.fromkeys(warnings)))
