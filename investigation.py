# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Evidence collection, contextual triage and reproducible feature extraction."""
from datetime import datetime, timezone
from collections import Counter
import ntpath
from soc.models import Alert, pid, utc
from soc.search import plan, SearchFailure


def _text(value):
    return str(value or "")


def _severity(score):
    return "high" if score >= 65 else "medium" if score >= 35 else "low"


def network_analysis(rows):
    actions = Counter(_text(row.get("action")).lower() or "unknown" for row in rows)
    attacks = sorted({_text(row.get("attack_type")) for row in rows if row.get("attack_type")})
    assets = sorted({_text(row.get("dest_ip")) for row in rows if row.get("dest_ip")})
    allowed_high = sum(_text(row.get("action")).lower() == "allowed" and
                       _text(row.get("severity")).lower() == "high" for row in rows)
    features = {"total_events": len(rows), "affected_assets": len(assets),
                "allowed_events": actions["allowed"], "blocked_events": actions["blocked"],
                "allowed_high": allowed_high, "distinct_attack_types": len(attacks)}
    factors = []
    if allowed_high:
        factors.append({"reason": "High-severity activity allowed by a network control", "points": 45})
    if len(assets) >= 3:
        factors.append({"reason": "Multiple destination assets in the investigation window", "points": 15})
    if len(attacks) >= 2:
        factors.append({"reason": "Multiple reported attack categories", "points": 10})
    return features, factors, {"destinations": assets, "reported_attack_types": attacks,
                                "actions": dict(actions)}, [
        "Confirm application impact using destination web/application and endpoint logs.",
        "Review control action semantics, asset criticality and related authentication events.",
        "Escalate after corroboration; allowed traffic alone does not establish exploitation."
    ]


def _safe_pid(value):
    try:
        return pid(value)
    except ValueError:
        return None


def endpoint_analysis(rows, alert):
    # Associate the anchor to a single nearby event. Avoid claiming PID is globally unique.
    valid = [r for r in rows if r.get("image") and _safe_pid(r.get("process_id")) is not None]
    candidates = [r for r in valid if _safe_pid(r.get("process_id")) == alert.process_id
                  and abs((utc(r["_time"]) - utc(alert.event_time)).total_seconds()) <= 2]
    selected = candidates[0] if len(candidates) == 1 else None
    links = []
    if selected:
        child_time = utc(selected["_time"])
        parent_id = _safe_pid(selected.get("parent_id"))
        parents = [r for r in valid if _safe_pid(r.get("process_id")) == parent_id
                   and utc(r["_time"]) <= child_time]
        if len(parents) == 1:
            parent = parents[0]
            if ntpath.basename(_text(parent.get("image"))).lower() == ntpath.basename(_text(selected.get("parent_image"))).lower():
                links.append({"parent_pid": parent_id, "child_pid": alert.process_id,
                              "basis": "same host, compatible recorded image and preceding creation; candidate only"})
    features = {"window_process_events": len(rows), "parsed_process_events": len(valid),
                "anchor_candidates": len(candidates), "candidate_parent_links": len(links)}
    factors = []
    if selected:
        integrity = _text(selected.get("integrity"))
        features.update({"image": selected["image"], "parent_image": selected.get("parent_image"),
                         "integrity": integrity, "token_elevation": selected.get("elevation"),
                         "command_line_length": len(_text(selected.get("command_line")))})
        if integrity in {"S-1-16-12288", "S-1-16-16384"}:
            factors.append({"reason": "Privileged execution context warrants contextual review", "points": 20})
        image = _text(selected["image"]).lower()
        if "\\users\\" in image and ("\\appdata\\" in image or "\\downloads\\" in image):
            factors.append({"reason": "Executable launched from a user-writable location", "points": 30})
        if ntpath.basename(image) in {"powershell.exe", "pwsh.exe"}:
            factors.append({"reason": "Script interpreter execution; review command and parent", "points": 15})
    return features, factors, {"anchor": selected, "candidate_parent_links": links}, [
        "Correlate with Sysmon Event ID 1 ProcessGuid and ParentProcessGuid to resolve process identity.",
        "Check file reputation, signature, command line and scheduled task or service provenance.",
        "Use authentication and network telemetry to establish scope before containment."
    ]


def investigate(payload, backend, now=None):
    alert = Alert.parse(payload)
    now = now or datetime.now(timezone.utc)
    query = plan(alert, now)
    result = backend.search(query)
    rows = result.rows
    try:
        # Validate upstream timestamps before reporting; malformed evidence is not a client input error.
        for row in rows:
            utc(row.get("_time"))
    except ValueError as exc:
        raise SearchFailure("Search returned missing or malformed event timestamps") from exc
    if alert.kind == "network":
        features, factors, context, actions = network_analysis(rows)
    else:
        features, factors, context, actions = endpoint_analysis(rows, alert)
    score = min(100, sum(factor["points"] for factor in factors))
    gaps = list(result.warnings)
    if result.limited:
        gaps.append("Result cap reached; totals and context are lower bounds")
    if query.latest < alert.bounds[1]:
        gaps.append("Forward observation window not yet elapsed")
    if not rows:
        gaps.append("No rows returned in the queried window; verify ingestion and time range")
    if alert.kind == "network" and any(not row.get("dest_ip") or not row.get("action") or not row.get("severity") for row in rows):
        gaps.append("Some network events lack destination, action or severity fields")
    if alert.kind == "endpoint":
        if features["parsed_process_events"] < len(rows):
            gaps.append("Some events lack normalized process fields")
        if features["anchor_candidates"] != 1:
            gaps.append("Unique process anchor not established")
        if not context["candidate_parent_links"]:
            gaps.append("Parent creation not uniquely correlated within window")
    priority = _severity(score) if rows and (alert.kind == "network" or context["anchor"]) else "unassessed"
    return {
        "schema_version": "1.0", "case_id": alert.case_id, "alert": alert.json(),
        "created_at": now.isoformat(), "backend": type(backend).__name__,
        "status": "review_required" if gaps else "evidence_collected",
        "search": {"name": query.name, "spl": query.spl, "earliest": query.earliest.isoformat(),
                   "latest_exclusive": query.latest.isoformat(), "row_limit": query.limit},
        "evidence_count": len(rows), "evidence": rows, "coverage_gaps": gaps,
        "features": features, "context": context,
        "triage": {"score": score, "priority": priority, "factors": factors,
                   "method": "transparent heuristic v1; not probability or ML",
                   "disposition": "analyst_review_required", "recommended_actions": actions}
    }
