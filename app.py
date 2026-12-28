# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Flask webhook, local case access, and explicit transport security modes."""
import os
import hmac
import time
from pathlib import Path
from dotenv import load_dotenv
from flask import Flask, request, jsonify, Response, g
from investigation import investigate
from soc.models import Alert
from soc.search import SearchFailure
from soc.store import CaseStore
from soc.fortigate.live import investigate_campaign
from soc.replay import ReplayBackend
from splunk_client import SplunkClient
from soc.jobs import JobStore, QueueFull
from soc.analytics.graph import build_graph
from soc.intelligence.reputation import ReputationClient
from soc.intelligence.case_enrichment import CaseEnrichmentStore
from soc.intelligence.ticket_journal import TicketJournal
from soc.malware import ArchiveScope, investigate_archive
import networkx as nx
from prometheus_client import CollectorRegistry, Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST


def create_app(backend=None, store=None, token=None, allow_loopback=None, jobs=None, reputation=None, case_enrichment=None, ticket_journal=None):
    load_dotenv()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    if backend is None:
        selected = os.getenv("SOC_BACKEND", "splunk")
        if selected not in {"splunk", "replay"}:
            raise ValueError("Unsupported backend")
        backend = ReplayBackend() if selected == "replay" else SplunkClient.from_env()
    store = store or CaseStore(os.getenv("SOC_DB", "data/cases.sqlite3"))
    jobs = jobs or JobStore(os.getenv("SOC_JOB_DB", str(store.path.parent / "jobs.sqlite3")))
    reputation = reputation or ReputationClient(os.getenv("SOC_TI_DB", str(store.path.parent / "reputation.sqlite3")), keys={"virustotal":os.getenv("VIRUSTOTAL_API_KEY"),"abuseipdb":os.getenv("ABUSEIPDB_API_KEY")})
    case_enrichment = case_enrichment or CaseEnrichmentStore(os.getenv("SOC_TI_CASE_DB", str(store.path.parent / "case_enrichment.sqlite3")))
    ticket_journal = ticket_journal or TicketJournal(os.getenv("SOC_TICKET_DB", str(store.path.parent / "ticket_entries.sqlite3")))
    token = os.getenv("SOC_API_TOKEN", "") if token is None else token
    metrics_token_path = os.getenv("SOC_METRICS_TOKEN_FILE")
    metrics_token = Path(metrics_token_path).read_text().strip() if metrics_token_path else None
    registry = CollectorRegistry()
    requests_total = Counter("soc_http_requests", "API requests (process-local)", ["route", "status"], registry=registry)
    request_seconds = Histogram("soc_http_request_duration_seconds", "API request duration (process-local)", ["route"], registry=registry)
    queue_depth = Gauge("soc_jobs", "Persisted job counts by state", ["state"], registry=registry)

    @app.before_request
    def start_request_timer():
        g.started = time.monotonic()

    @app.after_request
    def observe_response(response):
        route = request.url_rule.rule if request.url_rule else "unmatched"
        requests_total.labels(route, str(response.status_code)).inc()
        request_seconds.labels(route).observe(time.monotonic()-g.started)
        return response
    if allow_loopback is None:
        allow_loopback = os.getenv("SOC_ALLOW_LOOPBACK_WEBHOOK", "").lower() == "true"
    if not token and not allow_loopback:
        raise ValueError("Configure SOC_API_TOKEN or explicitly enable loopback webhook mode")

    def authorized(webhook=False):
        supplied = request.headers.get("Authorization", "")
        if token and hmac.compare_digest(supplied.encode(), ("Bearer " + token).encode()):
            return True
        return bool(webhook and allow_loopback and request.remote_addr in {"127.0.0.1", "::1"})

    @app.get("/health")
    def health():
        return jsonify(status="online", backend=type(backend).__name__)

    @app.post("/alert")
    def receive_alert():
        if not authorized(webhook=True):
            return jsonify(error="Unauthorized"), 401
        payload = request.get_json(silent=True)
        try:
            alert = Alert.parse(payload)
            existing = store.get(alert.case_id)
            if existing is not None:
                return jsonify(case=existing, duplicate=True), 200
            report = investigate(payload, backend)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        except SearchFailure:
            app.logger.warning("Investigation search failed; no case snapshot persisted")
            return jsonify(error="Upstream search failed; retry after verifying SIEM access"), 502
        saved, inserted = store.save(report)
        return jsonify(case=saved, duplicate=not inserted), 201 if inserted else 200

    @app.post("/campaigns")
    def fortigate_campaign():
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        if isinstance(backend, ReplayBackend):
            return jsonify(error="Live Splunk backend required; use the offline campaign CLI for replay"), 409
        try:
            report = investigate_campaign(request.get_json(silent=True), backend)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        except SearchFailure:
            app.logger.warning("Campaign collection failed; no case snapshot persisted")
            return jsonify(error="Upstream search failed; retry after verifying SIEM access"), 502
        saved, inserted = store.save(report)
        return jsonify(case=saved, duplicate=not inserted), 201 if inserted else 200

    @app.post("/jobs")
    def submit_job():
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        body=request.get_json(silent=True)
        if not isinstance(body,dict):
            return jsonify(error="Expected job object"), 400
        kind=body.get("kind")
        if kind=="campaign" and isinstance(backend,ReplayBackend):
            return jsonify(error="Campaign requires live backend"), 409
        try:
            job,created=jobs.submit(kind,body.get("payload"))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        except QueueFull:
            return jsonify(error="Queue at capacity"), 429
        response=jsonify(job=job,duplicate=not created)
        response.status_code=202 if created or job["state"] in {"queued","running"} else 200
        response.headers["Location"]="/jobs/"+job["id"]
        return response

    @app.get("/jobs/<job_id>")
    def get_job(job_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        job=jobs.get(job_id)
        return (jsonify(job=job),200) if job else (jsonify(error="Job not found"),404)

    @app.get("/metrics")
    def metrics():
        supplied=request.headers.get("Authorization", "")
        scraper_ok=bool(metrics_token and hmac.compare_digest(supplied.encode(),("Bearer "+metrics_token).encode()))
        if not (scraper_ok or authorized()):
            return jsonify(error="Unauthorized"),401
        for state,count in jobs.counts().items():queue_depth.labels(state).set(count)
        return Response(generate_latest(registry),content_type=CONTENT_TYPE_LATEST)

    @app.post("/enrichment")
    def enrich():
        if not authorized():
            return jsonify(error="Unauthorized"),401
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return jsonify(error="Expected enrichment object"),400
        try:
            result=reputation.lookup(body.get("indicator"),body.get("provider"),consent=body.get("authorize_disclosure") is True,enabled=os.getenv("SOC_TI_EXTERNAL")=="true",indicator_type=body.get("indicator_type","ip"))
        except (ValueError,TypeError):return jsonify(error="Invalid or non-public indicator / provider"),400
        return jsonify(result=result),200

    @app.post("/malware/cases")
    def archive_case():
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        if isinstance(backend, ReplayBackend):
            return jsonify(error="Live Splunk backend required; use offline archive review CLI"), 409
        try:
            scope = ArchiveScope.parse(request.get_json(silent=True))
            existing = store.get(scope.case_id)
            if existing is not None:
                return jsonify(case=existing, duplicate=True), 200
            report = investigate_archive(scope, backend)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        except SearchFailure:
            return jsonify(error="Archive evidence unavailable or incomplete; review scope, field extraction and SIEM access"), 502
        saved, inserted = store.save(report)
        return jsonify(case=saved, duplicate=not inserted), 201 if inserted else 200

    @app.post("/malware/cases/<case_id>/enrichment")
    def archive_enrichment(case_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        case = store.get(case_id)
        if not case or case.get("kind") != "malware_archive":
            return jsonify(error="Archive case not found"), 404
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {"candidate_id", "provider", "authorize_disclosure"} or type(body["authorize_disclosure"]) is not bool:
            return jsonify(error="Expected candidate_id, provider and boolean authorize_disclosure"), 400
        candidate = next((c for c in case["candidates"] if c["candidate_id"] == body["candidate_id"]), None)
        if candidate is None:
            return jsonify(error="Candidate not found in case"), 404
        if not candidate["external_eligible"]:
            return jsonify(error="Candidate is not eligible for external enrichment"), 400
        try:
            result = reputation.lookup(candidate["indicator"], body["provider"],
                indicator_type=candidate["indicator_type"], consent=body["authorize_disclosure"],
                enabled=os.getenv("SOC_TI_EXTERNAL") == "true")
        except (ValueError, TypeError):
            return jsonify(error="Invalid indicator or provider"), 400
        entry = case_enrichment.append(case_id, candidate["candidate_id"], result)
        return jsonify(entry=entry), 201

    @app.get("/malware/cases/<case_id>/enrichment")
    def archive_enrichment_history(case_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        case = store.get(case_id)
        if not case or case.get("kind") != "malware_archive":
            return jsonify(error="Archive case not found"), 404
        try:
            after = int(request.args.get("after", "0"))
            entries = case_enrichment.list(case_id, after=after)
        except ValueError:
            return jsonify(error="Invalid cursor"), 400
        return jsonify(entries=entries, next_cursor=entries[-1]["id"] if entries else after)

    @app.get("/malware/cases/<case_id>/ticket")
    def archive_ticket(case_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        case = store.get(case_id)
        if not case or case.get("kind") != "malware_archive":
            return jsonify(error="Archive case not found"), 404
        try:
            view = ticket_journal.current(case, after=int(request.args.get("after", "0")))
        except ValueError:
            return jsonify(error="Invalid cursor"), 400
        enrichment_entries = case_enrichment.list(case_id)
        view["ticket"]["enrichment_status"] = ("review_enrichment_journal" if enrichment_entries else "not_requested")
        return jsonify(view)

    @app.post("/malware/cases/<case_id>/ticket/entries")
    def archive_ticket_entry(case_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        case = store.get(case_id)
        if not case or case.get("kind") != "malware_archive":
            return jsonify(error="Archive case not found"), 404
        try:
            entry = ticket_journal.append(case_id, request.get_json(silent=True))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(entry=entry), 201

    @app.get("/cases/<case_id>/graph")
    def case_graph(case_id):
        if not authorized():return jsonify(error="Unauthorized"),401
        case=store.get(case_id)
        if not case:return jsonify(error="Case not found"),404
        if "evidence_projection" not in case:return jsonify(error="Case does not contain campaign evidence"),409
        graph,summary=build_graph(case["evidence_projection"],case)
        return jsonify(graph=nx.node_link_data(graph,edges="edges"),summary=summary)

    @app.get("/cases/<case_id>")
    def get_case(case_id):
        if not authorized():
            return jsonify(error="Unauthorized"), 401
        case = store.get(case_id)
        return (jsonify(case), 200) if case else (jsonify(error="Case not found"), 404)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
