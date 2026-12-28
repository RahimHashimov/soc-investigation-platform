# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only live Splunk acceptance probe. Emits no URLs, credentials or raw event data."""
import argparse
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv
import requests

from soc.models import Alert, utc
from soc.search import Query, SearchFailure
from splunk_client import SplunkClient


def _failure(exc):
    if isinstance(exc.__cause__, requests.exceptions.SSLError):
        return "tls_verification_failed"
    m = re.fullmatch(r"Splunk returned HTTP (\d{3})", str(exc))
    if m:
        return "http_" + m.group(1)
    if isinstance(exc.__cause__, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(exc.__cause__, requests.exceptions.ConnectionError):
        return "connection_failed"
    return "search_or_response_failed"


def run_probe(client, earliest, latest):
    earliest, latest = utc(earliest), utc(latest)
    if not earliest < latest <= datetime.now(timezone.utc) or latest-earliest > timedelta(hours=1):
        raise ValueError("Choose a completed historical interval no longer than one hour")
    if client.verify is False:
        raise ValueError("Live acceptance requires certificate verification")
    report = {"scope":"live read-only REST export", "tls_verified":False,
              "window":{"earliest":earliest.isoformat(),"latest_exclusive":latest.isoformat()},
              "checks":{"protocol_probe":"not_run","fortigate_index_read":"not_run"},
              "fortigate_event_count":None,"accepted":False}
    alert = Alert("acceptance","Acceptance probe","network","192.0.2.1",earliest.isoformat())
    now = datetime.now(timezone.utc)
    protocol = Query("protocol_probe",'| makeresults count=1 | eval soc_probe="soc-rest-v1" | table soc_probe',now-timedelta(minutes=1),now,1,alert)
    index = Query("fortigate_count",'| tstats count as total_events WHERE index=fortinet sourcetype=fortigate_traffic',earliest,latest,1,alert)
    try:
        result = client.search(protocol)
    except SearchFailure as exc:
        report["checks"]["protocol_probe"]=_failure(exc)
        return report
    report["tls_verified"]=True
    if result.limited or result.warnings or len(result.rows)!=1 or result.rows[0].get("soc_probe")!="soc-rest-v1":
        report["checks"]["protocol_probe"]="unexpected_or_warning"
        return report
    report["checks"]["protocol_probe"]="pass"
    try:
        observed = client.search(index)
    except SearchFailure as exc:
        report["checks"]["fortigate_index_read"]=_failure(exc)
        return report
    value = str(observed.rows[0].get("total_events","")) if len(observed.rows)==1 else ""
    if observed.limited or observed.warnings or not re.fullmatch(r"\d+",value):
        report["checks"]["fortigate_index_read"]="unexpected_or_warning"
        return report
    report["fortigate_event_count"]=int(value)
    report["checks"]["fortigate_index_read"]="pass" if int(value)>0 else "no_events"
    report["accepted"]=int(value)>0
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--earliest",required=True)
    parser.add_argument("--latest",required=True)
    parser.add_argument("--out",type=Path,default=Path("data/splunk-acceptance.json"))
    args=parser.parse_args()
    load_dotenv()
    try:
        report=run_probe(SplunkClient.from_env(),args.earliest,args.latest)
    except ValueError:
        # Never echo credential/configuration values or exception text from external systems.
        report={"scope":"live read-only REST export","accepted":False,"checks":{"configuration":"invalid_or_insecure"}}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,indent=2,sort_keys=True))
    raise SystemExit(0 if report["accepted"] else 1)


if __name__=="__main__":
    main()
