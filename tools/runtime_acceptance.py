# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Exercise actual Gunicorn, HTTP, separate worker and durable SQLite with offline fixtures."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import requests

ROOT=Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def run_acceptance():
    if platform.system()=="Windows":
        raise RuntimeError("Run Gunicorn acceptance in Linux or WSL2")
    with tempfile.TemporaryDirectory(prefix="soc-runtime-") as directory, ExitStack() as cleanup:
        path=Path(directory)
        token=secrets.token_urlsafe(32)
        metric_token=secrets.token_urlsafe(32)
        secret_path=path/"metrics-token"
        secret_path.write_text(metric_token)
        # Bind exclusively to loopback. The dynamic port is not exposed in the public report.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        url=f"http://127.0.0.1:{port}"
        env={k:v for k,v in os.environ.items() if not k.startswith(("SOC_","SPLUNK_","VIRUSTOTAL_","ABUSEIPDB_"))}
        env.update(SOC_BACKEND="replay",SOC_API_TOKEN=token,SOC_ALLOW_LOOPBACK_WEBHOOK="false",
                   SOC_DB=str(path/"cases.sqlite3"),SOC_JOB_DB=str(path/"jobs.sqlite3"),
                   SOC_TI_DB=str(path/"reputation.sqlite3"),SOC_TI_EXTERNAL="false",
                   SOC_METRICS_TOKEN_FILE=str(secret_path))
        auth={"Authorization":"Bearer "+token}
        metric_auth={"Authorization":"Bearer "+metric_token}
        checks={}
        def request(method,route,headers=None,**kwargs):
            with requests.Session() as session:
                session.trust_env=False
                return session.request(method,url+route,headers=headers,timeout=4,**kwargs)
        def launch(args):
            proc=subprocess.Popen([sys.executable,*args],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            cleanup.callback(stop_process,proc)
            return proc
        def start_api():
            api=launch(["-m","gunicorn","--bind",f"127.0.0.1:{port}","--workers","1","--threads","4","app:create_app()"])
            deadline=time.monotonic()+15
            while time.monotonic()<deadline and api.poll() is None:
                try:
                    r=request("GET","/health")
                    if r.status_code==200 and r.json().get("backend")=="ReplayBackend":
                        return api
                except requests.RequestException:
                    pass
                time.sleep(.15)
            raise RuntimeError("Gunicorn failed readiness")
        def payload(i):
            example="network_alert.json" if i%2==0 else "endpoint_alert.json"
            alert=json.loads((ROOT/"examples"/example).read_text())
            alert["sid"]=f"runtime-acceptance-{i:03d}"
            return {"kind":"alert","payload":alert}
        def submit(i):
            r=request("POST","/jobs",auth,json=payload(i))
            require(r.status_code in {200,202},"Job submission failed")
            return r.json()["job"]["id"],r.json()["duplicate"]
        def wait_jobs(ids):
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                if worker.poll() is not None:
                    raise RuntimeError("Worker exited during queue execution")
                states=[request("GET","/jobs/"+jid,auth).json()["job"] for jid in ids]
                require(not any(job["state"]=="failed" for job in states),"A queued job failed")
                if all(job["state"]=="succeeded" for job in states):
                    return states
                time.sleep(.15)
            raise RuntimeError("Timed out waiting for completed jobs")
        api=start_api()
        checks["gunicorn_http_readiness"]=True
        require(request("POST","/jobs",json=payload(0)).status_code==401,"Unauthenticated submission was accepted")
        require(request("GET","/metrics").status_code==401,"Unauthenticated metrics access was accepted")
        require(request("POST","/jobs",auth,json={"kind":"alert","payload":{}}).status_code==400,"Malformed payload not rejected")
        checks["authentication_and_validation"]=True
        with ThreadPoolExecutor(max_workers=8) as pool:
            submissions=list(pool.map(submit,list(range(12))+[0]*4))
        ids=sorted({jid for jid,_ in submissions})
        require(len(ids)==12 and sum(duplicate for _,duplicate in submissions)==4,"Idempotent job count mismatch")
        checks["concurrent_submission_and_deduplication"]=True
        before=request("GET","/metrics",metric_auth)
        require(before.status_code==200 and 'soc_jobs{state="queued"} 12.0' in before.text,"Queue gauge mismatch")
        checks["metrics_token_and_queued_gauge"]=True
        worker=launch(["-m","soc.worker"])
        completed=wait_jobs(ids)
        require(len({job["case_id"] for job in completed})==12,"Case persistence mismatch")
        for job in completed:
            r=request("GET","/cases/"+job["case_id"],auth)
            require(r.status_code==200 and r.json().get("evidence_count",0)>0 and r.json().get("case_id")==job["case_id"],"Case evidence retrieval failed")
        checks["separate_worker_and_persisted_evidence"]=True
        after=request("GET","/metrics",metric_auth)
        require(after.status_code==200 and 'soc_jobs{state="succeeded"} 12.0' in after.text,"Completed gauge mismatch")
        checks["completed_queue_gauge"]=True
        stop_process(worker)
        stop_process(api)
        api=start_api()
        worker=launch(["-m","soc.worker"])
        for job in completed:
            persisted=request("GET","/jobs/"+job["id"],auth).json()["job"]
            require(persisted["case_id"]==job["case_id"] and persisted["state"]=="succeeded","Restart lost job state")
            require(request("GET","/cases/"+job["case_id"],auth).status_code==200,"Restart lost case state")
        duplicate_id,duplicate=submit(0)
        require(duplicate and duplicate_id in ids,"Restart lost idempotency")
        new_id,duplicate=submit(12)
        require(not duplicate,"New submission unexpectedly deduplicated")
        wait_jobs([new_id])
        checks["api_worker_restart_persistence_and_new_work"]=True
        return {"scope":"local Linux actual Gunicorn HTTP + separate worker; replay backend",
                "versions":{"python":platform.python_version(),"gunicorn":version("gunicorn"),"flask":version("flask")},
                "checks":checks,"counts":{"initial_requests":16,"initial_unique_jobs":12,"initial_duplicates":4,
                                          "initial_cases_retrieved":12,"jobs_completed_after_restart":1},
                "accepted":all(checks.values()),
                "limitations":"Controlled replay fixtures; no live Splunk, container runtime, Prometheus scrape, Grafana runtime or production capacity claim."}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,default=Path("data/runtime-acceptance.json"))
    args=parser.parse_args()
    report=run_acceptance()
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
