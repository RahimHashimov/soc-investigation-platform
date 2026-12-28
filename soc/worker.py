# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Queue worker. Network actions are read-only; state changes use lease fencing."""
import logging,os,time
from dotenv import load_dotenv
from investigation import investigate
from soc.fortigate.live import investigate_campaign
from soc.models import Alert
from soc.search import SearchFailure
from soc.store import CaseStore
from soc.jobs import JobStore
from soc.replay import ReplayBackend
from splunk_client import SplunkClient


def execute_one(queue,store,backend):
    job=queue.claim()
    if job is None:return False
    try:
        if job['kind']=='alert':
            alert=Alert.parse(job['payload']);report=store.get(alert.case_id) or investigate(job['payload'],backend)
        else:
            if isinstance(backend,ReplayBackend):raise ValueError('Campaign requires live backend')
            report=investigate_campaign(job['payload'],backend)
        saved,_=store.save(report);queue.finish(job,case_id=saved['case_id'])
    except SearchFailure:queue.finish(job,retry=True,error='upstream search failed')
    except ValueError:queue.finish(job,error='invalid investigation data')
    except Exception:
        logging.getLogger(__name__).error('background investigation failed',extra={'job_id':job['id']});queue.finish(job,retry=True,error='internal investigation failure')
    return True


def main():
    load_dotenv();logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    mode=os.getenv('SOC_BACKEND','splunk')
    if mode not in {'splunk','replay'}:raise ValueError('Invalid backend')
    backend=ReplayBackend() if mode=='replay' else SplunkClient.from_env()
    queue=JobStore(os.getenv('SOC_JOB_DB','data/jobs.sqlite3'));store=CaseStore(os.getenv('SOC_DB','data/cases.sqlite3'))
    while True:
        if not execute_one(queue,store,backend):time.sleep(1)

if __name__=='__main__':main()
