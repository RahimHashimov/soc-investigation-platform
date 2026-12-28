# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Durable bounded work queue with transactional claims and expiring leases.

One SQLite file shared by local API and workers. A stalled worker can be retried;
execution is at-least-once, snapshots are first-write, lease tokens fence updates.
"""
import hashlib,json,sqlite3,time,uuid
from contextlib import closing
from pathlib import Path
from soc.models import Alert
from soc.fortigate.live import plan_campaign


class QueueFull(RuntimeError):pass


class JobStore:
    def __init__(self,path,clock=time.time,max_pending=200,max_attempts=3,lease_seconds=300):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True);self.clock=clock;self.max_pending=max_pending;self.max_attempts=max_attempts;self.lease_seconds=lease_seconds
        with closing(self.connect()) as db, db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('''CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, available REAL NOT NULL, attempts INTEGER NOT NULL, lease_until REAL, lease_token TEXT, case_id TEXT, error TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS job_claim ON jobs(state,available,created)')

    def connect(self):
        db=sqlite3.connect(self.path,timeout=10);db.row_factory=sqlite3.Row;return db

    @staticmethod
    def validate(kind,payload):
        if kind=='alert':
            alert=Alert.parse(payload)
            # Canonical request identity follows alert case identity.
            result={'investigation_type':alert.kind,'_time':alert.event_time}
            if alert.kind=='network':result['src_ip']=alert.entity
            else:result.update(host=alert.host,process_id=alert.process_id)
            return alert.case_id,{'sid':alert.sid,'search_name':alert.name,'result':result}
        if kind=='campaign':
            target,queries,_=plan_campaign(payload)
            canonical={'target':target,'earliest':queries[0].earliest.isoformat(),'latest':queries[0].latest.isoformat()}
            return hashlib.sha256(json.dumps(canonical,sort_keys=True).encode()).hexdigest()[:24],canonical
        raise ValueError('Unknown job type')

    def submit(self,kind,payload):
        identity,canonical=self.validate(kind,payload);jid=hashlib.sha256((kind+':'+identity).encode()).hexdigest()[:24];now=self.clock()
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE');existing=db.execute('SELECT id FROM jobs WHERE id=?',(jid,)).fetchone()
            if not existing:
                count=db.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0]
                if count>=self.max_pending:raise QueueFull('Investigation queue at capacity')
                db.execute('INSERT INTO jobs (id,kind,payload,state,created,updated,available,attempts) VALUES (?,?,?,?,?,?,?,0)',(jid,kind,json.dumps(canonical),'queued',now,now,now))
        return self.get(jid),not bool(existing)

    def get(self,jid):
        with closing(self.connect()) as db, db:
            row=db.execute('SELECT id,kind,state,created,updated,attempts,case_id,error FROM jobs WHERE id=?',(jid,)).fetchone()
        return dict(row) if row else None

    def claim(self):
        now=self.clock();token=uuid.uuid4().hex
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("UPDATE jobs SET state='failed',error='retry limit exhausted',updated=?,lease_token=NULL,lease_until=NULL WHERE state='running' AND lease_until<=? AND attempts>=?",(now,now,self.max_attempts))
            row=db.execute("SELECT * FROM jobs WHERE attempts<? AND ((state='queued' AND available<=?) OR (state='running' AND lease_until<=?)) ORDER BY created,id LIMIT 1",(self.max_attempts,now,now)).fetchone()
            if not row:return None
            db.execute("UPDATE jobs SET state='running',attempts=attempts+1,updated=?,lease_until=?,lease_token=? WHERE id=?",(now,now+self.lease_seconds,token,row['id']))
        return {'id':row['id'],'kind':row['kind'],'payload':json.loads(row['payload']),'token':token,'attempts':row['attempts']+1}

    def finish(self,job,case_id=None,retry=False,error=None):
        now=self.clock();state='succeeded' if case_id else 'queued' if retry and job['attempts']<self.max_attempts else 'failed'
        available=now+min(60,2**job['attempts']) if state=='queued' else now
        with closing(self.connect()) as db, db:
            n=db.execute("UPDATE jobs SET state=?,case_id=?,error=?,updated=?,available=?,lease_until=NULL,lease_token=NULL WHERE id=? AND state='running' AND lease_token=? AND lease_until>?",(state,case_id,error,now,available,job['id'],job['token'],now)).rowcount
        return n==1

    def counts(self):
        with closing(self.connect()) as db, db:rows=db.execute('SELECT state, COUNT(*) AS n FROM jobs GROUP BY state').fetchall()
        return {state:next((r['n'] for r in rows if r['state']==state),0) for state in ('queued','running','succeeded','failed')}
