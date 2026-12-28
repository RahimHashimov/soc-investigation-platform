# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Real loopback HTTPS transport to a simulated Splunk protocol endpoint.

This confirms the client wire contract and certificate validation, not live SPL execution.
"""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import parse_qs
import json,ssl,subprocess,shutil,threading
from datetime import datetime,timezone
import pytest
from splunk_client import SplunkClient
from soc.fortigate.live import plan_campaign
from soc.search import SearchFailure

@pytest.mark.skipif(shutil.which('openssl') is None,reason='ephemeral TLS certificate requires openssl')
def test_verified_https_loopback_export(tmp_path):
    cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],capture_output=True,check=True)
    requests=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            args=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode());requests.append((self.path,args,self.headers['Authorization']))
            lines=[{'preview':True,'result':{'ignored':True}},{'result':{'_time':'2026-12-23T00:00:00Z','_raw':'test wire record'}},{'messages':[{'type':'WARN','text':'fixture warning'}]}]
            data='\n'.join(json.dumps(x) for x in lines).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        addr='https://localhost:'+str(server.server_port)
        q=plan_campaign({'target':'192.0.2.10','earliest':'2026-12-23T00:00:00Z','latest':'2026-12-24T00:00:00Z'},datetime(2026,12,25,tzinfo=timezone.utc))[1][0]
        client=SplunkClient(addr,'test','test',ca_bundle=str(cert));result=client.search(q)
        assert len(result.rows)==1 and len(result.warnings)==1
        path,args,auth=requests[0];assert path=='/services/search/v2/jobs/export' and 'rex field=_raw' in args['search'][0] and auth.startswith('Basic ')
        assert args['earliest_time']==[str(q.earliest.timestamp())]
        with pytest.raises(SearchFailure):SplunkClient(addr,'test','test').search(q)
    finally:server.shutdown();server.server_close();thread.join()
