# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Query one approved public IP; external transmission is explicitly gated."""
import argparse,json,os
from pathlib import Path
from dotenv import load_dotenv
from soc.intelligence.reputation import ReputationClient


def main():
    load_dotenv();p=argparse.ArgumentParser(description=__doc__);p.add_argument('ip');p.add_argument('--provider',required=True,choices=['virustotal','abuseipdb']);p.add_argument('--authorize-disclosure',action='store_true');p.add_argument('--out',type=Path,default=Path('data/reputation.json'));a=p.parse_args()
    client=ReputationClient('data/reputation.sqlite3',keys={'virustotal':os.getenv('VIRUSTOTAL_API_KEY'),'abuseipdb':os.getenv('ABUSEIPDB_API_KEY')})
    result=client.lookup(a.ip,a.provider,consent=a.authorize_disclosure,enabled=os.getenv('SOC_TI_EXTERNAL')=='true')
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(result,indent=2)+'\n');print(result['status'])

if __name__=='__main__':main()
