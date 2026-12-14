#!/usr/bin/env python3
"""Live-target pre-deployment proof: dispatches search jobs and writes private evidence."""
import argparse,json,os,sys
from urllib.parse import urlsplit
from pathlib import Path
import xml.etree.ElementTree as ET
import requests
ROOT=Path(__file__).resolve().parents[1]
BASE=None
NS="/servicesNS/nobody/four_eyes_for_splunk_es"
session=requests.Session()

def call(method,path,**kwargs):
    r=session.request(method,BASE+path,params={"output_mode":"json"},timeout=55,**kwargs)
    r.raise_for_status()
    return r.json()
def search(query,label,earliest="-24h@h"):
    if not query.startswith("|"):query="search "+query
    job=call("POST",NS+"/search/jobs",data={"search":query,"earliest_time":earliest,"latest_time":"now","exec_mode":"blocking"})
    sid=job["sid"]
    meta=call("GET",NS+"/search/jobs/"+sid)["entry"][0]["content"]
    result=call("GET",NS+"/search/jobs/"+sid+"/results")
    messages=meta.get("messages",[])+result.get("messages",[])+job.get("messages",[])
    assert meta["dispatchState"]=="DONE",(label,meta["dispatchState"])
    assert not [m for m in messages if m.get("type","").upper() in ("ERROR","FATAL")],(label,messages)
    evidence={"source":label,"sid":sid,"state":meta["dispatchState"],"resultCount":meta["resultCount"],"fields":[f["name"] for f in result.get("fields",[])],"messages":messages}
    if label in ("ds_gate_status","gate_truth_table"):evidence["rows"]=result.get("results",[])
    print(json.dumps(evidence,ensure_ascii=False),flush=True)
    return evidence,result.get("results",[])
def main():
    global BASE
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',required=True,help='Splunk management HTTPS origin')
    parser.add_argument('--expected-user',required=True)
    parser.add_argument('--output',type=Path,required=True,help='Private output path outside release source')
    args=parser.parse_args()
    parsed=urlsplit(args.url)
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        parser.error('--url must be a credential-free HTTPS origin')
    BASE=parsed.scheme+'://'+parsed.netloc
    if args.output.resolve().is_relative_to(ROOT):
        parser.error('--output must be outside the repository')
    token=os.environ.get('SPLUNK_API_TOKEN')
    if not token:parser.error('SPLUNK_API_TOKEN is required')
    session.headers['Authorization']='Bearer '+token
    identity=call("GET","/services/authentication/current-context")["entry"][0]["content"]
    if identity["username"]!=args.expected_user:
        raise SystemExit("Authenticated identity does not match --expected-user")
    info=call("GET","/services/server/info")["entry"][0]["content"]
    app=call("GET","/services/apps/local/four_eyes_for_splunk_es")["entry"][0]["content"]
    es=call("GET","/services/apps/local/SplunkEnterpriseSecuritySuite")["entry"][0]["content"]
    print(json.dumps({"actor":identity["username"],"splunk":info["version"],"es":es["version"],"app":app["version"]}),flush=True)
    d=json.loads(ET.parse(ROOT/"app/four_eyes_for_splunk_es/default/data/ui/views/system_status.xml").getroot().findtext("definition"))
    def flatten(key):
        src=d["dataSources"][key];o=src["options"]
        return (flatten(o["extend"])+"\n" if src["type"]=="ds.chain" else "")+o["query"]
    proof=[]
    for name in ["ds_gate_status","ds_summary","ds_failures","ds_durations","ds_recent"]:
        q=flatten(name).replace("$tok_refresh|s$",'"0"')
        p,rows=search(q,name,"-1m" if name=="ds_gate_status" else "-24h@h");proof.append(p)
        if name=="ds_recent":
            operation=next((r["Operation"] for r in rows if r.get("Operation")),"")
            p,_=search(flatten("ds_steps").replace("$tok_operation|s$",json.dumps(operation)),"ds_steps");proof.append(p)
    path=args.output
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(proof,indent=2,ensure_ascii=False)+"\n")
if __name__=="__main__":main()
