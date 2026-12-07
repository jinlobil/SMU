"""Synthetic DLP + Data Lake attachment cache/index comparison; no live APIs."""
import argparse,hashlib,json,sys,time
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--data',required=True);p.add_argument('--phase',required=True);p.add_argument('--build-data',action='store_true',help='Generate synthetic cache inputs for the selected phase');p.add_argument('--size',type=int,default=100000);a=p.parse_args();sys.path.insert(0,a.code)
from backend.services.sensitive import SensitiveService
from backend.services.indexing import IndexService
from backend.services.sophos_outbound import normalize_outbound
root=Path(a.data);results=[]
if a.phase=='before' or a.build_data:
 dlp=root/'cache/dlp/2026-12-01.jsonl';dlp.parent.mkdir(parents=True,exist_ok=True)
 with dlp.open('w') as output:
  for n in range(a.size*4//5):output.write(json.dumps({'filename':f'C:/docs/resume-{n}.pdf','eventtimelocal':f'2026-12-01 10:{n%60:02}:00','client_name':'Synthetic User','machine_name':'FIXTURE'})+'\n')
 mails=[];attachments=[]
 for n in range(a.size//5):
  identifier=f'fixture-mail-{n}'
  mails.append(dict(x_sophos_email_id=identifier,direction='OUTBOUND',event_type='ACCEPTED',event_time='2026-12-01T01:00:00Z',envelope_sender='sender@example.test',subject='resume file'))
  attachments.append(dict(x_sophos_email_id=identifier,file_name=f'out-{n}.pdf',size=1024,checksum_sha256=hashlib.sha256(str(n).encode()).hexdigest()))
 for directory,payload in [('sophos_outbound',normalize_outbound(mails,attachments)),('sophos_outbound_raw',mails),('sophos_outbound_attachments',attachments)]:
  path=root/'cache'/directory/'2026-12-01.json';path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(payload))
s=SensitiveService(root)
def measure(mode):
 for sources in [{'DLP'},{'Outbound Mail'},{'DLP','Outbound Mail'}]:
  start=time.perf_counter()
  result=s.query('files','','',sources,0,50,**({'allow_fallback':True} if a.phase!='before' and mode=='fallback' else {}))
  results.append(dict(mode=mode,sources=sorted(sources),total=result['total'],returned=len(result['items']),elapsed_ms=round((time.perf_counter()-start)*1000,3),source=result['source'],metrics=result.get('metrics',{})))
  print(json.dumps(results[-1]),flush=True)
if a.phase=='before':measure('fallback')
start=time.perf_counter();IndexService(root)._build_sensitive(s.file_records({'DLP','Outbound Mail'},retain_all=True),[]);build=time.perf_counter()-start
measure('index')
if a.phase!='before':
 held=s.index_path.with_suffix('.held');s.index_path.rename(held)
 try:measure('fallback')
 finally:held.rename(s.index_path)
Path(a.data,a.phase+'.json').write_text(json.dumps({'build_seconds':build,'queries':results},indent=2))
