"""Known Saved Query fields -> exact Sophos ID join -> cache-only file consumers."""
import copy,json,sqlite3
from pathlib import Path
import pytest
from backend.services.sophos_outbound import normalize_outbound
from backend.services.sensitive import SensitiveService
from backend.services.timeline import TimelineService
from backend.services.indexing import IndexService
from backend.services.transfers import TransferService
from backend.services.event_display_exceptions import EventDisplayExceptionService
from test_sophos_outbound_flow import event,refresh,DAY
from test_sophos_outbound_client import fake_client,Clock,error


def attachment(identifier='mail-a',name='file.bin',**extra):
 return dict(timestamp='2026-11-16T01:00:00Z',client_ip='192.0.2.1',file_name=name,size=1024,
             subject='attachment subject',envelope_sender='sender@example.test',envelope_recipient='one@example.net',
             mime_message_id='mime-a',x_sophos_email_id=identifier,checksum_sha256='a'*64,**extra)


def test_sql_fields_exist_in_repository_saved_queries_and_attachment_cursor_retry(tmp_path,monkeypatch):
 saved=json.loads((Path(__file__).resolve().parents[1]/'Query/Queries.txt').read_text())['items']
 metadata=next(row['template'] for row in saved if row['name']=='Find Emails with Attachments (Data Lake)')
 id_query=next(row['template'] for row in saved if row['name']=='Find Emails with a specific Attachment - SHA256 (Data Lake)')
 assert 'xdr_xge_att_data' in metadata and 'name file_name' in metadata and 'checksum checksum_sha256' in metadata
 assert 'x_sophos_email_id' in id_query and 'mime_message_id' in id_query
 client,requests,clock=fake_client(tmp_path,monkeypatch,[{'id':'attachment-run'}, {'status':'finished','result':'succeeded'},
      error(429,{'Retry-After':'1'}),{'items':[attachment()], 'pages':{'nextKey':'next+/=','items':2}},
      {'items':[attachment(name='second.bin')], 'pages':{'items':2}}])
 result=client.fetch_outbound_attachments(DAY,sleep=clock.sleep,clock=clock.now)
 assert len(result['items'])==2 and result['pages']==2
 body=json.loads(next(r.data for r in requests if '/queries/runs' in r.full_url and r.get_method()=='POST'))
 sql=body['adHocQuery']['template']
 assert 'FROM xdr_xge_att_data' in sql and 'name AS file_name' in sql and 'checksum AS checksum_sha256' in sql
 assert 'x_sophos_email_id' in sql and 'mime_message_id' in sql and 'LIMIT' not in sql
 assert body['from']=='2026-11-15T15:00:00.000Z' and body['to']=='2026-11-16T14:59:59.999Z'
 assert sum('/queries/runs' in r.full_url and r.get_method()=='POST' for r in requests)==1
 assert requests[-2].full_url==requests[-3].full_url and 'next%2B%2F%3D' in requests[-1].full_url


def test_join_requires_exact_sophos_id_and_verified_outbound_and_real_filename():
 events=[event(direction='Outbound'),event(kind='DELIVERY_ATTEMPT',direction='OUTBOUND'),event('in',direction='INBOUND'),event('missing-direction')]
 files=[attachment(),attachment(),attachment('in'),attachment('orphan'),attachment('missing-direction'),attachment(None),attachment(name='')]
 original=copy.deepcopy((events,files));rows=normalize_outbound(events,files)
 assert len(rows)==2 and (events,files)==original
 assert rows[0]['attachment']=='file.bin' and len(rows[0]['attachmentFiles'])==1
 assert rows[1]['attachment'] is None
 assert rows[0]['attachmentFiles'][0]['size']==1024
 assert rows[0]['attachmentFiles'][0]['checksum_sha256']=='a'*64
 # Shared MIME ID and similar IDs must not join or create guessed filenames.
 assert normalize_outbound([event('mail-aa',direction='OUTBOUND')],[attachment()])[0]['attachmentFiles']==[]


def test_duplicate_deliveries_recipient_rows_and_distinct_files():
 files=[attachment(),{**attachment(),'envelope_recipient':'two@example.net','timestamp':'2026-11-16T01:02:00Z'},
        attachment(name='second.bin'),{**attachment(),'checksum_sha256':'b'*64},
        {**attachment(),'size':None,'checksum_sha256':None}]
 rows=normalize_outbound([event(direction='OUTBOUND'),event(kind='DELIVERY_ATTEMPT',direction='OUTBOUND')],files)
 assert len(rows)==1 and len(rows[0]['attachmentFiles'])==4
 assert len({f['attachmentId'] for f in rows[0]['attachmentFiles']})==4
 assert rows[0]['attachmentFiles'][-1]['size'] is None


def test_refresh_file_records_index_identity_timeline_and_filter_are_cache_only(tmp_path,monkeypatch):
 raw=[event(direction='OUTBOUND'),event(kind='DELIVERY_ATTEMPT',direction='outbound',details='Delivery Successful'),event('in',direction='INBOUND')]
 service,client,_=refresh(tmp_path,raw)
 files=[attachment(name='a.bin'),attachment(name='resume.docx'),attachment(name='report.custom')]
 client.fetch_outbound_attachments.return_value={'items':files+[files[0],attachment('in')],'pages':1}
 users=tmp_path/'cache/users.json';users.parent.mkdir(parents=True)
 users.write_text(json.dumps([{'email':'sender@example.test','name':'Fixture User','department':'Fixture Dept'}]))
 result=service.refresh_outbound(DAY,lambda _:None)
 assert result['rows']==1 and result['attachmentRows']==5
 assert json.loads(Path(result['attachmentPath']).read_text())==files+[files[0],attachment('in')]
 client.fetch_outbound_emails.assert_called_once();client.fetch_outbound_attachments.assert_called_once()
 from backend.clients.sophos import SophosClient
 def forbidden(*a,**k):pytest.fail('Consumer called Sophos API')
 monkeypatch.setattr(SophosClient,'fetch_outbound_emails',forbidden);monkeypatch.setattr(SophosClient,'fetch_outbound_attachments',forbidden)
 sensitive=SensitiveService(tmp_path);records=sensitive.file_records({'Outbound Mail'},DAY,DAY)
 assert len(records)==3 and {r['name'] for r in records}=={'a.bin','resume.docx','report.custom'}
 assert all(r['user']=='Fixture User' and r['size']==1024 and r['sha256']=='a'*64 for r in records)
 assert all(r['messageId']=='mail-a' and r['subject']=='fixture subject' for r in records)
 timeline=TimelineService(tmp_path).events_between(DAY,DAY,{'Outbound Mail'})
 assert len(timeline)==1 and timeline[0]['user']==records[0]['user'] and timeline[0]['time']==records[0]['time']
 assert timeline[0]['indicator']=='a.bin; resume.docx; report.custom'
 index=IndexService(tmp_path);index._build_sensitive(records,[])
 listing=sensitive.query('files','','',{'Outbound Mail'},0,100)
 assert listing['total']==3 and all(r['extension'] and r['messageId']=='mail-a' for r in listing['items'])
 detail=sensitive.detail('files',listing['items'][0]['id'],{'Outbound Mail'})
 assert detail['raw']['attachment']['x_sophos_email_id']=='mail-a'
 rules=EventDisplayExceptionService(tmp_path);rule,_=rules.save(dict(name='one file',source='Outbound Mail',matching='exact',value='a.bin'))
 assert sensitive.query('files','','',{'Outbound Mail'},0,100)['total']==3  # View-only rules never change API totals.
 rules.delete(rule['id']);assert sensitive.query('files','','',{'Outbound Mail'},0,100)['total']==3
 # Date refresh replaces rather than appends, and normalized source alone drives indexing.
 assert index._source_files_from_fetch_result({'outbound':result})==[str(Path(result['path']).resolve())]
 service.refresh_outbound(DAY,lambda _:None)
 assert len(sensitive.file_records({'Outbound Mail'},DAY,DAY))==3


def test_same_filename_in_different_messages_is_not_collapsed(tmp_path):
 service,client,_=refresh(tmp_path,[event('one',direction='OUTBOUND'),event('two',direction='OUTBOUND')])
 client.fetch_outbound_attachments.return_value={'items':[attachment('one'),attachment('two')],'pages':1}
 service.refresh_outbound(DAY,lambda _:None)
 sensitive=SensitiveService(tmp_path);records=sensitive.file_records({'Outbound Mail'},DAY,DAY)
 assert len(records)==2 and len({r['attachmentId'] for r in records})==2
 index=IndexService(tmp_path);index._build_sensitive(records,[])
 assert sensitive.query('files','','',{'Outbound Mail'},0,100)['total']==2


@pytest.mark.parametrize('failure',['query','serialization','replace'])
def test_attachment_failure_preserves_all_previous_caches(tmp_path,monkeypatch,failure):
 service,client,_=refresh(tmp_path,[event(direction='OUTBOUND')])
 client.fetch_outbound_attachments.return_value={'items':[attachment()],'pages':1}
 result=service.refresh_outbound(DAY,lambda _:None)
 previous={key:Path(result[key]).read_bytes() for key in ('path','rawPath','attachmentPath')}
 if failure=='query':client.fetch_outbound_attachments.side_effect=RuntimeError('PRIVATE credential')
 elif failure=='serialization':client.fetch_outbound_attachments.return_value={'items':[attachment(extra=set())],'pages':1}
 else:
  import backend.services.refresh as module
  replace=module.os.replace;failed=False
  def fail_once(source,target):
   nonlocal failed
   if Path(target)==Path(result['attachmentPath']) and not failed:failed=True;raise OSError('PRIVATE credential')
   return replace(source,target)
  monkeypatch.setattr(module.os,'replace',fail_once)
 with pytest.raises(RuntimeError) as caught:service.refresh_outbound(DAY,lambda _:None)
 assert 'PRIVATE' not in str(caught.value) and 'credential' not in str(caught.value)
 assert all(Path(result[key]).read_bytes()==value for key,value in previous.items())
 assert not list((tmp_path/'cache').rglob('*.tmp'))


def test_no_attachment_or_unverified_attachment_never_creates_a_file(tmp_path):
 service,client,_=refresh(tmp_path,[event(direction='OUTBOUND')])
 client.fetch_outbound_attachments.return_value={'items':[attachment('orphan'),attachment(name='')],'pages':1}
 service.refresh_outbound(DAY,lambda _:None)
 assert SensitiveService(tmp_path).file_records({'Outbound Mail'},DAY,DAY)==[]


def test_attachment_query_timeout_is_bounded_and_does_not_repost(tmp_path,monkeypatch):
 client,requests,clock=fake_client(tmp_path,monkeypatch,[{'id':'attachments'}]+[{'status':'pending'}]*20)
 with pytest.raises(RuntimeError,match='timeout'):
  client.fetch_outbound_attachments(DAY,sleep=clock.sleep,clock=clock.now,timeout=8)
 assert clock.value==8
 assert sum('/queries/runs' in r.full_url and r.get_method()=='POST' for r in requests)==1


def test_malformed_attachment_result_keeps_previous_data(tmp_path):
 service,client,_=refresh(tmp_path,[event(direction='OUTBOUND')])
 client.fetch_outbound_attachments.return_value={'items':[attachment()],'pages':1}
 result=service.refresh_outbound(DAY,lambda _:None)
 previous={key:Path(result[key]).read_bytes() for key in ('path','rawPath','attachmentPath')}
 client.fetch_outbound_attachments.return_value={'items':{'file_name':'bad'},'pages':1}
 with pytest.raises(RuntimeError,match='normalization'):service.refresh_outbound(DAY,lambda _:None)
 assert all(Path(result[key]).read_bytes()==value for key,value in previous.items())


@pytest.mark.parametrize('value,expected',[(0,0),('1024',1024),(1024.0,1024),(1.5,None),(-1,None),(True,None),(None,None),('invalid',None)])
def test_attachment_size_preserves_valid_source_values_without_inventing(value,expected):
 files=[{**attachment(),'size':value}]
 row=normalize_outbound([event(direction='OUTBOUND')],files)[0]['attachmentFiles'][0]
 assert row['size']==expected
