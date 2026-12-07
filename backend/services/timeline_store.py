"""Versioned Timeline Search/RAW stores with startup migration and WAL readers."""
import base64
import hashlib
import json
import logging
import sqlite3
import time
import threading
from functools import wraps
from collections import Counter
from contextlib import contextmanager, nullcontext
from pathlib import Path

from backend.services.event_display_exceptions import EventDisplayExceptionService, DisplayFilter, file_paths
from backend.services.endpoints import normalize_key as identity_key
from backend.services.timeline_lock import TimelineUnavailable, writer_lock

VERSION=6
FIELDS=('time','source','user','userId','dept','asset','event','direction','peer','summary','indicator')
log=logging.getLogger('smu.timeline.performance')


def normalized(value):return str(value or '').strip().casefold()
def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def encoded(value):return ''.join('x'+format(byte,'02x') for byte in normalized(value).encode())


def cursor_encode(value):return base64.urlsafe_b64encode(json.dumps(value,separators=(',',':')).encode()).decode().rstrip('=')
def cursor_decode(value):
    try:
        if len(value)>4096:raise ValueError()
        data=json.loads(base64.urlsafe_b64decode(value+'='*((-len(value))%4)))
        if not isinstance(data,dict) or not isinstance(data.get('query'),str) or not isinstance(data.get('revision'),str):raise ValueError()
        if not isinstance(data.get('last'),list) or len(data['last']) not in (2,4) or not all(isinstance(value,str) for value in data['last']):raise ValueError()
        return data
    except Exception as exc:raise ValueError('Cursor 형식이 올바르지 않습니다.') from exc


def traced_page(method):
    @wraps(method)
    def run(self,*args,**kwargs):
        if not self.trace_sql:return method(self,*args,**kwargs)
        setup=[];self._sql_trace.statements=setup
        try:
            result=method(self,*args,**kwargs)
            metrics=result['metrics'];metrics['data_query_count']=metrics['query_count']
            metrics['sql_query_count']=metrics['data_query_count']+sum(not sql.lstrip().startswith('--') for sql in setup)
            log.info('[TimelineSearch] phase=first_response_ready sql_query_count=%s data_query_count=%s first_response_ms=%.3f',metrics['sql_query_count'],metrics['data_query_count'],metrics['first_response_ms'])
            return result
        finally:del self._sql_trace.statements
    return run


def traced_count(method):
    @wraps(method)
    def run(self,*args,**kwargs):
        if not self.trace_sql:return method(self,*args,**kwargs)
        statements=[];self._sql_trace.statements=statements
        try:
            result=method(self,*args,**kwargs)
            result['sql_query_count']=sum(not sql.lstrip().startswith('--') for sql in statements)
            log.info('[TimelineSearch] phase=count_response_ready count_kind=%s sql_query_count=%s',kwargs.get('count_kind',args[5] if len(args)>5 else 'all'),result['sql_query_count'])
            return result
        finally:del self._sql_trace.statements
    return run


class TimelineStore:
    def __init__(self,root,owner):
        self.root=Path(root);self.path=self.root/'cache/index/timeline_index.db';self.raw_path=self.path.with_name('timeline_raw.db');self.owner=owner
        self.exceptions=EventDisplayExceptionService(root)
        self.lock=writer_lock(self.path.with_suffix('.writer.lock'))
        self._raw_writers={};self._sql_trace=threading.local();self.trace_sql=False
        self.initialization_status=None
        self._progress=None;self._cancelled=None;self._progress_total=None

    def initialize_journals(self):
        """Only Store initialization may establish journal modes; readers never do."""
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.lock:
            for path in (self.path,self.raw_path):
                db=sqlite3.connect(path,timeout=5)
                try:
                    if db.execute('PRAGMA journal_mode').fetchone()[0].lower()!='wal':
                        deadline=time.monotonic()+5
                        while True:
                            try:
                                if db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower()!='wal':
                                    raise TimelineUnavailable('Timeline WAL 초기화를 완료하지 못했습니다.')
                                break
                            except sqlite3.OperationalError as exc:
                                if getattr(exc,'sqlite_errorcode',0)&255 not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) or time.monotonic()>=deadline:raise
                                time.sleep(.025)
                    if path==self.raw_path:
                        db.execute('CREATE TABLE IF NOT EXISTS timeline_raw(event_id TEXT PRIMARY KEY,raw_json TEXT NOT NULL)')
                        db.commit()
                finally:db.close()

    @contextmanager
    def connection(self,write=False):
        # Setup is inside try/finally too: a failed ATTACH/PRAGMA must not leak a handle.
        db=raw=None
        guard=self.lock if write else nullcontext()
        with guard:
            try:
                db=sqlite3.connect(self.path if write else self.path.resolve().as_uri()+'?mode=ro',uri=not write,timeout=5)
                traced=getattr(self._sql_trace,'statements',None)
                if traced is not None:db.set_trace_callback(traced.append)
                db.row_factory=sqlite3.Row;db.execute('PRAGMA busy_timeout=5000')
                if write:
                    raw=sqlite3.connect(self.raw_path,timeout=5)
                    raw.execute('PRAGMA busy_timeout=5000')
                    self._raw_writers[id(db)]=raw
                else:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                if write and self._cancelled is not None:
                    db.set_progress_handler(lambda:int(self._cancelled.is_set()),10000)
                    raw.set_progress_handler(lambda:int(self._cancelled.is_set()),10000)
                yield db
                if write:
                    self.notify('commit')
                    # RAW is immutable and durable before publishing its ID in Search.
                    # A crash can leave unreferenced RAW, never a published missing RAW.
                    raw.commit();db.commit()
            except BaseException:
                if db is not None and write:db.rollback()
                if raw is not None:raw.rollback()
                raise
            finally:
                if db is not None:
                    self._raw_writers.pop(id(db),None);db.close()
                if raw is not None:raw.close()

    def schema(self,db):
        self.notify('schema')
        statements=[
            '''CREATE TABLE IF NOT EXISTS timeline_events(event_id TEXT PRIMARY KEY,group_id TEXT NOT NULL,time TEXT NOT NULL,source TEXT NOT NULL,user TEXT,user_id TEXT,dept TEXT,asset TEXT,event TEXT,direction TEXT,peer TEXT,summary TEXT,indicator TEXT,email TEXT,principal TEXT,source_file TEXT,original_user TEXT,original_dept TEXT,paths TEXT,visible INTEGER NOT NULL DEFAULT 1)''',
            'CREATE INDEX IF NOT EXISTS idx_timeline_group_time ON timeline_events(group_id,time DESC,event_id DESC)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_source_time ON timeline_events(source,visible,time DESC,event_id DESC)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_source_file ON timeline_events(source_file)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_asset ON timeline_events(asset COLLATE NOCASE)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_peer ON timeline_events(peer COLLATE NOCASE)',
            'CREATE TABLE IF NOT EXISTS timeline_paths(event_id TEXT,path TEXT COLLATE NOCASE,PRIMARY KEY(path,event_id))',
            'CREATE INDEX IF NOT EXISTS idx_timeline_paths_event ON timeline_paths(event_id)',
            'CREATE TABLE IF NOT EXISTS timeline_values(value_id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE COLLATE NOCASE)',
            "CREATE VIRTUAL TABLE IF NOT EXISTS timeline_value_fts USING fts5(encoded,content='',tokenize='trigram')",
            'CREATE TABLE IF NOT EXISTS timeline_event_values(event_id TEXT,kind TEXT,value_id INTEGER,PRIMARY KEY(event_id,kind,value_id)) WITHOUT ROWID',
            'CREATE INDEX IF NOT EXISTS idx_timeline_value_events ON timeline_event_values(value_id,kind,event_id)',
            'CREATE TABLE IF NOT EXISTS timeline_groups(group_id TEXT PRIMARY KEY,bucket TEXT,source TEXT,event TEXT,count INTEGER,latest_time TEXT,start_time TEXT,identity TEXT,current INTEGER NOT NULL DEFAULT 1)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_groups_order ON timeline_groups(bucket DESC,source,event,group_id)',
            'CREATE TABLE IF NOT EXISTS timeline_identity_values(value_id INTEGER PRIMARY KEY)',
            "CREATE VIRTUAL TABLE IF NOT EXISTS timeline_identity_fts USING fts5(encoded,content='',tokenize='trigram')",
            'CREATE TABLE IF NOT EXISTS timeline_group_values(value_id INTEGER,group_id TEXT,PRIMARY KEY(value_id,group_id)) WITHOUT ROWID',
            'CREATE INDEX IF NOT EXISTS idx_timeline_group_values_group ON timeline_group_values(group_id)',
            'CREATE TABLE IF NOT EXISTS timeline_summary(day TEXT,source TEXT,event_count INTEGER,group_count INTEGER,PRIMARY KEY(day,source)) WITHOUT ROWID',
            'CREATE TABLE IF NOT EXISTS timeline_metadata(key TEXT PRIMARY KEY,value TEXT)',
            'CREATE TABLE IF NOT EXISTS timeline_identity_aliases(name_key TEXT,alias TEXT,encoded TEXT,PRIMARY KEY(name_key,alias)) WITHOUT ROWID',
        ]
        old=db.execute("SELECT sql FROM sqlite_master WHERE name='idx_timeline_group_time'").fetchone()
        if old and 'visible' in old[0]:db.execute('DROP INDEX idx_timeline_group_time')
        for statement in statements:db.execute(statement)
        columns={row[1] for row in db.execute('PRAGMA table_info(timeline_groups)')}
        for name,kind in [('start_time','TEXT'),('identity','TEXT'),('current','INTEGER NOT NULL DEFAULT 1')]:
            if name not in columns:db.execute('ALTER TABLE timeline_groups ADD COLUMN '+name+' '+kind)

    def meta(self,db,key,default=''):
        row=db.execute('SELECT value FROM timeline_metadata WHERE key=?',(key,)).fetchone()
        return row[0] if row else default

    def set_meta(self,db,key,value):db.execute('INSERT OR REPLACE INTO timeline_metadata VALUES (?,?)',(key,str(value)))

    def identity_stamp(self):
        paths=[self.root/'cache'/name for name in ('users.json','endpoints.json','user_groups.json','organizations.json')]
        paths += [self.root/'env'/name for name in ('User_group_env.txt','Report_exception_List.txt')]
        paths += [self.root/'env/exceptions'/name for name in ('user_exceptions.json','department_exceptions.json')]
        return digest([(str(path),path.stat().st_mtime_ns,path.stat().st_size) if path.exists() else (str(path),0,0) for path in paths])

    def probe(self):
        """Startup may only inspect small readonly metadata, with a short busy bound."""
        result={'ready':False,'current_version':None,'has_events':False,'reason':'missing_index'}
        if not self.path.exists():return result
        db=None
        try:
            db=sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.05)
            db.execute('PRAGMA query_only=ON');db.execute('PRAGMA busy_timeout=50')
            result['current_version']=db.execute('PRAGMA user_version').fetchone()[0]
            result['has_events']=bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone())
            if result['current_version']!=VERSION:result['reason']='schema_version';return result
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_identity_fts'").fetchone():result['reason']='identity_index_missing';return result
            if not self.raw_path.exists():result['reason']='raw_missing';return result
            if db.execute('PRAGMA journal_mode').fetchone()[0]!='wal':result['reason']='journal_setup';return result
            raw=sqlite3.connect(self.raw_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.05)
            try:
                if raw.execute('PRAGMA journal_mode').fetchone()[0]!='wal' or not raw.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_raw'").fetchone():result['reason']='raw_setup';return result
            finally:raw.close()
            if self.meta(db,'identity_stamp')!=self.identity_stamp():result['reason']='identity_update';return result
            result.update(ready=True,reason='current')
        except sqlite3.Error as exc:result.update(reason='probe_failed',exception_type=type(exc).__name__)
        finally:
            if db is not None:db.close()
        return result

    def notify(self,stage,processed=None,total=None,message=None,**details):
        if self._cancelled is not None and self._cancelled.is_set():raise TimelineUnavailable('Timeline 초기화 중단')
        if self._progress:self._progress({'stage':stage,'processed':processed,'total':total,'message':message or 'Timeline 인덱스 준비 중 · '+stage,**details})

    def ensure(self,check_rules=True):
        """Readiness check only. Search/detail/count/RAW must never initialize or migrate."""
        if check_rules and self.initialization_status is not None and self.initialization_status()!='READY':
            raise TimelineUnavailable('Timeline 인덱스를 준비 중이거나 준비에 실패했습니다. Timeline 상태를 확인하세요.')
        if not self.path.exists() or not self.raw_path.exists():
            raise TimelineUnavailable('Timeline 초기화가 필요합니다. Backend 시작/인덱스 초기화 상태를 확인하세요.')
        with self.connection() as db:
            if db.execute('PRAGMA user_version').fetchone()[0]!=VERSION:
                raise TimelineUnavailable('Timeline Schema 초기화가 필요합니다. Backend를 다시 시작하세요.')
        return 0.0

    def initialize(self,progress=None,cancelled=None):
        """Called by the dedicated initialization job, never by startup/search/scheduler."""
        with self.lock:
            self._progress=progress;self._cancelled=cancelled;self._progress_total=None
            try:
                self.notify('journals')
                self.initialize_journals()
                with self.connection() as db:
                    version=db.execute('PRAGMA user_version').fetchone()[0]
                    has_events=bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone())
                    has_identity_index=bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_identity_fts'").fetchone())
                if not has_events:
                    from backend.services.timeline import ALL_SOURCES
                    self.notify('cache_scan')
                    events=self.owner.all_events(set(ALL_SOURCES),progress=lambda message:self.notify('cache_scan',message=message)) if progress else self.owner.all_events(set(ALL_SOURCES))
                    self.replace(events,full=True)
                elif version!=VERSION:
                    self.notify('migration',current_version=version,target_version=VERSION)
                    self.migrate()
                elif not has_identity_index:
                    self.notify('identity_index')
                    with self.connection(True) as db:
                        db.execute('BEGIN IMMEDIATE')
                        self.schema(db);self.aggregate_group_values(db)
                self.notify('metadata')
                self.synchronize_metadata()
                self.notify('complete')
            finally:self._progress=None;self._cancelled=None;self._progress_total=None

    def synchronize_metadata(self):
        self.ensure(check_rules=False)
        stamp=self.identity_stamp()
        with self.connection() as db:
            old=self.meta(db,'identity_stamp')
        if old!=stamp:self.refresh_identities(stamp)

    def migrate(self):
        with self.lock,self.connection(True) as db:
            if db.execute('PRAGMA user_version').fetchone()[0]==VERSION:return
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='timeline_events'").fetchone()
            db.execute('BEGIN IMMEDIATE')
            if exists:
                db.execute('ALTER TABLE timeline_events RENAME TO timeline_legacy_migration')
                for index in db.execute('PRAGMA index_list(timeline_legacy_migration)').fetchall():
                    if not index['name'].startswith('sqlite_autoindex_'):db.execute('DROP INDEX "'+index['name'].replace('"','""')+'"')
            self.schema(db)
            for table in ('timeline_event_values','timeline_paths','timeline_identity_aliases'):db.execute('DELETE FROM '+table)
            self.notify('fts')
            self.clear_search_values(db)
            count=0
            if exists:
                old_count=db.execute('SELECT COUNT(*) FROM timeline_legacy_migration').fetchone()[0]
                self._progress_total=old_count
                columns={row[1] for row in db.execute('PRAGMA table_info(timeline_legacy_migration)')}
                raw_map=self.owner.legacy_raw_map() if 'raw_json' not in columns and 'event_id' not in columns else {}
                def events():
                    nonlocal count
                    for row in db.execute('SELECT * FROM timeline_legacy_migration'):
                        row=dict(row)
                        event={key:row.get('user_id' if key=='userId' else key,'') for key in FIELDS}
                        event['sourceFile']=row.get('source_file',row.get('cache_file',''))
                        event.update(email=row.get('email',''),principal=row.get('principal',''))
                        if row.get('paths'):event['paths']=json.loads(row['paths'])
                        if row.get('event_id'):event['_migration_event_id']=row['event_id']
                        if 'original_user' in columns:event['identityBase']={'user':row['original_user'],'dept':row['original_dept']}
                        if 'raw_json' in columns:event['raw']=json.loads(row.get('raw_json') or '{}')
                        elif 'event_id' in columns:
                            raw=self._raw_writers[id(db)].execute('SELECT raw_json FROM timeline_raw WHERE event_id=?',(row['event_id'],)).fetchone()
                            if raw is None:raise TimelineUnavailable('기존 Timeline RAW reference가 누락되었습니다. 원본 인덱스를 보존했습니다.')
                            event['raw']=json.loads(raw[0])
                        else:event['raw']=raw_map.get(self.owner._event_key(event),{})
                        count+=1;yield event
                self._insert(db,events(),full=True)
                self.notify('validation',count,old_count)
                if count!=old_count or db.execute('SELECT COUNT(*) FROM timeline_events').fetchone()[0]!=old_count:raise RuntimeError('Timeline migration row validation failed')
                db.execute('DROP TABLE timeline_legacy_migration')
            else:self._insert(db,[],full=True)
            db.execute(f'PRAGMA user_version={VERSION}')

    @staticmethod
    def clear_search_values(db):
        db.execute("INSERT INTO timeline_value_fts(timeline_value_fts) VALUES ('delete-all')")
        db.execute("DELETE FROM timeline_values")

    def _value_id(self,db,value,cache):
        value=normalized(value)
        if value not in cache:
            row=db.execute('SELECT value_id FROM timeline_values WHERE value=?',(value,)).fetchone()
            if row:identifier=row[0]
            else:
                identifier=db.execute('INSERT INTO timeline_values(value) VALUES (?)',(value,)).lastrowid
                db.execute('INSERT INTO timeline_value_fts(rowid,encoded) VALUES (?,?)',(identifier,encoded(value)))
            if len(cache)>100000:cache.clear()
            cache[value]=identifier
        return cache[value]

    def _identity_aliases(self,db,aliases):
        db.execute('DELETE FROM timeline_identity_aliases')
        db.executemany('INSERT INTO timeline_identity_aliases VALUES (?,?,?)',[(name,alias,encoded(alias)) for name,values in aliases.items() for alias in values])

    def _links(self,db,identifier,event,cache):
        # Preserve the former searchable field sets, including cross-field phrases.
        # Concatenation is performed once during indexing, never as a runtime LIKE scan.
        identity=[str(event.get(key,'') or '') for key in ('user','userId','dept','asset')]
        text=[str(event.get(key,'') or '') for key in FIELDS]
        rows=[]
        for kind,values in (('identity',identity),('text',text),('path',event.get('paths',[]))):
            for value in {*values,' '.join(values)}:
                if value:rows.append((identifier,kind,self._value_id(db,value,cache)))
        db.executemany('INSERT OR IGNORE INTO timeline_event_values VALUES (?,?,?)',rows)

    def _insert(self,db,events,full=False):
        self.notify('identity')
        identity_stamp=self.identity_stamp()
        identities,aliases=self.owner._identities();self._identity_aliases(db,aliases);cache={};duplicates=Counter();dirty=set()
        total=len(events) if hasattr(events,'__len__') else self._progress_total
        self.notify('events',0,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        processed=0
        for original in events:
            base={key:str(original.get(key,'') or '') for key in (*FIELDS,'email','principal')}
            saved=original.get('identityBase',{})
            for key in ('user','dept'):base[key]=saved.get(key,base[key])
            event=self.owner._apply_identity(base,identities)
            paths=original.get('paths') or file_paths({**original,'raw':original.get('raw',{})})
            source_file=str(original.get('sourceFile',''))
            token=original.get('event_id') or original.get('id')
            key=digest([source_file,*[base.get(field,'') for field in FIELDS],token or '',original.get('raw',{})])
            number=duplicates[key];duplicates[key]+=1
            identifier=original.get('_migration_event_id') or digest([key,number]);group_id=digest([event['time'][:16],event['source'],event['event'],*[base.get(field,'') for field in ('user','userId','dept','asset','email','principal')],'/cache/mailscreen/' in '/'+source_file.replace(chr(92),'/').casefold()])
            old=None if full else db.execute('SELECT group_id FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
            if old:dirty.add(old[0]);db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,));db.execute('DELETE FROM timeline_paths WHERE event_id=?',(identifier,))
            visible=1
            values=(identifier,group_id,*[event.get(key,'') for key in FIELDS],event.get('email',''),event.get('principal',''),source_file,base['user'],base['dept'],json.dumps(paths,ensure_ascii=False),int(visible))
            db.execute('INSERT OR REPLACE INTO timeline_events VALUES ('+','.join('?' for _ in values)+')',values)
            self._raw_writers[id(db)].execute('INSERT OR IGNORE INTO timeline_raw VALUES (?,?)',(identifier,json.dumps(original.get('raw',{}),ensure_ascii=False)))
            self._links(db,identifier,{**event,'paths':paths},cache)
            db.executemany('INSERT OR IGNORE INTO timeline_paths VALUES (?,?)',[(identifier,path) for path in paths])
            dirty.add(group_id)
            processed+=1
            if processed%1000==0:self.notify('events',processed,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        self.notify('events',processed,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        self.aggregate(db,dirty,full)
        self.set_meta(db,'identity_stamp',identity_stamp);self.set_meta(db,'identity_catalog',json.dumps({key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()},ensure_ascii=False));self.bump(db)

    def aggregate(self,db,dirty,full=False):
        if full:
            self.notify('groups')
            db.execute('DELETE FROM timeline_groups');db.execute('DELETE FROM timeline_summary')
            db.execute('INSERT INTO timeline_groups '+self.group_aggregation()+' GROUP BY group_id')
            self.aggregate_group_values(db)
            self.set_meta(db,'display_filter_storage','query')
            self.notify('summaries')
            db.execute('INSERT INTO timeline_summary SELECT substr(bucket,1,10),source,SUM(count),COUNT(*) FROM timeline_groups GROUP BY substr(bucket,1,10),source')
            return
        for group in dirty:
            old=db.execute('SELECT * FROM timeline_groups WHERE group_id=?',(group,)).fetchone()
            db.execute('DELETE FROM timeline_groups WHERE group_id=?',(group,))
            db.execute('INSERT INTO timeline_groups '+self.group_aggregation()+' INDEXED BY idx_timeline_group_time WHERE group_id=? GROUP BY group_id',(group,))
            self.aggregate_group_values(db,group)
            new=db.execute('SELECT * FROM timeline_groups WHERE group_id=?',(group,)).fetchone()
            if old:
                db.execute('UPDATE timeline_summary SET event_count=event_count-?,group_count=group_count-1 WHERE day=? AND source=?',(old['count'],old['bucket'][:10],old['source']))
            if new:
                db.execute('INSERT INTO timeline_summary VALUES (?,?,?,1) ON CONFLICT(day,source) DO UPDATE SET event_count=event_count+excluded.event_count,group_count=group_count+1',(new['bucket'][:10],new['source'],new['count']))
        db.execute('DELETE FROM timeline_summary WHERE event_count<=0')

    @staticmethod
    def group_aggregation():
        return "SELECT group_id,substr(time,1,16),source,event,COUNT(*),MAX(time),MIN(time),MIN(user),MIN(CASE WHEN source='Outbound Mail' AND instr('/'||lower(replace(COALESCE(source_file,''),char(92),'/')),'/cache/mailscreen/')>0 THEN 0 ELSE 1 END) FROM timeline_events"

    def aggregate_group_values(self,db,group=None):
        if group is None:
            db.execute("INSERT INTO timeline_identity_fts(timeline_identity_fts) VALUES ('delete-all')")
            db.execute('DELETE FROM timeline_identity_values')
        db.execute('DELETE FROM timeline_group_values'+(' WHERE group_id=?' if group else ''),(group,) if group else ())
        db.execute("INSERT OR IGNORE INTO timeline_group_values SELECT l.value_id,g.group_id FROM timeline_groups g JOIN timeline_event_values l ON l.event_id=(SELECT event_id FROM timeline_events e WHERE e.group_id=g.group_id ORDER BY e.time DESC,e.event_id DESC LIMIT 1) WHERE l.kind='identity'"+(' AND g.group_id=?' if group else ''),(group,) if group else ())

        wanted="SELECT DISTINCT v.value_id,v.value FROM timeline_group_values gv JOIN timeline_values v ON v.value_id=gv.value_id"+(' WHERE gv.group_id=?' if group else '')
        for identifier,value in db.execute(wanted,(group,) if group else ()):
            if db.execute('INSERT OR IGNORE INTO timeline_identity_values VALUES (?)',(identifier,)).rowcount:
                db.execute('INSERT INTO timeline_identity_fts(rowid,encoded) VALUES (?,?)',(identifier,encoded(value)))

    def bump(self,db):self.set_meta(db,'revision',int(self.meta(db,'revision','0'))+1)

    def replace(self,events,*,full=False,source_file=None,start=None,end=None):
        with self.lock:
            if not full:self.ensure(check_rules=False)
            else:self.initialize_journals()
            with self.connection(True) as db:
                db.execute('BEGIN IMMEDIATE')
                legacy=False
                if full and db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone() and 'event_id' not in {row[1] for row in db.execute('PRAGMA table_info(timeline_events)')}:
                    db.execute('ALTER TABLE timeline_events RENAME TO timeline_full_previous');legacy=True
                    for index in db.execute('PRAGMA index_list(timeline_full_previous)').fetchall():
                        if not index['name'].startswith('sqlite_autoindex_'):db.execute('DROP INDEX "'+index['name'].replace('"','""')+'"')
                self.schema(db)
                if full:where='1';params=[]
                elif source_file is not None:where='source_file=?';params=[source_file]
                else:where='time>=? AND time<?';params=[start,end]
                dirty={row[0] for row in db.execute('SELECT DISTINCT group_id FROM timeline_events WHERE '+where,params)}
                db.execute('DELETE FROM timeline_event_values WHERE event_id IN (SELECT event_id FROM timeline_events WHERE '+where+')',params)
                db.execute('DELETE FROM timeline_paths WHERE event_id IN (SELECT event_id FROM timeline_events WHERE '+where+')',params)
                db.execute('DELETE FROM timeline_events WHERE '+where,params)
                if full:self.clear_search_values(db)
                self._insert(db,events,full)
                if not full:self.aggregate(db,dirty)
                if legacy:db.execute('DROP TABLE timeline_full_previous')
                db.execute(f'PRAGMA user_version={VERSION}')
        return self.path

    def refresh_identities(self,stamp):
        self.notify('identity_remap')
        self.owner.exception_service._cache_checked_at.clear()
        self.owner.endpoints.exception_service._cache_checked_at.clear()
        identities,aliases=self.owner._identities();changed_aliases={}
        with self.lock,self.connection(True) as db:
            saved=json.loads(self.meta(db,'identity_catalog','{}'))
            catalog={key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()}
            changed_aliases={key for key in set(saved)|set(catalog) if saved.get(key)!=catalog.get(key)}
            for key in list(changed_aliases):
                for entry in (saved.get(key),catalog.get(key)):
                    if entry:changed_aliases.update(normalized(value) for value in (entry['user'],entry['dept'],*entry['aliases']) if value)
            # Identity exception changes can affect any indexed identity; still no source-cache scan.
            if not changed_aliases:ids=(row[0] for row in db.execute('SELECT event_id FROM timeline_events'))
            else:
                wanted={row[0] for alias in changed_aliases for row in db.execute("SELECT l.event_id FROM timeline_values v JOIN timeline_event_values l ON l.value_id=v.value_id WHERE v.value=? AND l.kind='identity'",(alias,))}
                ids=iter(wanted)
            cache={};dirty=set();processed=0
            for identifier in ids:
                row=db.execute('SELECT * FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
                event=self.public(row);event.update(user=row['original_user'],dept=row['original_dept'],email=row['email'],principal=row['principal'])
                event=self.owner._apply_identity(event,identities)
                db.execute('UPDATE timeline_events SET user=?,dept=? WHERE event_id=?',(event['user'],event['dept'],identifier))
                db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,))
                self._links(db,identifier,{**event,'paths':json.loads(row['paths'])},cache);dirty.add(row['group_id'])
                processed+=1
                if processed%1000==0:self.notify('identity_remap',processed)
            self.notify('identity_remap',processed)
            for group in dirty:
                db.execute('UPDATE timeline_groups SET identity=(SELECT MIN(user) FROM timeline_events WHERE group_id=?) WHERE group_id=?',(group,group))
                self.aggregate_group_values(db,group)
            self._identity_aliases(db,aliases)
            self.set_meta(db,'identity_catalog',json.dumps(catalog,ensure_ascii=False));self.set_meta(db,'identity_stamp',stamp);self.bump(db)

    def predicate(self,user,keyword,sources,alias='e',display_filter=None):
        clauses=[f"({alias}.source<>'Outbound Mail' OR instr('/'||lower(replace(COALESCE({alias}.source_file,''),char(92),'/')),'/cache/mailscreen/')=0)"];params=[];ctes=[]
        if display_filter:
            clauses.append(f"({alias}.source NOT IN ('DLP','File','Outbound Mail') OR NOT EXISTS (SELECT 1 FROM timeline_paths p INDEXED BY idx_timeline_paths_event WHERE p.event_id={alias}.event_id AND display_path_excluded(p.path,{alias}.source)))")
        if sources is not None:
            clauses.append(alias+'.source IN ('+','.join('?' for _ in sources)+')' if sources else '0')
            params.extend(sorted(sources))
        for i,(text,kind) in enumerate(((user,'identity'),(keyword,'text'))):
            if not text.strip():continue
            name='q'+str(i)
            if kind=='identity':
                terms="SELECT ? AS value,? AS encoded UNION SELECT alias,encoded FROM timeline_identity_aliases WHERE name_key=?"
                ctes.append(('user_terms',terms,[identity_key(text),encoded(identity_key(text)),identity_key(text)]))
                query="SELECT v.value_id FROM user_terms t JOIN timeline_values v ON v.value=t.value UNION SELECT f.rowid FROM user_terms t CROSS JOIN timeline_identity_fts f WHERE timeline_identity_fts MATCH ('\"'||t.encoded||'\"')"
                ctes.append((name,query,[]))
            else:
                ctes.append((name,"SELECT value_id FROM timeline_values WHERE value=? UNION SELECT rowid FROM timeline_value_fts WHERE timeline_value_fts MATCH ?",[normalized(text),'"'+encoded(text)+'"']))
            # Probe this event's few indexed links, then test the FTS ID set.
            # Using value_id as a third PK seek would repeat thousands of probes
            # for broad keywords; unary + keeps the event_id/kind prefix seek.
            if kind=='identity':clauses.append(f"{alias}.group_id IN (SELECT gv.group_id FROM {name} JOIN timeline_group_values gv ON gv.value_id={name}.value_id)")
            else:clauses.append(f"EXISTS (SELECT 1 FROM timeline_event_values l WHERE l.event_id={alias}.event_id AND l.kind='{kind}' AND +l.value_id IN (SELECT value_id FROM {name}))")
        return ctes,' AND '.join(clauses),params

    @staticmethod
    def with_clause(ctes):
        return ('WITH '+','.join(name+' AS MATERIALIZED ('+sql+')' for name,sql,_ in ctes)+' ') if ctes else ''

    @staticmethod
    def cte_params(ctes):return [value for _,_,values in ctes for value in values]

    @staticmethod
    def public(row):
        return {**{key:str(row['user_id' if key=='userId' else key] or '') for key in FIELDS},'event_id':row['event_id']}

    def query_key(self,user,keyword,sources,rule_version=None):return digest([normalized(user),normalized(keyword),sorted(sources) if sources is not None else None,rule_version])

    def display_filter(self,db):
        matcher=DisplayFilter(self.exceptions.list(),'timeline')
        db.create_function('display_path_excluded',2,matcher.matches_path,deterministic=True)
        return matcher

    def group_predicate(self,user,keyword,sources,matcher):
        ctes,where,params=self.predicate(user,keyword,sources,display_filter=matcher)
        clauses=['g.current=1'];group_params=[]
        if sources is not None:
            clauses.append('g.source IN ('+','.join('?' for _ in sources)+')' if sources else '0')
            group_params.extend(sorted(sources))
        if user.strip():clauses.append('g.group_id IN (SELECT gv.group_id FROM q0 JOIN timeline_group_values gv ON gv.value_id=q0.value_id)')
        if keyword.strip() or matcher:
            clauses.append('EXISTS(SELECT 1 FROM timeline_events e WHERE e.group_id=g.group_id AND '+where+' LIMIT 1)')
            group_params.extend(params)
        return ctes,' AND '.join(clauses),group_params,where,params

    @traced_page
    def page(self,user,keyword,sources,cursor=None,limit=100):
        started=time.perf_counter();log.info('[TimelineSearch] phase=request_start query_user=%s',json.dumps(user[:128],ensure_ascii=False))
        self.ensure();prepared=time.perf_counter();limit=min(100,max(1,limit))
        with self.connection() as db:
            statements=[]
            if self.trace_sql:db.set_trace_callback(statements.append)
            matcher=self.display_filter(db);query_key=self.query_key(user,keyword,sources,matcher.version)
            identity_started=time.perf_counter()
            metadata=db.execute("SELECT value,(SELECT COUNT(*) FROM (SELECT ? AS alias UNION SELECT alias FROM timeline_identity_aliases WHERE name_key=?)),(SELECT COUNT(*) FROM timeline_identity_values i JOIN timeline_values v ON v.value_id=i.value_id WHERE v.value=?) FROM timeline_metadata WHERE key='revision'",(identity_key(user),identity_key(user),normalized(user))).fetchone()
            revision=metadata[0];resolved=metadata[1] if user.strip() else 0
            identity_ms=(time.perf_counter()-identity_started)*1000
            strategy=('identity' if metadata[1]>1 or metadata[2] else 'partial_index') if user.strip() else 'fts' if keyword.strip() else 'summary'
            log.info('[TimelineSearch] phase=identity_resolved strategy=%s resolved_ids=%s partial_index_compat=true group_limit=%s preview_limit=5 identity_ms=%.3f',strategy,resolved,limit,identity_ms)
            ctes,group_where,group_params,where,params=self.group_predicate(user,keyword,sources,matcher)
            seek='';seek_params=[]
            if cursor:
                token=cursor_decode(cursor)
                if token.get('query')!=query_key or token.get('revision')!=revision:raise ValueError('검색 조건 또는 Index가 변경되었습니다. 조회를 다시 실행하세요.')
                if len(token['last'])!=4:raise ValueError('Group Cursor 형식이 올바르지 않습니다.')
                bucket,source,event,gid=token['last']
                seek=' AND (g.bucket<? OR (g.bucket=? AND (g.source,g.event,g.group_id)>(?,?,?)))';seek_params=[bucket,bucket,source,event,gid]
            query_started=time.perf_counter()
            groups=db.execute(self.with_clause(ctes)+f'SELECT g.* FROM timeline_groups g WHERE {group_where}{seek} ORDER BY g.bucket DESC,g.source,g.event,g.group_id LIMIT ?',[*self.cte_params(ctes),*group_params,*seek_params,limit+1]).fetchall()
            fetched=time.perf_counter();group_ms=(fetched-query_started)*1000;has_more=len(groups)>limit;groups=groups[:limit]
            filtered=bool(keyword.strip() or matcher);group_counts={}
            # Selected identity-homogeneous Groups already passed the identity predicate.
            # Repeating the identity dictionary join in each UNION branch rebuilt the same set 100 times.
            preview_ctes,preview_where,preview_filter_params=self.predicate('',keyword,sources,display_filter=matcher)
            # Only arbitrary keyword/display filters need a selected-page batch aggregate.
            # Ordinary identity groups carry their exact count in timeline_groups.
            if groups and filtered:
                ids=[g['group_id'] for g in groups]
                group_counts=dict(db.execute(self.with_clause(preview_ctes)+f'SELECT e.group_id,COUNT(*) FROM timeline_events e WHERE e.group_id IN ({",".join("?" for _ in ids)}) AND {preview_where} GROUP BY e.group_id',[*self.cte_params(preview_ctes),*ids,*preview_filter_params]))
            preview_started=time.perf_counter();by_group={}
            if groups:
                parts=[];preview_params=[]
                for group in groups:
                    parts.append(f'SELECT * FROM (SELECT e.* FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id=? AND {preview_where} ORDER BY e.time DESC,e.event_id DESC LIMIT 6)')
                    preview_params.extend([group['group_id'],*preview_filter_params])
                for row in db.execute(self.with_clause(preview_ctes)+' UNION ALL '.join(parts),[*self.cte_params(preview_ctes),*preview_params]):by_group.setdefault(row['group_id'],[]).append(row)
            preview_ms=(time.perf_counter()-preview_started)*1000;serialize_started=time.perf_counter();output=[]
            for group in groups:
                rows=by_group.get(group['group_id'],[]);items=[self.public(row) for row in rows[:5]]
                next_event=cursor_encode({'query':query_key,'revision':revision,'group':group['group_id'],'last':[rows[4]['time'],rows[4]['event_id']]}) if len(rows)>5 else None
                output.append({'group_id':group['group_id'],'bucket':group['bucket'],'source':group['source'],'event':group['event'],'identity':group['identity'],'start_time':group['start_time'],'end_time':group['latest_time'],'count':group_counts.get(group['group_id'],0) if filtered else group['count'],'count_origin':'filtered_batch' if filtered else 'precomputed','total_count':group['count'],'preview_items':items,'event_cursor':next_event})
            group_serialize_ms=(time.perf_counter()-serialize_started)*1000
            bounds=db.execute('SELECT MIN(day),MAX(day) FROM timeline_summary').fetchone()
            next_cursor=cursor_encode({'query':query_key,'revision':revision,'last':[groups[-1]['bucket'],groups[-1]['source'],groups[-1]['event'],groups[-1]['group_id']]}) if has_more else None
        result={'groups':output,'pagination':{'limit':limit,'next_cursor':next_cursor,'totalEvents':None,'totalGroups':None},'bounds':list(bounds) if bounds and bounds[0] else None,'source':'sqlite-index','counts_pending':True}
        result['metrics']={'strategy':strategy,'resolved_ids':resolved,'identity_ms':identity_ms,'search_prepare_ms':(prepared-started)*1000,'search_index_ms':group_ms,'group_fetch_ms':group_ms,'group_query_ms':group_ms,'preview_fetch_ms':preview_ms,'preview_query_ms':preview_ms,'group_serialize_ms':group_serialize_ms,'count_ms':0,'raw_fetch_ms':0,'serialize_ms':0,'returned_groups':len(output),'total_groups':len(output),'returned_preview_events':sum(len(g['preview_items']) for g in output),'query_count':sum(not statement.lstrip().startswith('--') for statement in statements) if self.trace_sql else None,'cursor_fetch_count':int(bool(cursor))}
        # Response serialization is performed once by the HTTP layer.
        result['metrics']['first_response_ms']=result['metrics']['total_ms']=(time.perf_counter()-started)*1000
        result['metrics']['data_query_count']=result['metrics']['query_count']
        log.info('[TimelineSearch] phase=groups_ready metrics=%s',result['metrics']);return result

    def group_page(self,group,user,keyword,sources,cursor=None):
        self.ensure()
        with self.connection() as db:
            matcher=self.display_filter(db);key=self.query_key(user,keyword,sources,matcher.version)
            revision=self.meta(db,'revision');ctes,where,params=self.predicate(user,keyword,sources,display_filter=matcher);seek='';seek_params=[]
            if cursor:
                token=cursor_decode(cursor)
                if token.get('query')!=key or token.get('revision')!=revision or token.get('group')!=group:raise ValueError('Group Cursor가 검색 조건/Index와 일치하지 않습니다.')
                if len(token['last'])!=2:raise ValueError('Event Cursor 형식이 올바르지 않습니다.')
                seek=' AND (e.time,e.event_id)<(?,?)';seek_params=token['last']
            rows=db.execute(self.with_clause(ctes)+f'SELECT e.* FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id=? AND {where}{seek} ORDER BY e.time DESC,e.event_id DESC LIMIT 21',(*self.cte_params(ctes),group,*params,*seek_params)).fetchall()
            more=len(rows)>20;rows=rows[:20]
            next_cursor=cursor_encode({'query':key,'revision':revision,'group':group,'last':[rows[-1]['time'],rows[-1]['event_id']]}) if more else None
            return {'items':[self.public(row) for row in rows],'next_cursor':next_cursor,'limit':20}

    @traced_count
    def counts(self,user,keyword,sources,groups=(),include_totals=True,count_kind='all'):
        started=time.perf_counter();self.ensure();events=total_groups=None;event_ms=group_ms=0.0
        with self.connection() as db:
            matcher=self.display_filter(db);ctes,group_where,group_params,where,params=self.group_predicate(user,keyword,sources,matcher)
            summary=not keyword.strip() and not matcher
            base=self.with_clause(ctes)
            if include_totals and count_kind=='all':
                before=time.perf_counter()
                sql=f'SELECT COALESCE(SUM(g.count),0),COUNT(*) FROM timeline_groups g WHERE {group_where}' if summary else f'SELECT COUNT(*),COUNT(DISTINCT e.group_id) FROM timeline_events e WHERE {where}'
                events,total_groups=db.execute(base+sql,[*self.cte_params(ctes),*(group_params if summary else params)]).fetchone()
                event_ms=(time.perf_counter()-before)*1000
            if include_totals and count_kind=='events':
                before=time.perf_counter()
                sql=f'SELECT COALESCE(SUM(g.count),0) FROM timeline_groups g WHERE {group_where}' if summary else f'SELECT COUNT(*) FROM timeline_events e WHERE {where}'
                events=db.execute(base+sql,[*self.cte_params(ctes),*(group_params if summary else params)]).fetchone()[0]
                event_ms=(time.perf_counter()-before)*1000
                log.info('[TimelineSearch] phase=event_count_ready event_count_ms=%.3f',event_ms)
            if include_totals and count_kind=='groups':
                before=time.perf_counter()
                sql=f'SELECT COUNT(*) FROM timeline_groups g WHERE {group_where}' if summary else f'SELECT COUNT(DISTINCT e.group_id) FROM timeline_events e WHERE {where}'
                total_groups=db.execute(base+sql,[*self.cte_params(ctes),*(group_params if summary else params)]).fetchone()[0]
                group_ms=(time.perf_counter()-before)*1000
                log.info('[TimelineSearch] phase=group_count_ready group_count_ms=%.3f',group_ms)
            group_counts={}
            if groups:
                ids=list(groups)[:100]
                if summary:
                    group_counts=dict(db.execute(base+f'SELECT g.group_id,g.count FROM timeline_groups g WHERE g.group_id IN ({",".join("?" for _ in ids)}) AND {group_where}',[*self.cte_params(ctes),*ids,*group_params]))
                else:
                    group_counts=dict(db.execute(base+f'SELECT e.group_id,COUNT(*) FROM timeline_events e WHERE e.group_id IN ({",".join("?" for _ in ids)}) AND {where} GROUP BY e.group_id',[*self.cte_params(ctes),*ids,*params]))
        return {'totalEvents':events,'totalGroups':total_groups,'groupCounts':group_counts,'event_count_ms':event_ms,'group_count_ms':group_ms,'count_ms':(time.perf_counter()-started)*1000}

    def raw(self,identifier):
        started=time.perf_counter();self.ensure()
        with sqlite3.connect(self.raw_path.resolve().as_uri()+'?mode=ro',uri=True) as db:
            row=db.execute('SELECT raw_json FROM timeline_raw WHERE event_id=?',(identifier,)).fetchone()
        if row is None:raise KeyError(identifier)
        log.debug('timeline raw raw_fetch_ms=%.3f',(time.perf_counter()-started)*1000)
        return json.loads(row[0])

    def export_events(self,user,keyword,sources):
        self.ensure()
        with self.connection() as db:
            # Pin Search before opening the RAW snapshot. RAW commits first and
            # retains immutable older versions, so every published ID remains readable.
            db.execute("SELECT value FROM timeline_metadata WHERE key='revision'").fetchone()
            db.execute('ATTACH DATABASE ? AS raw_store',(self.raw_path.resolve().as_uri()+'?mode=ro',))
            matcher=self.display_filter(db)
            ctes,where,params=self.predicate(user,keyword,sources,display_filter=matcher)
            query=self.with_clause(ctes)+f'SELECT e.*,r.raw_json FROM timeline_events e LEFT JOIN raw_store.timeline_raw r ON r.event_id=e.event_id WHERE {where} ORDER BY e.time DESC,e.event_id DESC'
            for row in db.execute(query,[*self.cte_params(ctes),*params]):
                yield {**self.public(row),'raw':json.loads(row['raw_json']) if row['raw_json'] else {}}
