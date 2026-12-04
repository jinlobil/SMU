"""Reversible display exclusions over preserved indexed sensitive records."""
import hashlib
import json
import sqlite3
from pathlib import Path

from backend.services.event_display_exceptions import EventDisplayExceptionService,file_paths,normalize_path


class SensitiveDisplayIndex:
    def __init__(self,root):
        self.root=Path(root);self.path=self.root/'cache/index/app_cache.db';self.rules=EventDisplayExceptionService(root)

    def ensure(self,db):
        db.execute('CREATE TABLE IF NOT EXISTS sensitive_display_records(table_name TEXT,record_id TEXT,dedupe_key TEXT,source TEXT,event_time TEXT,source_file TEXT,paths TEXT,record_json TEXT,visible INTEGER,PRIMARY KEY(table_name,record_id))')
        db.execute('CREATE INDEX IF NOT EXISTS idx_sensitive_display_source ON sensitive_display_records(source,source_file)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_sensitive_display_key ON sensitive_display_records(table_name,dedupe_key,visible,event_time DESC)')
        db.execute('CREATE TABLE IF NOT EXISTS sensitive_display_paths(path TEXT COLLATE NOCASE,table_name TEXT,record_id TEXT,PRIMARY KEY(path,table_name,record_id)) WITHOUT ROWID')
        db.execute('CREATE INDEX IF NOT EXISTS idx_sensitive_display_path_record ON sensitive_display_paths(table_name,record_id)')
        db.execute('CREATE TABLE IF NOT EXISTS sensitive_display_metadata(key TEXT PRIMARY KEY,value TEXT)')
        if not db.execute("SELECT 1 FROM sensitive_display_metadata WHERE key='initialized'").fetchone():
            for table in ('sensitive_files_index','sensitive_sites_index'):
                if db.execute('SELECT 1 FROM sqlite_master WHERE name=?',(table,)).fetchone():
                    columns={row[1] for row in db.execute('PRAGMA table_info('+table+')')}
                    if 'source_file' not in columns:db.execute("ALTER TABLE "+table+" ADD COLUMN source_file TEXT DEFAULT ''")
                    keys=set()
                    for key,source,category,event_time,search_text,record_json,source_file in db.execute('SELECT dedupe_key,source,category,event_time,search_text,record_json,source_file FROM '+table).fetchall():
                        record=json.loads(record_json)
                        record.update(source=source,category=category,time=record.get('time',event_time),sourceFile=source_file or '')
                        self.remember(db,table,record,key)
                        keys.add((table,key))
                    # Keep original legacy row shape unless an enabled rule hides it.
                    hidden={(table,row[0]) for row in db.execute('SELECT dedupe_key FROM sensitive_display_records WHERE table_name=? AND visible=0',(table,))}
                    self.materialize(db,hidden)
            db.execute("INSERT INTO sensitive_display_metadata VALUES ('initialized','1')")

    def remember(self,db,table,record,key):
        identifier=str(record.get('id') or hashlib.sha256(json.dumps(record,sort_keys=True,ensure_ascii=False).encode()).hexdigest())
        paths=file_paths(record);visible=int(table!='sensitive_files_index' or not self.rules.excluded(record.get('source'),paths,'sensitive'))
        db.execute('DELETE FROM sensitive_display_paths WHERE table_name=? AND record_id=?',(table,identifier))
        db.executemany('INSERT OR IGNORE INTO sensitive_display_paths VALUES (?,?,?)',[(path,table,identifier) for path in paths])
        db.execute('INSERT OR REPLACE INTO sensitive_display_records VALUES (?,?,?,?,?,?,?,?,?)',(table,identifier,key,record.get('source',''),record.get('time',''),record.get('sourceFile',''),json.dumps(paths,ensure_ascii=False),json.dumps(record,ensure_ascii=False),visible))

    def materialize(self,db,keys):
        for table,key in keys:
            db.execute('DELETE FROM '+table+' WHERE dedupe_key=?',(key,))
            row=db.execute('SELECT record_json,source_file FROM sensitive_display_records WHERE table_name=? AND dedupe_key=? AND visible=1 ORDER BY event_time DESC,record_id DESC LIMIT 1',(table,key)).fetchone()
            if row:
                record=json.loads(row[0]);db.execute('INSERT INTO '+table+' VALUES (?,?,?,?,?,?,?)',(key,record['source'],record['category'],record['time'],json.dumps(record,ensure_ascii=False).lower(),json.dumps({**record,'row':record.get('raw',record.get('row',record))},ensure_ascii=False),row[1]))

    def ingest(self,db,table,records,*,full=False,source_file=None,start=None,end=None):
        self.ensure(db)
        where='table_name=?';params=[table]
        if not full:
            if source_file is not None:where+=' AND source_file=?';params.append(source_file)
            else:where+=' AND event_time>=? AND event_time<?';params.extend([start,end])
        keys={(table,row[0]) for row in db.execute('SELECT dedupe_key FROM sensitive_display_records WHERE '+where,params)}
        db.execute('DELETE FROM sensitive_display_paths WHERE table_name=? AND record_id IN (SELECT record_id FROM sensitive_display_records WHERE '+where+')',[table,*params])
        db.execute('DELETE FROM sensitive_display_records WHERE '+where,params)
        from backend.services.indexing import IndexService
        for record in records:
            key=IndexService._sensitive_key(table,record);keys.add((table,key));self.remember(db,table,record,key)
        self.materialize(db,keys)
        db.execute("INSERT OR REPLACE INTO sensitive_display_metadata VALUES ('rule_version',?)",(str(self.rules.list()['version']),))

    def reconcile(self,changed=None):
        if not self.path.exists():return {'changed':0}
        with sqlite3.connect(self.path) as db:
            self.ensure(db);version=str(self.rules.list()['version'])
            previous=db.execute("SELECT value FROM sensitive_display_metadata WHERE key='rule_version'").fetchone()
            if previous and previous[0]==version:return {'changed':0}
            keys=set();count=0
            candidates=None
            if changed:
                candidates=set()
                for rule in changed:
                    prefix=normalize_path(rule['value'])
                    if rule['matching']=='wildcard':prefix=prefix[:min([i for i,c in enumerate(prefix) if c in '*?['] or [len(prefix)])]
                    if rule['matching']=='exact':where='p.path=?';params=[prefix]
                    elif rule['matching']=='contains':where='instr(p.path,?)>0';params=[prefix]
                    else:where='p.path>=? AND p.path<?';params=[prefix,prefix+'\U0010ffff']
                    candidates.update(tuple(row) for row in db.execute("SELECT p.table_name,p.record_id FROM sensitive_display_paths p JOIN sensitive_display_records r ON r.table_name=p.table_name AND r.record_id=p.record_id WHERE r.source='DLP' AND r.table_name='sensitive_files_index' AND "+where,params))
            rows=db.execute("SELECT table_name,record_id,dedupe_key,source,paths,visible FROM sensitive_display_records WHERE source='DLP' AND table_name='sensitive_files_index'").fetchall() if candidates is None else [db.execute('SELECT table_name,record_id,dedupe_key,source,paths,visible FROM sensitive_display_records WHERE table_name=? AND record_id=?',key).fetchone() for key in candidates]
            rules=self.rules.list()['items']
            for table,identifier,key,source,paths,visible in rows:
                paths=json.loads(paths)
                if changed and not any(any(self.rules.matches(rule,path) for path in paths) for rule in changed):continue
                new=int(not self.rules.excluded(source,paths,'sensitive',rules))
                if new!=visible:
                    db.execute('UPDATE sensitive_display_records SET visible=? WHERE table_name=? AND record_id=?',(new,table,identifier));keys.add((table,key));count+=1
            self.materialize(db,keys)
            db.execute("INSERT OR REPLACE INTO sensitive_display_metadata VALUES ('rule_version',?)",(version,))
            return {'changed':count,'keys':len(keys)}
