"""Preserved sensitive candidates, updated only by normal source indexing."""
import hashlib
import json
import sqlite3
from pathlib import Path

from backend.services.event_display_exceptions import file_paths


class SensitiveDisplayIndex:
    def __init__(self,root):
        self.root=Path(root);self.path=self.root/'cache/index/app_cache.db'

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
            db.execute("INSERT INTO sensitive_display_metadata VALUES ('initialized','1')")

    def remember(self,db,table,record,key):
        identifier=str(record.get('id') or hashlib.sha256(json.dumps(record,sort_keys=True,ensure_ascii=False).encode()).hexdigest())
        paths=file_paths(record);visible=1
        db.execute('DELETE FROM sensitive_display_paths WHERE table_name=? AND record_id=?',(table,identifier))
        db.executemany('INSERT OR IGNORE INTO sensitive_display_paths VALUES (?,?,?)',[(path,table,identifier) for path in paths])
        db.execute('INSERT OR REPLACE INTO sensitive_display_records VALUES (?,?,?,?,?,?,?,?,?)',(table,identifier,key,record.get('source',''),record.get('time',''),record.get('sourceFile',''),json.dumps(paths,ensure_ascii=False),json.dumps(record,ensure_ascii=False),visible))

    def materialize(self,db,keys):
        for table,key in keys:
            db.execute('DELETE FROM '+table+' WHERE dedupe_key=?',(key,))
            row=db.execute("SELECT record_json,source_file FROM sensitive_display_records WHERE table_name=? AND dedupe_key=? AND (source<>'Outbound Mail' OR instr('/'||lower(replace(COALESCE(source_file,''),char(92),'/')),'/cache/mailscreen/')=0) ORDER BY event_time DESC,record_id DESC LIMIT 1",(table,key)).fetchone()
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
        if full:db.execute("INSERT OR REPLACE INTO sensitive_display_metadata VALUES (?,?)",("complete:"+table,"1"))
