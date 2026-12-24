"""Private organization audit history. Restore-check every offsite snapshot."""
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import tempfile
import time


def write_archive(root, org, query, restic, run, read_page=None):
    if not re.fullmatch('[0-9a-f]{32}', org):
        raise ValueError('invalid organization')
    key = hashlib.sha256(org.encode()).hexdigest()
    folder = root/'audit-archive'/key
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    sealed = None
    with sqlite3.connect(str(folder/'events.sqlite')) as db:
        db.execute('create table if not exists events(id text primary key, body text not null)')
        def add(kind, ident, item):
            body = json.dumps(dict(kind=kind, event=item),sort_keys=True,separators=(',',':'))
            db.execute('insert or ignore into events values (?,?)',(kind+':'+ident, body))
        # Re-scan retained records to include late arrivals and replay after interruption.
        after = ''
        while True:
            rows = read_page(after) if read_page else query("""db.audit_events.find({organization_id:%s,_id:{$gt:%s}},
              {_id:1,organization_id:1,actor_id:1,action:1,resource_type:1,resource_id:1,
               request_id:1,project_id:1,created_at:1}).sort({_id:1}).limit(500).toArray()""" %
              (json.dumps(org),json.dumps(after)))
            for row in rows:
                if row['organization_id'] != org or row['_id'] <= after:
                    raise ValueError('invalid audit page')
                after = row['_id']
                add('platform',after,row)
            if len(rows)<500:
                break
        history = root/('ops-history-'+key+'.json')
        if history.exists():
            for row in json.loads(history.read_text()):
                add('ops',hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest(),row)
        for journal in sorted(root.glob('ops-history-'+key+'.json.*.ndjson')):
            with journal.open() as stream:
                for line in stream:
                    if line.endswith('\n'):
                        row = json.loads(line)
                        add('ops',hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest(),row)
        db.commit()
        with tempfile.TemporaryFile(dir=folder) as output:
            count = 0
            digest = hashlib.sha256()
            for body, in db.execute('select body from events order by id'):
                line = (body+'\n').encode()
                digest.update(line)
                output.write(line)
                count += 1
            if not count:
                raise ValueError('empty archive')
            output.seek(0)
            result = run(restic+['backup','--stdin','--stdin-filename','audit.ndjson',
                                  '--tag','owndock-audit-'+org,'--json'],stdin=output)
            snapshot = json.loads(result.splitlines()[-1])['snapshot_id']
            if not re.fullmatch('[a-f0-9]{64}',snapshot):
                raise ValueError('invalid snapshot')
            output.seek(0)
            output.truncate()
            run(restic+['dump',snapshot,'/audit.ndjson'],stdout=output)
            output.seek(0)
            restored = hashlib.sha256()
            for block in iter(lambda:output.read(1024*1024),b''):
                restored.update(block)
            if restored.digest()!=digest.digest():
                raise ValueError('archive verification failed')
            if (root/'enable-audit-seal').is_file():
                from audit_seal import seal
                sealed = seal(folder,org,snapshot,output,digest.hexdigest(),restic,run)
    info = dict(verified=int(time.time()),count=count,snapshot=snapshot,sha256=digest.hexdigest(),organization_id=org)
    if sealed:
        info['sealed_sha256'] = sealed
        with (folder/(snapshot+'.json')).open('x') as receipt:
            json.dump(info,receipt)
    tmp = folder/'status.tmp'
    tmp.write_text(json.dumps(info))
    os.replace(tmp,folder/'status.json')
    return info
