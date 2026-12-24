"""Restore a pinned application database on a separate trusted Docker host."""
import json, os, re, subprocess, sys, tempfile
from pathlib import Path
import native_db as db

def main(args):
    os.umask(0o077)
    if len(args)==2 and args[0]=='export':
        pin=args[1]
        if os.geteuid()!=0 or not re.fullmatch('[a-f0-9]{64}',pin) or sys.stdout.isatty():
            raise ValueError('root, valid pin and pipe required')
        os.chdir('/var/lib/owndock-control')
        rows=json.loads(Path('cloud-jobs.json').read_text())['jobs']
        prior=next(j for j in rows if j['action']=='db_backup' and j['state']=='ok' and j['snapshot']==pin)
        cfg=db.sources()[prior['source']]
        db.process(dict(source=prior['source']),cfg,prior,export=sys.stdout.buffer)
        return
    if len(args)!=5:
        raise SystemExit('usage: recover-native.py CONTROL_ALIAS SNAPSHOT ENGINE DATABASE LOCAL_IMAGE')
    host,pin,engine,database,image=args
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9.-]*',host) or not re.fullmatch('[a-f0-9]{64}',pin):
        raise ValueError('invalid host or pin')
    if engine not in db.ENGINES or not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,62}',database):
        raise ValueError('invalid engine or database')
    if not re.fullmatch('[a-z0-9][a-zA-Z0-9._/@:-]+',image):
        raise ValueError('invalid image')
    with tempfile.TemporaryDirectory() as tmp:
        data=Path(tmp)/'dump'
        with data.open('wb') as out:
            subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','root@'+host,
                'python3','/opt/owndock-control/recover-native.py','export',pin],stdout=out,check=True,timeout=3600)
        count=db.validate(engine,database,image,data)
        if not count:
            raise ValueError('empty recovery')
        print(json.dumps(dict(engine=engine,objects=count,snapshot=pin)))

if __name__=='__main__':
    main(sys.argv[1:])
