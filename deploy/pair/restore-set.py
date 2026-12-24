"""Restore a pinned bundle into new, unattached volumes. No application cutover."""
import hashlib, json, os, re, shutil, subprocess, sys, tarfile, tempfile, uuid
from pathlib import Path

def digest(path):
    h = hashlib.sha256()
    with open(str(path),'rb') as f:
        for block in iter(lambda:f.read(1048576), b''):
            h.update(block)
    return h.hexdigest()

def unpack(bundle, work):
    with tarfile.open(str(bundle), 'r:') as archive:
        seen = set()
        for entry in archive:
            name = entry.name
            if name.startswith('./'):
                name = name[2:]
            if (name in seen or len(seen)>=9 or not entry.isfile() or
                (name!='checksums' and not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}\.tar',name))):
                raise ValueError('invalid bundle entry')
            seen.add(name)
            with (work/name).open('xb') as f:
                shutil.copyfileobj(archive.extractfile(entry), f)
    files = sorted(work.glob('*.tar'))
    if not files or set((work/'checksums').read_text().splitlines()) != {digest(f)+'  ./'+f.name for f in files}:
        raise ValueError('invalid manifest')
    for file in files:
        with tarfile.open(str(file),'r:') as archive:
            for item in archive:
                if (item.name.startswith('/') or '..' in item.name.split('/') or
                    not (item.isdir() or item.isfile()) or item.mode & 0o6000):
                    raise ValueError('unsafe file')
    return files

def restore(pin):
    if not re.fullmatch('[a-f0-9]{64}',pin):
        raise ValueError('invalid digest')
    os.umask(0o077)
    result = {}
    with tempfile.TemporaryDirectory(dir='/var/lib/owndock-pair') as tmp:
        work = Path(tmp)
        bundle = work/'bundle'
        with bundle.open('xb') as f:
            subprocess.run(['ssh','-i','/etc/owndock-pair/export','-F','/etc/owndock-pair/ssh','-T','peer','volume-set'],check=True,stdout=f,timeout=3600)
        if digest(bundle)!=pin:
            raise ValueError('bundle changed')
        files = unpack(bundle,work)
        try:
            for file in files:
                vol = 'od-stage-'+uuid.uuid4().hex
                label = 'net.owndock.pair.snapshot='+pin
                subprocess.check_output(['docker','volume','create','--label',label,vol])
                path = '/var/lib/docker/volumes/'+vol+'/_data'
                spec = json.loads(subprocess.check_output(['docker','volume','inspect',vol]).decode())[0]
                if spec['Mountpoint']!=path or spec['Labels'].get('net.owndock.pair.snapshot')!=pin or os.listdir(path):
                    raise ValueError('unexpected volume')
                result[file.stem]=vol
                for action in ('--extract','--compare'):
                    subprocess.check_call(['tar','--numeric-owner','-C',path,action,'-f',str(file)])
        except Exception:
            for vol in result.values():
                subprocess.call(['docker','volume','rm',vol],stdout=subprocess.DEVNULL)
            raise
    print(json.dumps(result))

if __name__=='__main__':
    restore(sys.argv[1])
