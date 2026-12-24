"""Store a self-contained, encrypted Restic replica outside the rotating repository."""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tarfile
import tempfile

SSH = ['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','root@aliyun']
# Outer snapshot and organization are validated lowercase hex identifiers.
STORE = r"""
set -euo pipefail
umask 077
dir=/srv/owndock-audit-sealed/$1
mkdir -p "$dir"
cd "$dir"
exec 9>.lock
flock -w 30 9
dst=$2.tar
if [ "$3" = put ]; then
    tmp=$(mktemp .upload.XXXXXXXX)
    trap 'unlink "$tmp"' EXIT
    cat > "$tmp"
    test "$(sha256sum "$tmp" | cut -d' ' -f1)" = "$4"
    sync "$tmp" 2>/dev/null || sync
    ln "$tmp" "$dst"
    unlink "$tmp"
    trap - EXIT
    chattr +i "$dst"
fi
test -f "$dst" && test ! -L "$dst"
lsattr -d "$dst" | awk 'index($1,"i")==0 {exit 1}'
cat "$dst"
"""


def identifier(value, size):
    if not re.fullmatch('[0-9a-f]{%d}' % size,value):
        raise ValueError('invalid replica identifier')
    return value


def checksum(stream):
    stream.seek(0)
    h = hashlib.sha256()
    for block in iter(lambda:stream.read(1048576),b''):
        h.update(block)
    stream.seek(0)
    return h.hexdigest()


def transfer(org, snapshot, destination, source=None):
    if source is not None and os.environ.get('OWNDOCK_SEAL_PEER')=='1':
        digest=checksum(source)
        subprocess.run(['ssh','-T','-F','/etc/owndock-pair/control-backup.conf','peer','audit-'+digest],
                       stdin=source,stdout=destination,timeout=180,check=True)
        if checksum(destination)!=digest:
            raise ValueError('sealed replica differs from upload')
        return
    import shlex
    args = [identifier(org,32),identifier(snapshot,64)]
    args += ['put',checksum(source)] if source else ['get']
    cmd = 'bash -c '+shlex.quote(STORE)+' seal '+' '.join(args)
    subprocess.run(SSH+[cmd],stdin=source if source else subprocess.DEVNULL,stdout=destination,
                   check=True,timeout=900)
    if source and checksum(destination)!=args[-1]:
        raise ValueError('sealed replica differs from upload')


def restore(bundle, folder, restic, run, output, expected):
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        bundle.seek(0)
        with tarfile.open(fileobj=bundle,mode='r:') as archive:
            for item in archive:
                if item.isdir():
                    continue
                if not item.isfile() or not re.fullmatch(r'repo/(config|(?:keys|snapshots|index)/[0-9a-f]{64}|data/[0-9a-f]{2}/[0-9a-f]{64})',item.name):
                    raise ValueError('unexpected replica entry')
                dest = pathlib.Path(tmp)/item.name
                dest.parent.mkdir(parents=True,exist_ok=True)
                with dest.open('xb') as f:
                    import shutil
                    shutil.copyfileobj(archive.extractfile(item),f)
        cmd = restic+['-r',tmp+'/repo']
        run(cmd+['check','--read-data'])
        run(cmd+['dump','latest','/audit.ndjson'],stdout=output)
        if checksum(output)!=expected:
            raise ValueError('restored audit digest mismatch')


def seal(folder,org,snapshot,source,expected,restic,run):
    if checksum(source)!=expected:
        raise ValueError('source digest mismatch')
    with tempfile.TemporaryDirectory(dir=folder) as tmp, tempfile.TemporaryFile(dir=folder) as upload, tempfile.TemporaryFile(dir=folder) as download:
        cmd = restic+['-r',tmp+'/repo']
        run(cmd+['init'])
        run(cmd+['backup','--stdin','--stdin-filename','audit.ndjson'],stdin=source)
        with tarfile.open(fileobj=upload,mode='w') as archive:
            archive.add(tmp+'/repo',arcname='repo')
        transfer(org,snapshot,download,upload)
        with tempfile.TemporaryFile(dir=folder) as restored:
            restore(download,folder,restic,run,restored,expected)
        return checksum(download)


if __name__=='__main__':
    import argparse
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    cli.add_argument('report',type=pathlib.Path)
    cli.add_argument('output',type=pathlib.Path)
    a=cli.parse_args()
    info=json.loads(a.report.read_text())
    def run(cmd,**kw):
        kw.setdefault('stdout',subprocess.DEVNULL)
        subprocess.run(cmd,check=True,timeout=900,**kw)
    with tempfile.TemporaryFile() as bundle,tempfile.TemporaryFile() as data:
        transfer(info['organization_id'],info['snapshot'],bundle)
        if checksum(bundle)!=info['sealed_sha256']:
            raise ValueError('replica digest mismatch')
        restore(bundle,None,['restic'],run,data,info['sha256'])
        import shutil
        with a.output.open('xb') as output:
            shutil.copyfileobj(data,output)
