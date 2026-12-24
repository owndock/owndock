from install import BASE,install
import sys,re

def setup(src,dst):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (src,dst)):
        raise ValueError('bad aliases')
    install(src,'/usr/local/bin/owndock-pair-export',(BASE/'export').read_bytes(),'755')
    install(src,'/usr/local/bin/od-stage-set',(BASE/'stage-set').read_bytes(),'700')
    install(dst,'/usr/local/bin/od-restore-set',(BASE/'restore-set.py').read_bytes(),'700')
if __name__=='__main__':setup(*sys.argv[1:])
