from install import BASE, remote, install
import sys,re
def enroll(source,destination,volume):
    if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}',volume):raise ValueError('invalid volume')
    install(source,'/etc/owndock-pair/volume',(volume+'\n').encode())
    install(source,'/usr/local/bin/owndock-pair-stage',(BASE/'stage-volume').read_bytes(),'700')
    install(destination,'/usr/local/bin/owndock-pair-restore',(BASE/'restore-volume').read_bytes(),'700')
    for unit in BASE.glob('owndock-pair-stage.*'):
        install(source,'/etc/systemd/system/'+unit.name,unit.read_bytes(),'644')
    remote(source,'systemctl daemon-reload && systemctl start owndock-pair-stage && systemctl enable --now owndock-pair-stage.timer')
    remote(destination,'touch /etc/owndock-pair/require-volume && systemctl start owndock-pair-backup')
if __name__=='__main__':enroll(*sys.argv[1:])
