// Run with mongosh --nodb in the isolated community operations container.
const fs = require('fs'), crypto = require('crypto'), cp = require('child_process')
const dir = '/ops/', vault = '/snapshots/', config = '/keys/dump'
const conn = new Mongo(fs.readFileSync('/keys/uri','utf8').trim())
const database = conn.getDB('owndock')
const now = () => Math.floor(Date.now()/1000)
function write(name,value) {
  const temp = dir+'.tmp-'+crypto.randomUUID()
  fs.writeFileSync(temp,value,{mode:0o600,flag:'wx'})
  fs.renameSync(temp,dir+name)
}
function read(name,fallback) {
  return fs.existsSync(dir+name) ? JSON.parse(fs.readFileSync(dir+name,'utf8')) : fallback
}
function digest(path) {
  return cp.execFileSync('sha256sum',[path],{encoding:'utf8'}).split(' ')[0]
}
function tool(cmd,args) {
  cp.execFileSync(cmd,['--config',config,'--quiet','--gzip',...args],{timeout:3600000,stdio:'ignore'})
}
function verify(job) {
  if (!/^[a-f0-9]{64}$/.test(job.snapshot)) throw Error('invalid snapshot')
  const path=vault+job.snapshot
  if (digest(path)!==job.snapshot) throw Error('checksum mismatch')
  const temp=fs.mkdtempSync(vault+'.verify-')
  const uri='mongodb://127.0.0.1:27019'
  const args=['--dbpath',temp,'--bind_ip','127.0.0.1','--port','27019','--wiredTigerCacheSizeGB','0.25']
  let admin
  try {
    cp.execFileSync('mongod',[...args,'--fork','--logpath',temp+'/verify.log'],{timeout:60000,stdio:'ignore'})
    admin=new Mongo(uri)
    const restored=admin.getDB('owndock')
    cp.execFileSync('mongorestore',['--uri='+uri,'--archive='+path,'--gzip','--stopOnError','--nsInclude=owndock.*'],{timeout:3600000,stdio:'ignore'})
    if (restored.organizations.countDocuments({_id:org})!==1) throw Error('organization missing')
    job.records=restored.users.countDocuments({})
    if (!job.records) throw Error('users missing')
  } finally {
    if(admin)admin.close()
    cp.execFileSync('mongod',['--dbpath',temp,'--shutdown'],{timeout:60000,stdio:'ignore'})
    fs.rmSync(temp,{recursive:true,force:true})
  }
}
function backup(job) {
  const tmp=vault+'.partial-'+crypto.randomUUID()
  try {
    tool('mongodump',['--db=owndock','--archive='+tmp])
    job.snapshot=digest(tmp)
    job.size=fs.statSync(tmp).size
    fs.renameSync(tmp,vault+job.snapshot)
  } finally {
    if(fs.existsSync(tmp)) fs.unlinkSync(tmp)
  }
}
function prune(keep) {
  const recent=new Set()
  for(const j of state.jobs) {
    if(j.action!=='backup'||j.state!=='ok'||!/^[a-f0-9]{64}$/.test(j.snapshot))continue
    if(recent.size<keep||recent.has(j.snapshot)) recent.add(j.snapshot)
    else {
      if(fs.existsSync(vault+j.snapshot)) fs.unlinkSync(vault+j.snapshot)
      j.state='expired'
    }
  }
}
const state=read('status.json',{jobs:[],delivered:0,pending:0,probes:{},disks:{},next_backup:0})
let org=''
for(const file of fs.readdirSync(vault)) {
  if(/^\.(verify-[A-Za-z0-9]{6}|partial-[a-f0-9-]{36})$/.test(file))fs.rmSync(vault+file,{recursive:true,force:true})
}
for(const job of state.jobs) if(job.state==='running')job.state='interrupted'
if(fs.existsSync(dir+'backup-running.json')) fs.renameSync(dir+'backup-running.json',dir+'interrupted-'+crypto.randomUUID()+'.json')
function publish(){
  state.updated=now()
  write('status.json',JSON.stringify(state))
}
function tick() {
  const all=database.organizations.find({},{_id:1}).limit(2).toArray()
  fs.writeFileSync("/tmp/ready","ok")
  if(all.length!==1 || !/^[a-f0-9]{32}$/.test(all[0]._id)) {
    if(fs.existsSync(dir+'organization'))fs.unlinkSync(dir+'organization')
    org=''
    return
  }
  if(!org){
    org=all[0]._id
    if(state.org && state.org!==org)throw Error('organization changed')
    state.org=org
    write('organization',org)
  }
  if(org!==all[0]._id)throw Error('unexpected organization')
  const policy=read('settings.json',{version:1,interval_hours:24,retain:7,disk_threshold:85,automatic:true})
  const disk=fs.statfsSync(vault)
  const used=Math.ceil(100*(1-disk.bavail/disk.blocks))
  state.disks={'Local disk':used}
  state.applied_version=policy.version
  state.probes.MongoDB=0
  state.probes.Disk=used>=policy.disk_threshold?(state.probes.Disk||0)+1:0
  const probes=[['API','server',8000,'/readyz',200]]
  if(process.env.OWNDOCK_PLATFORM==='full')probes.push(
    ['Build','build-worker',9091,'/readyz',200],
    ['Registry','registry',5000,'/v2/',401],
    ['Loki','loki',3100,'/ready',200],
    ['Prometheus','prometheus',9090,'/-/ready',200])
  const active=new Set(['MongoDB','Disk',...probes.map(row=>row[0])])
  if(process.env.OWNDOCK_OFFSITE==='enabled')active.add('Offsite')
  else state.delivered=state.pending=0
  for(const key of Object.keys(state.probes))if(!active.has(key))delete state.probes[key]
  for(const [name,host,port,path,code] of probes){
    try{
      cp.execFileSync('bash',['-ec','exec 3<>/dev/tcp/$1/$2; printf "GET %s HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n" "$3" "$1" >&3; read -r status <&3; [[ $status == *" $4 "* ]]','probe',host,String(port),path,String(code)],{timeout:2500,stdio:'ignore'})
      state.probes[name]=0
    }catch{state.probes[name]=(state.probes[name]||0)+1}
  }
  if(process.env.OWNDOCK_OFFSITE==='enabled'){
    const result='/delivery/result'
    const ok=fs.existsSync(result)&&Date.now()-fs.statSync(result).mtimeMs<180000&&fs.readFileSync(result,'utf8').trim()==='0'
    state.probes.Offsite=ok?0:(state.probes.Offsite||0)+1
    const copies=new Set(state.jobs.filter(j=>j.action==='backup'&&j.state==='ok').map(j=>j.snapshot))
    state.delivered=[...copies].filter(id=>fs.existsSync('/delivery/'+id)).length
    state.pending=copies.size-state.delivered
  }
  const last=state.jobs.find(j=>j.action==='backup')
  state.next_backup=policy.automatic?(last?last.started+(last.state==='ok'?policy.interval_hours*3600:3600):now()):0
  publish()
  if(fs.existsSync('/tmp/drain'))return
  let req
  const running=dir+'backup-running.json'
  if(fs.existsSync(dir+'request.json')){
    fs.renameSync(dir+'request.json',running)
    req=read('backup-running.json',null)
    if(req.organization_id!==org||!['backup','restore'].includes(req.action))throw Error('invalid request')
  } else if(state.next_backup && now()>=state.next_backup)req={action:'backup',actor:'timer'}
  else return
  const job={started:now(),actor:req.actor,action:req.action,snapshot:req.snapshot||'',size:0,records:0,state:'running'}
  state.jobs.unshift(job)
  state.jobs=state.jobs.filter((item,i)=>i<500 || (item.action==='backup' && item.state==='ok'))
  publish()
  try {
    if(job.action==='backup')backup(job)
    else verify(job)
    job.state='ok'
    if(job.action==='backup')prune(policy.retain)
  }catch(e){job.state='failed';print('operation failed',job.action,e.code||e.name)}
  publish()
  if(fs.existsSync(running))fs.unlinkSync(running)
}
while(true){
  try{tick()}catch(e){print('ops tick failed',e.code||e.name)}
  sleep(4000)
}
