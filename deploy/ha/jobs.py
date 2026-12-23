"""Owner-approved, fixed migration plans. Requests carry no executable parameters."""
import json
import os
import pathlib
import re
import time
from .migrate import migrate


def serve(root):
    request=root/'migration-request.json'
    active=root/'migration-running.json'
    while True:
        time.sleep(2)
        if not request.is_file() or active.exists():
            continue
        try:
            request.rename(active)
            job=json.loads(active.read_text())
            plan=json.loads((root/'migration-plan.json').read_text())
            if (job['organization_id']!=plan['organization_id'] or job['name']!=plan['name']
                or not re.fullmatch('[a-f0-9]{32}',job['id'])):
                continue
            journal=root/('migration-'+job['id']+'.jsonl')
            with journal.open('x') as log:
                def record(state):
                    log.write(json.dumps(dict(state=state,time=time.time(),src=plan['src'],actor=job['actor'],
                        name=plan['name'],organization_id=job['organization_id']))+'\n')
                    log.flush()
                    os.fsync(log.fileno())
                record('validating')
                try:
                    migrate(plan['src'],plan['container'],plan['name'],plan['image'],plan['port'],plan['path'],log)
                    # Consume a successful one-shot plan. Never restart an obsolete source.
                    if json.loads((root/'migration-plan.json').read_text())==plan:
                        (root/'migration-plan.json').rename(root/('completed-'+job['id']+'.json'))
                except Exception as exc:
                    print('migration failed',type(exc).__name__,flush=True)
                    last=json.loads(journal.read_text().splitlines()[-1])
                    if last['state'] not in ('active','reverted','needs_review'):
                        record('needs_review' if last['state']!='validating' else 'failed')
            active.unlink()
        except (OSError,KeyError,ValueError):
            continue
