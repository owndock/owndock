"""Run against two local integration images. Uses a new, isolated Compose project."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ctl, first, second, port = sys.argv[1:]
if not all(tag.startswith("owndock-community-integration:") for tag in (first, second)):
    raise SystemExit("integration images required")
if not 18000 < int(port) <= 65535:
    raise SystemExit("choose a dedicated port above 18000")
root = Path(tempfile.mkdtemp(prefix="owndock-community-test.", dir="/tmp")).resolve()
url = "http://127.0.0.1:" + port
env = dict(os.environ, OWNDOCK_HTTP_PORT=port, OWNDOCK_PUBLIC_ORIGIN=url)
env.pop("OWNDOCK_WEB_ROOT", None)
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
token = ""
account = dict(email="qa@example.com", password=secrets.token_hex(20))


def api(path, body=None, **headers):
    headers.update({"Origin": url, "Content-Type": "application/json"})
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url + "/api/v1/" + path, data, headers)
    with client.open(req, timeout=10) as response:
        return json.load(response)


def wait(check):
    for _ in range(90):
        try:
            state = api("ops-center")
            if check(state):
                return state
        except urllib.error.HTTPError as error:
            if error.code not in (403, 503):
                raise
        time.sleep(1)
    raise TimeoutError("operations worker did not reach expected state")


print("Isolated state", root, flush=True)
subprocess.run([ctl, "install", root, first], env=env, check=True)
project = (root / "project").read_text().strip()
try:
    api("auth/bootstrap", dict(**account, organization_name="Ops QA", display_name="QA"),
        **{"X-OwnDock-Bootstrap-Token": (root / "secrets/owndock-bootstrap-token").read_text().strip()})
    token = api("auth/login", account)["access_token"]
    s = wait(lambda x: x["jobs"] and x["jobs"][0]["state"] == "ok")
    policy = dict(s["settings"], automatic=False, retain=2)
    request = dict(action="configure", settings=policy)
    api("ops-center", request)
    try:
        api("ops-center", request)
        raise RuntimeError("stale write accepted")
    except urllib.error.HTTPError as error:
        assert error.code == 409
    wait(lambda x: x["next_backup"] == 0)
    for action in ("backup", "backup", "restore"):
        previous = api("ops-center")["jobs"][0]
        body = dict(action=action)
        if action == "restore":
            body["snapshot"] = previous["snapshot"]
        api("ops-center", body)
        s = wait(lambda x: x["jobs"][0]["started"] > previous["started"]
                 and x["jobs"][0]["state"] != "running")
        assert s["jobs"][0]["state"] == "ok"
    assert s["jobs"][0]["records"] == 1 and s["jobs"][-1]["state"] == "expired"
    subprocess.run([ctl, "upgrade", root, second], env=env, check=True)
    token = ""
    token = api("auth/login", account)["access_token"]
    after = api("ops-center")
    assert after["settings"] == s["settings"] and after["jobs"] == s["jobs"]
    archive, = (root / "backups").glob("*.archive.gz")
    first_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
    subprocess.run([ctl, "upgrade", root, first], env=env, check=True)
    token = ""
    token = api("auth/login", account)["access_token"]
    after = api("ops-center")
    assert after["settings"] == s["settings"] and after["jobs"] == s["jobs"]
    assert (root / "current").read_text().strip() == first
    archives = list((root / "backups").glob("*.archive.gz"))
    assert len(archives) == 2 and archive in archives
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == first_hash
    for backup in archives:
        digest = hashlib.sha256(backup.read_bytes()).hexdigest()
        assert digest == Path(str(backup) + ".sha256").read_text().split()[0]
    print("Install, conflict, retention, restore, upgrade, rollback, checksums and login passed")
finally:
    subprocess.run(["docker", "stop", *[project+"-"+service+"-1" for service in ("ops","server","mongodb")]], check=True)
