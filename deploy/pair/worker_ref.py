"""Resolve refs on the build host. Only expose through a loopback SSH forward."""
import hmac
import http.server
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse

repo, key_file = sys.argv[1:]
if not re.fullmatch(r'[\w.-]+/[\w.-]+', repo):
    raise ValueError('Expected owner/repository')
key = pathlib.Path(key_file).read_text().strip()
if len(key) < 32:
    raise ValueError('Missing shared key')


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if not hmac.compare_digest(self.headers.get('Authorization', '').encode(), ('Bearer ' + key).encode()):
            return self.send_error(403)
        url = urllib.parse.urlsplit(self.path)
        ref = urllib.parse.parse_qs(url.query).get('ref', [''])[0]
        if url.path != '/ref' or not ref.startswith(('refs/heads/', 'refs/tags/')) or len(ref)>512:
            return self.send_error(400)
        if subprocess.run(['git','check-ref-format',ref]).returncode:
            return self.send_error(400)
        endpoint = 'git/ref/' + urllib.parse.quote(ref[5:])
        for _ in range(4):
            result = subprocess.run(['gh','api','--hostname','github.com','repos/'+repo+'/'+endpoint],
                                    capture_output=True,timeout=8)
            if result.returncode:
                return self.send_error(404 if b'HTTP 404' in result.stderr else 503)
            obj = json.loads(result.stdout)['object']
            sha = obj['sha']
            if not re.fullmatch('[0-9a-f]{40}',sha):
                return self.send_error(502)
            if obj['type']=='commit':
                self.send_response(200)
                self.end_headers()
                return self.wfile.write(sha.encode())
            if obj['type']!='tag':
                return self.send_error(404)
            endpoint='git/tags/'+sha
        self.send_error(502)


http.server.ThreadingHTTPServer(('127.0.0.1',19846), Handler).serve_forever()
