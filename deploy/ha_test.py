import unittest
from ci_routes import rebalance


class RuntimePlacement(unittest.TestCase):
    def test_drain_recovery(self):
        specs=[{'labels':{'managed_host_id':s}} for s in ['local','remote']]
        healthy=dict(online=True,updated=100,cpu_milli=900,memory_bytes=1024**3,disk_bytes=1024**3)
        pressure=[0,0]
        drained=set()
        for i in range(6):
            h=healthy if i>=3 else dict(healthy,memory_bytes=1024)
            drained=rebalance(pressure,drained,{0,1} if i>=3 else {0},specs,{'local':healthy,'remote':h},100)
            self.assertEqual(drained,{1} if 2<=i<5 else set())


class IngressRecovery(unittest.TestCase):
    def test_unstable_primary(self):
        from ha.client import Readiness
        state = Readiness([1, 2])
        self.assertEqual(state.update([True, True]), (1, 2))
        self.assertEqual(state.update([False, True]), (2,))
        self.assertEqual(state.update([True, True]), (2, 1))
        self.assertEqual(state.update([False, True]), (2,))
        self.assertEqual(state.update([True, True]), (2, 1))
        self.assertEqual(state.update([True, True]), (1, 2))
        self.assertEqual(state.update([False, False]), ())
        self.assertEqual(state.update([False, True]), (2,))

    def test_live_fallback(self):
        import http.client
        import http.server
        import threading
        from ha.client import Client, Forward, Readiness, healthy

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def do_GET(self):
                self.send_response(200 if self.server.up else 503)
                self.end_headers()
                self.wfile.write(self.server.label)

        with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as a, \
             http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as b, \
             Client(('127.0.0.1',0),Forward) as proxy:
            a.label, b.label = b'primary', b'backup'
            a.up = b.up = True
            for server in [a,b,proxy]:
                threading.Thread(target=server.serve_forever,daemon=True).start()
                self.addCleanup(server.shutdown)
            ports = [a.server_port,b.server_port]
            state = Readiness(ports)
            for status,expected in [(True,b'primary'),(False,b'backup'),(True,b'backup'),(True,b'primary')]:
                a.up = status
                proxy.ready = state.update(map(healthy,ports))
                c = http.client.HTTPConnection('127.0.0.1',proxy.server_address[1],timeout=3)
                try:
                    c.request('GET','/ok')
                    self.assertEqual(c.getresponse().read(),expected)
                finally:
                    c.close()


class PublicPoolTest(unittest.TestCase):
    def test_failover_and_all_down(self):
        from ha.public_check import HTTPSPool
        from unittest.mock import patch
        pool = HTTPSPool(['one','two'])
        with patch('ha.public_check.read',side_effect=[b'v1',b'v2',b'',b'v2',b'bad',b'']):
            self.assertEqual(pool.get(),(0,b'v1'))
            self.assertEqual(pool.get(),(1,b'v2'))
            self.assertEqual(pool.get(),(1,b'v2'))
            with self.assertRaises(RuntimeError):
                pool.get()
