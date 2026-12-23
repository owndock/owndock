"""Local client-side HA endpoint. Never replay a partially sent request."""
import http.client
import json
import selectors
import socket
import socketserver
import sys
import threading
import time


def healthy(port):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        conn.request('GET', '/ok', headers={'Connection':'close'})
        return conn.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        if not self.server.slots.acquire(False):
            return
        try:
            for port in self.server.ready:
                try:
                    target = socket.create_connection(('127.0.0.1', port),timeout=2)
                except OSError:
                    continue
                with target, selectors.DefaultSelector() as sel:
                    self.request.settimeout(15)
                    target.settimeout(15)
                    sel.register(self.request,selectors.EVENT_READ,target)
                    sel.register(target,selectors.EVENT_READ,self.request)
                    while True:
                        events=sel.select(45)
                        if not events:
                            return
                        for key,_ in events:
                            data=key.fileobj.recv(65536)
                            if not data:
                                return
                            key.data.sendall(data)
        except OSError:
            return
        finally:
            self.server.slots.release()


class Client(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    slots=threading.BoundedSemaphore(32)
    ready=()


class Readiness:
    """Remove failed endpoints at once. Require two good probes before failback."""
    def __init__(self, ports):
        self.successes = dict.fromkeys(ports, 0)
        self.failed = set()

    def record(self, port, ok):
        if not ok:
            self.successes[port] = 0
            self.failed.add(port)
        else:
            self.successes[port] = min(2, self.successes[port]+1)
            if self.successes[port] == 2:
                self.failed.discard(port)
        return self.ready()

    def update(self, results):
        for port, ok in zip(self.successes, results):
            self.record(port, ok)
        return self.ready()

    def ready(self):
        healthy_ports = [p for p, count in self.successes.items() if count]
        # Keep a recovering endpoint as last resort when no stable one connects.
        return tuple(sorted(healthy_ports, key=self.failed.__contains__))


def main():
    listen,*ports=map(int,sys.argv[1:])
    if len(ports)<2 or len(set(ports))!=len(ports) or listen in ports or not all(0<p<=65535 for p in [listen,*ports]):
        raise ValueError('two distinct ingress endpoints required')
    with Client(('127.0.0.1',listen),Forward) as server:
        readiness = Readiness(ports)
        lock = threading.Lock()

        def monitor(port):
            while True:
                ok = healthy(port)
                with lock:
                    ready = readiness.record(port, ok)
                    if ready != server.ready:
                        server.ready = ready
                        print(json.dumps(dict(ready=ready,at=int(time.time()))),flush=True)
                time.sleep(2)

        for port in ports:
            threading.Thread(target=monitor,args=(port,),daemon=True).start()
        server.serve_forever()


if __name__=='__main__':
    main()
