"""Relay just the current drill's private socket over SSH stdio."""
import os,socket,select,sys
s=socket.socket(socket.AF_UNIX)
s.connect('sock/mongodb-27017.sock')
while True:
    ready,_,_=select.select([0,s],[],[],120)
    if not ready:break
    if s in ready:
        buf=s.recv(65536)
        if not buf:break
        while buf:buf=buf[os.write(1,buf):]
    if 0 in ready:
        buf=os.read(0,65536)
        if not buf:break
        s.sendall(buf)
