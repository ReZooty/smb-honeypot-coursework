"""Fixed integration checks against the course decoy on the isolated link."""
import contextlib
import io
import socket
import struct
import time
from client import TestGuest, check

LAB = ("192.168.56.10", 1445)


def session(items, changes=False):
    with socket.create_connection(LAB, timeout=4) as sock, contextlib.redirect_stdout(io.StringIO()):
        c = TestGuest(sock)
        with c.reader:
            offer = struct.pack("<HHHHI16sQHH",36,2,1,0,0,b"L"*16,0,0x202,0x210)
            reply = c.send(0,offer)
            check(reply[8:16] == b"SMBLAB01")
            c.send(1,struct.pack("<HBBIIHHQB",25,0,1,0,0,88,0,0,0))
            sizes = []
            for folder, filename in items:
                path = ("\\\\" + LAB[0] + "\\" + folder).encode("utf-16le")
                c.send(3,struct.pack("<HHHH",9,0,72,len(path))+path)
                name = filename.encode("utf-16le")
                req = struct.pack("<HBBIQQIIIIIHHII",57,0,0,2,0,0,1,0,7,1,0,120,len(name),0,0)
                fid = c.send(5,req+name)[64:80]
                read = struct.pack("<HBBIQ16sIIIHHB",49,0,0,256,0,fid,0,0,0,0,0,0)
                before = c.send(8,read)[16:]
                check(bool(before))
                sizes.append(len(before))
                if changes:
                    denied = 0xc0000022
                    write = struct.pack("<HHIQ16sIIHHI",49,112,1,0,fid,0,0,0,0,0)
                    c.send(9,write+b"X",denied)
                    new = "demo.txt".encode("utf-16le")
                    rename = struct.pack("<B7xQI",0,0,len(new))+new
                    for kind, data in [(10,rename),(13,b"\x01")]:
                        header = struct.pack("<HBBIHHI16s",33,1,kind,len(data),96,0,0,fid)
                        c.send(17,header+data,denied)
                    check(before == c.send(8,read)[16:])
                c.send(6,struct.pack("<HHI16s",24,0,0,fid))
                c.send(4,b"\x04\0\0\0")
            c.send(2,b"\x04\0\0\0")
            return sizes


def run():
    print("SMB laboratory | client -> %s:%d" % LAB,flush=True)
    public = ("Public","budget.txt")
    print("Control | Public/budget.txt | bytes:",session([public]),flush=True)
    time.sleep(11)
    files = [("Public","memo.txt"),("Archive","notes.txt"),("Projects","plan.txt")]
    print("Shares  | Public, Archive, Projects | bytes:",session(files),flush=True)
    time.sleep(11)
    print("Changes | Public/budget.txt | bytes:",session([public],True),flush=True)
    print("WRITE, RENAME, DELETE: ACCESS DENIED (0xC0000022)")
    print("Repeated read: identical",flush=True)
    time.sleep(11)
    start = time.monotonic()
    for _ in range(5):
        check(session([public]) == [30])
    print("Burst   | 5 read-only sessions in %.3f s" % (time.monotonic()-start))
    print("All client checks passed")


if __name__ == "__main__":
    run()

