"""Fixed integration test, only for the course's isolated guest decoy."""
import socket
import struct
import hashlib

SERVER=("192.168.56.10",1445)


def check(ok):
    if not ok:
        raise RuntimeError("Unexpected server response")


class TestGuest:
    def __init__(self, sock):
        self.socket=sock
        self.reader=sock.makefile("rb")
        self.sid=self.tid=self.mid=0

    def send(self,cmd,body,expected=0):
        h=bytearray(64)
        struct.pack_into("<4sHHIHH",h,0,b"\xfeSMB",64,1,0,cmd,1)
        struct.pack_into("<QIIQ",h,24,self.mid,123,self.tid,self.sid)
        self.socket.sendall((len(body)+64).to_bytes(4,"big")+h+body)
        size=int.from_bytes(self.reader.read(4),"big")
        check(64<=size<=65536)
        reply=self.reader.read(size)
        check(len(reply)==size and reply[:4]==b"\xfeSMB" and
              int.from_bytes(reply[24:32],"little")==self.mid and
              int.from_bytes(reply[12:14],"little")==cmd)
        status=int.from_bytes(reply[8:12],"little")
        check(status==expected)
        self.mid+=1
        self.tid,self.sid=struct.unpack_from("<IQ",reply,36)
        label={0:"NEGOTIATE",1:"SESSION_SETUP",2:"LOGOFF",3:"TREE_CONNECT",4:"DISCONNECT",
               5:"CREATE",6:"CLOSE",8:"READ",9:"WRITE",17:"SET_INFO"}[cmd]
        print(f"{label:16} 0x{status:08X}  {'ACCESS DENIED' if status else 'OK'}")
        return reply[64:]

    def run(self):
        offer=struct.pack("<HHHHI16sQHH",36,2,1,0,0,b"L"*16,0,0x202,0x210)
        check(self.send(0,offer)[4:6]==b"\x10\x02")
        check(self.send(1,struct.pack("<HBBIIHHQB",25,0,1,0,0,88,0,0,0))[2:4]==b"\x01\0")
        share=("\\\\"+SERVER[0]+"\\Public").encode("utf-16le")
        self.send(3,struct.pack("<HHHH",9,0,72,len(share))+share)
        name="budget.txt".encode("utf-16le")
        b=struct.pack("<HBBIQQIIIIIHHII",57,0,0,2,0,0,1,0,7,1,0,120,len(name),0,0)
        fid=self.send(5,b+name)[64:80]
        check(len(fid)==16)
        read=struct.pack("<HBBIQ16sIIIHHB",49,0,0,256,0,fid,0,0,0,0,0,0)
        before=self.send(8,read)[16:]
        check(before==b"Training archive: read only.\r\n")
        marker=b"TRAINING"
        write=struct.pack("<HHIQ16sIIHHI",49,112,len(marker),0,fid,0,0,0,0,0)+marker
        self.send(9,write,0xc0000022)
        after=self.send(8,read)[16:]
        check(before==after)
        print(f"budget.txt: {len(before)} bytes, unchanged")
        print("SHA256:",hashlib.sha256(after).hexdigest())
        self.send(6,struct.pack("<HHI16s",24,0,0,fid))
        self.send(4,b"\x04\0\0\0")
        self.send(2,b"\x04\0\0\0")
        self.reader.close()


if __name__=="__main__":
    with socket.create_connection(SERVER,timeout=5) as s:
        print("Client:",s.getsockname(),"Server:",SERVER)
        TestGuest(s).run()
    with socket.create_connection(SERVER,timeout=5) as s:
        s.sendall(b"\x00\x00\x00\x04TEST")
        check(s.recv(4)==b"")
        print("Non-SMB control: closed without data")
