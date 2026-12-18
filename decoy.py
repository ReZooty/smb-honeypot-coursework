"""Small read-only SMB 2 guest decoy. All file operations use memory."""
import secrets
import struct
import time
from inspect_smb import V2, u16, u32

from behavior import SHARES
DATA = SHARES["Public"]["budget.txt"]
FILE = "budget.txt"
SHARE = "Public"
GUID = b"SMBLAB01"+secrets.token_bytes(8)
DENIED, BAD, NOT_FOUND = 0xc0000022, 0xc000000d, 0xc0000034
UNSUPPORTED = 0xc00000bb
ERROR = struct.pack("<H7x",9)


def filetime():
    return time.time_ns()//100+116444736000000000


def frame(raw):
    return len(raw).to_bytes(4,"big")+raw


def name(request, offset, length, minimum):
    if offset < minimum or length%2 or length > 512 or offset+length>len(request):
        raise ValueError
    return request[offset:offset+length].decode("utf-16le").casefold()


class Decoy:
    def __init__(self):
        self.sid = self.tid = 0
        self.fid = None
        self.state = "start"
        self.actions = []
        self.share = self.file = None
        self.targets = []
        self.created = filetime()

    def reply(self, request, event, monitor):
        if request[:4]!=V2 or len(request)<64 or request[16]&1:
            return None
        cmd = u16(request,12)
        try:
            if u16(request,4)!=64 or u32(request,20) or u32(request,16)&(2|4|8):
                raise ValueError
            result, body, label = self.perform(cmd,request,event,monitor)
        except (ValueError,struct.error,IndexError):
            result,body,label = BAD,ERROR,"invalid"
        self.actions.append(label)
        head = bytearray(64)
        struct.pack_into("<4sHHIHHI",head,0,V2,64,0,result,cmd,1,1)
        head[24:32] = request[24:32]
        struct.pack_into("<IQ",head,36,self.tid,self.sid)
        return frame(head+body)

    def perform(self, cmd, r, event, monitor):
        b=r[64:]
        if cmd==0 and self.state=="start":
            if event!="offer":
                raise ValueError
            common = set(monitor.dialects)&{0x202,0x210}
            if not common or monitor.signing:
                return UNSUPPORTED,ERROR,"no_guest_dialect"
            self.state="negotiated"
            body=struct.pack("<HHHH16sIIIIQQHHI",65,1,max(common),0,GUID,0,
                             65536,65536,65536,filetime(),self.created,128,0,0)
            return 0,body+b"\0","negotiate"
        if cmd==1 and self.state=="negotiated":
            if len(b)<24 or u16(b,0)!=25 or u16(b,14) or b[3]&2:
                return DENIED,ERROR,"auth_refused"
            self.sid=secrets.randbits(63) or 1
            self.state="guest"
            return 0,struct.pack("<HHHHB",9,1,72,0,0),"guest"
        if not self.sid or int.from_bytes(r[40:48],"little")!=self.sid:
            return DENIED,ERROR,"session_denied"
        if cmd==2:
            self.state="done"
            return 0,b"\x04\0\0\0","logoff"
        if cmd==13:
            return 0,b"\x04\0\0\0","echo"
        if cmd==3 and self.state=="guest":
            if u16(b,0)!=9:
                raise ValueError
            path=name(r,u16(b,4),u16(b,6),72)
            parts=path.split("\\")
            if len(parts)!=4 or parts[:2]!=["",""] or not parts[2] or not parts[-1]:
                return 0xc00000cc,ERROR,"unknown_share"
            self.share=next((k for k in SHARES if k.casefold()==parts[-1]),None)
            self.targets.append(self.share or "<unknown>")
            if not self.share:
                return 0xc00000cc,ERROR,"unknown_share"
            self.tid=secrets.randbits(31) or 1
            self.state="tree"
            return 0,struct.pack("<HBBIII",16,1,0,0,0,0x120089),"tree_"+self.share.lower()
        if not self.tid or u32(r,36)!=self.tid:
            return DENIED,ERROR,"tree_denied"
        if cmd==4:
            self.fid=None
            self.tid=0
            self.state="guest"
            return 0,b"\x04\0\0\0","disconnect"
        if cmd==5 and self.state=="tree":
            if len(b)<56 or u16(b,0)!=57:
                raise ValueError
            self.file=name(r,u16(b,44),u16(b,46),120)
            if self.file not in SHARES[self.share]:
                return NOT_FOUND,ERROR,"unknown_file"
            self.targets.append(self.share+"/"+self.file)
            if u32(b,40)&0x1000:
                return DENIED,ERROR,"delete_denied"
            if u32(b,36)!=1 or u32(b,24)&~0x80120089:
                return DENIED,ERROR,"modify_open_denied"
            self.fid=secrets.token_bytes(16)
            self.state="opened"
            body=struct.pack("<HBBIQQQQQQII16sII",89,0,0,1,*([self.created]*4),
                             4096,len(SHARES[self.share][self.file]),1,0,self.fid,0,0)
            return 0,body+b"\0","open_budget" if self.file==FILE else "open_file"
        if cmd==17:
            if len(b)<32 or u16(b,0)!=33 or b[2]!=1:
                raise ValueError
            if not self.fid or b[16:32]!=self.fid:
                return DENIED,ERROR,"handle_denied"
            n,off=u32(b,4),u16(b,8)
            if off<96 or not n or off+n>len(r):
                raise ValueError
            info=r[off:off+n]
            if b[3]==13 and n==1 and info[0]==1:
                return DENIED,ERROR,"delete_denied"
            if b[3]==10 and n>=22 and u32(info,16)==n-20:
                name(info,20,n-20,20)
                return DENIED,ERROR,"rename_denied"
            return DENIED,ERROR,"set_info_denied"
        if cmd in (8,9):
            if len(b)<48 or u16(b,0)!=49:
                raise ValueError
            if not self.fid or b[16:32]!=self.fid:
                return DENIED,ERROR,"handle_denied"
            if cmd==9:
                offset,n=u16(b,2),u32(b,4)
                if offset<112 or not n or offset+n>len(r):
                    raise ValueError
                return DENIED,ERROR,"write_budget_denied" if self.file==FILE else "write_denied"
            pos=int.from_bytes(b[8:16],"little")
            chunk=SHARES[self.share][self.file][pos:pos+u32(b,4)]
            if not chunk:
                return 0xc0000011,ERROR,"eof"
            return 0,struct.pack("<HBBIII",17,80,0,len(chunk),0,0)+chunk,"read_budget" if self.file==FILE else "read_file"
        if cmd==6 and self.fid and b[8:24]==self.fid:
            self.state="tree"
            self.fid=None
            return 0,struct.pack("<H58x",60),"close"
        return UNSUPPORTED,ERROR,"unsupported"

