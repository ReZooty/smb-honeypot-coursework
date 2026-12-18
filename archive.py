"""Offline-only reader: classic PCAP, Ethernet/IPv4/TCP, client to server."""
import argparse
import hashlib
import json
import os
import struct
from collections import Counter
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from inspect_smb import Monitor, LIMIT


def packets(f):
    header = f.read(24)
    formats = {b"\xd4\xc3\xb2\xa1":("<",10**6), b"\xa1\xb2\xc3\xd4":(">",10**6),
               b"\x4d\x3c\xb2\xa1":("<",10**9), b"\xa1\xb2\x3c\x4d":(">",10**9)}
    if len(header)!=24 or header[:4] not in formats:
        raise ValueError("Expected classic PCAP")
    order, scale = formats[header[:4]]
    if struct.unpack_from(order+"I",header,20)[0] != 1:
        raise ValueError("Expected Ethernet")
    while h := f.read(16):
        if len(h)!=16:
            raise ValueError("Truncated record")
        sec, fraction, size, _ = struct.unpack(order+"IIII",h)
        if size > LIMIT:
            raise ValueError("Oversized capture record")
        p = f.read(size)
        if len(p)!=size:
            raise ValueError("Truncated packet")
        yield sec+fraction/scale, p


def tcp(p):
    if len(p)<54 or p[12:14]!=b"\x08\x00" or p[14]>>4!=4 or p[23]!=6:
        return
    if int.from_bytes(p[20:22],"big") & 0x3fff:
        return
    off = 14+(p[14]&15)*4
    end = 14+int.from_bytes(p[16:18],"big")
    if off<34 or end>len(p) or off+20>end:
        return
    sport,dport,seq = struct.unpack_from(">HHI", p,off)
    start = off+(p[off+12]>>4)*4
    if dport!=445 or start<off+20 or start>end:
        return
    return (p[26:30],sport,p[30:34],dport),seq,p[off+13],p[start:end]


def frames(parts, origin, monitor):
    buf = bytearray()
    position = 0
    for seq, payload in sorted(parts, key=lambda a: (a[0]-origin) % 2**32):
        delta = (seq-origin) % 2**32
        if delta>position:
            return "gap"
        if delta+len(payload)<=position:
            continue
        buf.extend(payload[position-delta:])
        position=delta+len(payload)
        while len(buf)>=4:
            n=int.from_bytes(buf[:4],"big")
            if n>LIMIT or n<4:
                return "bad_length"
            if len(buf)<n+4:
                break
            monitor.inspect(bytes(buf[4:4+n]))
            del buf[:4+n]
    return "partial" if buf else "complete"


def analyze(path, dest):
    if path.stat().st_size>128*1024**2:
        raise ValueError("Max input 128 MiB")
    states, records = {}, []
    count = 0
    with path.open("rb") as f:
        digest=hashlib.file_digest(f,"sha256").hexdigest()
        f.seek(0)
        for t,p in packets(f):
            count+=1
            if count>500000:
                raise ValueError("Packet limit")
            info=tcp(p)
            if info is None:
                continue
            key,seq,flags,data=info
            syn=bool(flags & 2)
            if key not in states or (syn and states[key][1]!=(seq+1)%2**32):
                state=[t,(seq+int(syn))%2**32,[],syn]
                states[key]=state
                records.append((key,state))
            if data:
                states[key][2].append(((seq+int(syn))%2**32,data))
            if flags & 5:
                states.pop(key,None)
    totals, endings, evidence = Counter(), Counter(), Counter()
    seen, missed, pairs=0,0,set()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x",encoding="utf-8") as out:
        for key,(t,origin,parts,syn) in records:
            if not parts:
                continue
            seen+=1
            missed+=int(not syn)
            m=Monitor()
            status=frames(parts,origin,m)
            endings[status]+=1
            totals.update(m.events)
            evidence.update(m.alerts.keys())
            src,sport,dst,dport=key
            if m.alerts:
                pairs.add((src,dst))
            row=dict(mode="pcap",utc=datetime.fromtimestamp(t,timezone.utc).isoformat(),
                     src_ip=str(IPv4Address(src)),src_port=sport,dest_ip=str(IPv4Address(dst)),
                     dest_port=dport,stream=status,syn=syn,**m.summary())
            print(json.dumps(row),file=out)
    print("SMB Honeypot | offline | TCP 445")
    print("SHA256:",digest)
    print(f"Packets: {count}   Client streams with data: {seen}   No SYN: {missed}")
    print("Framing:",dict(endings))
    print("Frames:",sum(totals.values())," SMB1:",totals["smb1"]+totals["transaction_family_mismatch"])
    print("Family mismatches:",totals["transaction_family_mismatch"])
    print("Flagged streams:",dict(evidence))
    print("Distinct directed IP pairs with alerts:",len(pairs))
    print("Classification: network indicators only")


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("pcap",type=Path)
    parser.add_argument("dest",type=Path)
    args=parser.parse_args()
    analyze(args.pcap,args.dest)

