"""Network service and standalone event report."""
import argparse
import asyncio
import ipaddress
import json
import logging
import os
from collections import Counter
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from inspect_smb import LIMIT, Monitor
from decoy import Decoy
from behavior import Activity, classify

PRIVATE=[ipaddress.ip_network(s) for s in ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]]


def policy(host, allow):
    addr=ipaddress.IPv4Address(host)
    if addr.is_loopback and not allow:
        return ipaddress.ip_network("127.0.0.0/8")
    if not allow or not any(addr in n for n in PRIVATE):
        raise ValueError("Specify a private IPv4 address and --allow")
    net=ipaddress.IPv4Network(allow)
    if not any(net.subnet_of(n) for n in PRIVATE):
        raise ValueError("Private source network required")
    return net


def now():
    return datetime.now(timezone.utc).isoformat()


async def handle(reader,writer,source,target,logger,activity):
    monitor,guest=Monitor(),Decoy()
    start=now()
    flags=set()
    def observe(action, share=None):
        flag=activity.observe(source[0],action,share)
        if flag:
            flags.add(flag)
    observe("connected")
    reason="limit"
    try:
        async with asyncio.timeout(30):
            for i in range(64):
                prefix=await asyncio.wait_for(reader.readexactly(4),3)
                n=int.from_bytes(prefix,"big")
                if not 4<=n<=LIMIT:
                    reason="length_rejected"
                    break
                try:
                    data=await asyncio.wait_for(reader.readexactly(n),3)
                except asyncio.IncompleteReadError:
                    reason="partial"
                    break
                event=monitor.inspect(data)
                answer=guest.reply(data,event,monitor)
                if answer and guest.actions[-1].startswith("tree_") and guest.actions[-1]!="tree_denied":
                    observe("tree",guest.share)
                if answer:
                    writer.write(answer)
                    await writer.drain()
                if guest.state=="done" or event in ("foreign","invalid"):
                    reason=guest.state if guest.state=="done" else event
                    break
    except asyncio.IncompleteReadError as exc:
        reason="partial" if exc.partial else ("eof" if monitor.events else "empty")
    except TimeoutError:
        reason="timeout"
    except OSError:
        reason="reset"
    finally:
        writer.close()
        row=dict(mode="live",utc=start,end=now(),src_ip=source[0],src_port=source[1],
                 dest_ip=target[0],dest_port=target[1],result=reason,actions=guest.actions,
                 targets=guest.targets,**classify(guest.actions,flags,monitor.alerts),**monitor.summary())
        logger.info(json.dumps(row))
        print(f"{source[0]}:{source[1]}  {reason}  frames={sum(monitor.events.values())}  "
              f"write_denied={guest.actions.count('write_budget_denied')}  "
              f"CVE={len(monitor.alerts)} {row['level']}",flush=True)


async def serve(host,port,allow,path):
    net=policy(host,allow)
    tasks=set()
    activity=Activity()
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    logger=logging.Logger("smb")
    log=RotatingFileHandler(path,maxBytes=4*1024**2,backupCount=3,encoding="utf-8")
    logger.addHandler(log)

    def accept(reader,writer):
        source=writer.get_extra_info("peername")
        target=writer.get_extra_info("sockname")
        if not source or not target or ipaddress.IPv4Address(source[0]) not in net or len(tasks)>=32:
            writer.close()
            return
        t=asyncio.create_task(handle(reader,writer,source,target,logger,activity))
        tasks.add(t)
        t.add_done_callback(tasks.discard)
    try:
        async with await asyncio.start_server(accept,host,port,limit=65536) as server:
            print(f"SMB decoy {host}:{port} | allow {net} | Public/budget.txt",flush=True)
            await server.serve_forever()
    finally:
        if tasks:
            await asyncio.gather(*tasks,return_exceptions=True)
        log.close()


def report(path):
    counters={name:Counter() for name in ("sources","results","events","actions","alerts","levels","reasons")}
    valid=bad=0
    mode=None
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:
                r=json.loads(line)
                m=r["mode"]
                if m not in ("live","pcap","simulation") or (mode and mode!=m):
                    raise ValueError
                source=str(ipaddress.IPv4Address(r["src_ip"]))
                datetime.fromisoformat(r["utc"])
                events=r["events"]
                actions=r.get("actions",[])
                status=r["result" if m!="pcap" else "stream"]
                if not (isinstance(events,dict) and all(type(v)==int and v>0 for v in events.values())
                        and isinstance(r["alerts"],dict) and isinstance(status,str)
                        and isinstance(actions,list) and all(isinstance(a,str) for a in actions)):
                    raise ValueError
                level=r.get("level")
                reasons=r.get("reasons",[])
                if level not in (None,"INFO","MEDIUM","HIGH") or not isinstance(reasons,list) or not all(isinstance(s,str) for s in reasons):
                    raise ValueError
                if level:
                    counters["levels"][level]+=1
                counters["reasons"].update(reasons)
                mode=m
                counters["sources"][source]+=1
                counters["results"][status]+=1
                counters["events"].update(events)
                counters["actions"].update(actions)
                counters["alerts"].update(r["alerts"].keys())
                valid+=1
            except (TypeError,KeyError,ValueError):
                bad+=1
    return dict(mode=mode,connections=valid,invalid_rows=bad,**counters)


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("--bind",default="127.0.0.1")
    parser.add_argument("--port",default=1445,type=int)
    parser.add_argument("--allow")
    parser.add_argument("--log",type=Path,default=Path("logs/live.jsonl"))
    parser.add_argument("--report",type=Path)
    a=parser.parse_args()
    try:
        if a.report:
            print(json.dumps(report(a.report),indent=2))
        elif 1024<=a.port<=65535:
            asyncio.run(serve(a.bind,a.port,a.allow,a.log))
        else:
            parser.error("Use port 1024 through 65535")
    except (OSError,ValueError) as e:
        parser.error(str(e))
    except KeyboardInterrupt:
        pass
