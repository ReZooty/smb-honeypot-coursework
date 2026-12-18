"""Two-host regression check of extracted rules. No SMB frames or exploit data."""
from pathlib import Path
import json
import os
import socket
import sys
import time
from behavior import classify
from honeypot import now
from inspect_smb import Monitor

SERVER = ("192.168.56.10", 15445)
CLIENT = "192.168.56.11"
CASES = (
    ("same-family", None),
    ("mixed-family", "CVE-2017-0144"),
    ("at-limit", None),
    ("over-limit", "CVE-2020-0796"),
)


def evaluate(case):
    m = Monitor()
    if case in ("same-family", "mixed-family"):
        m.events[m.transaction(0xa0, "test")] += 1
        m.events[m.transaction(0xa1 if case == "same-family" else 0x33, "test")] += 1
    elif case in ("at-limit", "over-limit"):
        maximum = 2**32-1
        m.events[m.compression(0, maximum-16+int(case == "over-limit"), 16, 32)] += 1
    else:
        raise ValueError("Unknown fixture")
    return dict(**m.summary(), **classify([], [], m.alerts))


def server(path):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(SERVER)
        listener.listen(2)
        print("SIMULATION | rule test only | TCP 15445 | no SMB packets",flush=True)
        deadline = time.monotonic()+120
        count = 0
        with path.open("x", encoding="utf-8") as log:
            while count < len(CASES):
                listener.settimeout(max(0.1,deadline-time.monotonic()))
                if time.monotonic() >= deadline:
                    raise TimeoutError("Test expired")
                conn, peer = listener.accept()
                with conn:
                    if peer[0] != CLIENT:
                        continue
                    conn.settimeout(3)
                    with conn.makefile("rb") as f:
                        msg = f.readline(48)
                    if msg != (CASES[count][0]+"\n").encode():
                        continue
                    case = CASES[count][0]
                    row = dict(mode="simulation", simulated=True, utc=now(),
                               src_ip=peer[0],src_port=peer[1],dest_ip=SERVER[0],
                               dest_port=SERVER[1],case=case,result="evaluated",
                               **evaluate(case))
                    print(json.dumps(row),file=log,flush=True)
                    label = ",".join(row["alerts"]) or "none"
                    print(f'{peer[0]}  {case:14}  {row["level"]:5}  {label}',flush=True)
                    conn.sendall((json.dumps([row["level"],label])+"\n").encode())
                    count += 1
        print("4 synthetic cases logged | mode=simulation")


def client():
    print("SIMULATION | names only -> 192.168.56.10:15445")
    for case, expected in CASES:
        with socket.create_connection(SERVER,timeout=5) as conn:
            conn.sendall((case+"\n").encode())
            with conn.makefile("rb") as f:
                result = json.loads(f.readline(128))
            if result != ["HIGH" if expected else "INFO", expected or "none"]:
                raise RuntimeError(f"Mismatch for {case}: {result}")
            print(f"{case:14}  {result[0]:5}  {result[1]:14}  PASS")
    print("4/4 passed | 2 controls, 2 rule matches")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["client"]:
        client()
    elif len(sys.argv)==3 and sys.argv[1]=="server":
        server(Path(sys.argv[2]))
    else:
        raise SystemExit("simulation.py client | server NEW_LOG_PATH")

