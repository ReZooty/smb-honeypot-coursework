"""Read-only, per-connection SMB metadata. Never decompress or store data."""
import struct
from collections import Counter

V1, V2, COMP = b"\xffSMB", b"\xfeSMB", b"\xfcSMB"
LIMIT = 1024 * 1024


def u16(b, i):
    return struct.unpack_from("<H", b, i)[0]


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def overflow_risk(size, offset, available):
    return 0 < offset <= available and size > 0xffffffff - offset


class Monitor:
    def __init__(self):
        self.events = Counter()
        self.pending = {}
        self.alerts = {}
        self.dialects = []
        self.signing = None
        self.commands = []

    def transaction(self, command, key):
        event = "smb1"
        if command in (0x25, 0x32, 0xa0):
            if len(self.pending) >= 128:
                self.pending.clear()
            self.pending[key] = command
        elif command in (0x26, 0x33, 0xa1):
            previous = self.pending.get(key)
            if previous == 0xa0 and command == 0x33:
                event = "transaction_family_mismatch"
                self.alerts["CVE-2017-0144"] = event
            elif previous is not None and command != previous + 1:
                event = "unexpected_secondary"
        else:
            self.pending.pop(key, None)
        return event

    def compression(self, flags, size, offset, available):
        event = "compression"
        if flags == 0 and overflow_risk(size, offset, available):
            event = "compression_size_overflow"
            self.alerts["CVE-2020-0796"] = event
        return event

    def inspect(self, data):
        if data.startswith(V1) and len(data) >= 32 and not data[9] & 128:
            event = self.transaction(data[4], data[24:32])
        elif data.startswith(COMP) and len(data) >= 16:
            event = self.compression(u16(data,10), u32(data,4), u32(data,12), len(data)-16)
        elif data.startswith(V2) and len(data) >= 64 and u16(data,4) == 64 and not data[16] & 1:
            cmd = u16(data, 12)
            if len(self.commands) < 64:
                self.commands.append(cmd)
            event = {1:"session",2:"logoff",3:"tree",4:"disconnect",5:"create",
                     6:"close",8:"read",9:"write",13:"echo",17:"set_info"}.get(cmd, "other")
            if cmd == 0:
                event = "invalid"
                if len(data) >= 100 and u16(data,64) == 36:
                    n = u16(data,66)
                    if 1 <= n <= 64 and len(data) >= 100+2*n:
                        self.dialects = sorted(set(struct.unpack_from(f"<{n}H",data,100)))
                        self.signing = bool(u16(data,68) & 2)
                        event = "offer"
        else:
            event = "invalid" if data[:4] in (V1,V2,COMP) else "foreign"
        self.events[event] += 1
        return event

    def summary(self):
        return dict(events=dict(self.events), commands=self.commands, alerts=self.alerts,
                    dialects=[f"{d:04x}" for d in self.dialects], required=self.signing)

